#include "client.h"
#include "dns.h"

#include <limits.h>
#include <netdb.h>

uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void conn_wake(Connection *c) {
    if (write(c->wake_pipe[1], "w", 1) < 0) { /* full: session will poll anyway */ }
}

int parse_sockaddr(const char *s, struct sockaddr_storage *out, socklen_t *out_len) {
    char host[256];
    const char *port_str = NULL;
    if (s[0] == '[') {
        const char *close = strchr(s, ']');
        if (!close || close[1] != ':') return -1;
        size_t n = (size_t)(close - s - 1);
        if (n >= sizeof host) return -1;
        memcpy(host, s + 1, n);
        host[n] = 0;
        port_str = close + 2;
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)out;
        if (inet_pton(AF_INET6, host, &a->sin6_addr) != 1) return -1;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons((uint16_t)atoi(port_str));
        *out_len = sizeof *a;
        return 0;
    }
    const char *colon = strrchr(s, ':');
    if (!colon) return -1;
    size_t n = (size_t)(colon - s);
    if (n >= sizeof host) return -1;
    memcpy(host, s, n);
    host[n] = 0;
    port_str = colon + 1;
    struct sockaddr_in *a = (struct sockaddr_in *)out;
    if (inet_pton(AF_INET, host, &a->sin_addr) != 1) return -1;
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)atoi(port_str));
    *out_len = sizeof *a;
    return 0;
}

int tcp_connect_timeout(const struct sockaddr_storage *addr, socklen_t len,
                        int timeout_ms) {
    int fd = socket(addr->ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_nonblocking(fd);
    int r = connect(fd, (const struct sockaddr *)addr, len);
    if (r < 0) {
        if (errno != EINPROGRESS) { close(fd); return -1; }
        struct pollfd p = {fd, POLLOUT, 0};
        if (poll(&p, 1, timeout_ms) <= 0) { close(fd); return -1; }
        int err = 0;
        socklen_t elen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* ---- synchronous DNS discovery (blocking UDP with timeout) ---- */

static int dns_query(const struct sockaddr_storage *server, socklen_t slen,
                     const char *name, uint16_t qtype,
                     uint8_t **out, size_t *out_len) {
    int fd = socket(server->ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(fd, (const struct sockaddr *)server, slen) != 0) {
        close(fd);
        return -1;
    }
    size_t qlen = 0;
    uint16_t id = (uint16_t)(now_ms() ^ (uint64_t)getpid());
    uint8_t *q = dns_build_query(id, name, qtype, &qlen);
    if (send(fd, q, qlen, 0) < 0) { free(q); close(fd); return -1; }
    free(q);
    uint8_t *buf = malloc(4096);
    ssize_t n = recv(fd, buf, 4096, 0);
    close(fd);
    if (n <= 0) { free(buf); return -1; }
    *out = buf;
    *out_len = (size_t)n;
    return 0;
}

int discover_edges(struct sockaddr_storage **out, size_t *out_n,
                   socklen_t **out_lens) {
    struct sockaddr_storage server;
    socklen_t slen = 0;
    if (parse_sockaddr(g_args.dns_server, &server, &slen) != 0) return -1;
    char service[128];
    if (g_args.region[0]) {
        snprintf(service, sizeof service, "_%s-v2-origintunneld._tcp.argotunnel.com",
                 g_args.region);
    } else {
        snprintf(service, sizeof service, "_v2-origintunneld._tcp.argotunnel.com");
    }
    uint8_t *msg = NULL;
    size_t msg_len = 0;
    if (dns_query(&server, slen, service, 33, &msg, &msg_len) != 0) return -1;
    DnsRecord recs[64];
    size_t nrec = 0;
    if (dns_parse_answers(msg, msg_len, recs, 64, &nrec) != 0) {
        free(msg);
        return -1;
    }
    struct sockaddr_storage *addrs = NULL;
    socklen_t *lens = NULL;
    size_t n = 0, cap = 0;
    for (size_t i = 0; i < nrec; i++) {
        if (recs[i].rtype != 33) continue;
        uint16_t port = 0;
        char *target = NULL;
        if (dns_parse_srv(msg, msg_len, &recs[i], &port, &target) != 0) continue;
        for (int qtype_i = 0; qtype_i < 2; qtype_i++) {
            uint8_t *m2 = NULL;
            size_t m2len = 0;
            if (dns_query(&server, slen, target, qtype_i == 0 ? 1 : 28,
                          &m2, &m2len) != 0)
                continue;
            DnsRecord r2[64];
            size_t n2 = 0;
            if (dns_parse_answers(m2, m2len, r2, 64, &n2) == 0) {
                for (size_t j = 0; j < n2; j++) {
                    uint8_t ip[16];
                    int is_v6 = 0;
                    if (dns_parse_ip(m2, m2len, &r2[j], ip, &is_v6) != 1) continue;
                    if (n == cap) {
                        cap = cap ? cap * 2 : 8;
                        addrs = realloc(addrs, cap * sizeof *addrs);
                        lens = realloc(lens, cap * sizeof *lens);
                    }
                    if (is_v6) {
                        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&addrs[n];
                        memset(a, 0, sizeof *a);
                        a->sin6_family = AF_INET6;
                        a->sin6_port = htons(port);
                        memcpy(&a->sin6_addr, ip, 16);
                        lens[n] = sizeof *a;
                    } else {
                        struct sockaddr_in *a = (struct sockaddr_in *)&addrs[n];
                        memset(a, 0, sizeof *a);
                        a->sin_family = AF_INET;
                        a->sin_port = htons(port);
                        memcpy(&a->sin_addr, ip, 4);
                        lens[n] = sizeof *a;
                    }
                    n++;
                }
            }
            free(m2);
        }
        free(target);
    }
    free(msg);
    if (n == 0) { free(addrs); free(lens); return -1; }
    *out = addrs;
    *out_n = n;
    *out_lens = lens;
    return 0;
}

/* ---- non-blocking socket helpers for workers ---- */

int sock_write_all(int fd, const uint8_t *buf, size_t len, int timeout_ms) {
    size_t off = 0;
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = now_ms();
            if (now >= deadline) return -1;
            struct pollfd p = {fd, POLLOUT, 0};
            uint64_t rem = deadline - now;
            poll(&p, 1, rem > INT_MAX ? INT_MAX : (int)rem);
            continue;
        }
        return -1;
    }
    return 0;
}

ssize_t sock_read_some(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    for (;;) {
        ssize_t n = read(fd, buf, len);
        if (n > 0) return n;
        if (n == 0) return -1; /* closed */
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd p = {fd, POLLIN, 0};
            int r = poll(&p, 1, timeout_ms);
            if (r == 0) return 0; /* timeout */
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) return -1;
            continue;
        }
        return -1;
    }
}

int resolve_connect(const char *host, uint16_t port, int timeout_ms) {
    char portstr[8];
    snprintf(portstr, sizeof portstr, "%u", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = tcp_connect_timeout((struct sockaddr_storage *)ai->ai_addr,
                                 (socklen_t)ai->ai_addrlen, timeout_ms);
        if (fd >= 0) break;
    }
    freeaddrinfo(res);
    return fd;
}
