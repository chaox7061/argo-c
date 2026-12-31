#include "client.h"

/* Build an HTTP/1.1 request head from the h2 request, mirroring main.rs. */
static char *build_request_head(Stream *s, size_t *out_len) {
    const char *method = s->method ? s->method : "GET";
    const char *full = s->path ? s->path : "/";
    char *path_owned = NULL;
    const char *path = full;
    int is_ws = s->upgrade && strcmp(s->upgrade, "websocket") == 0;
    if (is_ws && !strstr(full, "ed=") && s->ws_protocol) {
        path_owned = malloc(strlen(full) + 8);
        sprintf(path_owned, "%s%sed=2048", full,
                strchr(full, '?') ? "&" : "?");
        path = path_owned;
    }
    size_t cap = strlen(method) + strlen(path) + 512;
    for (size_t i = 0; i < s->nheaders; i++)
        cap += strlen(s->headers[i].name) + strlen(s->headers[i].value) + 4;
    char *head = malloc(cap);
    size_t len = (size_t)sprintf(head, "%s %s HTTP/1.1\r\n", method, path);
    int has_host = 0, has_conn = 0, has_upg = 0, has_ver = 0;
    for (size_t i = 0; i < s->nheaders; i++) {
        const char *n = s->headers[i].name;
        const char *v = s->headers[i].value;
        if (strcasecmp(n, HDR_UPGRADE) == 0 || strcasecmp(n, HDR_TCP_SRC) == 0)
            continue;
        if (strcasecmp(n, "host") == 0) has_host = 1;
        if (strcasecmp(n, "connection") == 0) has_conn = 1;
        if (strcasecmp(n, "upgrade") == 0) has_upg = 1;
        if (strcasecmp(n, "sec-websocket-version") == 0) has_ver = 1;
        len += (size_t)sprintf(head + len, "%s: %s\r\n", n, v);
    }
    if (!has_host && s->authority)
        len += (size_t)sprintf(head + len, "Host: %s\r\n", s->authority);
    if (is_ws) {
        if (!has_conn) len += (size_t)sprintf(head + len, "Connection: Upgrade\r\n");
        if (!has_upg) len += (size_t)sprintf(head + len, "Upgrade: websocket\r\n");
        if (!has_ver)
            len += (size_t)sprintf(head + len, "Sec-WebSocket-Version: 13\r\n");
    }
    len += (size_t)sprintf(head + len, "\r\n");
    free(path_owned);
    *out_len = len;
    return head;
}

void *forward_worker(void *arg) {
    Stream *s = arg;
    Connection *c = s->conn;
    int fd = tcp_connect_timeout(&c->args->forward, c->args->forward_len, 10000);
    if (fd < 0) {
        Header meta = {(char *)HDR_RESP_META, (char *)"{\"src\":\"cloudflared\"}"};
        h2_respond(c, s, 502, &meta, 1, 1);
        goto done;
    }
    size_t hlen = 0;
    char *head = build_request_head(s, &hlen);
    if (sock_write_all(fd, (const uint8_t *)head, hlen, 10000) != 0) {
        free(head);
        close(fd);
        h2_reset(c, s);
        goto done;
    }
    free(head);
    /* read origin response head */
    uint8_t *buf = NULL;
    size_t len = 0, cap = 0, head_end = 0;
    uint8_t tmp[16384];
    uint64_t deadline = now_ms() + 30000;
    while (now_ms() < deadline && !stream_is_closed(s)) {
        for (size_t i = 0; i + 3 < len; i++) {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
                buf[i + 3] == '\n') {
                head_end = i + 4;
                break;
            }
        }
        if (head_end) break;
        if (len > 65536) break;
        ssize_t n = sock_read_some(fd, tmp, sizeof tmp, 500);
        if (n > 0) {
            if (len + (size_t)n > cap) {
                cap = cap ? cap * 2 : 16384;
                while (cap < len + (size_t)n) cap *= 2;
                buf = realloc(buf, cap);
            }
            memcpy(buf + len, tmp, (size_t)n);
            len += (size_t)n;
        } else if (n < 0) {
            break;
        }
    }
    if (!head_end) {
        free(buf);
        close(fd);
        h2_reset(c, s);
        goto done;
    }
    char *head_text = strndup((char *)buf, head_end);
    int status = 502;
    Header oh[64];
    size_t noh = 0;
    char *save = NULL;
    char *line = strtok_r(head_text, "\r\n", &save);
    if (line) {
        char *sp = strchr(line, ' ');
        if (sp) status = atoi(sp + 1);
    }
    while ((line = strtok_r(NULL, "\r\n", &save)) != NULL && noh < 64) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = 0;
        char *v = colon + 1;
        while (*v == ' ') v++;
        oh[noh].name = line;
        oh[noh].value = v;
        noh++;
    }
    int h2_status = status == 101 ? 200 : status;
    if (getenv("ARGO_DEBUG") || status >= 400)
        fprintf(stderr, "[conn %u] origin status %d kind=%s\n", c->conn_index,
                status, s->upgrade ? s->upgrade : "http");
    respond_serialized(c, s, (uint16_t)h2_status, oh, noh, "{\"src\":\"origin\"}", 0);
    size_t rest = len - head_end;
    if (rest > 0) h2_send_data(c, s, buf + head_end, rest, 0);
    free(head_text);
    free(buf);
    /* bidirectional relay */
    uint8_t rbuf[16384];
    while (!stream_is_closed(s)) {
        uint8_t *in = NULL;
        size_t inlen = 0;
        int eos = 0;
        int r = stream_consume(s, &in, &inlen, &eos, 100);
        if (r < 0) break;
        if (r > 0) {
            if (inlen && sock_write_all(fd, in, inlen, 10000) != 0) {
                free(in);
                break;
            }
            free(in);
            if (eos) shutdown(fd, SHUT_WR);
        }
        ssize_t n = sock_read_some(fd, rbuf, sizeof rbuf, 100);
        if (n > 0) {
            if (stream_wait_writable(s, OUT_HIGH_WATER) != 0) break;
            h2_send_data(c, s, rbuf, (size_t)n, 0);
        } else if (n < 0) {
            break;
        }
    }
    if (!stream_is_closed(s)) h2_send_data(c, s, NULL, 0, 1);
    close(fd);
done:
    worker_done(c);
    stream_unref(s);
    return NULL;
}
