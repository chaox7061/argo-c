/* argo-c: Cloudflare Argo tunnel client (HTTP/2 only) + built-in VLESS
 * WS/XHTTP server. Single-thread poll event loop, mbedTLS + nghttp2.
 * Feature-aligned with argo-rust v1.5. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "capnp.h"
#include "dns.h"
#include "rpc.h"
#include "token.h"
#include "vless.h"
#include "xhttp.h"
#include "ca_certs.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <nghttp2/nghttp2.h>
#include <psa/crypto.h>

#define H2_EDGE_SNI "h2.cftunnel.com"
#define HDR_UPGRADE "cf-cloudflared-proxy-connection-upgrade"
#define HDR_TCP_SRC "cf-cloudflared-proxy-src"
#define HDR_RESP_META "cf-cloudflared-response-meta"
#define HDR_RESP_HEADERS "cf-cloudflared-response-headers"
#if defined(__aarch64__)
#define ARCH "linux_arm64"
#else
#define ARCH "linux_amd64"
#endif

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}
static int debug_on(void) { return getenv("ARGO_DEBUG") != NULL; }

/* ---------- byte queue ---------- */
typedef struct {
    ByteBuf b;
    size_t off;
} Queue;
static void q_init(Queue *q) { buf_init(&q->b); q->off = 0; }
static void q_free(Queue *q) { buf_free(&q->b); q->off = 0; }
static size_t q_len(Queue *q) { return q->b.len - q->off; }
static int q_push(Queue *q, const void *data, size_t len) {
    if (q->off > 65536 && q->off > q->b.len / 2) {
        memmove(q->b.data, q->b.data + q->off, q_len(q));
        q->b.len = q_len(q);
        q->off = 0;
    }
    return buf_append(&q->b, data, len);
}
static void q_consume(Queue *q, size_t n) {
    q->off += n;
    if (q->off >= q->b.len) { q->b.len = 0; q->off = 0; }
}
static const uint8_t *q_data(Queue *q) { return q->b.data + q->off; }

/* ---------- args ---------- */
typedef struct {
    char *token;
    int has_forward;
    struct sockaddr_storage forward;
    socklen_t forward_len;
    int has_uuid;
    uint8_t uuid[16];
    char *ws_path;
    char *xhttp_path; /* normalized /path/ */
    int has_edge;
    struct sockaddr_storage edge;
    socklen_t edge_len;
    struct sockaddr_storage dns_server;
    socklen_t dns_len;
    char *region;
    int conn_index;
    int ha;
} Args;
static Args g_args;
static Credentials g_cred;
static uint8_t g_connector_id[16];
static UploadBudget g_budget = {0, XHTTP_MAX_UPLOAD_TOTAL};
static volatile sig_atomic_t g_shutdown = 0;
static void on_signal(int s) { (void)s; g_shutdown = 1; }

static int parse_addr(const char *s, struct sockaddr_storage *out,
                      socklen_t *out_len) {
    char buf[256];
    snprintf(buf, sizeof buf, "%s", s);
    char *colon = strrchr(buf, ':');
    if (!colon) return -1;
    *colon = 0;
    const char *host = buf, *port = colon + 1;
    if (host[0] == '[') { /* [v6]:port */
        host++;
        char *rb = strchr(buf, ']');
        if (!rb) return -1;
        *rb = 0;
    }
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;
    memcpy(out, res->ai_addr, res->ai_addrlen);
    *out_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static int parse_args(int argc, char **argv) {
    memset(&g_args, 0, sizeof g_args);
    g_args.ha = 2;
    g_args.region = (char *)"";
    const char *tok = getenv("TUNNEL_TOKEN");
    g_args.token = tok ? strdup(tok) : NULL;
    const char *uu = getenv("VLESS_UUID");
    if (uu && *uu) {
        if (parse_uuid(uu, g_args.uuid) != 0) return -1;
        g_args.has_uuid = 1;
    }
    const char *xp = getenv("XHTTP_PATH");
    char *xhttp_raw = NULL;
    if (xp && *xp) xhttp_raw = strdup(xp);
    parse_addr("1.1.1.1:53", &g_args.dns_server, &g_args.dns_len);
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
#define NEED() do { if (!v) { fprintf(stderr, "%s needs a value\n", a); return -1; } i++; } while (0)
        if (!strcmp(a, "--token")) { NEED(); free(g_args.token); g_args.token = strdup(v); }
        else if (!strcmp(a, "--forward")) { NEED(); if (parse_addr(v, &g_args.forward, &g_args.forward_len)) return -1; g_args.has_forward = 1; }
        else if (!strcmp(a, "--uuid")) { NEED(); if (parse_uuid(v, g_args.uuid)) return -1; g_args.has_uuid = 1; }
        else if (!strcmp(a, "--xhttp-path")) { NEED(); free(xhttp_raw); xhttp_raw = strdup(v); }
        else if (!strcmp(a, "--edge")) { NEED(); if (parse_addr(v, &g_args.edge, &g_args.edge_len)) return -1; g_args.has_edge = 1; }
        else if (!strcmp(a, "--dns")) { NEED(); if (parse_addr(v, &g_args.dns_server, &g_args.dns_len)) return -1; }
        else if (!strcmp(a, "--region")) { NEED(); g_args.region = strdup(v); }
        else if (!strcmp(a, "--conn-index")) { NEED(); g_args.conn_index = atoi(v); }
        else if (!strcmp(a, "--ha")) { NEED(); g_args.ha = atoi(v); }
        else if (!strcmp(a, "--ws-path")) { NEED(); free(g_args.ws_path); g_args.ws_path = strdup(v); }
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            printf("usage: argo-c --token <TOKEN> [--uuid VLESS_UUID] [--ws-path /SECRET] "
                   "[--xhttp-path /SECRET] [--forward 127.0.0.1:PORT] [--ha 2] "
                   "[--edge IP:7844] [--dns 1.1.1.1:53] [--region us] [--conn-index 0]\n"
                   "token also via TUNNEL_TOKEN env.\n");
            exit(0);
        } else { fprintf(stderr, "unknown arg %s\n", a); return -1; }
#undef NEED
    }
    if (g_args.ha < 1 || g_args.ha > 8) {
        fprintf(stderr, "--ha must be 1..=8\n");
        return -1;
    }
    if (!xhttp_raw && g_args.ws_path) xhttp_raw = strdup(g_args.ws_path);
    if (xhttp_raw) {
        g_args.xhttp_path = xhttp_normalize_path(xhttp_raw);
        free(xhttp_raw);
    }
    if (!g_args.token || !*g_args.token) {
        fprintf(stderr, "missing --token / TUNNEL_TOKEN\n");
        return -1;
    }
    return 0;
}

/* ---------- TLS ---------- */
static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_drbg;
static mbedtls_x509_crt g_ca;
static mbedtls_ssl_config g_ssl_conf;
static const char *g_alpn[] = {"h2", NULL};

static int tls_init(void) {
    if (psa_crypto_init() != PSA_SUCCESS) return -1; /* TLS 1.3 */
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_drbg);
    if (mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_entropy,
                              (const unsigned char *)"argo-c", 6) != 0)
        return -1;
    mbedtls_x509_crt_init(&g_ca);
    const unsigned char *ders[3] = {CA0_DER, CA1_DER, CA2_DER};
    size_t lens[3] = {CA0_DER_LEN, CA1_DER_LEN, CA2_DER_LEN};
    for (int i = 0; i < 3; i++)
        if (mbedtls_x509_crt_parse_der(&g_ca, ders[i], lens[i]) != 0)
            return -1;
    mbedtls_ssl_config_init(&g_ssl_conf);
    if (mbedtls_ssl_config_defaults(&g_ssl_conf, MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0)
        return -1;
#ifdef ARGO_C_TEST_INSECURE
    /* test-only build (fake edge with self-signed cert); never defined
     * in release builds */
    mbedtls_ssl_conf_authmode(&g_ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
#else
    mbedtls_ssl_conf_authmode(&g_ssl_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
#endif
    mbedtls_ssl_conf_ca_chain(&g_ssl_conf, &g_ca, NULL);
    mbedtls_ssl_conf_rng(&g_ssl_conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_alpn_protocols(&g_ssl_conf, g_alpn);
    return 0;
}

/* ---------- forward declarations ---------- */
typedef struct Edge Edge;
typedef struct Stream Stream;
typedef struct XSession XSession;

enum StreamKind {
    SK_UNKNOWN, SK_CONTROL, SK_CONFIG, SK_WS, SK_XGET, SK_XPOST,
    SK_FORWARD, SK_ECHO, SK_DONE
};

struct Stream {
    Edge *edge;
    int32_t id;
    enum StreamKind kind;
    char *method, *path, *authority;
    char *upgrade, *ws_key, *ws_protocol;
    int is_tcp;
    struct { char *name, *value; } headers[64];
    size_t n_headers;
    int headers_done, input_ended;
    Queue out;        /* body bytes waiting for h2 DATA */
    int out_eof;      /* send END_STREAM once out drains */
    int resp_submitted;
    int deferred;     /* data provider deferred */
    Queue in;         /* control/config/post accumulation */
    /* target (ws / forward) */
    int target_fd;
    int target_connecting;
    Queue to_target;
    int target_write_shutdown;
    size_t unacked; /* h2 stream window held until target drains */
    /* ws */
    WsDecoder ws_dec;
    Queue plain;
    int ws_handshaked; /* vless header parsed, target connecting/connected */
    char target_host[256];
    uint16_t target_port;
    /* xhttp */
    XSession *xsession;
    UploadGuard guard;
    size_t post_len;
    int post_rejected;
    /* forward */
    Queue origin_head;
    int origin_head_done;
    double deadline;   /* handshake/connect deadline, 0 = none */
    double last_active;
    Stream *next;
};

struct XSession {
    char *id;
    Reorder reorder;
    Queue plain;       /* pre-handshake accumulated uplink */
    Queue to_target;
    UploadGuard held; /* coalesced guards of queued uplink */
    int target_fd;
    int target_connecting;
    int handshaked;
    char target_host[256];
    uint16_t target_port;
    Stream *get_stream;
    double created, last_active, deadline;
    int dead;
    XSession *next;
};
static XSession *g_sessions = NULL;
static size_t g_n_sessions = 0;

enum EdgeState { ES_BACKOFF, ES_TCP, ES_TLS, ES_H2, ES_UNREG, ES_FATAL, ES_DONE };
struct Edge {
    int index;          /* ha slot */
    int conn_index;
    enum EdgeState state;
    int fd;
    mbedtls_ssl_context ssl;
    int ssl_init;
    nghttp2_session *h2;
    Queue h2out;        /* nghttp2 output waiting for TLS write */
    Stream *streams;
    Stream *control;
    int registered;
    int failures;
    size_t next_edge;   /* rotation cursor */
    double retry_at;
    double deadline;    /* connect/tls/register deadline */
    double ping_at, ping_deadline;
    int ping_outstanding;
    double unreg_deadline;
    /* deferred close: callbacks only mark; teardown runs in main loop
     * after nghttp2 mem_recv/mem_send returns (tearing down inside a
     * callback frees streams/session the caller still uses) */
    int close_pending;
    char close_why[192];
    double close_delay;
    int close_fatal;
    size_t tls_pending; /* ssl_write retry must reuse same length */
    char local_ip[16];
    size_t local_ip_len;
    struct sockaddr_storage addr;
    socklen_t addr_len;
};
static Edge *g_edges = NULL;
static int g_n_edges = 0;

/* edge address list from DNS discovery */
static struct sockaddr_storage *g_edge_addrs = NULL;
static socklen_t *g_edge_lens = NULL;
static size_t g_n_edge_addrs = 0;

static void edge_close(Edge *e, const char *why, double min_delay, int fatal);
static void stream_close(Stream *s);
static void xsession_close(XSession *xs);
static int submit_response(Stream *s, int status, const char *meta,
                           char *serialized_headers);
static int stream_queue_out(Stream *s, const void *data, size_t len);
static void xsession_progress(XSession *xs);
static int target_connect(const char *host, uint16_t port, int *fd_out);

/* ---------- helpers ---------- */
static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

/* Serialize origin response headers into Cf-Cloudflared-Response-Headers
 * value: base64raw(name):base64raw(value) joined by ';'. malloc'd. */
typedef struct { const char *name; const char *value; } HeaderPair;
static char *serialize_headers(HeaderPair *hs,
                               size_t n) {
    ByteBuf out;
    buf_init(&out);
    for (size_t i = 0; i < n; i++) {
        const char *name = hs[i].name;
        int keep_special = !strcasecmp(name, "sec-websocket-accept") ||
                           !strcasecmp(name, "connection") ||
                           !strcasecmp(name, "upgrade");
        if (!keep_special &&
            (!strncasecmp(name, "cf-int-", 7) ||
             !strncasecmp(name, "cf-cloudflared-", 15) ||
             !strncasecmp(name, "cf-proxy-", 9) || name[0] == ':'))
            continue;
        char *bn = b64_encode_raw((const uint8_t *)name, strlen(name));
        char *bv = b64_encode_raw((const uint8_t *)hs[i].value, strlen(hs[i].value));
        if (!bn || !bv) { free(bn); free(bv); buf_free(&out); return NULL; }
        int ok = (!out.len || buf_push(&out, ';') == 0) &&
                 buf_append(&out, (const uint8_t *)bn, strlen(bn)) == 0 &&
                 buf_push(&out, ':') == 0 &&
                 buf_append(&out, (const uint8_t *)bv, strlen(bv)) == 0;
        free(bn); free(bv);
        if (!ok) { buf_free(&out); return NULL; }
    }
    if (buf_push(&out, 0) != 0) { buf_free(&out); return NULL; }
    return (char *)out.data;
}

/* Nonblocking TCP connect to host:port. IP literals skip getaddrinfo;
 * domain names still resolve synchronously (blocking the event loop
 * for the resolver's duration) — async DNS would need a thread +
 * cancellation/refcounting across stream/session teardown, which is
 * out of proportion for this box; numeric targets are the fast path.
 * Returns 0 with *fd_out connecting (or connected), -1 on failure. */
static int target_connect(const char *host, uint16_t port, int *fd_out) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    memset(&ss, 0, sizeof ss);
    struct sockaddr_in *sin = (void *)&ss;
    struct sockaddr_in6 *sin6 = (void *)&ss;
    if (inet_pton(AF_INET, host, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        slen = sizeof *sin;
    } else if (inet_pton(AF_INET6, host, &sin6->sin6_addr) == 1) {
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        slen = sizeof *sin6;
    }
    if (slen) {
        int fd = socket(ss.ss_family, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        set_nonblock(fd);
        int rc = connect(fd, (struct sockaddr *)&ss, slen);
        if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }
        *fd_out = fd;
        return 0;
    }
    char port_s[8];
    snprintf(port_s, sizeof port_s, "%u", port);
    struct addrinfo hints = {0}, *res = NULL, *ai;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(host, port_s, &hints, &res) != 0) return -1;
    int fd = -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        set_nonblock(fd);
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0 || errno == EINPROGRESS) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    *fd_out = fd;
    return 0;
}

static int target_connect_check(int fd) {
    int err = 0;
    socklen_t l = sizeof err;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l) != 0) return -1;
    return err == 0 ? 0 : -1;
}

/* ---------- stream lifecycle ---------- */
static Stream *stream_new(Edge *e, int32_t id) {
    Stream *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->edge = e;
    s->id = id;
    s->target_fd = -1;
    q_init(&s->out); q_init(&s->in); q_init(&s->to_target);
    q_init(&s->plain); q_init(&s->origin_head);
    ws_decoder_init(&s->ws_dec);
    guard_init(&s->guard, &g_budget);
    s->last_active = now_s();
    s->next = e->streams;
    e->streams = s;
    return s;
}

static void stream_free(Stream *s) {
    Edge *e = s->edge;
    Stream **pp = &e->streams;
    while (*pp && *pp != s) pp = &(*pp)->next;
    if (*pp) *pp = s->next;
    if (e->control == s) e->control = NULL;
    if (s->xsession && s->xsession->get_stream == s) {
        XSession *xs = s->xsession;
        xs->get_stream = NULL;
        s->xsession = NULL;
        xsession_close(xs);
    }
    if (s->target_fd >= 0) close(s->target_fd);
    free(s->method); free(s->path); free(s->authority);
    free(s->upgrade); free(s->ws_key); free(s->ws_protocol);
    for (size_t i = 0; i < s->n_headers; i++) {
        free(s->headers[i].name); free(s->headers[i].value);
    }
    q_free(&s->out); q_free(&s->in); q_free(&s->to_target);
    q_free(&s->plain); q_free(&s->origin_head);
    ws_decoder_free(&s->ws_dec);
    guard_release(&s->guard);
    free(s);
}

/* Ask nghttp2 to reset the stream; actual free happens in on_stream_close.
 * If the session is already gone, free directly. */
static void stream_close(Stream *s) {
    if (s->edge->h2) {
        nghttp2_submit_rst_stream(s->edge->h2, NGHTTP2_FLAG_NONE, s->id,
                                  NGHTTP2_CANCEL);
        s->kind = SK_DONE;
        if (s->target_fd >= 0) { close(s->target_fd); s->target_fd = -1; }
    } else {
        stream_free(s);
    }
}

static ssize_t data_read_cb(nghttp2_session *session, int32_t stream_id,
                            uint8_t *buf, size_t length, uint32_t *data_flags,
                            nghttp2_data_source *source, void *user_data) {
    (void)session; (void)stream_id; (void)user_data;
    Stream *s = source->ptr;
    size_t n = q_len(&s->out);
    if (n == 0) {
        if (s->out_eof) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        s->deferred = 1;
        return NGHTTP2_ERR_DEFERRED;
    }
    if (n > length) n = length;
    memcpy(buf, q_data(&s->out), n);
    q_consume(&s->out, n);
    if (q_len(&s->out) == 0 && s->out_eof)
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return (ssize_t)n;
}

static int stream_queue_out(Stream *s, const void *data, size_t len) {
    if (len && q_push(&s->out, data, len) != 0) {
        stream_close(s);
        return -1;
    }
    if (s->deferred && s->edge->h2) {
        s->deferred = 0;
        nghttp2_session_resume_data(s->edge->h2, s->id);
    }
    return 0;
}
static void stream_out_eof(Stream *s) {
    s->out_eof = 1;
    if (s->deferred && s->edge->h2) {
        s->deferred = 0;
        nghttp2_session_resume_data(s->edge->h2, s->id);
    }
}

/* Submit response headers with our data provider. serialized may be NULL. */
static int submit_response(Stream *s, int status, const char *meta,
                           char *serialized) {
    if (s->resp_submitted) { free(serialized); return 0; }
    char status_s[8];
    snprintf(status_s, sizeof status_s, "%d", status);
    nghttp2_nv nva[4];
    size_t n = 0;
    nva[n++] = (nghttp2_nv){(uint8_t *)":status", (uint8_t *)status_s, 7,
                            strlen(status_s), NGHTTP2_NV_FLAG_NONE};
    if (meta)
        nva[n++] = (nghttp2_nv){(uint8_t *)HDR_RESP_META, (uint8_t *)meta,
                                strlen(HDR_RESP_META), strlen(meta),
                                NGHTTP2_NV_FLAG_NONE};
    if (serialized)
        nva[n++] = (nghttp2_nv){(uint8_t *)HDR_RESP_HEADERS,
                                (uint8_t *)serialized, strlen(HDR_RESP_HEADERS),
                                strlen(serialized), NGHTTP2_NV_FLAG_NONE};
    nghttp2_data_provider2 provider;
    provider.source.ptr = s;
    provider.read_callback = data_read_cb;
    int rc = nghttp2_submit_response2(s->edge->h2, s->id, nva, n, &provider);
    free(serialized);
    if (rc == 0) s->resp_submitted = 1;
    return rc;
}

static void reject(Stream *s, int status) {
    submit_response(s, status, "{\"src\":\"origin\"}", NULL);
    stream_out_eof(s);
    s->kind = SK_DONE;
}

/* ---------- XHTTP sessions ---------- */
static XSession *xsession_find(const char *id) {
    for (XSession *xs = g_sessions; xs; xs = xs->next)
        if (!strcmp(xs->id, id)) return xs;
    return NULL;
}
static XSession *xsession_open(const char *id) {
    XSession *xs = xsession_find(id);
    if (xs) return xs;
    if (g_n_sessions >= XHTTP_MAX_SESSIONS) return NULL;
    xs = calloc(1, sizeof *xs);
    if (!xs) return NULL;
    xs->id = strdup(id);
    if (!xs->id) { free(xs); return NULL; }
    reorder_init(&xs->reorder);
    guard_init(&xs->held, &g_budget);
    q_init(&xs->plain); q_init(&xs->to_target);
    xs->target_fd = -1;
    xs->created = xs->last_active = now_s();
    xs->next = g_sessions;
    g_sessions = xs;
    g_n_sessions++;
    return xs;
}
static void xsession_release_held(XSession *xs) {
    guard_release(&xs->held);
}
static void xsession_close(XSession *xs) {
    if (xs->dead) return;
    xs->dead = 1;
    XSession **pp = &g_sessions;
    while (*pp && *pp != xs) pp = &(*pp)->next;
    if (*pp) { *pp = xs->next; g_n_sessions--; }
    if (xs->get_stream) {
        Stream *s = xs->get_stream;
        xs->get_stream = NULL;
        s->xsession = NULL;
        stream_out_eof(s);
        s->kind = SK_DONE;
    }
    if (xs->target_fd >= 0) close(xs->target_fd);
    reorder_free(&xs->reorder);
    xsession_release_held(xs);
    q_free(&xs->plain); q_free(&xs->to_target);
    free(xs->id);
    free(xs);
}
static void xsession_hold(XSession *xs, UploadGuard *held, size_t n) {
    for (size_t i = 0; i < n; i++) xs->held.bytes += held[i].bytes;
}

/* Try to parse VLESS header once GET claimed; connect target. */
static void xsession_progress(XSession *xs) {
    if (xs->dead || xs->handshaked || !xs->get_stream) return;
    if (xs->deadline == 0) xs->deadline = now_s() + 10;
    VlessRequest req;
    int rc = vless_parse_request(q_data(&xs->plain), q_len(&xs->plain),
                                 g_args.uuid, &req);
    if (rc == 0) {
        if (q_len(&xs->plain) > 1024) xsession_close(xs);
        return;
    }
    if (rc < 0) { xsession_close(xs); return; }
    xs->handshaked = 1;
    snprintf(xs->target_host, sizeof xs->target_host, "%s", req.host);
    xs->target_port = req.port;
    q_consume(&xs->plain, req.header_len);
    if (q_len(&xs->plain) &&
        q_push(&xs->to_target, q_data(&xs->plain), q_len(&xs->plain)) != 0) {
        xsession_close(xs);
        return;
    }
    xs->plain.b.len = 0; xs->plain.off = 0;
    if (target_connect(xs->target_host, xs->target_port, &xs->target_fd) != 0) {
        xsession_close(xs);
        return;
    }
    xs->target_connecting = 1;
    xs->deadline = now_s() + 10;
    uint8_t resp[2] = {0, 0};
    stream_queue_out(xs->get_stream, resp, 2);
}

/* ---------- WS serve ---------- */
static void ws_progress(Stream *s) {
    if (s->ws_handshaked) return;
    VlessRequest req;
    int rc = vless_parse_request(q_data(&s->plain), q_len(&s->plain),
                                 g_args.uuid, &req);
    if (rc == 0) {
        if (q_len(&s->plain) > 1024) stream_close(s);
        return;
    }
    if (rc < 0) { stream_close(s); return; }
    s->ws_handshaked = 1;
    snprintf(s->target_host, sizeof s->target_host, "%s", req.host);
    s->target_port = req.port;
    q_consume(&s->plain, req.header_len);
    if (q_len(&s->plain) &&
        q_push(&s->to_target, q_data(&s->plain), q_len(&s->plain)) != 0) {
        stream_close(s);
        return;
    }
    s->plain.b.len = 0; s->plain.off = 0;
    if (target_connect(s->target_host, s->target_port, &s->target_fd) != 0) {
        stream_close(s);
        return;
    }
    s->target_connecting = 1;
    s->deadline = now_s() + 10;
    uint8_t payload[2] = {0, 0};
    size_t fl;
    uint8_t *fr = ws_frame(WS_OP_BINARY, payload, 2, &fl);
    if (fr) { stream_queue_out(s, fr, fl); free(fr); }
}

static void ws_queue_frame(Stream *s, uint8_t op, const uint8_t *p, size_t n) {
    size_t fl;
    uint8_t *fr = ws_frame(op, p, n, &fl);
    if (fr) { stream_queue_out(s, fr, fl); free(fr); }
}

/* ---------- dispatch (headers complete) ---------- */
static void dispatch(Stream *s) {
    Edge *e = s->edge;
    const char *upgrade = s->upgrade ? s->upgrade : "";
    if (debug_on())
        fprintf(stderr, "stream %d %s %s upgrade=%s\n", s->id,
                s->method ? s->method : "?", s->path ? s->path : "?", upgrade);
    if (!strcmp(upgrade, "control-stream")) {
        s->kind = SK_CONTROL;
        e->control = s;
        submit_response(s, 200, NULL, NULL);
        const char *features[2] = {"serialized_headers", "allow_remote_config"};
        RegisterOptions opts;
        memset(&opts, 0, sizeof opts);
        opts.conn_index = (uint8_t)e->conn_index;
        memcpy(opts.connector_id, g_connector_id, 16);
        opts.features = features;
        opts.num_features = 2;
        opts.version = "argo-c";
        opts.arch = ARCH;
        opts.origin_local_ip = (const uint8_t *)e->local_ip;
        opts.origin_local_ip_len = e->local_ip_len;
        opts.num_previous_attempts = (uint8_t)(e->failures > 255 ? 255 : e->failures);
        size_t len;
        uint8_t *msg = rpc_bootstrap_message(0, &len);
        if (msg) { stream_queue_out(s, msg, len); free(msg); }
        msg = rpc_register_call_message(1, &g_cred, &opts, &len);
        if (msg) { stream_queue_out(s, msg, len); free(msg); }
        return;
    }
    if (!strcmp(upgrade, "update-configuration")) {
        s->kind = SK_CONFIG;
        return;
    }
    int is_ws = !strcmp(upgrade, "websocket");
    const char *path = s->path ? s->path : "/";
    /* path without query for matching */
    char pathbuf[1024];
    if (strlen(path) >= sizeof pathbuf) { reject(s, 414); return; }
    snprintf(pathbuf, sizeof pathbuf, "%s", path);
    char *qmark = strchr(pathbuf, '?');
    if (qmark) *qmark = 0;

    if (g_args.has_uuid) {
        if (is_ws && (!g_args.ws_path || !strcmp(pathbuf, g_args.ws_path))) {
            if (!s->ws_key) { reject(s, 400); return; }
            s->kind = SK_WS;
            s->deadline = now_s() + 10;
            char accept[29];
            ws_accept(s->ws_key, accept);
            HeaderPair hs[4] = {
                {"connection", "Upgrade"}, {"upgrade", "websocket"},
                {"sec-websocket-accept", accept}, {NULL, NULL}};
            size_t nh = 3;
            if (s->ws_protocol) {
                hs[3].name = "sec-websocket-protocol";
                hs[3].value = s->ws_protocol;
                nh = 4;
            }
            submit_response(s, 200, "{\"src\":\"origin\"}",
                            serialize_headers(hs, nh));
            if (s->ws_protocol) {
                uint8_t *early = NULL;
                size_t elen = 0;
                if (b64_decode(s->ws_protocol, &early, &elen) == 0) {
                    int ok = q_push(&s->plain, early, elen) == 0;
                    free(early);
                    if (!ok) { stream_close(s); return; }
                }
            }
            ws_progress(s);
            return;
        }
        if (!is_ws && !s->is_tcp && g_args.xhttp_path &&
            !strncmp(pathbuf, g_args.xhttp_path, strlen(g_args.xhttp_path))) {
            const char *rest = pathbuf + strlen(g_args.xhttp_path);
            char idbuf[160];
            snprintf(idbuf, sizeof idbuf, "%s", rest);
            char *slash = strchr(idbuf, '/');
            const char *seq_s = NULL;
            if (slash) { *slash = 0; seq_s = slash + 1; }
            if (!*idbuf || strlen(idbuf) > 128) { reject(s, 404); return; }
            int is_get = s->method && !strcmp(s->method, "GET");
            int is_post = s->method && !strcmp(s->method, "POST");
            if (!seq_s && is_get) {
                XSession *xs = xsession_open(idbuf);
                if (!xs) { reject(s, 503); return; }
                if (xs->get_stream) { reject(s, 409); return; }
                s->kind = SK_XGET;
                s->xsession = xs;
                xs->get_stream = s;
                xs->last_active = now_s();
                char padding[201];
                memset(padding, 'X', 200); padding[200] = 0;
                HeaderPair hs[4] = {
                    {"content-type", "text/event-stream"},
                    {"cache-control", "no-store"},
                    {"x-accel-buffering", "no"},
                    {"x-padding", padding}};
                submit_response(s, 200, "{\"src\":\"origin\"}",
                                serialize_headers(hs, 4));
                xsession_progress(xs);
                return;
            }
            if (seq_s && is_post) {
                uint64_t seq;
                if (xhttp_parse_seq(seq_s, &seq) != 0) { reject(s, 400); return; }
                s->kind = SK_XPOST;
                /* stash session id + seq in path/method fields reuse:
                 * keep id in authority slot (unused for xhttp) */
                free(s->authority);
                s->authority = strdup(idbuf);
                if (!s->authority) { reject(s, 503); return; }
                s->post_len = 0;
                /* seq stored in deadline-free field: use target_port? no.
                 * Use a dedicated encoding in plain queue header. */
                uint64_t seq64 = seq;
                if (q_push(&s->plain, &seq64, 8) != 0) { reject(s, 503); return; }
                return;
            }
            reject(s, 404);
            return;
        }
        if (!g_args.has_forward) { reject(s, 404); return; }
    }
    if (g_args.has_forward) {
        s->kind = SK_FORWARD;
        s->deadline = now_s() + 30;
        int fd = socket(g_args.forward.ss_family, SOCK_STREAM, 0);
        if (fd < 0) { reject(s, 502); return; }
        set_nonblock(fd);
        int rc = connect(fd, (struct sockaddr *)&g_args.forward,
                         g_args.forward_len);
        if (rc != 0 && errno != EINPROGRESS) {
            close(fd);
            submit_response(s, 502, "{\"src\":\"cloudflared\"}", NULL);
            stream_out_eof(s);
            s->kind = SK_DONE;
            return;
        }
        s->target_fd = fd;
        s->target_connecting = 1;
        /* build HTTP/1.1 head: append dynamically, a fixed line
         * buffer truncates long Cookie/UA and loses the CRLF */
        ByteBuf head; buf_init(&head);
        int has_proto = 0, has_conn = 0, has_upg = 0, has_ver = 0, has_host = 0;
        for (size_t i = 0; i < s->n_headers; i++) {
            const char *n = s->headers[i].name;
            if (!strcasecmp(n, "sec-websocket-protocol")) has_proto = 1;
            if (!strcasecmp(n, "connection")) has_conn = 1;
            if (!strcasecmp(n, "upgrade")) has_upg = 1;
            if (!strcasecmp(n, "sec-websocket-version")) has_ver = 1;
            if (!strcasecmp(n, "host")) has_host = 1;
        }
#define CAT(str) (buf_append(&head, (const uint8_t *)(str), strlen(str)) == 0)
        int ok = CAT(s->method ? s->method : "GET") && CAT(" ") && CAT(path);
        if (ok && is_ws && has_proto && !strstr(path, "ed="))
            ok = CAT(strchr(path, '?') ? "&ed=2048" : "?ed=2048");
        ok = ok && CAT(" HTTP/1.1\r\n");
        for (size_t i = 0; ok && i < s->n_headers; i++)
            ok = CAT(s->headers[i].name) && CAT(": ") &&
                 CAT(s->headers[i].value) && CAT("\r\n");
        if (ok && !has_host && s->authority)
            ok = CAT("Host: ") && CAT(s->authority) && CAT("\r\n");
        if (ok && is_ws) {
            if (!has_conn) ok = CAT("Connection: Upgrade\r\n");
            if (ok && !has_upg) ok = CAT("Upgrade: websocket\r\n");
            if (ok && !has_ver) ok = CAT("Sec-WebSocket-Version: 13\r\n");
        }
        ok = ok && CAT("\r\n");
#undef CAT
        int head_ok = ok && q_push(&s->to_target, head.data, head.len) == 0;
        buf_free(&head);
        if (!head_ok) stream_close(s);
        return;
    }
    s->kind = SK_ECHO;
}

/* ---------- inbound data routing ---------- */
static void control_data(Stream *s, const uint8_t *data, size_t len) {
    if (q_push(&s->in, data, len) != 0) {
        edge_close(s->edge, "control buffer oom", 0, 0);
        return;
    }
    for (;;) {
        size_t flen = 0;
        int rc = capnp_framed_len(q_data(&s->in), q_len(&s->in), &flen);
        if (rc == 0) break;
        if (rc < 0) { edge_close(s->edge, "control rpc: bad framing", 0, 0); return; }
        if (flen > (1u << 20)) { edge_close(s->edge, "oversized rpc message", 0, 0); return; }
        if (q_len(&s->in) < flen) break;
        RegistrationOutcome out;
        memset(&out, 0, sizeof out);
        int prc = rpc_parse_return(q_data(&s->in), flen, 1, &out);
        q_consume(&s->in, flen);
        if (prc < 0) {
            registration_outcome_free(&out);
            edge_close(s->edge, "control rpc parse error", 0, 0);
            return;
        }
        if (prc == 1 && out.kind == RO_CONNECTED) {
            char uuid_s[37];
            if (out.connection_id_len == 16)
                format_uuid(out.connection_id, uuid_s);
            else
                snprintf(uuid_s, sizeof uuid_s, "?");
            fprintf(stderr, "[conn %d] registered: location=%s connection=%s remotely_managed=%s\n",
                    s->edge->conn_index, out.location ? out.location : "?",
                    uuid_s, out.remotely_managed ? "true" : "false");
            s->edge->registered = 1;
            size_t mlen;
            uint8_t *msg = rpc_finish_message(1, &mlen);
            if (msg) { stream_queue_out(s, msg, mlen); free(msg); }
        } else if (prc == 1 && out.kind == RO_ERROR) {
            fprintf(stderr, "[conn %d] registration failed: %s\n",
                    s->edge->conn_index, out.cause ? out.cause : "?");
            int fatal = out.cause && !strncmp(out.cause, "Unauthorized", 12);
            double delay = out.retry_after_ns > 0
                               ? out.retry_after_ns / 1e9 : 0;
            registration_outcome_free(&out);
            edge_close(s->edge, "registration rejected", delay, fatal);
            return;
        }
        registration_outcome_free(&out);
    }
    if (q_len(&s->in) > (1u << 20) + 512)
        edge_close(s->edge, "control buffer overflow", 0, 0);
}

static void stream_data(Stream *s, const uint8_t *data, size_t len) {
    s->last_active = now_s();
    switch (s->kind) {
    case SK_CONTROL:
        control_data(s, data, len);
        break;
    case SK_CONFIG:
    case SK_ECHO:
        if (q_len(&s->in) + len > (4u << 20)) { stream_close(s); break; }
        if (q_push(&s->in, data, len) != 0) stream_close(s);
        break;
    case SK_WS: {
        ByteBuf out; buf_init(&out);
        WsControl controls[16];
        size_t nc = 0;
        if (ws_decode(&s->ws_dec, data, len, &out, controls, &nc) != 0) {
            buf_free(&out);
            for (size_t i = 0; i < nc; i++) free(controls[i].payload);
            stream_close(s);
            break;
        }
        if (out.len &&
            q_push(s->ws_handshaked ? &s->to_target : &s->plain,
                   out.data, out.len) != 0) {
            buf_free(&out);
            for (size_t i = 0; i < nc; i++) free(controls[i].payload);
            stream_close(s);
            break;
        }
        buf_free(&out);
        int closed = 0;
        for (size_t i = 0; i < nc; i++) {
            if (controls[i].op == WS_OP_PING)
                ws_queue_frame(s, WS_OP_PONG, controls[i].payload, controls[i].len);
            if (controls[i].op == WS_OP_CLOSE) closed = 1;
            free(controls[i].payload);
        }
        if (!s->ws_handshaked) ws_progress(s);
        if (q_len(&s->to_target) > (4u << 20)) { stream_close(s); break; }
        if (closed) {
            ws_queue_frame(s, WS_OP_CLOSE, (const uint8_t *)"\x03\xe8", 2);
            stream_out_eof(s);
            s->kind = SK_DONE;
            if (s->target_fd >= 0) { close(s->target_fd); s->target_fd = -1; }
        }
        break;
    }
    case SK_XPOST: {
        if (s->post_rejected) break;
        if (s->post_len + len > XHTTP_MAX_POST) {
            s->post_rejected = 1;
            reject(s, 413);
            break;
        }
        if (!guard_grow(&s->guard, len)) {
            s->post_rejected = 1;
            reject(s, 503);
            break;
        }
        if (q_push(&s->in, data, len) != 0) {
            s->post_rejected = 1;
            reject(s, 503); /* guard released at stream_free */
            break;
        }
        s->post_len += len;
        break;
    }
    case SK_FORWARD:
        if (q_push(&s->to_target, data, len) != 0 ||
            q_len(&s->to_target) > (8u << 20))
            stream_close(s);
        break;
    default:
        break;
    }
}

static void stream_end_input(Stream *s) {
    s->input_ended = 1;
    switch (s->kind) {
    case SK_CONFIG: {
        if (q_push(&s->in, "", 1) != 0) { stream_close(s); break; }
        fprintf(stderr, "configuration update: %s\n", (char *)q_data(&s->in));
        long version = 0;
        const char *p = strstr((char *)q_data(&s->in), "\"version\"");
        if (p) {
            p = strchr(p, ':');
            if (p) version = strtol(p + 1, NULL, 10);
        }
        char payload[96];
        snprintf(payload, sizeof payload,
                 "{\"lastAppliedVersion\":%ld,\"err\":null}", version);
        submit_response(s, 200, NULL, NULL);
        stream_queue_out(s, payload, strlen(payload));
        stream_out_eof(s);
        s->kind = SK_DONE;
        break;
    }
    case SK_ECHO: {
        char payload[256];
        snprintf(payload, sizeof payload,
                 "argo-c echo: %s %s body=%zu bytes\n",
                 s->method ? s->method : "?", s->path ? s->path : "?",
                 q_len(&s->in));
        HeaderPair hs[1] = {
            {"content-type", "text/plain"}};
        submit_response(s, 200, "{\"src\":\"origin\"}",
                        serialize_headers(hs, 1));
        stream_queue_out(s, payload, strlen(payload));
        stream_out_eof(s);
        s->kind = SK_DONE;
        break;
    }
    case SK_XPOST: {
        if (s->post_rejected) break;
        uint64_t seq = 0;
        if (q_len(&s->plain) >= 8) memcpy(&seq, q_data(&s->plain), 8);
        XSession *xs = xsession_open(s->authority ? s->authority : "");
        if (!xs) { reject(s, 503); break; }
        Packet pkt;
        pkt.seq = seq;
        pkt.len = q_len(&s->in);
        pkt.data = malloc(pkt.len ? pkt.len : 1);
        if (!pkt.data) { reject(s, 503); break; }
        if (pkt.len) memcpy(pkt.data, q_data(&s->in), pkt.len);
        pkt.guard = s->guard;
        guard_init(&s->guard, &g_budget); /* ownership moved */
        UploadGuard held[64];
        size_t n_held = 0;
        Queue *dst = xs->handshaked ? &xs->to_target : &xs->plain;
        /* reorder_push appends to a ByteBuf; our Queue appends at b.len,
         * which is correct even with off>0 (data before off is dead). */
        int rc = reorder_push(&xs->reorder, pkt, &dst->b, held, &n_held);
        xsession_hold(xs, held, n_held);
        xs->last_active = now_s();
        if (rc == -2) { reject(s, 400); break; } /* seq too far ahead */
        if (rc != 0) {
            reject(s, 200); /* packet accepted into reorder; overflow kills session below */
            xsession_close(xs);
            break;
        }
        reject(s, 200);
        xsession_progress(xs);
        break;
    }
    case SK_WS:
    case SK_FORWARD:
        /* only half-close once queued uplink is flushed; otherwise
         * target sees EOF before the data (stream_target_writable
         * retries after draining) */
        if (s->target_fd >= 0 && !s->target_write_shutdown &&
            !s->target_connecting && q_len(&s->to_target) == 0) {
            shutdown(s->target_fd, SHUT_WR);
            s->target_write_shutdown = 1;
        }
        break;
    case SK_CONTROL:
        edge_close(s->edge, "control stream closed by edge", 0, 0);
        break;
    default:
        break;
    }
}

/* Return stream window only once target took the data: real
 * backpressure for WS/FORWARD instead of unbounded to_target. */
static void stream_ack(Stream *s) {
    if (s->unacked && s->edge->h2 && !s->edge->close_pending &&
        q_len(&s->to_target) == 0) {
        nghttp2_session_consume_stream(s->edge->h2, s->id, s->unacked);
        s->unacked = 0;
    }
}

/* ---------- nghttp2 callbacks ---------- */
static int cb_begin_headers(nghttp2_session *session,
                            const nghttp2_frame *frame, void *user_data) {
    Edge *e = user_data;
    if (e->close_pending) return 0;
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST)
        return 0;
    Stream *s = stream_new(e, frame->hd.stream_id);
    if (!s) return NGHTTP2_ERR_CALLBACK_FAILURE;
    nghttp2_session_set_stream_user_data(session, frame->hd.stream_id, s);
    return 0;
}
static int cb_header(nghttp2_session *session, const nghttp2_frame *frame,
                     const uint8_t *name, size_t namelen,
                     const uint8_t *value, size_t valuelen, uint8_t flags,
                     void *user_data) {
    (void)flags; (void)user_data;
    Stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
    if (!s) return 0;
    char *n = strndup((const char *)name, namelen);
    char *v = strndup((const char *)value, valuelen);
    if (!strcmp(n, ":method")) { free(s->method); s->method = v; free(n); }
    else if (!strcmp(n, ":path")) { free(s->path); s->path = v; free(n); }
    else if (!strcmp(n, ":authority")) { free(s->authority); s->authority = v; free(n); }
    else {
        if (!strcmp(n, HDR_UPGRADE)) { free(s->upgrade); s->upgrade = strdup(v); }
        if (!strcmp(n, HDR_TCP_SRC)) s->is_tcp = 1;
        if (!strcmp(n, "sec-websocket-key")) { free(s->ws_key); s->ws_key = strdup(v); }
        if (!strcmp(n, "sec-websocket-protocol")) { free(s->ws_protocol); s->ws_protocol = strdup(v); }
        if (strcmp(n, HDR_UPGRADE) && strcmp(n, HDR_TCP_SRC) &&
            s->n_headers < 64) {
            s->headers[s->n_headers].name = n;
            s->headers[s->n_headers].value = v;
            s->n_headers++;
        } else { free(n); free(v); }
    }
    return 0;
}
static int cb_frame_recv(nghttp2_session *session, const nghttp2_frame *frame,
                         void *user_data) {
    Edge *e = user_data;
    if (e->close_pending) return 0;
    if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK)) {
        e->ping_outstanding = 0;
        return 0;
    }
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        edge_close(e, "edge sent GOAWAY", 0, 0);
        return 0;
    }
    Stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
    if (!s) return 0;
    if (frame->hd.type == NGHTTP2_HEADERS && !s->headers_done) {
        s->headers_done = 1;
        dispatch(s);
        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) stream_end_input(s);
    } else if (frame->hd.type == NGHTTP2_DATA &&
               (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        stream_end_input(s);
    }
    return 0;
}
static int cb_data_chunk(nghttp2_session *session, uint8_t flags,
                         int32_t stream_id, const uint8_t *data, size_t len,
                         void *user_data) {
    (void)flags;
    Edge *e = user_data;
    Stream *s = nghttp2_session_get_stream_user_data(session, stream_id);
    nghttp2_session_consume_connection(session, len);
    if (s && !e->close_pending &&
        (s->kind == SK_WS || s->kind == SK_FORWARD)) {
        s->unacked += len;
        stream_data(s, data, len);
        stream_ack(s);
    } else {
        if (s && !e->close_pending) stream_data(s, data, len);
        nghttp2_session_consume_stream(session, stream_id, len);
    }
    return 0;
}
static int cb_stream_close(nghttp2_session *session, int32_t stream_id,
                           uint32_t error_code, void *user_data) {
    (void)error_code; (void)user_data;
    Stream *s = nghttp2_session_get_stream_user_data(session, stream_id);
    if (s) {
        if (s->kind == SK_CONTROL && !g_shutdown)
            edge_close(s->edge, "control stream closed", 0, 0);
        /* if a close is pending, teardown frees every stream exactly
         * once; freeing here too was the double-free */
        if (!s->edge->close_pending) stream_free(s);
    }
    return 0;
}

/* ---------- DNS edge discovery (blocking, cached) ---------- */
static int dns_query(const char *name, uint16_t qtype, uint8_t *resp,
                     size_t cap, size_t *out_len) {
    int fd = socket(g_args.dns_server.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    uint16_t id;
    if (random_uuid((uint8_t[16]){0}) != 0) id = (uint16_t)getpid();
    else {
        uint8_t rb[16];
        random_uuid(rb);
        id = (uint16_t)(rb[0] << 8 | rb[1]);
    }
    size_t qlen;
    uint8_t *q = dns_build_query(id, name, qtype, &qlen);
    if (!q) { close(fd); return -1; }
    int rc = -1;
    if (connect(fd, (struct sockaddr *)&g_args.dns_server, g_args.dns_len) == 0 &&
        send(fd, q, qlen, 0) == (ssize_t)qlen) {
        struct pollfd pfd = {fd, POLLIN, 0};
        if (poll(&pfd, 1, 3000) > 0) {
            ssize_t n = recv(fd, resp, cap, 0);
            if (n >= 12) {
                uint16_t rid = (uint16_t)(resp[0] << 8 | resp[1]);
                if (rid == id && (resp[2] & 0x80)) {
                    *out_len = (size_t)n;
                    rc = 0;
                }
            }
        }
    }
    free(q);
    close(fd);
    return rc;
}

static int discover_edges(void) {
    char service[256];
    if (g_args.region && *g_args.region)
        snprintf(service, sizeof service, "_%s-v2-origintunneld._tcp.argotunnel.com",
                 g_args.region);
    else
        snprintf(service, sizeof service, "_v2-origintunneld._tcp.argotunnel.com");
    uint8_t resp[4096];
    size_t rlen;
    if (dns_query(service, 33, resp, sizeof resp, &rlen) != 0) return -1;
    DnsRecord recs[32];
    size_t n = 0;
    if (dns_parse_answers(resp, rlen, recs, 32, &n) != 0) return -1;
    /* collect per-SRV address lists, then interleave regions */
    struct sockaddr_storage lists[32][8];
    socklen_t lens[32][8];
    size_t counts[32] = {0};
    size_t nlists = 0;
    for (size_t i = 0; i < n && nlists < 32; i++) {
        if (recs[i].rtype != 33) continue;
        uint16_t port;
        char *target = NULL;
        if (dns_parse_srv(resp, rlen, &recs[i], &port, &target) != 0) continue;
        for (int qt = 0; qt < 2; qt++) {
            uint8_t r2[4096];
            size_t l2;
            if (dns_query(target, qt == 0 ? 1 : 28, r2, sizeof r2, &l2) != 0)
                continue;
            DnsRecord rr[16];
            size_t nn = 0;
            if (dns_parse_answers(r2, l2, rr, 16, &nn) != 0) continue;
            for (size_t j = 0; j < nn && counts[nlists] < 8; j++) {
                uint8_t ip[16];
                int is_v6;
                if (!dns_parse_ip(r2, l2, &rr[j], ip, &is_v6)) continue;
                struct sockaddr_storage *ss = &lists[nlists][counts[nlists]];
                memset(ss, 0, sizeof *ss);
                if (is_v6) {
                    struct sockaddr_in6 *a = (void *)ss;
                    a->sin6_family = AF_INET6;
                    a->sin6_port = htons(port);
                    memcpy(&a->sin6_addr, ip, 16);
                    lens[nlists][counts[nlists]] = sizeof *a;
                } else {
                    struct sockaddr_in *a = (void *)ss;
                    a->sin_family = AF_INET;
                    a->sin_port = htons(port);
                    memcpy(&a->sin_addr, ip, 4);
                    lens[nlists][counts[nlists]] = sizeof *a;
                }
                counts[nlists]++;
            }
        }
        free(target);
        if (counts[nlists]) nlists++;
    }
    if (!nlists) return -1;
    size_t total = 0, longest = 0;
    for (size_t i = 0; i < nlists; i++) {
        total += counts[i];
        if (counts[i] > longest) longest = counts[i];
    }
    free(g_edge_addrs); free(g_edge_lens);
    g_edge_addrs = malloc(total * sizeof *g_edge_addrs);
    g_edge_lens = malloc(total * sizeof *g_edge_lens);
    g_n_edge_addrs = 0;
    for (size_t k = 0; k < longest; k++)
        for (size_t i = 0; i < nlists; i++)
            if (k < counts[i]) {
                g_edge_addrs[g_n_edge_addrs] = lists[i][k];
                g_edge_lens[g_n_edge_addrs] = lens[i][k];
                g_n_edge_addrs++;
            }
    return g_n_edge_addrs ? 0 : -1;
}

/* ---------- edge connection ---------- */
static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    Edge *e = ctx;
    ssize_t n = send(e->fd, buf, len, MSG_NOSIGNAL);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        if (errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)n;
}
static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    Edge *e = ctx;
    ssize_t n = recv(e->fd, buf, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (n == 0) return 0;
    return (int)n;
}

static void edge_teardown(Edge *e) {
    e->close_pending = 0;
    if (e->h2) {
        /* free streams first: session delete fires no close callbacks */
        while (e->streams) stream_free(e->streams);
        nghttp2_session_del(e->h2);
        e->h2 = NULL;
    }
    if (e->ssl_init) {
        mbedtls_ssl_free(&e->ssl);
        e->ssl_init = 0;
    }
    if (e->fd >= 0) { close(e->fd); e->fd = -1; }
    q_free(&e->h2out);
    q_init(&e->h2out);
    e->control = NULL;
    e->registered = 0;
    e->ping_outstanding = 0;
    e->tls_pending = 0;
}

/* Mark the edge for closing. Safe to call from nghttp2 callbacks:
 * actual teardown is deferred to process_close_pending() in the main
 * loop, after mem_recv/mem_send have returned. */
static void edge_close(Edge *e, const char *why, double min_delay, int fatal) {
    if (e->state == ES_FATAL || e->state == ES_DONE) return;
    if (e->close_pending) {
        if (fatal) e->close_fatal = 1;
        return;
    }
    e->close_pending = 1;
    snprintf(e->close_why, sizeof e->close_why, "%s", why);
    e->close_delay = min_delay;
    e->close_fatal = fatal;
}

static void edge_close_now(Edge *e) {
    char why[192];
    snprintf(why, sizeof why, "%s", e->close_why);
    double min_delay = e->close_delay;
    int fatal = e->close_fatal;
    int was_registered = e->registered;
    edge_teardown(e); /* clears close_pending */
    if (g_shutdown) { e->state = ES_DONE; return; }
    if (fatal) {
        fprintf(stderr, "[conn %d] fatal, stopping this connection: %s\n",
                e->conn_index, why);
        e->state = ES_FATAL;
        return;
    }
    if (was_registered) e->failures = 0;
    else if (e->failures >= 8 && g_n_edge_addrs) {
        /* cached edge addresses may be stale; force re-discovery */
        g_n_edge_addrs = 0;
        e->failures = 0;
    }
    double delay = 1.0 * (1 << (e->failures > 6 ? 6 : e->failures));
    if (delay > 60) delay = 60;
    if (delay < min_delay) delay = min_delay;
    fprintf(stderr, "[conn %d] %s; reconnecting in %.0fs\n",
            e->conn_index, why, delay);
    e->failures++;
    e->next_edge += (size_t)g_args.ha;
    e->retry_at = now_s() + delay;
    e->state = ES_BACKOFF;
}

/* Run deferred teardowns. Only call from the main loop, never from an
 * nghttp2 callback. */
static void process_close_pending(void) {
    for (int i = 0; i < g_n_edges; i++)
        if (g_edges[i].close_pending) edge_close_now(&g_edges[i]);
}

static void edge_start(Edge *e) {
    if (g_args.has_edge) {
        e->addr = g_args.edge;
        e->addr_len = g_args.edge_len;
    } else {
        if (g_n_edge_addrs == 0 && discover_edges() != 0) {
            e->state = ES_BACKOFF;
            e->retry_at = now_s() + 5;
            fprintf(stderr, "[conn %d] edge discovery failed, retry in 5s\n",
                    e->conn_index);
            return;
        }
        size_t idx = e->next_edge % g_n_edge_addrs;
        e->addr = g_edge_addrs[idx];
        e->addr_len = g_edge_lens[idx];
    }
    int fd = socket(e->addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) { edge_close(e, "socket failed", 0, 0); return; }
    set_nonblock(fd);
    e->fd = fd;
    int rc = connect(fd, (struct sockaddr *)&e->addr, e->addr_len);
    e->deadline = now_s() + 10;
    if (rc == 0) {
        e->state = ES_TLS;
    } else if (errno == EINPROGRESS) {
        e->state = ES_TCP;
    } else {
        edge_close(e, "connect edge failed", 0, 0);
    }
}

static void edge_tls_begin(Edge *e) {
    struct sockaddr_storage local;
    socklen_t ll = sizeof local;
    e->local_ip_len = 0;
    if (getsockname(e->fd, (struct sockaddr *)&local, &ll) == 0) {
        if (local.ss_family == AF_INET) {
            memcpy(e->local_ip, &((struct sockaddr_in *)&local)->sin_addr, 4);
            e->local_ip_len = 4;
        } else if (local.ss_family == AF_INET6) {
            memcpy(e->local_ip, &((struct sockaddr_in6 *)&local)->sin6_addr, 16);
            e->local_ip_len = 16;
        }
    }
    mbedtls_ssl_init(&e->ssl);
    e->ssl_init = 1;
    if (mbedtls_ssl_setup(&e->ssl, &g_ssl_conf) != 0 ||
        mbedtls_ssl_set_hostname(&e->ssl, H2_EDGE_SNI) != 0) {
        edge_close(e, "tls setup failed", 0, 0);
        return;
    }
    mbedtls_ssl_set_bio(&e->ssl, e, bio_send, bio_recv, NULL);
    e->state = ES_TLS;
    e->deadline = now_s() + 10;
}

static void edge_h2_begin(Edge *e) {
    nghttp2_session_callbacks *callbacks = NULL;
    nghttp2_session_callbacks_new(&callbacks);
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, cb_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, cb_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, cb_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, cb_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, cb_stream_close);
    nghttp2_option *option = NULL;
    nghttp2_option_new(&option);
    nghttp2_option_set_no_auto_window_update(option, 1);
    int rc = nghttp2_session_server_new3(&e->h2, callbacks, e, option, NULL);
    nghttp2_session_callbacks_del(callbacks);
    nghttp2_option_del(option);
    if (rc != 0) { edge_close(e, "h2 session init failed", 0, 0); return; }
    nghttp2_settings_entry iv[2] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 10000},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1u << 20},
    };
    nghttp2_submit_settings(e->h2, NGHTTP2_FLAG_NONE, iv, 2);
    nghttp2_session_set_local_window_size(e->h2, NGHTTP2_FLAG_NONE, 0, 8u << 20);
    char ip[64] = "?";
    if (e->addr.ss_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in *)&e->addr)->sin_addr, ip, sizeof ip);
    else if (e->addr.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&e->addr)->sin6_addr, ip, sizeof ip);
    fprintf(stderr, "[conn %d] tls to %s ok\n", e->conn_index, ip);
    e->state = ES_H2;
    e->deadline = now_s() + 15; /* registration deadline */
    e->ping_at = now_s() + 15;
}

/* nghttp2 output -> TLS; TLS input -> nghttp2 */
static void edge_flush(Edge *e) {
    if (!e->h2 || e->close_pending) return;
    for (;;) {
        /* bounded: leave the rest inside nghttp2 while socket is slow */
        while (q_len(&e->h2out) < 65536) {
            const uint8_t *data = NULL;
            nghttp2_ssize n = nghttp2_session_mem_send(e->h2, &data);
            if (n < 0) { edge_close(e, "h2 send error", 0, 0); return; }
            if (n == 0) break;
            if (q_push(&e->h2out, data, (size_t)n) != 0) {
                /* nghttp2 output already consumed; losing it desyncs h2 */
                edge_close(e, "h2 out buffer oom", 0, 0);
                return;
            }
            if (e->close_pending) return;
        }
        if (!q_len(&e->h2out)) return;
        /* after WANT_*, mbedTLS requires retry with the same length,
         * else it may report unsent bytes as sent */
        size_t len = e->tls_pending ? e->tls_pending : q_len(&e->h2out);
        int n = mbedtls_ssl_write(&e->ssl, q_data(&e->h2out), len);
        if (n > 0) {
            q_consume(&e->h2out, (size_t)n);
            e->tls_pending = 0;
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_WANT_READ) {
            e->tls_pending = len;
            return;
        }
        edge_close(e, "tls write failed", 0, 0);
        return;
    }
}
static void edge_read(Edge *e) {
    uint8_t buf[32768];
    for (;;) {
        int n = mbedtls_ssl_read(&e->ssl, buf, sizeof buf);
        if (n > 0) {
            nghttp2_ssize consumed = nghttp2_session_mem_recv(e->h2, buf, (size_t)n);
            if (consumed < 0) { edge_close(e, "h2 recv error", 0, 0); return; }
            if (e->close_pending) return;
            if (e->state != ES_H2 && e->state != ES_UNREG) return;
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)
            return;
        edge_close(e, n == 0 ? "edge closed connection" : "tls read failed", 0, 0);
        return;
    }
}

/* ---------- target IO ---------- */
static void forward_origin_data(Stream *s, const uint8_t *data, size_t len) {
    if (s->origin_head_done) {
        stream_queue_out(s, data, len);
        return;
    }
    if (q_push(&s->origin_head, data, len) != 0) { stream_close(s); return; }
    /* find head end */
    const uint8_t *b = q_data(&s->origin_head);
    size_t bl = q_len(&s->origin_head), pos = SIZE_MAX;
    for (size_t i = 0; i + 3 < bl; i++)
        if (!memcmp(b + i, "\r\n\r\n", 4)) { pos = i; break; }
    if (pos == SIZE_MAX) {
        if (bl > 65536) stream_close(s);
        return;
    }
    char *head = strndup((const char *)b, pos);
    int status = 502;
    char *save = NULL;
    char *line = strtok_r(head, "\r\n", &save);
    if (line) {
        char *sp = strchr(line, ' ');
        if (sp) status = atoi(sp + 1);
    }
    HeaderPair hs[64];
    size_t nh = 0;
    while ((line = strtok_r(NULL, "\r\n", &save)) && nh < 64) {
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = 0;
        char *v = colon + 1;
        while (*v == ' ') v++;
        hs[nh].name = line;
        hs[nh].value = v;
        nh++;
    }
    if (debug_on() || status >= 400)
        fprintf(stderr, "origin status %d\n", status);
    submit_response(s, status == 101 ? 200 : status, "{\"src\":\"origin\"}",
                    serialize_headers(hs, nh));
    s->origin_head_done = 1;
    size_t rest = bl - (pos + 4);
    if (rest) stream_queue_out(s, b + pos + 4, rest);
    q_free(&s->origin_head);
    q_init(&s->origin_head);
    free(head);
}

static void stream_target_readable(Stream *s) {
    uint8_t buf[16384];
    ssize_t n = recv(s->target_fd, buf, sizeof buf, 0);
    if (n > 0) {
        s->last_active = now_s();
        if (s->kind == SK_WS) ws_queue_frame(s, WS_OP_BINARY, buf, (size_t)n);
        else if (s->kind == SK_FORWARD) forward_origin_data(s, buf, (size_t)n);
    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        if (s->kind == SK_WS)
            ws_queue_frame(s, WS_OP_CLOSE, (const uint8_t *)"\x03\xe8", 2);
        stream_out_eof(s);
        close(s->target_fd);
        s->target_fd = -1;
        s->kind = SK_DONE;
    }
}
static void stream_target_writable(Stream *s) {
    if (s->target_connecting) {
        s->target_connecting = 0;
        if (target_connect_check(s->target_fd) != 0) {
            if (s->kind == SK_FORWARD && !s->resp_submitted) {
                submit_response(s, 502, "{\"src\":\"cloudflared\"}", NULL);
                stream_out_eof(s);
            } else {
                stream_close(s);
                return;
            }
            close(s->target_fd);
            s->target_fd = -1;
            s->kind = SK_DONE;
            return;
        }
        s->deadline = 0;
    }
    while (q_len(&s->to_target)) {
        ssize_t n = send(s->target_fd, q_data(&s->to_target),
                         q_len(&s->to_target), MSG_NOSIGNAL);
        if (n > 0) { q_consume(&s->to_target, (size_t)n); continue; }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        stream_close(s);
        return;
    }
    stream_ack(s);
    if (s->input_ended && !s->target_write_shutdown &&
        (s->kind == SK_WS || s->kind == SK_FORWARD)) {
        shutdown(s->target_fd, SHUT_WR);
        s->target_write_shutdown = 1;
    }
}
static void xsession_target_readable(XSession *xs) {
    uint8_t buf[16384];
    ssize_t n = recv(xs->target_fd, buf, sizeof buf, 0);
    if (n > 0) {
        xs->last_active = now_s();
        if (xs->get_stream) stream_queue_out(xs->get_stream, buf, (size_t)n);
    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        xsession_close(xs);
    }
}
static void xsession_target_writable(XSession *xs) {
    if (xs->target_connecting) {
        xs->target_connecting = 0;
        if (target_connect_check(xs->target_fd) != 0) {
            xsession_close(xs);
            return;
        }
        xs->deadline = 0;
    }
    while (q_len(&xs->to_target)) {
        ssize_t n = send(xs->target_fd, q_data(&xs->to_target),
                         q_len(&xs->to_target), MSG_NOSIGNAL);
        if (n > 0) {
            q_consume(&xs->to_target, (size_t)n);
            /* release budget as bytes leave, not only when the queue
             * fully drains: a slow target with a never-empty queue
             * would otherwise pin the whole 16MB budget forever.
             * held may exceed sent by the VLESS header length; the
             * remainder is released on drain/close. */
            guard_release_n(&xs->held, (size_t)n);
            xs->last_active = now_s();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        xsession_close(xs);
        return;
    }
    xsession_release_held(xs);
}

/* ---------- timers ---------- */
static void run_timers(void) {
    double t = now_s();
    for (int i = 0; i < g_n_edges; i++) {
        Edge *e = &g_edges[i];
        switch (e->state) {
        case ES_BACKOFF:
            if (!g_shutdown && t >= e->retry_at) edge_start(e);
            break;
        case ES_TCP:
        case ES_TLS:
            if (t > e->deadline) edge_close(e, "connect/tls timeout", 0, 0);
            break;
        case ES_H2:
            if (!e->registered && t > e->deadline)
                edge_close(e, "registration timeout", 0, 0);
            else if (e->ping_outstanding && t > e->ping_deadline)
                edge_close(e, "h2 ping failed", 0, 0);
            else if (!e->ping_outstanding && t >= e->ping_at) {
                nghttp2_submit_ping(e->h2, NGHTTP2_FLAG_NONE, NULL);
                e->ping_outstanding = 1;
                e->ping_deadline = t + 15;
                e->ping_at = t + 15;
            }
            break;
        default:
            break;
        }
        /* stream deadlines / idle */
        Stream *s = e->streams;
        while (s) {
            Stream *next = s->next;
            if ((s->kind == SK_WS || s->kind == SK_FORWARD) && s->deadline &&
                t > s->deadline)
                stream_close(s);
            else if (s->kind == SK_WS && s->ws_handshaked &&
                     t - s->last_active > 300)
                stream_close(s);
            s = next;
        }
    }
    XSession *xs = g_sessions;
    while (xs) {
        XSession *next = xs->next;
        if (!xs->get_stream && t - xs->created > 30)
            xsession_close(xs);
        else if (xs->get_stream && !xs->handshaked && xs->deadline &&
                 t > xs->deadline)
            xsession_close(xs);
        else if (xs->handshaked && xs->target_connecting && xs->deadline &&
                 t > xs->deadline)
            xsession_close(xs);
        else if (xs->handshaked && t - xs->last_active > 300)
            xsession_close(xs);
        xs = next;
    }
}

static void begin_shutdown(void) {
    fprintf(stderr, "shutting down, unregistering\n");
    for (int i = 0; i < g_n_edges; i++) {
        Edge *e = &g_edges[i];
        if (e->state == ES_H2 && e->control) {
            size_t len;
            uint8_t *msg = rpc_unregister_call_message(2, &len);
            if (msg) { stream_queue_out(e->control, msg, len); free(msg); }
            msg = rpc_finish_message(2, &len);
            if (msg) { stream_queue_out(e->control, msg, len); free(msg); }
            stream_out_eof(e->control);
            e->state = ES_UNREG;
            e->unreg_deadline = now_s() + 1.5;
            /* push the unregister onto the wire now: it sits in
             * control->out until nghttp2 pulls it via edge_flush,
             * and the exit check below must not return before that */
            edge_flush(e);
        } else if (e->state != ES_FATAL) {
            edge_teardown(e);
            e->state = ES_DONE;
        }
    }
}

/* ---------- poll loop ---------- */
typedef struct {
    int type; /* 0 edge, 1 stream target, 2 xsession target */
    Edge *edge;
    Stream *stream;
    XSession *xs;
} PollTag;

static int run_loop(void) {
    int shutdown_started = 0;
    for (;;) {
        process_close_pending();
        if (g_shutdown && !shutdown_started) {
            shutdown_started = 1;
            begin_shutdown();
        }
        run_timers();
        process_close_pending();
        /* exit conditions */
        int alive = 0, fatal = 0;
        for (int i = 0; i < g_n_edges; i++) {
            if (g_edges[i].state == ES_FATAL) fatal++;
            else if (g_edges[i].state != ES_DONE) alive++;
        }
        if (shutdown_started) {
            int pending = 0;
            for (int i = 0; i < g_n_edges; i++) {
                Edge *e = &g_edges[i];
                if (e->state == ES_UNREG &&
                    now_s() < e->unreg_deadline &&
                    (q_len(&e->h2out) > 0 ||
                     (e->control && q_len(&e->control->out) > 0) ||
                     (e->h2 && nghttp2_session_want_write(e->h2))))
                    pending = 1;
            }
            if (!pending) return 0;
        } else if (!alive && fatal == g_n_edges) {
            return 1;
        }
        /* build poll set */
        size_t cap = 64, n = 0;
        struct pollfd *pfds = malloc(cap * sizeof *pfds);
        PollTag *tags = malloc(cap * sizeof *tags);
#define ADD_PFD(fd_, events_, type_, e_, s_, xs_)                              \
        do {                                                                   \
            if (n == cap) {                                                    \
                cap *= 2;                                                      \
                pfds = realloc(pfds, cap * sizeof *pfds);                     \
                tags = realloc(tags, cap * sizeof *tags);                     \
            }                                                                  \
            pfds[n].fd = (fd_); pfds[n].events = (events_); pfds[n].revents = 0; \
            tags[n].type = (type_); tags[n].edge = (e_);                       \
            tags[n].stream = (s_); tags[n].xs = (xs_);                         \
            n++;                                                               \
        } while (0)
        for (int i = 0; i < g_n_edges; i++) {
            Edge *e = &g_edges[i];
            if (e->fd >= 0 && (e->state == ES_TCP || e->state == ES_TLS ||
                               e->state == ES_H2 || e->state == ES_UNREG)) {
                short ev = POLLIN;
                if (e->state == ES_TCP || q_len(&e->h2out) ||
                    (e->h2 && nghttp2_session_want_write(e->h2)))
                    ev |= POLLOUT;
                ADD_PFD(e->fd, ev, 0, e, NULL, NULL);
            }
            for (Stream *s = e->streams; s; s = s->next) {
                if (s->target_fd < 0) continue;
                short ev = 0;
                if (!s->target_connecting && q_len(&s->out) < (512u << 10))
                    ev |= POLLIN;
                if (s->target_connecting || q_len(&s->to_target))
                    ev |= POLLOUT;
                if (ev) ADD_PFD(s->target_fd, ev, 1, e, s, NULL);
            }
        }
        for (XSession *xs = g_sessions; xs; xs = xs->next) {
            if (xs->target_fd < 0) continue;
            short ev = 0;
            if (!xs->target_connecting && xs->get_stream &&
                q_len(&xs->get_stream->out) < (512u << 10))
                ev |= POLLIN;
            if (xs->target_connecting || q_len(&xs->to_target))
                ev |= POLLOUT;
            if (ev) ADD_PFD(xs->target_fd, ev, 2, NULL, NULL, xs);
        }
        int rc = poll(pfds, n, 200);
        if (rc > 0) {
            for (size_t i = 0; i < n; i++) {
                if (!pfds[i].revents) continue;
                PollTag *tag = &tags[i];
                if (tag->type == 0) {
                    Edge *e = tag->edge;
                    if (e->state == ES_TCP) {
                        if (target_connect_check(e->fd) != 0)
                            edge_close(e, "connect edge failed", 0, 0);
                        else
                            edge_tls_begin(e);
                    }
                    if (e->state == ES_TLS) {
                        int hrc = mbedtls_ssl_handshake(&e->ssl);
                        if (hrc == 0) edge_h2_begin(e);
                        else if (hrc != MBEDTLS_ERR_SSL_WANT_READ &&
                                 hrc != MBEDTLS_ERR_SSL_WANT_WRITE) {
                            char eb[128];
                            mbedtls_strerror(hrc, eb, sizeof eb);
                            char why[192];
                            snprintf(why, sizeof why, "tls handshake: %s", eb);
                            edge_close(e, why, 0, 0);
                        }
                    } else if (e->state == ES_H2 || e->state == ES_UNREG) {
                        if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR))
                            edge_read(e);
                        if (e->state == ES_H2 || e->state == ES_UNREG)
                            edge_flush(e);
                    }
                } else if (tag->type == 1) {
                    Stream *s = tag->stream;
                    /* stream may have been freed by an earlier event in
                     * this batch via edge teardown; verify membership */
                    int member = 0;
                    for (Stream *x = tag->edge->streams; x; x = x->next)
                        if (x == s) { member = 1; break; }
                    if (!member || s->target_fd != pfds[i].fd) continue;
                    if (pfds[i].revents & POLLOUT) stream_target_writable(s);
                    if (s->target_fd == pfds[i].fd &&
                        (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) &&
                        !s->target_connecting)
                        stream_target_readable(s);
                } else {
                    XSession *xs = tag->xs;
                    int member = 0;
                    for (XSession *x = g_sessions; x; x = x->next)
                        if (x == xs) { member = 1; break; }
                    if (!member || xs->target_fd != pfds[i].fd) continue;
                    if (pfds[i].revents & POLLOUT) xsession_target_writable(xs);
                    /* xs may be freed by writable error path */
                    member = 0;
                    for (XSession *x = g_sessions; x; x = x->next)
                        if (x == xs) { member = 1; break; }
                    if (member && xs->target_fd == pfds[i].fd &&
                        (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) &&
                        !xs->target_connecting)
                        xsession_target_readable(xs);
                }
            }
        }
        free(pfds);
        free(tags);
        process_close_pending();
        /* flush any queued h2 output (timers, target reads, pings) */
        for (int i = 0; i < g_n_edges; i++) {
            Edge *e = &g_edges[i];
            if (e->state == ES_H2 || e->state == ES_UNREG) edge_flush(e);
        }
        process_close_pending();
#undef ADD_PFD
    }
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    if (parse_args(argc, argv) != 0) return 1;
    if (parse_token(g_args.token, &g_cred) != 0) {
        fprintf(stderr, "error: bad tunnel token\n");
        return 1;
    }
    char tid[37];
    format_uuid(g_cred.tunnel_id, tid);
    fprintf(stderr, "tunnel %s account %s\n", tid, g_cred.account_tag);
    if (random_uuid(g_connector_id) != 0) {
        fprintf(stderr, "error: no randomness\n");
        return 1;
    }
    if (tls_init() != 0) {
        fprintf(stderr, "error: tls init failed\n");
        return 1;
    }
    g_n_edges = g_args.ha;
    g_edges = calloc(g_n_edges, sizeof *g_edges);
    for (int i = 0; i < g_n_edges; i++) {
        Edge *e = &g_edges[i];
        e->index = i;
        e->conn_index = (g_args.conn_index + i) & 0xff;
        e->fd = -1;
        q_init(&e->h2out);
        e->state = ES_BACKOFF;
        e->next_edge = (size_t)i;
        e->retry_at = now_s() + 0.5 * i;
    }
    return run_loop();
}
