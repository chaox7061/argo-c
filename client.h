#ifndef ARGO_CLIENT_H
#define ARGO_CLIENT_H

#include "capnp.h"
#include "rpc.h"
#include "token.h"
#include "vless.h"
#include "xhttp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define H2_EDGE_SNI "h2.cftunnel.com"
#define HDR_UPGRADE "cf-cloudflared-proxy-connection-upgrade"
#define HDR_TCP_SRC "cf-cloudflared-proxy-src"
#define HDR_RESP_META "cf-cloudflared-response-meta"
#define HDR_RESP_HEADERS "cf-cloudflared-response-headers"

#define INBOX_CAP (4 * 1024 * 1024)
#define OUT_HIGH_WATER (1024 * 1024)
#define OUTBUF_CAP (8 * 1024 * 1024)

typedef struct {
    char *name;
    char *value;
} Header;

typedef struct {
    char *token;
    int has_forward;
    struct sockaddr_storage forward;
    socklen_t forward_len;
    int has_uuid;
    uint8_t uuid[16];
    char *xhttp_path;
    char *ws_path;
    int has_edge;
    struct sockaddr_storage edge;
    socklen_t edge_len;
    char *dns_server;
    char *region;
    uint8_t conn_index;
    int ha;
    int insecure;
} Args;

extern Args g_args;
extern volatile sig_atomic_t g_stop;
extern SSL_CTX *g_tls_ctx;

typedef struct Stream Stream;

struct Stream {
    struct Connection *conn;
    int32_t id;
    int is_control;
    int is_config;
    int is_data;
    int is_echo;
    int dispatched;
    int closed;
    int overflow;
    int refs; /* guarded by in_lock */
    Stream *next;
    /* request head */
    char *method;
    char *path;
    char *authority;
    char *upgrade;
    int has_tcp_src;
    Header *headers;
    size_t nheaders, headers_cap;
    char *ws_key;
    char *ws_protocol;
    /* inbox: session -> worker (or session control parsing) */
    pthread_mutex_t in_lock;
    uint8_t *inbuf;
    size_t in_len, in_cap;
    size_t in_total;
    int in_eos;
    int pipe_fd[2];
    /* outbound backpressure (bytes submitted, not yet sent) */
    size_t outstanding;
    int response_started;
    /* control-stream outbox */
    uint8_t *outbox;
    size_t out_len, out_cap;
    int out_eos;
    /* config body */
    uint8_t *config_body;
    size_t config_len;
    pthread_t worker;
};

typedef struct Connection {
    Args *args;
    Credentials cred;
    uint8_t connector_id[16];
    uint8_t conn_index;
    uint8_t num_attempts;
    int fd;
    SSL *ssl;
    nghttp2_session *session;
    pthread_mutex_t session_lock;
    int wake_pipe[2];
    uint8_t *outbuf;
    size_t out_len, out_cap;
    size_t out_off;
    /* stream registry */
    pthread_mutex_t streams_lock;
    Stream *streams;
    int workers_running;
    pthread_mutex_t workers_lock;
    pthread_cond_t workers_cv;
    int shutting_down;
    /* control stream state */
    Stream *control;
    int registered;
    int fatal;
    int dead;
    char reject_cause[256];
    int64_t retry_after_ns;
    uint64_t deadline_register_ms;
    uint64_t last_ping_ms;
    int ping_outstanding;
    uint8_t *rpc_buf;
    size_t rpc_len, rpc_cap;
    /* outbound DATA sent callback */
    pthread_mutex_t out_cv_lock;
    pthread_cond_t out_cv;
    /* local address of the edge TCP connection */
    int local_ip_len;
    uint8_t local_ip[16];
} Connection;

/* ---- small utils ---- */
uint64_t now_ms(void);
int set_nonblocking(int fd);
void conn_wake(Connection *c);

/* ---- net.c ---- */
int tcp_connect_timeout(const struct sockaddr_storage *addr, socklen_t len,
                        int timeout_ms);
int parse_sockaddr(const char *s, struct sockaddr_storage *out, socklen_t *out_len);
int discover_edges(struct sockaddr_storage **out, size_t *out_n,
                   socklen_t **out_lens);
/* non-blocking socket helpers used by workers */
int sock_write_all(int fd, const uint8_t *buf, size_t len, int timeout_ms);
/* >0 bytes read, 0 timeout, -1 closed/error */
ssize_t sock_read_some(int fd, uint8_t *buf, size_t len, int timeout_ms);
int resolve_connect(const char *host, uint16_t port, int timeout_ms);

/* ---- stream.c ---- */
Stream *stream_new(Connection *c, int32_t id);
void stream_unref(Stream *s);
void stream_add_header(Stream *s, const uint8_t *name, size_t nlen,
                       const uint8_t *value, size_t vlen);
const char *stream_header(const Stream *s, const char *name);
void stream_inbox_append(Stream *s, const uint8_t *data, size_t len);
void stream_inbox_take(Stream *s, uint8_t **out, size_t *out_len, int *eos);
void stream_signal(Stream *s);
/* wait for inbox data or close; returns 1 data/eos, 0 timeout, -1 closed */
int stream_consume(Stream *s, uint8_t **out, size_t *out_len, int *eos,
                   int timeout_ms);
int stream_is_closed(Stream *s);
int spawn_worker(Connection *c, Stream *s, void *(*fn)(void *));
void worker_done(Connection *c);
/* response helpers (thread-safe; may be called from workers) */
int h2_respond(Connection *c, Stream *s, uint16_t status,
               const Header *extra, size_t nextra, int eos);
int h2_send_data(Connection *c, Stream *s, const uint8_t *data, size_t len,
                 int eos);
int h2_reset(Connection *c, Stream *s);
/* waits while outstanding > high water; returns -1 if stream closed */
int stream_wait_writable(Stream *s, size_t high_water);
char *serialize_headers(const Header *headers, size_t n);
int respond_serialized(Connection *c, Stream *s, uint16_t status,
                       const Header *origin_headers, size_t n,
                       const char *meta, int eos);

/* ---- conn.c ---- */
Connection *conn_new(int index, const uint8_t connector_id[16], int failures);
/* runs establish + session loop; returns 0 unregistered, 1 retry, 2 fatal */
int conn_run(Connection *c, int next_edge);
void conn_free(Connection *c);
void control_send(Connection *c, Stream *s, const uint8_t *data, size_t len,
                  int eos);

/* ---- workers ---- */
void *forward_worker(void *arg);
void *vless_worker(void *arg);
void *xhttp_worker(void *arg);

#endif
