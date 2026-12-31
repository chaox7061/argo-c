#include "client.h"

#include <ctype.h>
#include <limits.h>

Stream *stream_new(Connection *c, int32_t id) {
    Stream *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->conn = c;
    s->id = id;
    s->refs = 1;
    pthread_mutex_init(&s->in_lock, NULL);
    if (pipe(s->pipe_fd) != 0) {
        pthread_mutex_destroy(&s->in_lock);
        free(s);
        return NULL;
    }
    set_nonblocking(s->pipe_fd[0]);
    set_nonblocking(s->pipe_fd[1]);
    pthread_mutex_lock(&c->streams_lock);
    s->next = c->streams;
    c->streams = s;
    pthread_mutex_unlock(&c->streams_lock);
    return s;
}

void stream_unref(Stream *s) {
    pthread_mutex_lock(&s->in_lock);
    if (--s->refs > 0) {
        pthread_mutex_unlock(&s->in_lock);
        return;
    }
    pthread_mutex_unlock(&s->in_lock);
    Connection *c = s->conn;
    pthread_mutex_lock(&c->streams_lock);
    Stream **pp = &c->streams;
    while (*pp && *pp != s) pp = &(*pp)->next;
    if (*pp) *pp = s->next;
    pthread_mutex_unlock(&c->streams_lock);
    free(s->method);
    free(s->path);
    free(s->authority);
    free(s->upgrade);
    free(s->ws_key);
    free(s->ws_protocol);
    for (size_t i = 0; i < s->nheaders; i++) {
        free(s->headers[i].name);
        free(s->headers[i].value);
    }
    free(s->headers);
    free(s->inbuf);
    free(s->outbox);
    free(s->config_body);
    close(s->pipe_fd[0]);
    close(s->pipe_fd[1]);
    pthread_mutex_destroy(&s->in_lock);
    free(s);
}

void stream_add_header(Stream *s, const uint8_t *name, size_t nlen,
                       const uint8_t *value, size_t vlen) {
    char *n = strndup((const char *)name, nlen);
    char *v = strndup((const char *)value, vlen);
    if (!n || !v) { free(n); free(v); return; }
    if (s->nheaders == s->headers_cap) {
        s->headers_cap = s->headers_cap ? s->headers_cap * 2 : 16;
        s->headers = realloc(s->headers, s->headers_cap * sizeof(Header));
    }
    s->headers[s->nheaders].name = n;
    s->headers[s->nheaders].value = v;
    s->nheaders++;
    if (strcasecmp(n, HDR_UPGRADE) == 0) {
        free(s->upgrade);
        s->upgrade = strdup(v);
    } else if (strcasecmp(n, HDR_TCP_SRC) == 0) {
        s->has_tcp_src = 1;
    } else if (strcasecmp(n, "sec-websocket-key") == 0) {
        free(s->ws_key);
        s->ws_key = strdup(v);
    } else if (strcasecmp(n, "sec-websocket-protocol") == 0) {
        free(s->ws_protocol);
        s->ws_protocol = strdup(v);
    }
}

const char *stream_header(const Stream *s, const char *name) {
    for (size_t i = 0; i < s->nheaders; i++)
        if (strcasecmp(s->headers[i].name, name) == 0) return s->headers[i].value;
    return NULL;
}

void stream_signal(Stream *s) {
    if (write(s->pipe_fd[1], "d", 1) < 0) { /* full: worker re-checks anyway */ }
}

void stream_inbox_append(Stream *s, const uint8_t *data, size_t len) {
    pthread_mutex_lock(&s->in_lock);
    if (s->in_len + len > INBOX_CAP) {
        s->overflow = 1;
    } else {
        if (s->in_len + len > s->in_cap) {
            size_t cap = s->in_cap ? s->in_cap : 4096;
            while (cap < s->in_len + len) cap *= 2;
            s->inbuf = realloc(s->inbuf, cap);
            s->in_cap = cap;
        }
        memcpy(s->inbuf + s->in_len, data, len);
        s->in_len += len;
    }
    s->in_total += len;
    pthread_mutex_unlock(&s->in_lock);
    stream_signal(s);
}

void stream_inbox_take(Stream *s, uint8_t **out, size_t *out_len, int *eos) {
    pthread_mutex_lock(&s->in_lock);
    *out = s->inbuf;
    *out_len = s->in_len;
    *eos = s->in_eos;
    s->inbuf = NULL;
    s->in_len = s->in_cap = 0;
    pthread_mutex_unlock(&s->in_lock);
}

int stream_is_closed(Stream *s) {
    pthread_mutex_lock(&s->in_lock);
    int closed = s->closed || s->overflow;
    pthread_mutex_unlock(&s->in_lock);
    return closed || s->conn->shutting_down;
}

int stream_consume(Stream *s, uint8_t **out, size_t *out_len, int *eos,
                   int timeout_ms) {
    struct pollfd p = {s->pipe_fd[0], POLLIN, 0};
    int r = poll(&p, 1, timeout_ms);
    if (r == 0) return 0;
    if (r < 0) return errno == EINTR ? 0 : -1;
    uint8_t tmp[64];
    while (read(s->pipe_fd[0], tmp, sizeof tmp) > 0) { }
    pthread_mutex_lock(&s->in_lock);
    int closed = s->closed || s->overflow;
    int has = s->in_len > 0 || s->in_eos;
    pthread_mutex_unlock(&s->in_lock);
    if (!has) return closed ? -1 : 0;
    stream_inbox_take(s, out, out_len, eos);
    return 1;
}

int spawn_worker(Connection *c, Stream *s, void *(*fn)(void *)) {
    pthread_mutex_lock(&s->in_lock);
    if (s->dispatched) {
        pthread_mutex_unlock(&s->in_lock);
        return -1;
    }
    s->dispatched = 1;
    s->refs++;
    pthread_mutex_unlock(&s->in_lock);
    pthread_mutex_lock(&c->workers_lock);
    c->workers_running++;
    pthread_mutex_unlock(&c->workers_lock);
    if (pthread_create(&s->worker, NULL, fn, s) != 0) {
        pthread_mutex_lock(&c->workers_lock);
        c->workers_running--;
        pthread_cond_broadcast(&c->workers_cv);
        pthread_mutex_unlock(&c->workers_lock);
        stream_unref(s);
        return -1;
    }
    pthread_detach(s->worker);
    return 0;
}

void worker_done(Connection *c) {
    pthread_mutex_lock(&c->workers_lock);
    c->workers_running--;
    pthread_cond_broadcast(&c->workers_cv);
    pthread_mutex_unlock(&c->workers_lock);
}

/* ---- outbound: nghttp2 data provider (pull model) ---- */

static ssize_t data_read_callback(nghttp2_session *session, int32_t stream_id,
                                  uint8_t *buf, size_t length,
                                  uint32_t *data_flags,
                                  nghttp2_data_source *source,
                                  void *user_data) {
    (void)session;
    (void)stream_id;
    (void)user_data;
    Stream *s = source->ptr;
    Connection *c = s->conn;
    pthread_mutex_lock(&s->in_lock);
    if (s->out_len > 0) {
        size_t n = s->out_len < length ? s->out_len : length;
        memcpy(buf, s->outbox, n);
        memmove(s->outbox, s->outbox + n, s->out_len - n);
        s->out_len -= n;
        if (s->out_len == 0 && s->out_eos) *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        pthread_mutex_unlock(&s->in_lock);
        pthread_mutex_lock(&c->out_cv_lock);
        pthread_cond_broadcast(&c->out_cv);
        pthread_mutex_unlock(&c->out_cv_lock);
        return (ssize_t)n;
    }
    int eos = s->out_eos;
    int closed = s->closed;
    pthread_mutex_unlock(&s->in_lock);
    if (eos || closed) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }
    return NGHTTP2_ERR_DEFERRED;
}

int h2_respond(Connection *c, Stream *s, uint16_t status,
               const Header *extra, size_t nextra, int eos) {
    char status_buf[8];
    snprintf(status_buf, sizeof status_buf, "%u", status);
    nghttp2_nv nv[18];
    size_t n = 0;
    nv[n].name = (uint8_t *)":status";
    nv[n].value = (uint8_t *)status_buf;
    nv[n].namelen = 7;
    nv[n].valuelen = strlen(status_buf);
    nv[n].flags = NGHTTP2_NV_FLAG_NONE;
    n++;
    for (size_t i = 0; i < nextra && n < 18; i++) {
        nv[n].name = (uint8_t *)extra[i].name;
        nv[n].value = (uint8_t *)extra[i].value;
        nv[n].namelen = strlen(extra[i].name);
        nv[n].valuelen = strlen(extra[i].value);
        nv[n].flags = NGHTTP2_NV_FLAG_NONE;
        n++;
    }
    pthread_mutex_lock(&s->in_lock);
    if (eos) s->out_eos = 1;
    int started = s->response_started;
    s->response_started = 1;
    pthread_mutex_unlock(&s->in_lock);
    if (started) return -1;
    nghttp2_data_provider prd;
    prd.source.ptr = s;
    prd.read_callback = data_read_callback;
    pthread_mutex_lock(&c->session_lock);
    int r = nghttp2_submit_response(c->session, s->id, nv, n, &prd);
    if (r == 0) nghttp2_session_resume_data(c->session, s->id);
    pthread_mutex_unlock(&c->session_lock);
    conn_wake(c);
    return r;
}

int h2_send_data(Connection *c, Stream *s, const uint8_t *data, size_t len,
                 int eos) {
    pthread_mutex_lock(&s->in_lock);
    if (s->out_len + len > s->out_cap) {
        size_t cap = s->out_cap ? s->out_cap : 4096;
        while (cap < s->out_len + len) cap *= 2;
        s->outbox = realloc(s->outbox, cap);
        s->out_cap = cap;
    }
    if (len) {
        memcpy(s->outbox + s->out_len, data, len);
        s->out_len += len;
    }
    if (eos) s->out_eos = 1;
    pthread_mutex_unlock(&s->in_lock);
    pthread_mutex_lock(&c->session_lock);
    int rr = nghttp2_session_resume_data(c->session, s->id);
    pthread_mutex_unlock(&c->session_lock);
    if (getenv("ARGO_DEBUG"))
        fprintf(stderr, "[stream %d] send_data len=%zu eos=%d resume=%d want_write=%d\n",
                s->id, len, eos, rr, nghttp2_session_want_write(c->session));
    conn_wake(c);
    return 0;
}

int h2_reset(Connection *c, Stream *s) {
    pthread_mutex_lock(&c->session_lock);
    int r = nghttp2_submit_rst_stream(c->session, NGHTTP2_FLAG_NONE, s->id,
                                      NGHTTP2_CANCEL);
    pthread_mutex_unlock(&c->session_lock);
    conn_wake(c);
    return r;
}

int stream_wait_writable(Stream *s, size_t high_water) {
    (void)high_water;
    Connection *c = s->conn;
    for (;;) {
        pthread_mutex_lock(&s->in_lock);
        size_t n = s->out_len;
        int closed = s->closed || s->overflow;
        pthread_mutex_unlock(&s->in_lock);
        if (closed || c->shutting_down) return -1;
        if (n == 0) return 0;
        pthread_mutex_lock(&c->out_cv_lock);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 500000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&c->out_cv, &c->out_cv_lock, &ts);
        pthread_mutex_unlock(&c->out_cv_lock);
    }
}

/* ---- Cf-Cloudflared-Response-Headers serialization ---- */

static int header_filtered(const char *name) {
    char lower[256];
    size_t n = strlen(name);
    if (n >= sizeof lower) n = sizeof lower - 1;
    for (size_t i = 0; i < n; i++) lower[i] = (char)tolower((unsigned char)name[i]);
    lower[n] = 0;
    return strncmp(lower, "cf-int-", 7) == 0 ||
           strncmp(lower, "cf-cloudflared-", 15) == 0 ||
           strncmp(lower, "cf-proxy-", 9) == 0 || lower[0] == ':';
}

char *serialize_headers(const Header *headers, size_t n) {
    size_t cap = 256, len = 0;
    char *out = malloc(cap);
    out[0] = 0;
    int first = 1;
    for (size_t i = 0; i < n; i++) {
        if (header_filtered(headers[i].name)) continue;
        char *nb = b64_encode_raw((const uint8_t *)headers[i].name,
                                  strlen(headers[i].name));
        char *vb = b64_encode_raw((const uint8_t *)headers[i].value,
                                  strlen(headers[i].value));
        size_t need = strlen(nb) + strlen(vb) + 2;
        while (len + need + 1 > cap) {
            cap *= 2;
            out = realloc(out, cap);
        }
        if (!first) out[len++] = ';';
        len += (size_t)sprintf(out + len, "%s:%s", nb, vb);
        first = 0;
        free(nb);
        free(vb);
    }
    out[len] = 0;
    return out;
}

int respond_serialized(Connection *c, Stream *s, uint16_t status,
                       const Header *origin_headers, size_t n,
                       const char *meta, int eos) {
    char *ser = serialize_headers(origin_headers, n);
    Header extra[2];
    extra[0].name = (char *)HDR_RESP_META;
    extra[0].value = (char *)meta;
    extra[1].name = (char *)HDR_RESP_HEADERS;
    extra[1].value = ser;
    int r = h2_respond(c, s, status, extra, 2, eos);
    free(ser);
    return r;
}
