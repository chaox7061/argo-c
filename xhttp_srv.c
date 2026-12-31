#include "client.h"

/* ---- session registry ---- */

typedef struct XPacket {
    uint64_t seq;
    uint8_t *data;
    size_t len;
    UploadGuard guard;
    struct XPacket *next;
} XPacket;

typedef struct XSession {
    char *id;
    XPacket *head, *tail;
    size_t qlen;
    int claimed;
    int refs;
    uint64_t created_ms;
    pthread_mutex_t lock;
    pthread_cond_t cv;
    struct XSession *next;
} XSession;

static struct {
    pthread_mutex_t lock;
    XSession *head;
} g_reg = {PTHREAD_MUTEX_INITIALIZER, NULL};

static UploadBudget g_budget = {0, XHTTP_MAX_UPLOAD_TOTAL};

static void session_unref(XSession *s) {
    pthread_mutex_lock(&g_reg.lock);
    if (--s->refs == 0) {
        XPacket *p = s->head;
        while (p) {
            XPacket *next = p->next;
            free(p->data);
            guard_release(&p->guard);
            free(p);
            p = next;
        }
        pthread_mutex_destroy(&s->lock);
        pthread_cond_destroy(&s->cv);
        free(s->id);
        free(s);
    }
    pthread_mutex_unlock(&g_reg.lock);
}

static XSession *open_session(const char *id) {
    pthread_mutex_lock(&g_reg.lock);
    uint64_t now = now_ms();
    XSession *s = g_reg.head;
    XSession *prev = NULL;
    while (s && strcmp(s->id, id) != 0) {
        prev = s;
        s = s->next;
    }
    if (s && !s->claimed && now - s->created_ms > 30000) {
        /* unclaimed timeout: drop and replace */
        if (prev) prev->next = s->next;
        else g_reg.head = s->next;
        pthread_mutex_unlock(&g_reg.lock);
        session_unref(s); /* registry ref */
        pthread_mutex_lock(&g_reg.lock);
        s = NULL;
    }
    if (!s) {
        size_t count = 0;
        for (XSession *p = g_reg.head; p; p = p->next) count++;
        if (count >= XHTTP_MAX_SESSIONS) {
            pthread_mutex_unlock(&g_reg.lock);
            return NULL;
        }
        s = calloc(1, sizeof *s);
        s->id = strdup(id);
        s->refs = 1; /* registry ref */
        s->created_ms = now;
        pthread_mutex_init(&s->lock, NULL);
        pthread_cond_init(&s->cv, NULL);
        s->next = g_reg.head;
        g_reg.head = s;
    }
    s->refs++; /* caller ref */
    pthread_mutex_unlock(&g_reg.lock);
    return s;
}

static void remove_session(XSession *s) {
    pthread_mutex_lock(&g_reg.lock);
    XSession **pp = &g_reg.head;
    while (*pp && *pp != s) pp = &(*pp)->next;
    if (*pp) *pp = s->next;
    pthread_mutex_unlock(&g_reg.lock);
    session_unref(s); /* registry ref */
}

static XPacket *xsession_dequeue(XSession *xs, int timeout_ms) {
    pthread_mutex_lock(&xs->lock);
    if (!xs->head && timeout_ms > 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += (long)timeout_ms * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&xs->cv, &xs->lock, &ts);
    }
    XPacket *p = xs->head;
    if (p) {
        xs->head = p->next;
        if (!xs->head) xs->tail = NULL;
        xs->qlen--;
        pthread_cond_broadcast(&xs->cv);
    }
    pthread_mutex_unlock(&xs->lock);
    return p;
}

static void xsession_enqueue(XSession *xs, XPacket *p, int timeout_ms) {
    pthread_mutex_lock(&xs->lock);
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    while (xs->qlen >= 4 && now_ms() < deadline) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 1;
        pthread_cond_timedwait(&xs->cv, &xs->lock, &ts);
    }
    if (xs->qlen < 4) {
        if (xs->tail) xs->tail->next = p;
        else xs->head = p;
        xs->tail = p;
        xs->qlen++;
        pthread_cond_broadcast(&xs->cv);
    } else {
        free(p->data);
        guard_release(&p->guard);
        free(p);
        p = NULL;
    }
    pthread_mutex_unlock(&xs->lock);
}

/* ---- upload (POST) ---- */

static void xhttp_upload(Connection *c, Stream *s, const char *id, uint64_t seq) {
    UploadGuard guard;
    guard_init(&guard, &g_budget);
    ByteBuf body;
    buf_init(&body);
    for (;;) {
        uint8_t *in = NULL;
        size_t inlen = 0;
        int eos = 0;
        int r = stream_consume(s, &in, &inlen, &eos, 500);
        if (r < 0) goto fail;
        if (r > 0) {
            if (body.len + inlen > XHTTP_MAX_POST ||
                !guard_grow(&guard, inlen)) {
                free(in);
                h2_respond(c, s, body.len + inlen > XHTTP_MAX_POST ? 413 : 503,
                           NULL, 0, 1);
                goto fail;
            }
            buf_append(&body, in, inlen);
            free(in);
            if (eos) break;
        }
    }
    XSession *xs = open_session(id);
    if (!xs) {
        h2_respond(c, s, 503, NULL, 0, 1);
        goto fail;
    }
    XPacket *p = calloc(1, sizeof *p);
    p->seq = seq;
    p->data = body.data;
    p->len = body.len;
    p->guard = guard; /* ownership moves to the packet */
    xsession_enqueue(xs, p, 30000);
    h2_respond(c, s, 200, NULL, 0, 1);
    session_unref(xs);
    return;
fail:
    buf_free(&body);
    guard_release(&guard);
}

/* ---- download (GET) ---- */

static void xhttp_relay(Connection *c, Stream *s, XSession *xs) {
    Reorder ord;
    reorder_init(&ord);
    ByteBuf plain;
    buf_init(&plain);
    UploadGuard held[64];
    size_t nh = 0;
    VlessRequest req;
    int rc = -1;
    uint64_t deadline = now_ms() + 10000;
    for (;;) {
        int r = vless_parse_request(plain.data, plain.len, c->args->uuid, &req);
        if (r == 1) { rc = 0; break; }
        if (r < 0 || plain.len > 1024 || now_ms() > deadline) break;
        XPacket *p = xsession_dequeue(xs, 500);
        if (!p) {
            if (stream_is_closed(s)) break;
            continue;
        }
        Packet pkt;
        pkt.seq = p->seq;
        pkt.data = p->data;
        pkt.len = p->len;
        pkt.guard = p->guard;
        free(p);
        if (reorder_push(&ord, pkt, &plain, held, &nh) != 0) break;
    }
    if (rc != 0) goto out;
    int fd = resolve_connect(req.host, req.port, 10000);
    if (fd < 0) goto out;
    uint8_t vh[2] = {0, 0};
    h2_send_data(c, s, vh, 2, 0); /* VLESS response header, raw */
    size_t rest = plain.len - req.header_len;
    if (rest > 0 && sock_write_all(fd, plain.data + req.header_len, rest, 10000) != 0) {
        close(fd);
        goto out;
    }
    for (size_t i = 0; i < nh; i++) guard_release(&held[i]);
    nh = 0;
    uint64_t last_active = now_ms();
    while (!stream_is_closed(s)) {
        if (now_ms() - last_active > 300000) break; /* idle timeout */
        XPacket *p = xsession_dequeue(xs, 100);
        if (p) {
            ByteBuf out;
            buf_init(&out);
            Packet pkt;
            pkt.seq = p->seq;
            pkt.data = p->data;
            pkt.len = p->len;
            pkt.guard = p->guard;
            free(p);
            if (reorder_push(&ord, pkt, &out, held, &nh) != 0) {
                buf_free(&out);
                break;
            }
            if (out.len) {
                if (sock_write_all(fd, out.data, out.len, 10000) != 0) {
                    buf_free(&out);
                    break;
                }
                for (size_t i = 0; i < nh; i++) guard_release(&held[i]);
                nh = 0;
                last_active = now_ms();
            }
            buf_free(&out);
        }
        uint8_t rbuf[16384];
        ssize_t n = sock_read_some(fd, rbuf, sizeof rbuf, 100);
        if (n > 0) {
            last_active = now_ms();
            if (stream_wait_writable(s, OUT_HIGH_WATER) != 0) break;
            h2_send_data(c, s, rbuf, (size_t)n, 0);
        } else if (n < 0) {
            break;
        }
    }
    close(fd);
out:
    for (size_t i = 0; i < nh; i++) guard_release(&held[i]);
    reorder_free(&ord);
    buf_free(&plain);
}

static void xhttp_download(Connection *c, Stream *s, const char *id) {
    XSession *xs = open_session(id);
    if (!xs) {
        h2_respond(c, s, 503, NULL, 0, 1);
        return;
    }
    pthread_mutex_lock(&xs->lock);
    if (xs->claimed) {
        pthread_mutex_unlock(&xs->lock);
        session_unref(xs);
        h2_respond(c, s, 409, NULL, 0, 1);
        return;
    }
    xs->claimed = 1;
    pthread_mutex_unlock(&xs->lock);
    static char padding[201];
    memset(padding, 'X', 200);
    padding[200] = 0;
    Header oh[4] = {
        {(char *)"content-type", (char *)"text/event-stream"},
        {(char *)"cache-control", (char *)"no-store"},
        {(char *)"x-accel-buffering", (char *)"no"},
        {(char *)"x-padding", padding},
    };
    respond_serialized(c, s, 200, oh, 4, "{\"src\":\"origin\"}", 0);
    xhttp_relay(c, s, xs);
    remove_session(xs);
    session_unref(xs); /* caller ref */
}

void *xhttp_worker(void *arg) {
    Stream *s = arg;
    Connection *c = s->conn;
    const char *base = c->args->xhttp_path;
    const char *path = s->path ? s->path : "";
    const char *rest = path + strlen(base);
    size_t rest_len = strcspn(rest, "?");
    const char *slash = memchr(rest, '/', rest_len);
    size_t idlen = slash ? (size_t)(slash - rest) : rest_len;
    if (idlen == 0 || idlen > 128) {
        h2_respond(c, s, 404, NULL, 0, 1);
        goto done;
    }
    char id[129];
    memcpy(id, rest, idlen);
    id[idlen] = 0;
    int is_get = s->method && strcmp(s->method, "GET") == 0;
    int is_post = s->method && strcmp(s->method, "POST") == 0;
    if (!slash && is_get) {
        xhttp_download(c, s, id);
    } else if (slash && is_post) {
        const char *seq_str = slash + 1;
        size_t seq_len = rest_len - (size_t)(seq_str - rest);
        char seq_buf[32];
        if (seq_len == 0 || seq_len >= sizeof seq_buf) {
            h2_respond(c, s, 400, NULL, 0, 1);
            goto done;
        }
        memcpy(seq_buf, seq_str, seq_len);
        seq_buf[seq_len] = 0;
        char *end = NULL;
        unsigned long long seq = strtoull(seq_buf, &end, 10);
        if (end == seq_buf) h2_respond(c, s, 400, NULL, 0, 1);
        else xhttp_upload(c, s, id, seq);
    } else {
        h2_respond(c, s, 404, NULL, 0, 1);
    }
done:
    worker_done(c);
    stream_unref(s);
    return NULL;
}
