#include "client.h"

#if defined(__x86_64__)
#define ARCH "linux_amd64"
#elif defined(__aarch64__)
#define ARCH "linux_arm64"
#else
#define ARCH "unknown"
#endif

Connection *conn_new(int index, const uint8_t connector_id[16], int failures) {
    Connection *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->args = &g_args;
    if (parse_token(g_args.token, &c->cred) != 0) {
        free(c);
        return NULL;
    }
    memcpy(c->connector_id, connector_id, 16);
    c->conn_index = (uint8_t)(g_args.conn_index + index);
    c->num_attempts = (uint8_t)(failures > 255 ? 255 : failures);
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&c->session_lock, &attr);
    pthread_mutexattr_destroy(&attr);
    pthread_mutex_init(&c->streams_lock, NULL);
    pthread_mutex_init(&c->workers_lock, NULL);
    pthread_cond_init(&c->workers_cv, NULL);
    pthread_mutex_init(&c->out_cv_lock, NULL);
    pthread_cond_init(&c->out_cv, NULL);
    if (pipe(c->wake_pipe) != 0) {
        conn_free(c);
        return NULL;
    }
    set_nonblocking(c->wake_pipe[0]);
    set_nonblocking(c->wake_pipe[1]);
    c->fd = -1;
    return c;
}

void conn_free(Connection *c) {
    if (!c) return;
    /* stop workers: flag + signal every stream, then wait (bounded) */
    pthread_mutex_lock(&c->streams_lock);
    c->shutting_down = 1;
    for (Stream *s = c->streams; s; s = s->next) stream_signal(s);
    pthread_mutex_unlock(&c->streams_lock);
    pthread_mutex_lock(&c->workers_lock);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 3;
    while (c->workers_running > 0) {
        if (pthread_cond_timedwait(&c->workers_cv, &c->workers_lock, &ts) != 0)
            break;
    }
    pthread_mutex_unlock(&c->workers_lock);
    /* drop session refs on all streams (workers are gone) */
    for (;;) {
        pthread_mutex_lock(&c->streams_lock);
        Stream *s = c->streams;
        pthread_mutex_unlock(&c->streams_lock);
        if (!s) break;
        stream_unref(s);
    }
    if (c->session) nghttp2_session_del(c->session);
    if (c->ssl && c->fd >= 0) {
        /* Graceful TLS shutdown: flush pending data and send close_notify
         * instead of letting SSL_free discard buffered output. */
        uint64_t end = now_ms() + 1000;
        int r = SSL_shutdown(c->ssl);
        while (r == 0 || (r < 0 &&
               (SSL_get_error(c->ssl, r) == SSL_ERROR_WANT_WRITE ||
                SSL_get_error(c->ssl, r) == SSL_ERROR_WANT_READ))) {
            if (now_ms() >= end) break;
            struct pollfd p = {c->fd, POLLIN | POLLOUT, 0};
            poll(&p, 1, 100);
            r = SSL_shutdown(c->ssl);
        }
    }
    if (c->ssl) SSL_free(c->ssl);
    if (c->fd >= 0) close(c->fd);
    free(c->outbuf);
    free(c->rpc_buf);
    credentials_free(&c->cred);
    close(c->wake_pipe[0]);
    close(c->wake_pipe[1]);
    pthread_mutex_destroy(&c->session_lock);
    pthread_mutex_destroy(&c->streams_lock);
    pthread_mutex_destroy(&c->workers_lock);
    pthread_cond_destroy(&c->workers_cv);
    pthread_mutex_destroy(&c->out_cv_lock);
    pthread_cond_destroy(&c->out_cv);
    free(c);
}

/* ---- nghttp2 callbacks (run on the session thread, session_lock held) ---- */

static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame,
                            void *user_data) {
    (void)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST)
        return 0;
    Connection *c = user_data;
    Stream *s = stream_new(c, frame->hd.stream_id);
    if (!s) return NGHTTP2_ERR_CALLBACK_FAILURE;
    nghttp2_session_set_stream_user_data(session, frame->hd.stream_id, s);
    return 0;
}

static int on_header(nghttp2_session *session, const nghttp2_frame *frame,
                     const uint8_t *name, size_t namelen,
                     const uint8_t *value, size_t valuelen,
                     uint8_t flags, void *user_data) {
    (void)flags;
    (void)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS ||
        frame->headers.cat != NGHTTP2_HCAT_REQUEST)
        return 0;
    Stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
    if (!s) return 0;
    if (namelen == 7 && memcmp(name, ":method", 7) == 0) {
        free(s->method);
        s->method = strndup((const char *)value, valuelen);
    } else if (namelen == 5 && memcmp(name, ":path", 5) == 0) {
        free(s->path);
        s->path = strndup((const char *)value, valuelen);
    } else if (namelen == 10 && memcmp(name, ":authority", 10) == 0) {
        free(s->authority);
        s->authority = strndup((const char *)value, valuelen);
    } else {
        stream_add_header(s, name, namelen, value, valuelen);
    }
    return 0;
}

static int path_matches(const char *full, const char *expected) {
    size_t n = strcspn(full, "?");
    return strlen(expected) == n && strncmp(full, expected, n) == 0;
}

static int path_starts(const char *full, const char *prefix) {
    size_t n = strcspn(full, "?");
    size_t p = strlen(prefix);
    return n >= p && strncmp(full, prefix, p) == 0;
}

static void echo_respond(Connection *c, Stream *s) {
    char payload[512];
    const char *kind = s->upgrade && strcmp(s->upgrade, "websocket") == 0
                           ? "websocket"
                           : (s->has_tcp_src ? "tcp" : "http");
    int n = snprintf(payload, sizeof payload, "argo-c echo: %s %s kind=%s body=%zu bytes\n",
                     s->method ? s->method : "", s->path ? s->path : "", kind,
                     s->in_total);
    Header oh[1] = {{(char *)"content-type", (char *)"text/plain"}};
    respond_serialized(c, s, 200, oh, 1, "{\"src\":\"origin\"}", 0);
    h2_send_data(c, s, (uint8_t *)payload, (size_t)n, 1);
}

static void config_respond(Connection *c, Stream *s) {
    long long version = 0;
    if (s->config_len > 0) {
        char *text = strndup((char *)s->config_body, s->config_len);
        char *at = strstr(text, "\"version\"");
        if (at) {
            at = strchr(at, ':');
            if (at) version = strtoll(at + 1, NULL, 10);
        }
        free(text);
    }
    char payload[128];
    int n = snprintf(payload, sizeof payload,
                     "{\"lastAppliedVersion\":%lld,\"err\":null}", version);
    h2_respond(c, s, 200, NULL, 0, 0);
    h2_send_data(c, s, (uint8_t *)payload, (size_t)n, 1);
}

static void dispatch_data(Connection *c, Stream *s) {
    const char *up = s->upgrade ? s->upgrade : "";
    int kind_ws = strcmp(up, "websocket") == 0;
    if (s->has_tcp_src) {
        /* TCP data plane not implemented: reject instead of mis-forwarding */
        Header meta = {(char *)HDR_RESP_META, (char *)"{\"src\":\"cloudflared\"}"};
        h2_respond(c, s, 502, &meta, 1, 1);
        return;
    }
    Args *a = c->args;
    const char *path = s->path ? s->path : "/";
    if (a->has_uuid) {
        if (kind_ws && (!a->ws_path || path_matches(path, a->ws_path))) {
            if (spawn_worker(c, s, vless_worker) == 0) return;
        } else if (!kind_ws && a->xhttp_path && path_starts(path, a->xhttp_path)) {
            if (spawn_worker(c, s, xhttp_worker) == 0) return;
        } else if (!a->has_forward) {
            Header meta = {(char *)HDR_RESP_META, (char *)"{\"src\":\"origin\"}"};
            h2_respond(c, s, 404, &meta, 1, 1);
            return;
        }
    }
    if (a->has_forward) {
        if (spawn_worker(c, s, forward_worker) == 0) return;
        h2_reset(c, s);
        return;
    }
    s->is_echo = 1;
    if (s->in_eos) echo_respond(c, s);
}

static void dispatch_head(Connection *c, Stream *s) {
    const char *up = s->upgrade ? s->upgrade : "";
    if (strcmp(up, "control-stream") == 0) {
        s->is_control = 1;
        c->control = s;
        h2_respond(c, s, 200, NULL, 0, 0);
        size_t len = 0;
        uint8_t *m = rpc_bootstrap_message(0, &len);
        h2_send_data(c, s, m, len, 0);
        free(m);
        RegisterOptions opts;
        memset(&opts, 0, sizeof opts);
        opts.conn_index = c->conn_index;
        memcpy(opts.connector_id, c->connector_id, 16);
        const char *features[2] = {"serialized_headers", "allow_remote_config"};
        opts.features = features;
        opts.num_features = 2;
        opts.version = "argo-c-poc";
        opts.arch = ARCH;
        if (c->local_ip_len) {
            opts.origin_local_ip = c->local_ip;
            opts.origin_local_ip_len = (size_t)c->local_ip_len;
        }
        opts.num_previous_attempts = c->num_attempts;
        m = rpc_register_call_message(1, &c->cred, &opts, &len);
        h2_send_data(c, s, m, len, 0);
        free(m);
        return;
    }
    if (strcmp(up, "update-configuration") == 0) {
        s->is_config = 1;
        if (s->in_eos) config_respond(c, s);
        return;
    }
    dispatch_data(c, s);
}

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame,
                         void *user_data) {
    Connection *c = user_data;
    if (frame->hd.type == NGHTTP2_PING) {
        if (frame->hd.flags & NGHTTP2_FLAG_ACK) c->ping_outstanding = 0;
        return 0;
    }
    if (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)
        return 0;
    Stream *s = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
    if (!s) return 0;
    int end_stream = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
    if (frame->hd.type == NGHTTP2_HEADERS &&
        frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        dispatch_head(c, s);
        if (end_stream) {
            pthread_mutex_lock(&s->in_lock);
            s->in_eos = 1;
            pthread_mutex_unlock(&s->in_lock);
            stream_signal(s);
            if (s->is_config) config_respond(c, s);
            if (s->is_echo) echo_respond(c, s);
        }
    } else if (frame->hd.type == NGHTTP2_DATA && end_stream) {
        pthread_mutex_lock(&s->in_lock);
        s->in_eos = 1;
        pthread_mutex_unlock(&s->in_lock);
        stream_signal(s);
        if (s->is_config) config_respond(c, s);
        if (s->is_echo) echo_respond(c, s);
    }
    return 0;
}

static int on_data_chunk_recv(nghttp2_session *session, uint8_t flags,
                              int32_t stream_id, const uint8_t *data,
                              size_t len, void *user_data) {
    (void)flags;
    (void)user_data;
    Stream *s = nghttp2_session_get_stream_user_data(session, stream_id);
    if (!s) return 0;
    if (s->is_config) {
        pthread_mutex_lock(&s->in_lock);
        if (s->config_len + len <= (1u << 20)) {
            s->config_body = realloc(s->config_body, s->config_len + len);
            memcpy(s->config_body + s->config_len, data, len);
            s->config_len += len;
        }
        pthread_mutex_unlock(&s->in_lock);
        return 0;
    }
    stream_inbox_append(s, data, len);
    return 0;
}

static int on_stream_close(nghttp2_session *session, int32_t stream_id,
                           uint32_t error_code, void *user_data) {
    (void)error_code;
    (void)user_data;
    Stream *s = nghttp2_session_get_stream_user_data(session, stream_id);
    if (!s) return 0;
    Connection *c = s->conn;
    pthread_mutex_lock(&s->in_lock);
    s->closed = 1;
    pthread_mutex_unlock(&s->in_lock);
    if (c->control == s) c->control = NULL;
    stream_signal(s);
    pthread_mutex_lock(&c->out_cv_lock);
    pthread_cond_broadcast(&c->out_cv);
    pthread_mutex_unlock(&c->out_cv_lock);
    stream_unref(s); /* drop the session ref */
    return 0;
}

/* ---- connection establishment ---- */

static int establish(Connection *c, int next_edge) {
    struct sockaddr_storage addr;
    socklen_t alen = 0;
    if (c->args->has_edge) {
        addr = c->args->edge;
        alen = c->args->edge_len;
    } else {
        struct sockaddr_storage *list = NULL;
        socklen_t *lens = NULL;
        size_t n = 0;
        if (discover_edges(&list, &n, &lens) != 0) return -1;
        size_t idx = (size_t)next_edge % n;
        addr = list[idx];
        alen = lens[idx];
        free(list);
        free(lens);
    }
    c->fd = tcp_connect_timeout(&addr, alen, 10000);
    if (c->fd < 0) return -1;
    set_nonblocking(c->fd);
    struct sockaddr_storage la;
    socklen_t llen = sizeof la;
    if (getsockname(c->fd, (struct sockaddr *)&la, &llen) == 0) {
        if (la.ss_family == AF_INET) {
            struct sockaddr_in *a = (struct sockaddr_in *)&la;
            memcpy(c->local_ip, &a->sin_addr, 4);
            c->local_ip_len = 4;
        } else if (la.ss_family == AF_INET6) {
            struct sockaddr_in6 *a = (struct sockaddr_in6 *)&la;
            memcpy(c->local_ip, &a->sin6_addr, 16);
            c->local_ip_len = 16;
        }
    }
    c->ssl = SSL_new(g_tls_ctx);
    if (!c->ssl) return -1;
    SSL_set_fd(c->ssl, c->fd);
    if (!c->args->insecure) {
        SSL_set_tlsext_host_name(c->ssl, H2_EDGE_SNI);
        SSL_set1_host(c->ssl, H2_EDGE_SNI);
    }
    static const unsigned char alpn[] = "\x02h2";
    SSL_set_alpn_protos(c->ssl, alpn, sizeof alpn - 1);
    SSL_set_connect_state(c->ssl);
    uint64_t deadline = now_ms() + 10000;
    for (;;) {
        int r = SSL_connect(c->ssl);
        if (r == 1) break;
        int err = SSL_get_error(c->ssl, r);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            if (now_ms() >= deadline) return -1;
            struct pollfd p = {c->fd,
                               (short)(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT),
                               0};
            poll(&p, 1, 1000);
            continue;
        }
        return -1;
    }
    nghttp2_session_callbacks *cb = NULL;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_on_begin_headers_callback(cb, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, on_data_chunk_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, on_stream_close);
    int r = nghttp2_session_server_new(&c->session, cb, c);
    nghttp2_session_callbacks_del(cb);
    if (r != 0) return -1;
    nghttp2_settings_entry iv[2] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 1000000},
        {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20},
    };
    nghttp2_submit_settings(c->session, NGHTTP2_FLAG_NONE, iv, 2);
    nghttp2_session_set_local_window_size(c->session, NGHTTP2_FLAG_NONE, 0,
                                          8 << 20);
    c->deadline_register_ms = now_ms() + 15000;
    c->last_ping_ms = now_ms();
    return 0;
}

/* ---- control stream ---- */

static void control_process(Connection *c) {
    Stream *s = c->control;
    if (!s) return;
    uint8_t *buf = NULL;
    size_t len = 0;
    int eos = 0;
    stream_inbox_take(s, &buf, &len, &eos);
    if (len) {
        if (c->rpc_len + len > c->rpc_cap) {
            size_t cap = c->rpc_cap ? c->rpc_cap : 4096;
            while (cap < c->rpc_len + len) cap *= 2;
            c->rpc_buf = realloc(c->rpc_buf, cap);
            c->rpc_cap = cap;
        }
        memcpy(c->rpc_buf + c->rpc_len, buf, len);
        c->rpc_len += len;
    }
    free(buf);
    size_t off = 0;
    while (off < c->rpc_len) {
        size_t flen = capnp_framed_len(c->rpc_buf + off, c->rpc_len - off);
        if (flen == 0) break;
        if (flen > (1u << 20)) { c->dead = 1; break; }
        if (c->rpc_len - off < flen) break;
        RegistrationOutcome o;
        int r = rpc_parse_return(c->rpc_buf + off, flen, 1, &o);
        if (r == 1) {
            if (o.kind == RO_CONNECTED) {
                c->registered = 1;
                char uuid[37] = {0};
                if (o.connection_id_len == 16) format_uuid(o.connection_id, uuid);
                fprintf(stderr,
                        "[conn %u] registered: location=%s connection=%s remotely_managed=%d\n",
                        c->conn_index, o.location ? o.location : "", uuid,
                        o.remotely_managed);
                size_t mlen = 0;
                uint8_t *m = rpc_finish_message(1, &mlen);
                h2_send_data(c, s, m, mlen, 0);
                free(m);
            } else if (o.kind == RO_ERROR) {
                snprintf(c->reject_cause, sizeof c->reject_cause, "%s",
                         o.cause ? o.cause : "");
                if (o.cause && strncmp(o.cause, "Unauthorized", 12) == 0) {
                    c->fatal = 1;
                    fprintf(stderr, "[conn %u] fatal: registration failed: %s\n",
                            c->conn_index, c->reject_cause);
                } else {
                    c->dead = 1;
                    c->retry_after_ns = o.retry_after_ns;
                    fprintf(stderr, "[conn %u] registration failed: %s\n",
                            c->conn_index, c->reject_cause);
                }
            }
            registration_outcome_free(&o);
        } else if (r < 0) {
            c->dead = 1;
            break;
        }
        off += flen;
    }
    if (off > 0) {
        memmove(c->rpc_buf, c->rpc_buf + off, c->rpc_len - off);
        c->rpc_len -= off;
    }
    if (c->rpc_len > (1u << 20)) c->dead = 1;
    if (eos && !c->registered && !c->dead && !c->fatal) c->dead = 1;
}

void control_send(Connection *c, Stream *s, const uint8_t *data, size_t len,
                  int eos) {
    h2_send_data(c, s, data, len, eos);
}

/* ---- session loop ---- */

static void flush_outbuf(Connection *c) {
    while (c->out_off < c->out_len) {
        int n = SSL_write(c->ssl, c->outbuf + c->out_off,
                          (int)(c->out_len - c->out_off));
        if (getenv("ARGO_DEBUG"))
            fprintf(stderr, "[conn %u] SSL_write n=%d of %zu\n", c->conn_index, n,
                    c->out_len - c->out_off);
        if (n > 0) {
            c->out_off += (size_t)n;
            continue;
        }
        int err = SSL_get_error(c->ssl, n);
        if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) return;
        c->dead = 1;
        return;
    }
    c->out_off = c->out_len = 0;
}

static void collect_output(Connection *c) {
    if (getenv("ARGO_DEBUG"))
        fprintf(stderr, "[conn %u] collect_output want_write=%d\n", c->conn_index,
                nghttp2_session_want_write(c->session));
    while (nghttp2_session_want_write(c->session)) {
        const uint8_t *data = NULL;
        ssize_t len = nghttp2_session_mem_send(c->session, &data);
        if (getenv("ARGO_DEBUG"))
            fprintf(stderr, "[conn %u] mem_send len=%zd\n", c->conn_index, len);
        if (len <= 0) break;
        if (c->out_len + (size_t)len > OUTBUF_CAP) { c->dead = 1; break; }
        if (c->out_len + (size_t)len > c->out_cap) {
            size_t cap = c->out_cap ? c->out_cap : 16384;
            while (cap < c->out_len + (size_t)len) cap *= 2;
            c->outbuf = realloc(c->outbuf, cap);
            c->out_cap = cap;
        }
        memcpy(c->outbuf + c->out_len, data, (size_t)len);
        c->out_len += (size_t)len;
    }
}

static int session_loop(Connection *c) {
    uint8_t rwbuf[16384];
    int unregistered = 0;
    while (!c->dead && !c->fatal) {
        if (g_stop) {
            if (!unregistered) {
                unregistered = 1;
                if (c->control && c->registered) {
                    size_t len = 0;
                    uint8_t *m = rpc_unregister_call_message(2, &len);
                    h2_send_data(c, c->control, m, len, 0);
                    free(m);
                    m = rpc_finish_message(2, &len);
                    h2_send_data(c, c->control, m, len, 1);
                    free(m);
                }
                uint64_t end = now_ms() + 1000;
                while (now_ms() < end) {
                    pthread_mutex_lock(&c->session_lock);
                    collect_output(c);
                    pthread_mutex_unlock(&c->session_lock);
                    flush_outbuf(c);
                    usleep(50000);
                }
            }
            break;
        }
        control_process(c);
        struct pollfd pfds[2];
        pfds[0].fd = c->fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (c->out_off < c->out_len) pfds[0].events |= POLLOUT;
        pfds[1].fd = c->wake_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int r = poll(pfds, 2, 1000);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) {
            uint8_t tmp[64];
            while (read(c->wake_pipe[0], tmp, sizeof tmp) > 0) { }
        }
        pthread_mutex_lock(&c->session_lock);
        if (pfds[0].revents & POLLIN) {
            int nread = SSL_read(c->ssl, rwbuf, sizeof rwbuf);
            if (nread > 0) {
                ssize_t rv = nghttp2_session_mem_recv(c->session, rwbuf,
                                                      (size_t)nread);
                if (rv != nread) c->dead = 1;
            } else {
                int err = SSL_get_error(c->ssl, nread);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
                    c->dead = 1;
            }
        }
        collect_output(c);
        uint64_t now = now_ms();
        if (!c->ping_outstanding && now - c->last_ping_ms >= 15000) {
            if (nghttp2_submit_ping(c->session, NGHTTP2_FLAG_NONE, NULL) == 0) {
                c->ping_outstanding = 1;
                c->last_ping_ms = now;
            }
        } else if (c->ping_outstanding && now - c->last_ping_ms >= 15000) {
            c->dead = 1; /* pong timeout */
        }
        if (!c->registered && now >= c->deadline_register_ms && !c->dead) {
            c->dead = 1;
            fprintf(stderr, "[conn %u] registration timeout\n", c->conn_index);
        }
        pthread_mutex_unlock(&c->session_lock);
        flush_outbuf(c);
    }
    if (c->fatal) return 2;
    if (g_stop && unregistered) return 0;
    return 1;
}

int conn_run(Connection *c, int next_edge) {
    if (!c) return 2;
    if (establish(c, next_edge) != 0) {
        fprintf(stderr, "[conn %u] connect/tls/h2 setup failed\n", c->conn_index);
        return 1;
    }
    fprintf(stderr, "[conn %u] tls to edge ok\n", c->conn_index);
    return session_loop(c);
}
