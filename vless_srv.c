#include "client.h"

static int vless_session(Connection *c, Stream *s, uint8_t *early,
                         size_t early_len) {
    WsDecoder dec;
    ws_decoder_init(&dec);
    ByteBuf plain;
    buf_init(&plain);
    if (early_len) buf_append(&plain, early, early_len);
    VlessRequest req;
    int rc = -1;
    uint64_t deadline = now_ms() + 10000;
    for (;;) {
        int r = vless_parse_request(plain.data, plain.len, c->args->uuid, &req);
        if (r == 1) { rc = 0; break; }
        if (r < 0 || plain.len > 1024 || now_ms() > deadline) break;
        uint8_t *in = NULL;
        size_t inlen = 0;
        int eos = 0;
        int cr = stream_consume(s, &in, &inlen, &eos, 500);
        if (cr < 0) break;
        if (cr > 0) {
            WsControl ctl[16];
            size_t nctl = 0;
            int dr = ws_decode(&dec, in, inlen, &plain, ctl, &nctl);
            free(in);
            if (dr != 0) break;
            int closed = 0;
            for (size_t i = 0; i < nctl; i++) {
                if (ctl[i].op == WS_OP_CLOSE) closed = 1;
                free(ctl[i].payload);
            }
            if (closed || eos) break;
        }
    }
    if (rc != 0) goto out;
    int fd = resolve_connect(req.host, req.port, 10000);
    if (fd < 0) goto out;
    /* VLESS response header as a WS binary frame */
    uint8_t vh[2] = {0, 0};
    size_t flen = 0;
    uint8_t *f = ws_frame(WS_OP_BINARY, vh, 2, &flen);
    h2_send_data(c, s, f, flen, 0);
    free(f);
    size_t rest = plain.len - req.header_len;
    if (rest > 0 && sock_write_all(fd, plain.data + req.header_len, rest, 10000) != 0) {
        close(fd);
        goto out;
    }
    uint64_t last_active = now_ms();
    while (!stream_is_closed(s)) {
        if (now_ms() - last_active > 300000) break; /* idle timeout */
        uint8_t *in = NULL;
        size_t inlen = 0;
        int eos = 0;
        int cr = stream_consume(s, &in, &inlen, &eos, 100);
        if (cr < 0) break;
        if (cr > 0) {
            ByteBuf out;
            buf_init(&out);
            WsControl ctl[16];
            size_t nctl = 0;
            int dr = ws_decode(&dec, in, inlen, &out, ctl, &nctl);
            free(in);
            if (dr != 0) { buf_free(&out); break; }
            if (out.len && sock_write_all(fd, out.data, out.len, 10000) != 0) {
                buf_free(&out);
                break;
            }
            buf_free(&out);
            int closed = 0;
            for (size_t i = 0; i < nctl; i++) {
                if (ctl[i].op == WS_OP_PING) {
                    size_t fl = 0;
                    uint8_t *pf = ws_frame(WS_OP_PONG, ctl[i].payload, ctl[i].len, &fl);
                    h2_send_data(c, s, pf, fl, 0);
                    free(pf);
                }
                if (ctl[i].op == WS_OP_CLOSE) closed = 1;
                free(ctl[i].payload);
            }
            if (eos || closed) shutdown(fd, SHUT_WR);
            last_active = now_ms();
        }
        uint8_t rbuf[16384];
        ssize_t n = sock_read_some(fd, rbuf, sizeof rbuf, 100);
        if (n > 0) {
            last_active = now_ms();
            if (stream_wait_writable(s, OUT_HIGH_WATER) != 0) break;
            size_t fl = 0;
            uint8_t *wf = ws_frame(WS_OP_BINARY, rbuf, (size_t)n, &fl);
            h2_send_data(c, s, wf, fl, 0);
            free(wf);
        } else if (n < 0) {
            break;
        }
    }
    close(fd);
out:
    buf_free(&plain);
    ws_decoder_free(&dec);
    return rc;
}

void *vless_worker(void *arg) {
    Stream *s = arg;
    Connection *c = s->conn;
    if (!s->ws_key) {
        h2_respond(c, s, 400, NULL, 0, 1);
        goto done;
    }
    uint8_t *early = NULL;
    size_t early_len = 0;
    if (s->ws_protocol && b64_decode(s->ws_protocol, &early, &early_len) != 0) {
        early = NULL;
        early_len = 0;
    }
    char accept[29];
    ws_accept(s->ws_key, accept);
    Header oh[4];
    size_t noh = 0;
    oh[noh].name = (char *)"connection";
    oh[noh++].value = (char *)"Upgrade";
    oh[noh].name = (char *)"upgrade";
    oh[noh++].value = (char *)"websocket";
    oh[noh].name = (char *)"sec-websocket-accept";
    oh[noh++].value = accept;
    if (s->ws_protocol) {
        oh[noh].name = (char *)"sec-websocket-protocol";
        oh[noh++].value = s->ws_protocol;
    }
    respond_serialized(c, s, 200, oh, noh, "{\"src\":\"origin\"}", 0);
    int rc = vless_session(c, s, early, early_len);
    free(early);
    if (rc == 0 && !stream_is_closed(s)) {
        uint8_t code[2] = {0x03, 0xE8}; /* 1000 */
        size_t fl = 0;
        uint8_t *f = ws_frame(WS_OP_CLOSE, code, 2, &fl);
        h2_send_data(c, s, f, fl, 0);
        free(f);
    }
    if (!stream_is_closed(s)) h2_send_data(c, s, NULL, 0, 1);
done:
    worker_done(c);
    stream_unref(s);
    return NULL;
}
