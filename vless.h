#ifndef ARGO_VLESS_H
#define ARGO_VLESS_H

#include <stddef.h>
#include <stdint.h>

#define WS_OP_BINARY 2
#define WS_OP_CLOSE 8
#define WS_OP_PING 9
#define WS_OP_PONG 10

/* RFC 6455 accept value; out must hold 29 bytes (28 + NUL). */
void ws_accept(const char *key, char out[29]);

/* Server-to-client frame (FIN set, unmasked); malloc'd. */
uint8_t *ws_frame(uint8_t opcode, const uint8_t *payload, size_t len,
                  size_t *out_len);

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} ByteBuf;

void buf_init(ByteBuf *b);
void buf_free(ByteBuf *b);
int buf_push(ByteBuf *b, uint8_t byte);
int buf_append(ByteBuf *b, const uint8_t *data, size_t len);

typedef struct {
    uint8_t head[14];
    size_t head_len;
    int in_frame;
    uint8_t opcode;
    uint64_t remaining;
    uint8_t mask[4];
    size_t pos;
    ByteBuf control;
} WsDecoder;

void ws_decoder_init(WsDecoder *d);
void ws_decoder_free(WsDecoder *d);

typedef struct {
    uint8_t op;
    uint8_t *payload; /* malloc'd, caller frees */
    size_t len;
} WsControl;

/* Incremental client-frame decoder. Data payload is appended to `out`;
 * control frames are returned in `controls` (capacity 16). */
int ws_decode(WsDecoder *d, const uint8_t *data, size_t len, ByteBuf *out,
              WsControl *controls, size_t *n_controls);

typedef struct {
    char host[256];
    uint16_t port;
    size_t header_len;
} VlessRequest;

/* 1 = complete request, 0 = need more bytes, -1 = error */
int vless_parse_request(const uint8_t *b, size_t len,
                        const uint8_t uuid[16], VlessRequest *out);

#endif
