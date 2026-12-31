#include "vless.h"

#include "sha1.h"
#include "token.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

void ws_accept(const char *key, char out[29]) {
    char input[256];
    snprintf(input, sizeof input, "%s%s", key, WS_GUID);
    Sha1 c;
    sha1_init(&c);
    sha1_update(&c, (const uint8_t *)input, strlen(input));
    uint8_t digest[20];
    sha1_final(&c, digest);
    char *raw = b64_encode_raw(digest, 20); /* 27 chars, no padding */
    size_t n = strlen(raw);
    memcpy(out, raw, n);
    while (n % 4 != 0) out[n++] = '=';
    out[n] = 0;
    free(raw);
}

uint8_t *ws_frame(uint8_t opcode, const uint8_t *payload, size_t len,
                  size_t *out_len) {
    size_t head = len < 126 ? 2 : (len <= 0xffff ? 4 : 10);
    uint8_t *out = malloc(head + len);
    if (!out) return NULL;
    size_t n = 0;
    out[n++] = 0x80 | opcode;
    if (len < 126) {
        out[n++] = (uint8_t)len;
    } else if (len <= 0xffff) {
        out[n++] = 126;
        out[n++] = (uint8_t)(len >> 8);
        out[n++] = (uint8_t)len;
    } else {
        out[n++] = 127;
        for (int i = 7; i >= 0; i--) out[n++] = (uint8_t)((uint64_t)len >> (8 * i));
    }
    if (len) memcpy(out + n, payload, len);
    *out_len = head + len;
    return out;
}

void buf_init(ByteBuf *b) {
    b->data = NULL;
    b->len = b->cap = 0;
}

void buf_free(ByteBuf *b) {
    free(b->data);
    buf_init(b);
}

int buf_push(ByteBuf *b, uint8_t byte) {
    if (b->len == b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 64;
        uint8_t *nd = realloc(b->data, ncap);
        if (!nd) return -1; /* old buffer and cap stay valid */
        b->data = nd;
        b->cap = ncap;
    }
    b->data[b->len++] = byte;
    return 0;
}

int buf_append(ByteBuf *b, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    if (b->len + len > b->cap) {
        size_t ncap = b->cap ? b->cap : 64;
        while (ncap < b->len + len) ncap *= 2;
        uint8_t *nd = realloc(b->data, ncap);
        if (!nd) return -1;
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

void ws_decoder_init(WsDecoder *d) {
    memset(d, 0, sizeof *d);
    buf_init(&d->control);
}

void ws_decoder_free(WsDecoder *d) {
    buf_free(&d->control);
}

static size_t head_len(const uint8_t *h, size_t n) {
    if (n < 2) return 2;
    size_t ext = (h[1] & 0x7f) == 126 ? 2 : ((h[1] & 0x7f) == 127 ? 8 : 0);
    return 2 + ext + 4;
}

int ws_decode(WsDecoder *d, const uint8_t *data, size_t len, ByteBuf *out,
              WsControl *controls, size_t *n_controls) {
    *n_controls = 0;
    while (len > 0) {
        if (!d->in_frame) {
            while (d->head_len < head_len(d->head, d->head_len)) {
                if (len == 0) return 0;
                d->head[d->head_len++] = *data++;
                len--;
            }
            const uint8_t *h = d->head;
            size_t hl = d->head_len;
            if ((h[0] & 0x70) != 0 || (h[1] & 0x80) == 0) return -1;
            d->opcode = h[0] & 0x0f;
            uint8_t len7 = h[1] & 0x7f;
            if (d->opcode >= 8 && (len7 > 125 || (h[0] & 0x80) == 0)) return -1;
            if (len7 == 126) {
                d->remaining = ((uint64_t)h[2] << 8) | h[3];
            } else if (len7 == 127) {
                d->remaining = 0;
                for (int i = 0; i < 8; i++)
                    d->remaining = (d->remaining << 8) | h[2 + i];
            } else {
                d->remaining = len7;
            }
            memcpy(d->mask, h + hl - 4, 4);
            d->pos = 0;
            d->head_len = 0;
            d->in_frame = 1;
        }
        size_t n = d->remaining < (uint64_t)len ? (size_t)d->remaining : len;
        ByteBuf *dst = d->opcode >= 8 ? &d->control : out;
        size_t start = dst->len;
        if (buf_append(dst, data, n) != 0) return -1;
        for (size_t i = 0; i < n; i++)
            dst->data[start + i] ^= d->mask[(d->pos + i) & 3];
        d->pos = (d->pos + n) & 3;
        data += n;
        len -= n;
        d->remaining -= n;
        if (d->remaining != 0) return 0;
        d->in_frame = 0;
        if (d->opcode >= 8) {
            if (*n_controls >= 16) return -1;
            controls[*n_controls].op = d->opcode;
            controls[*n_controls].payload = d->control.data;
            controls[*n_controls].len = d->control.len;
            (*n_controls)++;
            buf_init(&d->control); /* ownership moved to caller */
        }
    }
    return 0;
}

int vless_parse_request(const uint8_t *b, size_t len,
                        const uint8_t uuid[16], VlessRequest *out) {
    if (len < 18) return 0;
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= b[1 + i] ^ uuid[i];
    if (b[0] != 0 || diff != 0) return -1;
    if (b[17] != 0) return -1; /* addons (flow) not supported */
    if (len < 23) return 0;
    if (b[18] != 1) return -1; /* TCP only */
    out->port = (uint16_t)((b[19] << 8) | b[20]);
    size_t start, alen;
    switch (b[21]) {
    case 1: start = 22; alen = 4; break;
    case 2: start = 23; alen = b[22]; break;
    case 3: start = 22; alen = 16; break;
    default: return -1;
    }
    if (len < start + alen) return 0;
    const uint8_t *addr = b + start;
    if (b[21] == 1) {
        struct in_addr a;
        memcpy(&a, addr, 4);
        if (!inet_ntop(AF_INET, &a, out->host, sizeof out->host)) return -1;
    } else if (b[21] == 3) {
        struct in6_addr a;
        memcpy(&a, addr, 16);
        if (!inet_ntop(AF_INET6, &a, out->host, sizeof out->host)) return -1;
    } else {
        if (alen >= sizeof out->host) return -1;
        memcpy(out->host, addr, alen);
        out->host[alen] = 0;
    }
    out->header_len = start + alen;
    return 1;
}
