#include "sha1.h"

#include <string.h>

static uint32_t rotl(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

static void sha1_compress(Sha1 *c, const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | block[i * 4 + 3];
    for (int i = 16; i < 80; i++)
        w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = c->h[0], b = c->h[1], d = c->h[3], e = c->h[4], f, k, tmp;
    uint32_t cc = c->h[2];
    for (int i = 0; i < 80; i++) {
        if (i < 20) { f = (b & cc) | (~b & d); k = 0x5a827999; }
        else if (i < 40) { f = b ^ cc ^ d; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdc; }
        else { f = b ^ cc ^ d; k = 0xca62c1d6; }
        tmp = rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = cc;
        cc = rotl(b, 30);
        b = a;
        a = tmp;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
}

void sha1_init(Sha1 *c) {
    c->h[0] = 0x67452301;
    c->h[1] = 0xefcdab89;
    c->h[2] = 0x98badcfe;
    c->h[3] = 0x10325476;
    c->h[4] = 0xc3d2e1f0;
    c->total_len = 0;
    c->block_len = 0;
}

void sha1_update(Sha1 *c, const uint8_t *data, size_t len) {
    c->total_len += len;
    while (len > 0) {
        size_t n = 64 - c->block_len;
        if (n > len) n = len;
        memcpy(c->block + c->block_len, data, n);
        c->block_len += n;
        data += n;
        len -= n;
        if (c->block_len == 64) {
            sha1_compress(c, c->block);
            c->block_len = 0;
        }
    }
}

void sha1_final(Sha1 *c, uint8_t out[20]) {
    uint64_t bit_len = c->total_len * 8;
    uint8_t pad = 0x80;
    sha1_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->block_len != 56) sha1_update(c, &zero, 1);
    uint8_t lenbuf[8];
    for (int i = 0; i < 8; i++) lenbuf[i] = (uint8_t)(bit_len >> (56 - 8 * i));
    /* append length without counting it */
    memcpy(c->block + 56, lenbuf, 8);
    sha1_compress(c, c->block);
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c->h[i];
    }
}
