#ifndef ARGO_SHA1_H
#define ARGO_SHA1_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[5];
    uint64_t total_len;
    uint8_t block[64];
    size_t block_len;
} Sha1;

void sha1_init(Sha1 *c);
void sha1_update(Sha1 *c, const uint8_t *data, size_t len);
void sha1_final(Sha1 *c, uint8_t out[20]);

#endif
