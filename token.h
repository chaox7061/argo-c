#ifndef ARGO_TOKEN_H
#define ARGO_TOKEN_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char *account_tag;
    uint8_t *tunnel_secret;
    size_t tunnel_secret_len;
    uint8_t tunnel_id[16];
} Credentials;

int b64_decode(const char *input, uint8_t **out, size_t *out_len);
char *b64_encode_raw(const uint8_t *data, size_t len);
int parse_uuid(const char *s, uint8_t out[16]);
void format_uuid(const uint8_t b[16], char out[37]);
int parse_token(const char *token, Credentials *out);
void credentials_free(Credentials *c);
int random_uuid(uint8_t out[16]);

#endif
