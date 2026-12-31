#include "token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

int b64_decode(const char *input, uint8_t **out, size_t *out_len) {
    size_t n = strlen(input);
    uint8_t *filtered = malloc(n ? n : 1);
    if (!filtered) return -1;
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)input[i];
        if (c == '=' || c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;
        if (b64_val(c) < 0) { free(filtered); return -1; }
        filtered[m++] = c;
    }
    uint8_t *buf = malloc(m / 4 * 3 + 3);
    if (!buf) { free(filtered); return -1; }
    size_t o = 0;
    for (size_t i = 0; i < m;) {
        size_t rem = m - i;
        size_t cnt = rem >= 4 ? 4 : rem;
        if (cnt == 1) { free(filtered); free(buf); return -1; }
        uint32_t acc = 0;
        for (size_t j = 0; j < cnt; j++)
            acc |= (uint32_t)b64_val(filtered[i + j]) << (18 - 6 * j);
        buf[o++] = (uint8_t)(acc >> 16);
        if (cnt > 2) buf[o++] = (uint8_t)(acc >> 8);
        if (cnt > 3) buf[o++] = (uint8_t)acc;
        i += cnt;
    }
    free(filtered);
    *out = buf;
    *out_len = o;
    return 0;
}

char *b64_encode_raw(const uint8_t *data, size_t len) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char *out = malloc((len + 2) / 3 * 4 + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len;) {
        size_t rem = len - i;
        size_t cnt = rem >= 3 ? 3 : rem;
        uint32_t acc = 0;
        for (size_t j = 0; j < cnt; j++)
            acc |= (uint32_t)data[i + j] << (16 - 8 * j);
        out[o++] = T[(acc >> 18) & 63];
        out[o++] = T[(acc >> 12) & 63];
        if (cnt > 1) out[o++] = T[(acc >> 6) & 63];
        if (cnt > 2) out[o++] = T[acc & 63];
        i += cnt;
    }
    out[o] = 0;
    return out;
}

static int json_string_field(const char *json, const char *key, char **out) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *at = strstr(json, pat);
    if (!at) return -1;
    const char *rest = at + strlen(pat);
    const char *colon = strchr(rest, ':');
    if (!colon) return -1;
    rest = colon + 1;
    while (*rest == ' ' || *rest == '\t') rest++;
    if (*rest != '"') return -1;
    rest++;
    char *buf = malloc(strlen(rest) + 1);
    if (!buf) return -1;
    size_t o = 0;
    for (;;) {
        char c = *rest++;
        if (c == 0) { free(buf); return -1; }
        if (c == '"') break;
        if (c == '\\') {
            char e = *rest++;
            if (e == 'n') c = '\n';
            else if (e == 't') c = '\t';
            else if (e == 'r') c = '\r';
            else if (e == 0) { free(buf); return -1; }
            else c = e;
        }
        buf[o++] = c;
    }
    buf[o] = 0;
    *out = buf;
    return 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int parse_uuid(const char *s, uint8_t out[16]) {
    char hex[33];
    size_t m = 0;
    for (; *s; s++) {
        if (*s == '-') continue;
        if (m >= 32 || hexval(*s) < 0) return -1;
        hex[m++] = *s;
    }
    if (m != 32) return -1;
    for (int i = 0; i < 16; i++)
        out[i] = (uint8_t)(hexval(hex[i * 2]) * 16 + hexval(hex[i * 2 + 1]));
    return 0;
}

void format_uuid(const uint8_t b[16], char out[37]) {
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

void credentials_free(Credentials *c) {
    free(c->account_tag);
    free(c->tunnel_secret);
    c->account_tag = NULL;
    c->tunnel_secret = NULL;
    c->tunnel_secret_len = 0;
}

int parse_token(const char *token, Credentials *out) {
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (b64_decode(token, &raw, &raw_len) != 0) return -1;
    char *json = malloc(raw_len + 1);
    if (!json) { free(raw); return -1; }
    memcpy(json, raw, raw_len);
    json[raw_len] = 0;
    free(raw);

    memset(out, 0, sizeof *out);
    char *secret_b64 = NULL, *tid = NULL;
    int rc = -1;
    if (json_string_field(json, "a", &out->account_tag) != 0) goto done;
    if (json_string_field(json, "s", &secret_b64) != 0) goto done;
    if (json_string_field(json, "t", &tid) != 0) goto done;
    if (parse_uuid(tid, out->tunnel_id) != 0) goto done;
    if (b64_decode(secret_b64, &out->tunnel_secret, &out->tunnel_secret_len) != 0) goto done;
    rc = 0;
done:
    free(secret_b64);
    free(tid);
    free(json);
    if (rc != 0) credentials_free(out);
    return rc;
}

int random_uuid(uint8_t out[16]) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t n = fread(out, 1, 16, f);
    fclose(f);
    if (n != 16) return -1;
    out[6] = (out[6] & 0x0f) | 0x40;
    out[8] = (out[8] & 0x3f) | 0x80;
    return 0;
}
