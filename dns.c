#include "dns.h"

#include <stdlib.h>
#include <string.h>

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

uint8_t *dns_build_query(uint16_t id, const char *name, uint16_t qtype,
                         size_t *out_len) {
    size_t cap = strlen(name) + 18;
    uint8_t *out = malloc(cap);
    if (!out) return NULL;
    size_t n = 0;
    wr16(out + n, id); n += 2;
    wr16(out + n, 0x0100); n += 2; /* RD */
    wr16(out + n, 1); n += 2;      /* qdcount */
    memset(out + n, 0, 6); n += 6; /* an/ns/ar */
    const char *p = name;
    size_t len = strlen(name);
    while (len > 0 && p[len - 1] == '.') len--; /* trim trailing dot */
    const char *end = p + len;
    while (p < end) {
        const char *dot = memchr(p, '.', (size_t)(end - p));
        const char *label_end = dot ? dot : end;
        size_t l = (size_t)(label_end - p);
        out[n++] = (uint8_t)l;
        memcpy(out + n, p, l);
        n += l;
        p = label_end + (dot ? 1 : 0);
    }
    out[n++] = 0;
    wr16(out + n, qtype); n += 2;
    wr16(out + n, 1); n += 2; /* IN */
    *out_len = n;
    return out;
}

/* Reads a (possibly compressed) name. Returns 0 on success and sets
 * *name (malloc'd) and *next (offset after the name at the original
 * position). */
static int read_name(const uint8_t *msg, size_t len, size_t at,
                     char **name, size_t *next) {
    size_t cap = 256;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t o = 0;
    int jumped = 0;
    size_t next_at = at;
    int jumps = 0;
    for (;;) {
        if (at >= len) { free(buf); return -1; }
        uint8_t l = msg[at];
        if (l == 0) {
            if (!jumped) next_at = at + 1;
            break;
        }
        if ((l & 0xc0) == 0xc0) {
            if (at + 1 >= len) { free(buf); return -1; }
            uint8_t b2 = msg[at + 1];
            if (!jumped) next_at = at + 2;
            at = ((size_t)(l & 0x3f) << 8) | b2;
            jumped = 1;
            if (++jumps > 16) { free(buf); return -1; }
            continue;
        }
        if (at + 1 + l > len) { free(buf); return -1; }
        if (o + l + 2 > cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); return -1; }
            buf = nb;
        }
        if (o > 0) buf[o++] = '.';
        memcpy(buf + o, msg + at + 1, l);
        o += l;
        at += 1 + l;
    }
    buf[o] = 0;
    *name = buf;
    *next = next_at;
    return 0;
}

int dns_parse_answers(const uint8_t *msg, size_t len,
                      DnsRecord *recs, size_t max_recs, size_t *out_n) {
    if (len < 12) return -1;
    size_t qd = rd16(msg + 4);
    size_t an = rd16(msg + 6);
    size_t at = 12;
    for (size_t i = 0; i < qd; i++) {
        char *name = NULL;
        size_t next = 0;
        if (read_name(msg, len, at, &name, &next) != 0) return -1;
        free(name);
        at = next + 4;
        if (at > len) return -1;
    }
    size_t n = 0;
    for (size_t i = 0; i < an; i++) {
        char *name = NULL;
        size_t next = 0;
        if (read_name(msg, len, at, &name, &next) != 0) return -1;
        free(name);
        at = next;
        if (at + 10 > len) return -1;
        uint16_t rtype = rd16(msg + at);
        size_t rdlen = rd16(msg + at + 8);
        if (at + 10 + rdlen > len) return -1;
        if (n < max_recs) {
            recs[n].rtype = rtype;
            recs[n].rdata_at = at + 10;
            recs[n].rdata_len = rdlen;
            n++;
        }
        at += 10 + rdlen;
    }
    *out_n = n;
    return 0;
}

int dns_parse_srv(const uint8_t *msg, size_t len, const DnsRecord *rec,
                  uint16_t *port, char **target) {
    size_t at = rec->rdata_at;
    if (rec->rdata_len < 7 || at + rec->rdata_len > len) return -1;
    *port = rd16(msg + at + 4);
    size_t next = 0;
    return read_name(msg, len, at + 6, target, &next);
}

int dns_parse_ip(const uint8_t *msg, size_t len, const DnsRecord *rec,
                 uint8_t out[16], int *is_v6) {
    if (rec->rdata_at + rec->rdata_len > len) return 0;
    const uint8_t *d = msg + rec->rdata_at;
    if (rec->rtype == 1 && rec->rdata_len == 4) {
        memcpy(out, d, 4);
        *is_v6 = 0;
        return 1;
    }
    if (rec->rtype == 28 && rec->rdata_len == 16) {
        memcpy(out, d, 16);
        *is_v6 = 1;
        return 1;
    }
    return 0;
}
