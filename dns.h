#ifndef ARGO_DNS_H
#define ARGO_DNS_H

#include <stddef.h>
#include <stdint.h>

uint8_t *dns_build_query(uint16_t id, const char *name, uint16_t qtype,
                         size_t *out_len);

typedef struct {
    uint16_t rtype;
    size_t rdata_at;
    size_t rdata_len;
} DnsRecord;

int dns_parse_answers(const uint8_t *msg, size_t len,
                      DnsRecord *recs, size_t max_recs, size_t *out_n);
/* malloc'd target name */
int dns_parse_srv(const uint8_t *msg, size_t len, const DnsRecord *rec,
                  uint16_t *port, char **target);
/* 1 = got address, 0 = not an A/AAAA record */
int dns_parse_ip(const uint8_t *msg, size_t len, const DnsRecord *rec,
                 uint8_t out[16], int *is_v6);

#endif
