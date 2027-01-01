#ifndef ARGO_XHTTP_H
#define ARGO_XHTTP_H

#include "vless.h"

#include <stddef.h>
#include <stdint.h>

#define XHTTP_MAX_POST (1000000)
#define XHTTP_MAX_PENDING 30
#define XHTTP_MAX_SESSIONS 512
#define XHTTP_MAX_UPLOAD_TOTAL (16 * 1024 * 1024)

/* Explicit-release replacement for the Rust RAII UploadGuard. */
typedef struct {
    size_t used;
    size_t limit;
} UploadBudget;

typedef struct {
    UploadBudget *budget;
    size_t bytes;
} UploadGuard;

void guard_init(UploadGuard *g, UploadBudget *b);
int guard_grow(UploadGuard *g, size_t n);
void guard_release(UploadGuard *g); /* Drop equivalent */
void guard_release_n(UploadGuard *g, size_t n); /* release up to n bytes */

typedef struct {
    uint64_t seq;
    uint8_t *data;
    size_t len;
    UploadGuard guard; /* ownership moves with the packet */
} Packet;

typedef struct {
    uint64_t next;
    Packet *pending;
    size_t pending_len;
    size_t pending_cap;
} Reorder;

void reorder_init(Reorder *r);
void reorder_free(Reorder *r);

/* Appends in-order data to `out`; guards of drained packets move to
 * `held` (capacity 64, coalesced into one entry) and are released by
 * the caller once `out` is written. Duplicates drop their guard.
 * Returns -1 when too many out-of-order posts, -2 when seq is more
 * than XHTTP_MAX_PENDING ahead of the next expected seq. */
int reorder_push(Reorder *r, Packet p, ByteBuf *out,
                 UploadGuard *held, size_t *n_held);

/* Strict seq parse: decimal digits only, no sign/space/empty/overflow.
 * Returns 0 on success. */
int xhttp_parse_seq(const char *s, uint64_t *out);

/* "abc" -> "/abc/". Returns malloc'd path, or NULL if empty/root. */
char *xhttp_normalize_path(const char *p);

#endif
