#include "xhttp.h"

#include <stdlib.h>
#include <string.h>

void guard_init(UploadGuard *g, UploadBudget *b) {
    g->budget = b;
    g->bytes = 0;
}

int guard_grow(UploadGuard *g, size_t n) {
    if (!g || !g->budget || n > SIZE_MAX - g->bytes ||
        n > g->budget->limit ||
        g->budget->used > g->budget->limit - n)
        return 0;
    g->budget->used += n;
    g->bytes += n;
    return 1;
}

void guard_release(UploadGuard *g) {
    if (g->bytes > 0) {
        g->budget->used -= g->bytes;
        g->bytes = 0;
    }
}

void guard_release_n(UploadGuard *g, size_t n) {
    if (n > g->bytes) n = g->bytes;
    g->budget->used -= n;
    g->bytes -= n;
}

void reorder_init(Reorder *r) {
    r->next = 0;
    r->pending = NULL;
    r->pending_len = r->pending_cap = 0;
}

void reorder_free(Reorder *r) {
    for (size_t i = 0; i < r->pending_len; i++) {
        free(r->pending[i].data);
        guard_release(&r->pending[i].guard);
    }
    free(r->pending);
    reorder_init(r);
}

static size_t find_pending(Reorder *r, uint64_t seq) {
    for (size_t i = 0; i < r->pending_len; i++)
        if (r->pending[i].seq == seq) return i;
    return SIZE_MAX;
}

static void pending_remove(Reorder *r, size_t i) {
    memmove(&r->pending[i], &r->pending[i + 1],
            (r->pending_len - i - 1) * sizeof(Packet));
    r->pending_len--;
}

int xhttp_parse_seq(const char *s, uint64_t *out) {
    if (!s || !*s) return -1;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        unsigned d = (unsigned)(*p - '0');
        if (v > (UINT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}

int reorder_push(Reorder *r, Packet p, ByteBuf *out,
                 UploadGuard *held, size_t *n_held) {
    if (p.seq == UINT64_MAX ||
        (p.seq > r->next && p.seq - r->next > XHTTP_MAX_PENDING)) {
        /* seq too far ahead (or would wrap next++): session can never
         * catch up in order */
        free(p.data);
        guard_release(&p.guard);
        return -2; /* caller rejects this POST only, session survives */
    }
    if (p.seq >= r->next) {
        size_t existing = find_pending(r, p.seq);
        if (existing != SIZE_MAX) {
            /* duplicate pending seq: first copy wins, a retransmit must
             * not rewrite bytes already accepted */
            free(p.data);
            guard_release(&p.guard);
        } else if (r->pending_len >= XHTTP_MAX_PENDING &&
                   p.seq != r->next) {
            /* out-of-order window full: reject this POST only; the
             * expected next packet can still enter and drain it */
            free(p.data);
            guard_release(&p.guard);
            return -2;
        } else {
            if (r->pending_len == r->pending_cap) {
                size_t ncap = r->pending_cap ? r->pending_cap * 2 : 8;
                if (ncap > XHTTP_MAX_PENDING + 1u)
                    ncap = XHTTP_MAX_PENDING + 1u;
                if (ncap < r->pending_len + 1)
                    ncap = r->pending_len + 1;
                Packet *np = realloc(r->pending, ncap * sizeof(Packet));
                if (!np) {
                    /* keep old array; drop the incoming packet cleanly */
                    free(p.data);
                    guard_release(&p.guard);
                    return -1;
                }
                r->pending = np;
                r->pending_cap = ncap;
            }
            r->pending[r->pending_len++] = p;
        }
    } else {
        /* already consumed: drop data and guard */
        free(p.data);
        guard_release(&p.guard);
    }
    /* Coalesce drained guards into a single held entry: releasing any
     * of them while `out` is still queued would under-count the budget
     * (held capacity is 64, a drain can exceed it). */
    size_t slot = SIZE_MAX;
    for (;;) {
        size_t i = find_pending(r, r->next);
        if (i == SIZE_MAX) break;
        Packet q = r->pending[i];
        pending_remove(r, i);
        if (buf_append(out, q.data, q.len) != 0) {
            free(q.data);
            guard_release(&q.guard);
            return -1;
        }
        free(q.data);
        if (slot == SIZE_MAX) {
            if (*n_held < 64) {
                slot = (*n_held)++;
                held[slot] = q.guard;
            } else {
                slot = 63;
                held[slot].bytes += q.guard.bytes;
            }
        } else {
            held[slot].bytes += q.guard.bytes;
        }
        r->next++;
    }
    if (r->pending_len > XHTTP_MAX_PENDING) return -1;
    return 0;
}

char *xhttp_normalize_path(const char *p) {
    while (*p == '/') p++;
    size_t len = strlen(p);
    while (len > 0 && p[len - 1] == '/') len--;
    if (len == 0) return NULL;
    char *out = malloc(len + 3);
    if (!out) return NULL;
    out[0] = '/';
    memcpy(out + 1, p, len);
    out[1 + len] = '/';
    out[2 + len] = 0;
    return out;
}
