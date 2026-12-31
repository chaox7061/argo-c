#include "xhttp.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

/* Budget counter is shared by all session workers. */
static pthread_mutex_t g_budget_mutex = PTHREAD_MUTEX_INITIALIZER;

void guard_init(UploadGuard *g, UploadBudget *b) {
    g->budget = b;
    g->bytes = 0;
}

int guard_grow(UploadGuard *g, size_t n) {
    pthread_mutex_lock(&g_budget_mutex);
    if (g->budget->used + n > g->budget->limit) {
        pthread_mutex_unlock(&g_budget_mutex);
        return 0;
    }
    g->budget->used += n;
    g->bytes += n;
    pthread_mutex_unlock(&g_budget_mutex);
    return 1;
}

void guard_release(UploadGuard *g) {
    pthread_mutex_lock(&g_budget_mutex);
    if (g->bytes > 0) {
        g->budget->used -= g->bytes;
        g->bytes = 0;
    }
    pthread_mutex_unlock(&g_budget_mutex);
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

int reorder_push(Reorder *r, Packet p, ByteBuf *out,
                 UploadGuard *held, size_t *n_held) {
    if (p.seq >= r->next) {
        size_t existing = find_pending(r, p.seq);
        if (existing != SIZE_MAX) {
            /* duplicate pending seq: replace, releasing the old packet */
            free(r->pending[existing].data);
            guard_release(&r->pending[existing].guard);
            r->pending[existing] = p;
        } else {
            if (r->pending_len == r->pending_cap) {
                r->pending_cap = r->pending_cap ? r->pending_cap * 2 : 8;
                r->pending = realloc(r->pending, r->pending_cap * sizeof(Packet));
                if (!r->pending) return -1;
            }
            r->pending[r->pending_len++] = p;
        }
    } else {
        /* already consumed: drop data and guard */
        free(p.data);
        guard_release(&p.guard);
    }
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
        if (*n_held < 64) held[(*n_held)++] = q.guard;
        else guard_release(&q.guard);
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
    out[0] = '/';
    memcpy(out + 1, p, len);
    out[1 + len] = '/';
    out[2 + len] = 0;
    return out;
}
