#include "capnp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static void wr32le(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t struct_ptr(size_t ptr_word, size_t target,
                           size_t data_words, size_t ptrs) {
    int64_t offset = (int64_t)target - (int64_t)ptr_word - 1;
    return (((uint64_t)offset & 0x3fffffff) << 2) |
           ((uint64_t)data_words << 32) | ((uint64_t)ptrs << 48);
}

static uint64_t list_ptr(size_t ptr_word, size_t target,
                         uint64_t elem_size, size_t count) {
    int64_t offset = (int64_t)target - (int64_t)ptr_word - 1;
    return 1 | (((uint64_t)offset & 0x3fffffff) << 2) |
           (elem_size << 32) | ((uint64_t)count << 35);
}

void cb_init(CapBuilder *b) {
    b->cap = 16;
    b->len = 1; /* word 0 reserved for root pointer */
    b->words = calloc(b->cap, sizeof(uint64_t));
    if (!b->words) { fprintf(stderr, "oom\n"); exit(1); }
}

void cb_free(CapBuilder *b) {
    free(b->words);
    b->words = NULL;
    b->len = b->cap = 0;
}

static size_t alloc(CapBuilder *b, size_t n) {
    if (b->len + n > b->cap) {
        while (b->len + n > b->cap) b->cap *= 2;
        uint64_t *nw = realloc(b->words, b->cap * sizeof(uint64_t));
        if (!nw) { fprintf(stderr, "oom\n"); exit(1); }
        b->words = nw;
        memset(b->words + b->len, 0, (b->cap - b->len) * sizeof(uint64_t));
    }
    size_t at = b->len;
    b->len += n;
    return at;
}

size_t cb_struct(CapBuilder *b, size_t data_words, size_t ptrs) {
    return alloc(b, data_words + ptrs);
}

void cb_set_root(CapBuilder *b, size_t at, size_t data_words, size_t ptrs) {
    b->words[0] = struct_ptr(0, at, data_words, ptrs);
}

void cb_set_struct_ptr(CapBuilder *b, size_t ptr_word, size_t target,
                       size_t data_words, size_t ptrs) {
    b->words[ptr_word] = struct_ptr(ptr_word, target, data_words, ptrs);
}

/* Direct in-place byte write (the Rust PoC rebuilt the whole buffer per
 * write; this is O(n) per field instead of O(n^2)). */
static void write_bytes(CapBuilder *b, size_t at, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        size_t pos = at + i;
        int shift = (int)(pos % 8) * 8;
        uint64_t mask = 0xffULL << shift;
        b->words[pos / 8] = (b->words[pos / 8] & ~mask) |
                            ((uint64_t)data[i] << shift);
    }
}

static void read_bytes(const CapBuilder *b, size_t at, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        size_t pos = at + i;
        out[i] = (uint8_t)(b->words[pos / 8] >> ((pos % 8) * 8));
    }
}

void cb_set_u16(CapBuilder *b, size_t struct_at, size_t off, uint16_t v) {
    uint8_t buf[2];
    buf[0] = (uint8_t)v;
    buf[1] = (uint8_t)(v >> 8);
    write_bytes(b, struct_at * 8 + off * 2, buf, 2);
}

void cb_set_u32(CapBuilder *b, size_t struct_at, size_t off, uint32_t v) {
    uint8_t buf[4];
    wr32le(buf, v);
    write_bytes(b, struct_at * 8 + off * 4, buf, 4);
}

void cb_set_u64(CapBuilder *b, size_t struct_at, size_t off, uint64_t v) {
    b->words[struct_at + off] = v;
}

void cb_set_u8(CapBuilder *b, size_t struct_at, size_t off, uint8_t v) {
    write_bytes(b, struct_at * 8 + off, &v, 1);
}

void cb_set_bool(CapBuilder *b, size_t struct_at, size_t bit, int v) {
    size_t byte = struct_at * 8 + bit / 8;
    uint8_t b1 = 0;
    read_bytes(b, byte, &b1, 1);
    if (v) b1 |= (uint8_t)(1 << (bit % 8));
    else b1 &= (uint8_t)~(1 << (bit % 8));
    write_bytes(b, byte, &b1, 1);
}

void cb_set_data(CapBuilder *b, size_t ptr_word, const uint8_t *data, size_t len) {
    size_t words_needed = (len + 7) / 8;
    size_t at = alloc(b, words_needed);
    b->words[ptr_word] = list_ptr(ptr_word, at, 2, len);
    if (len) write_bytes(b, at * 8, data, len);
}

void cb_set_text(CapBuilder *b, size_t ptr_word, const char *text) {
    size_t len = strlen(text) + 1; /* trailing NUL */
    uint8_t *v = malloc(len);
    if (!v) { fprintf(stderr, "oom\n"); exit(1); }
    memcpy(v, text, len);
    cb_set_data(b, ptr_word, v, len);
    free(v);
}

void cb_set_text_list(CapBuilder *b, size_t ptr_word, const char *const *items, size_t n) {
    size_t at = alloc(b, n);
    b->words[ptr_word] = list_ptr(ptr_word, at, 6, n);
    for (size_t i = 0; i < n; i++)
        cb_set_text(b, at + i, items[i]);
}

uint8_t *cb_finish(CapBuilder *b, size_t *out_len) {
    size_t total = 8 + b->len * 8;
    uint8_t *out = malloc(total);
    if (!out) return NULL;
    wr32le(out, 0);                    /* segment count - 1 = 0 */
    wr32le(out + 4, (uint32_t)b->len); /* segment 0 size in words */
    for (size_t i = 0; i < b->len; i++) {
        uint64_t w = b->words[i];
        for (int j = 0; j < 8; j++)
            out[8 + i * 8 + j] = (uint8_t)(w >> (8 * j));
    }
    *out_len = total;
    return out;
}

int capnp_framed_len(const uint8_t *buf, size_t len, size_t *out) {
    if (len < 4) return 0;
    size_t segs = (size_t)rd32le(buf) + 1;
    if (segs > CAPNP_MAX_SEGS) return -1;
    if (len < 4 + segs * 4) return 0;
    /* header words = ceil((segs + 1) / 2); table is 4 + 4*segs bytes
     * padded to an 8-byte multiple. */
    size_t header = ((segs + 2) / 2) * 8;
    size_t total_words = 0;
    for (size_t i = 0; i < segs; i++) {
        uint32_t w = rd32le(buf + 4 + i * 4);
        if (total_words > (SIZE_MAX - w)) return -1;
        total_words += w;
    }
    if (total_words > (SIZE_MAX - header) / 8) return -1;
    *out = header + total_words * 8;
    return 1;
}

int cr_parse(CapReader *r, const uint8_t *buf, size_t len) {
    if (len < 8) return -1;
    size_t segs = (size_t)rd32le(buf) + 1;
    if (segs > CAPNP_MAX_SEGS) return -1;
    size_t header = ((segs + 2) / 2) * 8;
    if (len < header) return -1;
    size_t at = header;
    r->nsegs = segs;
    for (size_t i = 0; i < segs; i++) {
        size_t words = rd32le(buf + 4 + i * 4);
        if (at + words * 8 > len) return -1;
        r->segs[i].data = buf + at;
        r->segs[i].len = words * 8;
        at += words * 8;
    }
    return 0;
}

static int rd_word(CapReader *r, size_t seg, size_t idx, uint64_t *out) {
    if (seg >= r->nsegs) return -1;
    CapSlice *s = &r->segs[seg];
    if (idx > (SIZE_MAX - 8) / 8 || idx * 8 + 8 > s->len) return -1;
    *out = rd64le(s->data + idx * 8);
    return 0;
}

#define CAPNP_MAX_FAR_DEPTH 8
static int struct_at_depth(CapReader *r, size_t seg, size_t word_idx,
                           StructRef *out, int depth) {
    if (depth > CAPNP_MAX_FAR_DEPTH) return -1; /* far-pointer cycle */
    uint64_t w;
    if (rd_word(r, seg, word_idx, &w) != 0) return -1;
    if (w == 0) return -1;
    switch (w & 3) {
    case 0: {
        int32_t offset = ((int32_t)(uint32_t)w) >> 2;
        int64_t target = (int64_t)word_idx + 1 + offset;
        if (target < 0) return -1;
        out->seg = seg;
        out->data_at = (size_t)target * 8;
        out->data_words = (size_t)((w >> 32) & 0xffff);
        out->ptrs = (size_t)((w >> 48) & 0xffff);
        return 0;
    }
    case 2: { /* far pointer */
        int two_word = (int)((w >> 2) & 1);
        size_t pad_seg = (size_t)((w >> 32) & 0xffff);
        size_t pad_word = (size_t)((w >> 3) & 0x1fffffff);
        if (two_word) {
            uint64_t tag;
            if (rd_word(r, pad_seg, pad_word + 1, &tag) != 0) return -1;
            out->seg = pad_seg;
            out->data_at = (size_t)((tag >> 2) & 0x3fffffff) * 8;
            out->data_words = (size_t)((tag >> 32) & 0xffff);
            out->ptrs = (size_t)((tag >> 48) & 0xffff);
            return 0;
        }
        return struct_at_depth(r, pad_seg, pad_word, out, depth + 1);
    }
    default:
        return -1;
    }
}

static int struct_at(CapReader *r, size_t seg, size_t word_idx, StructRef *out) {
    return struct_at_depth(r, seg, word_idx, out, 0);
}

int cr_root(CapReader *r, StructRef *out) {
    return struct_at(r, 0, 0, out);
}

int cr_ptr_struct(CapReader *r, StructRef s, size_t idx, StructRef *out) {
    if (idx >= s.ptrs) return 0;
    size_t word_idx = s.data_at / 8 + s.data_words + idx;
    uint64_t w;
    if (rd_word(r, s.seg, word_idx, &w) != 0) return -1;
    if (w == 0) return 0;
    return struct_at(r, s.seg, word_idx, out) == 0 ? 1 : -1;
}

static int data_bytes(CapReader *r, StructRef s, size_t at, size_t len,
                      const uint8_t **out) {
    if (s.seg >= r->nsegs) return -1;
    CapSlice *sg = &r->segs[s.seg];
    if (at > sg->len || s.data_at > sg->len - at ||
        len > sg->len - at - s.data_at)
        return -1;
    *out = sg->data + s.data_at + at;
    return 0;
}

uint16_t cr_u16(CapReader *r, StructRef s, size_t off) {
    if (off * 2 + 2 > s.data_words * 8) return 0;
    const uint8_t *p;
    if (data_bytes(r, s, off * 2, 2, &p) != 0) return 0;
    return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t cr_u32(CapReader *r, StructRef s, size_t off) {
    if (off * 4 + 4 > s.data_words * 8) return 0;
    const uint8_t *p;
    if (data_bytes(r, s, off * 4, 4, &p) != 0) return 0;
    return rd32le(p);
}

uint64_t cr_u64(CapReader *r, StructRef s, size_t off) {
    if (off * 8 + 8 > s.data_words * 8) return 0;
    const uint8_t *p;
    if (data_bytes(r, s, off * 8, 8, &p) != 0) return 0;
    return rd64le(p);
}

int64_t cr_i64(CapReader *r, StructRef s, size_t off) {
    return (int64_t)cr_u64(r, s, off);
}

int cr_bool_bit(CapReader *r, StructRef s, size_t bit, int def) {
    if (bit / 8 >= s.data_words * 8) return def;
    const uint8_t *p;
    if (data_bytes(r, s, bit / 8, 1, &p) != 0) return def;
    int stored = (p[0] >> (bit % 8)) & 1;
    return stored != (def ? 1 : 0);
}

int cr_ptr_bytes(CapReader *r, StructRef s, size_t idx,
                 const uint8_t **out, size_t *out_len) {
    if (idx >= s.ptrs) return 0;
    size_t word_idx = s.data_at / 8 + s.data_words + idx;
    uint64_t w;
    if (rd_word(r, s.seg, word_idx, &w) != 0) return -1;
    if (w == 0) return 0;
    if ((w & 3) != 1) return -1; /* inline list pointer only */
    int32_t offset = ((int32_t)(uint32_t)w) >> 2;
    int64_t target = (int64_t)word_idx + 1 + offset;
    if (target < 0) return -1;
    uint64_t elem_size = (w >> 32) & 7;
    size_t count = (size_t)(w >> 35);
    if (elem_size != 2) return -1; /* byte list */
    if (s.seg >= r->nsegs) return -1;
    CapSlice *sg = &r->segs[s.seg];
    if ((size_t)target > sg->len / 8 ||
        (size_t)target * 8 + count > sg->len)
        return -1;
    *out = sg->data + (size_t)target * 8;
    *out_len = count;
    return 1;
}

int cr_ptr_text(CapReader *r, StructRef s, size_t idx, char **out) {
    const uint8_t *b = NULL;
    size_t len = 0;
    int rc = cr_ptr_bytes(r, s, idx, &b, &len);
    if (rc <= 0) return rc;
    if (len > 0 && b[len - 1] == 0) len--;
    char *str = malloc(len + 1);
    if (!str) return -1;
    memcpy(str, b, len);
    str[len] = 0;
    *out = str;
    return 1;
}
