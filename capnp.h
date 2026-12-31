#ifndef ARGO_CAPNP_H
#define ARGO_CAPNP_H

#include <stddef.h>
#include <stdint.h>

/* Single-segment builder (mirrors the Rust PoC Builder). */
typedef struct {
    uint64_t *words;
    size_t len;
    size_t cap;
} CapBuilder;

void cb_init(CapBuilder *b);
void cb_free(CapBuilder *b);
size_t cb_struct(CapBuilder *b, size_t data_words, size_t ptrs);
void cb_set_root(CapBuilder *b, size_t at, size_t data_words, size_t ptrs);
void cb_set_struct_ptr(CapBuilder *b, size_t ptr_word, size_t target,
                       size_t data_words, size_t ptrs);
void cb_set_u16(CapBuilder *b, size_t struct_at, size_t off, uint16_t v);
void cb_set_u32(CapBuilder *b, size_t struct_at, size_t off, uint32_t v);
void cb_set_u64(CapBuilder *b, size_t struct_at, size_t off, uint64_t v);
void cb_set_u8(CapBuilder *b, size_t struct_at, size_t off, uint8_t v);
void cb_set_bool(CapBuilder *b, size_t struct_at, size_t bit, int v);
void cb_set_data(CapBuilder *b, size_t ptr_word, const uint8_t *data, size_t len);
void cb_set_text(CapBuilder *b, size_t ptr_word, const char *text);
void cb_set_text_list(CapBuilder *b, size_t ptr_word, const char *const *items, size_t n);
/* Serializes to a freshly malloc'd buffer (segment table + words). */
uint8_t *cb_finish(CapBuilder *b, size_t *out_len);

/* Framed message length: 1 = complete header (*out = total length),
 * 0 = need more bytes, -1 = invalid (too many segments / overflow).
 * The three states must stay distinct: treating "invalid" as "wait for
 * more" lets a peer grow the control buffer without bound. */
int capnp_framed_len(const uint8_t *buf, size_t len, size_t *out);

#define CAPNP_MAX_SEGS 64

typedef struct {
    const uint8_t *data;
    size_t len;
} CapSlice;

typedef struct {
    CapSlice segs[CAPNP_MAX_SEGS];
    size_t nsegs;
} CapReader;

typedef struct {
    size_t seg;
    size_t data_at; /* byte offset of data section within segment */
    size_t data_words;
    size_t ptrs;
} StructRef;

int cr_parse(CapReader *r, const uint8_t *buf, size_t len);
int cr_root(CapReader *r, StructRef *out);
/* 1 = struct resolved, 0 = null/absent pointer, -1 = error */
int cr_ptr_struct(CapReader *r, StructRef s, size_t idx, StructRef *out);
uint16_t cr_u16(CapReader *r, StructRef s, size_t off);
uint32_t cr_u32(CapReader *r, StructRef s, size_t off);
uint64_t cr_u64(CapReader *r, StructRef s, size_t off);
int64_t cr_i64(CapReader *r, StructRef s, size_t off);
int cr_bool_bit(CapReader *r, StructRef s, size_t bit, int def);
/* 1 = bytes resolved, 0 = null/absent, -1 = error */
int cr_ptr_bytes(CapReader *r, StructRef s, size_t idx,
                 const uint8_t **out, size_t *out_len);
/* malloc'd string; 1 = got, 0 = null/absent, -1 = error */
int cr_ptr_text(CapReader *r, StructRef s, size_t idx, char **out);

#endif
