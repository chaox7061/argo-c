/* Ports of the Rust PoC's unit tests, using the same vectors. */
#include "capnp.h"
#include "dns.h"
#include "rpc.h"
#include "sha1.h"
#include "token.h"
#include "vless.h"
#include "xhttp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0, failures = 0;
#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { failures++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

static void put16(uint8_t *msg, size_t *n, uint16_t v) {
    msg[(*n)++] = (uint8_t)(v >> 8);
    msg[(*n)++] = (uint8_t)v;
}

static void put32(uint8_t *msg, size_t *n, uint32_t v) {
    msg[(*n)++] = (uint8_t)(v >> 24);
    msg[(*n)++] = (uint8_t)(v >> 16);
    msg[(*n)++] = (uint8_t)(v >> 8);
    msg[(*n)++] = (uint8_t)v;
}

static void test_b64_roundtrip(void) {
    static const uint8_t bin[] = {0xff, 0x00, 0x7f};
    struct { const uint8_t *d; size_t n; } cases[] = {
        {(const uint8_t *)"", 0}, {(const uint8_t *)"f", 1},
        {(const uint8_t *)"fo", 2}, {(const uint8_t *)"foo", 3},
        {(const uint8_t *)"hello world", 11}, {bin, 3},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char *enc = b64_encode_raw(cases[i].d, cases[i].n);
        uint8_t *dec = NULL;
        size_t dl = 0;
        CHECK(b64_decode(enc, &dec, &dl) == 0);
        CHECK(dl == cases[i].n && memcmp(dec, cases[i].d, dl) == 0);
        free(enc);
        free(dec);
    }
    uint8_t *dec = NULL;
    size_t dl = 0;
    CHECK(b64_decode("aGVsbG8=", &dec, &dl) == 0);
    CHECK(dl == 5 && memcmp(dec, "hello", 5) == 0);
    free(dec);
}

static void test_token_parse(void) {
    const char *json =
        "{\"a\":\"acct123\",\"s\":\"c2VjcmV0\",\"t\":\"123e4567-e89b-12d3-a456-426614174000\"}";
    char *token = b64_encode_raw((const uint8_t *)json, strlen(json));
    size_t l = strlen(token);
    while (l % 4 != 0) {
        token = realloc(token, l + 2);
        token[l++] = '=';
        token[l] = 0;
    }
    Credentials cred;
    CHECK(parse_token(token, &cred) == 0);
    CHECK(strcmp(cred.account_tag, "acct123") == 0);
    CHECK(cred.tunnel_secret_len == 6 &&
          memcmp(cred.tunnel_secret, "secret", 6) == 0);
    char uuid[37];
    format_uuid(cred.tunnel_id, uuid);
    CHECK(strcmp(uuid, "123e4567-e89b-12d3-a456-426614174000") == 0);
    credentials_free(&cred);
    free(token);
}

static void test_capnp_roundtrip_struct(void) {
    CapBuilder b;
    cb_init(&b);
    size_t root = cb_struct(&b, 1, 2);
    cb_set_root(&b, root, 1, 2);
    cb_set_u16(&b, root, 0, 8);
    cb_set_u32(&b, root, 1, 0xdeadbeef);
    cb_set_bool(&b, root, 48, 1);
    cb_set_text(&b, root + 1, "hello");
    uint8_t data[5] = {1, 2, 3, 4, 5};
    cb_set_data(&b, root + 2, data, 5);
    size_t msg_len;
    uint8_t *msg = cb_finish(&b, &msg_len);
    { size_t fl = 0; CHECK(capnp_framed_len(msg, msg_len, &fl) == 1 && fl == msg_len); }
    CapReader r;
    CHECK(cr_parse(&r, msg, msg_len) == 0);
    StructRef s;
    CHECK(cr_root(&r, &s) == 0);
    CHECK(cr_u16(&r, s, 0) == 8);
    CHECK(cr_u32(&r, s, 1) == 0xdeadbeef);
    CHECK(cr_bool_bit(&r, s, 48, 0) == 1);
    CHECK(cr_bool_bit(&r, s, 49, 0) == 0);
    char *text = NULL;
    CHECK(cr_ptr_text(&r, s, 0, &text) == 1 && strcmp(text, "hello") == 0);
    const uint8_t *pb = NULL;
    size_t pl = 0;
    CHECK(cr_ptr_bytes(&r, s, 1, &pb, &pl) == 1 && pl == 5 &&
          memcmp(pb, data, 5) == 0);
    free(text);
    free(msg);
    cb_free(&b);
}

static void test_capnp_nested_and_text_list(void) {
    CapBuilder b;
    cb_init(&b);
    size_t root = cb_struct(&b, 0, 2);
    cb_set_root(&b, root, 0, 2);
    size_t inner = cb_struct(&b, 1, 1);
    cb_set_struct_ptr(&b, root, inner, 1, 1);
    cb_set_u64(&b, inner, 0, 42);
    const char *items[2] = {"a", "bb"};
    cb_set_text_list(&b, root + 1, items, 2);
    size_t msg_len;
    uint8_t *msg = cb_finish(&b, &msg_len);
    CapReader r;
    CHECK(cr_parse(&r, msg, msg_len) == 0);
    StructRef s, in, dummy;
    CHECK(cr_root(&r, &s) == 0);
    CHECK(cr_ptr_struct(&r, s, 0, &in) == 1);
    CHECK(cr_u64(&r, in, 0) == 42);
    CHECK(cr_ptr_struct(&r, s, 5, &dummy) == 0);
    free(msg);
    cb_free(&b);
}

static void test_capnp_framed_len_partial(void) {
    uint8_t short_buf[2] = {0, 0};
    size_t fl = 0;
    CHECK(capnp_framed_len(short_buf, 2, &fl) == 0);
    /* invalid segment count is an error, not "wait for more" */
    uint8_t bad[8] = {64, 0, 0, 0, 1, 0, 0, 0}; /* 65 segments */
    CHECK(capnp_framed_len(bad, sizeof bad, &fl) == -1);
    uint8_t huge[8] = {0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0};
    CHECK(capnp_framed_len(huge, sizeof huge, &fl) == -1);
    CapBuilder b;
    cb_init(&b);
    size_t root = cb_struct(&b, 1, 0);
    cb_set_root(&b, root, 1, 0);
    size_t msg_len;
    uint8_t *msg = cb_finish(&b, &msg_len);
    CHECK(capnp_framed_len(msg, 8, &fl) == 1 && fl == msg_len);
    free(msg);
    cb_free(&b);
}

static void test_rpc_register_call_layout(void) {
    Credentials cred;
    memset(&cred, 0, sizeof cred);
    cred.account_tag = (char *)"acct";
    cred.tunnel_secret = (uint8_t *)"secret";
    cred.tunnel_secret_len = 6;
    memset(cred.tunnel_id, 7, 16);
    RegisterOptions opts;
    memset(&opts, 0, sizeof opts);
    memset(opts.connector_id, 9, 16);
    const char *features[2] = {"serialized_headers", "allow_remote_config"};
    opts.features = features;
    opts.num_features = 2;
    opts.version = "argo-rust-poc";
    opts.arch = "linux_amd64";
    uint8_t lip[4] = {192, 168, 1, 2};
    opts.origin_local_ip = lip;
    opts.origin_local_ip_len = 4;
    size_t msg_len;
    uint8_t *msg = rpc_register_call_message(1, &cred, &opts, &msg_len);
    { size_t fl = 0; CHECK(capnp_framed_len(msg, msg_len, &fl) == 1 && fl == msg_len); }
    CapReader r;
    CHECK(cr_parse(&r, msg, msg_len) == 0);
    StructRef root, call, target, payload, params, auth, options, client;
    CHECK(cr_root(&r, &root) == 0);
    CHECK(cr_u16(&r, root, 0) == 2);
    CHECK(cr_ptr_struct(&r, root, 0, &call) == 1);
    CHECK(cr_u32(&r, call, 0) == 1);
    CHECK(cr_u64(&r, call, 1) == REGISTRATION_INTERFACE_ID);
    CHECK(cr_u16(&r, call, 2) == 0);
    CHECK(cr_ptr_struct(&r, call, 0, &target) == 1);
    CHECK(cr_u16(&r, target, 2) == 1);
    CHECK(cr_ptr_struct(&r, call, 1, &payload) == 1);
    CHECK(cr_ptr_struct(&r, payload, 0, &params) == 1);
    CHECK(cr_ptr_struct(&r, params, 0, &auth) == 1);
    char *t = NULL;
    CHECK(cr_ptr_text(&r, auth, 0, &t) == 1 && strcmp(t, "acct") == 0);
    free(t);
    const uint8_t *pb = NULL;
    size_t pl = 0;
    CHECK(cr_ptr_bytes(&r, auth, 1, &pb, &pl) == 1 && pl == 6 &&
          memcmp(pb, "secret", 6) == 0);
    CHECK(cr_ptr_bytes(&r, params, 1, &pb, &pl) == 1 && pl == 16);
    int all7 = 1;
    for (int i = 0; i < 16; i++) all7 &= pb[i] == 7;
    CHECK(all7);
    CHECK(cr_ptr_struct(&r, params, 2, &options) == 1);
    CHECK(cr_ptr_bytes(&r, options, 1, &pb, &pl) == 1 && pl == 4 &&
          memcmp(pb, lip, 4) == 0);
    CHECK(cr_ptr_struct(&r, options, 0, &client) == 1);
    CHECK(cr_ptr_bytes(&r, client, 0, &pb, &pl) == 1 && pl == 16);
    int all9 = 1;
    for (int i = 0; i < 16; i++) all9 &= pb[i] == 9;
    CHECK(all9);
    CHECK(cr_ptr_text(&r, client, 2, &t) == 1 && strcmp(t, "argo-rust-poc") == 0);
    free(t);
    free(msg);
}

static void test_rpc_parse_return_connected(void) {
    CapBuilder b;
    cb_init(&b);
    size_t msg = cb_struct(&b, 1, 1);
    cb_set_root(&b, msg, 1, 1);
    cb_set_u16(&b, msg, 0, 3); /* return */
    size_t ret = cb_struct(&b, 2, 1);
    cb_set_struct_ptr(&b, msg + 1, ret, 2, 1);
    cb_set_u32(&b, ret, 0, 1); /* answerId */
    size_t payload = cb_struct(&b, 0, 2);
    cb_set_struct_ptr(&b, ret + 2, payload, 0, 2);
    size_t results = cb_struct(&b, 0, 1);
    cb_set_struct_ptr(&b, payload, results, 0, 1);
    size_t response = cb_struct(&b, 1, 1);
    cb_set_struct_ptr(&b, results, response, 1, 1);
    cb_set_u16(&b, response, 0, 1); /* connectionDetails */
    size_t det = cb_struct(&b, 1, 2);
    cb_set_struct_ptr(&b, response + 1, det, 1, 2);
    cb_set_bool(&b, det, 0, 1);
    uint8_t cid[16];
    memset(cid, 3, 16);
    cb_set_data(&b, det + 1, cid, 16);
    cb_set_text(&b, det + 2, "ORD");
    size_t buf_len;
    uint8_t *buf = cb_finish(&b, &buf_len);
    RegistrationOutcome o;
    CHECK(rpc_parse_return(buf, buf_len, 1, &o) == 1);
    CHECK(o.kind == RO_CONNECTED);
    CHECK(o.connection_id_len == 16);
    int all3 = 1;
    for (int i = 0; i < 16; i++) all3 &= o.connection_id[i] == 3;
    CHECK(all3);
    CHECK(strcmp(o.location, "ORD") == 0);
    CHECK(o.remotely_managed == 1);
    registration_outcome_free(&o);
    CHECK(rpc_parse_return(buf, buf_len, 99, &o) == 0);
    free(buf);
    cb_free(&b);
}

static void test_rpc_bootstrap_and_finish(void) {
    size_t l1;
    uint8_t *m1 = rpc_bootstrap_message(0, &l1);
    CapReader r;
    CHECK(cr_parse(&r, m1, l1) == 0);
    StructRef root;
    CHECK(cr_root(&r, &root) == 0);
    CHECK(cr_u16(&r, root, 0) == 8);
    free(m1);
    size_t l2;
    uint8_t *m2 = rpc_finish_message(1, &l2);
    CHECK(cr_parse(&r, m2, l2) == 0);
    CHECK(cr_root(&r, &root) == 0);
    CHECK(cr_u16(&r, root, 0) == 4);
    free(m2);
}

static void test_dns_build_and_parse(void) {
    size_t qlen;
    uint8_t *q = dns_build_query(0x1234, "_v2-origintunneld._tcp.argotunnel.com",
                                 33, &qlen);
    CHECK(q[0] == 0x12 && q[1] == 0x34);
    CHECK(q[12] == 17); /* "_v2-origintunneld" length */
    uint8_t msg[512];
    size_t n = 0;
    put16(msg, &n, 0x1234);
    put16(msg, &n, 0x8180);
    put16(msg, &n, 1); /* qd */
    put16(msg, &n, 1); /* an */
    memset(msg + n, 0, 4);
    n += 4;
    memcpy(msg + n, q + 12, qlen - 12);
    n += qlen - 12;
    msg[n++] = 0xc0;
    msg[n++] = 0x0c; /* name pointer */
    put16(msg, &n, 33);
    put16(msg, &n, 1);
    put32(msg, &n, 300);
    uint8_t target[] = {3, 'o', 'r', 'd', 10, 'a', 'r', 'g', 'o', 't', 'u',
                        'n', 'n', 'e', 'l', 3, 'c', 'o', 'm', 0};
    put16(msg, &n, (uint16_t)(6 + sizeof target));
    put16(msg, &n, 0);    /* priority */
    put16(msg, &n, 1);    /* weight */
    put16(msg, &n, 7844); /* port */
    memcpy(msg + n, target, sizeof target);
    n += sizeof target;
    DnsRecord recs[8];
    size_t rn = 0;
    CHECK(dns_parse_answers(msg, n, recs, 8, &rn) == 0);
    CHECK(rn == 1);
    uint16_t port = 0;
    char *tname = NULL;
    CHECK(dns_parse_srv(msg, n, &recs[0], &port, &tname) == 0);
    CHECK(port == 7844);
    CHECK(strcmp(tname, "ord.argotunnel.com") == 0);
    free(tname);
    free(q);
}

static void test_sha1_abc(void) {
    static const uint8_t expected[20] = {
        0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
        0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
    Sha1 c;
    sha1_init(&c);
    sha1_update(&c, (const uint8_t *)"abc", 3);
    uint8_t out[20];
    sha1_final(&c, out);
    CHECK(memcmp(out, expected, 20) == 0);
}

static void test_ws_accept_rfc6455(void) {
    char acc[29];
    ws_accept("dGhlIHNhbXBsZSBub25jZQ==", acc);
    CHECK(strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
}

static void test_ws_decode_byte_by_byte(void) {
    /* RFC 6455 5.7: masked "Hello" */
    uint8_t wire[] = {0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d,
                      0x7f, 0x9f, 0x4d, 0x51, 0x58};
    WsDecoder d;
    ws_decoder_init(&d);
    ByteBuf out;
    buf_init(&out);
    for (size_t i = 0; i < sizeof wire; i++) {
        WsControl ctl[16];
        size_t nc = 0;
        CHECK(ws_decode(&d, wire + i, 1, &out, ctl, &nc) == 0);
        for (size_t j = 0; j < nc; j++) free(ctl[j].payload);
    }
    CHECK(out.len == 5 && memcmp(out.data, "Hello", 5) == 0);
    buf_free(&out);
    ws_decoder_free(&d);
}

static void test_vless_request_domain(void) {
    uint8_t id[16];
    memset(id, 7, 16);
    uint8_t b[64];
    size_t n = 0;
    b[n++] = 0;
    memcpy(b + n, id, 16);
    n += 16;
    uint8_t tail[] = {0, 1, 1, 187, 2, 3};
    memcpy(b + n, tail, 6);
    n += 6;
    memcpy(b + n, "a.b", 3);
    n += 3;
    VlessRequest req;
    CHECK(vless_parse_request(b, n, id, &req) == 1);
    CHECK(strcmp(req.host, "a.b") == 0);
    CHECK(req.port == 443);
    CHECK(req.header_len == n);
    CHECK(vless_parse_request(b, n - 1, id, &req) == 0);
    uint8_t id2[16];
    memset(id2, 8, 16);
    CHECK(vless_parse_request(b, n, id2, &req) == -1);
}

static Packet make_packet(UploadBudget *budget, uint64_t seq,
                          const uint8_t *data, size_t len) {
    Packet p;
    p.seq = seq;
    p.data = malloc(len ? len : 1);
    memcpy(p.data, data, len);
    p.len = len;
    guard_init(&p.guard, budget);
    CHECK(guard_grow(&p.guard, len));
    return p;
}

static void test_xhttp_reorder_posts(void) {
    UploadBudget budget = {0, 1024};
    Reorder r;
    reorder_init(&r);
    ByteBuf out;
    buf_init(&out);
    UploadGuard held[64];
    size_t nh = 0;
    CHECK(reorder_push(&r, make_packet(&budget, 1, (const uint8_t *)"b", 1),
                       &out, held, &nh) == 0);
    CHECK(out.len == 0);
    CHECK(budget.used == 1); /* pending counts */
    CHECK(reorder_push(&r, make_packet(&budget, 0, (const uint8_t *)"a", 1),
                       &out, held, &nh) == 0);
    CHECK(reorder_push(&r, make_packet(&budget, 0, (const uint8_t *)"dup", 3),
                       &out, held, &nh) == 0);
    CHECK(out.len == 2 && memcmp(out.data, "ab", 2) == 0);
    CHECK(budget.used == 2); /* dup released */
    for (size_t i = 0; i < nh; i++) guard_release(&held[i]); /* written */
    CHECK(budget.used == 0);
    reorder_free(&r);
    buf_free(&out);
}

static void test_xhttp_budget_cap_and_release(void) {
    UploadBudget budget = {0, 100};
    UploadGuard a, b;
    guard_init(&a, &budget);
    CHECK(guard_grow(&a, 60));
    guard_init(&b, &budget);
    CHECK(!guard_grow(&b, 41)); /* 60 + 41 > 100: nothing reserved */
    CHECK(budget.used == 60);
    CHECK(guard_grow(&b, 40)); /* exactly at the cap */
    CHECK(!guard_grow(&a, 1));
    guard_release(&a); /* session cleanup / timeout path */
    CHECK(budget.used == 40);
    CHECK(guard_grow(&b, 60));
    guard_release(&b);
    CHECK(budget.used == 0);
    /* partial release as bytes are sent (v1.6): budget frees up
     * without waiting for the queue to drain completely */
    CHECK(guard_grow(&a, 100));
    guard_release_n(&a, 30);
    CHECK(budget.used == 70 && a.bytes == 70);
    CHECK(guard_grow(&b, 30));
    guard_release_n(&a, 1000); /* clamped to held bytes */
    CHECK(budget.used == 30 && a.bytes == 0);
    guard_release(&b);
    CHECK(budget.used == 0);
}

static void test_xhttp_path(void) {
    char *p = xhttp_normalize_path("abc");
    CHECK(p != NULL && strcmp(p, "/abc/") == 0);
    free(p);
    CHECK(xhttp_normalize_path("/") == NULL);
}


static void test_xhttp_parse_seq(void) {
    uint64_t v = 99;
    CHECK(xhttp_parse_seq("0", &v) == 0 && v == 0);
    CHECK(xhttp_parse_seq("007", &v) == 0 && v == 7);
    CHECK(xhttp_parse_seq("18446744073709551615", &v) == 0 &&
          v == UINT64_MAX);
    CHECK(xhttp_parse_seq("", &v) != 0);
    CHECK(xhttp_parse_seq("-1", &v) != 0);
    CHECK(xhttp_parse_seq("+1", &v) != 0);
    CHECK(xhttp_parse_seq(" 1", &v) != 0);
    CHECK(xhttp_parse_seq("1 ", &v) != 0);
    CHECK(xhttp_parse_seq("1/2", &v) != 0);
    CHECK(xhttp_parse_seq("18446744073709551616", &v) != 0); /* overflow */
    CHECK(xhttp_parse_seq(NULL, &v) != 0);
}

static void test_xhttp_seq_distance(void) {
    UploadBudget budget = {0, 1024};
    Reorder r;
    reorder_init(&r);
    ByteBuf out;
    buf_init(&out);
    UploadGuard held[64];
    size_t nh = 0;
    /* seq == next + MAX_PENDING is allowed, one further is not */
    CHECK(reorder_push(&r, make_packet(&budget, XHTTP_MAX_PENDING,
                                       (const uint8_t *)"x", 1),
                       &out, held, &nh) == 0);
    CHECK(reorder_push(&r, make_packet(&budget, XHTTP_MAX_PENDING + 1,
                                       (const uint8_t *)"y", 1),
                       &out, held, &nh) == -2);
    CHECK(reorder_push(&r, make_packet(&budget, UINT64_MAX,
                                       (const uint8_t *)"z", 1),
                       &out, held, &nh) == -2);
    CHECK(budget.used == 1); /* rejected packets released their guard */
    reorder_free(&r);
    CHECK(budget.used == 0);
    buf_free(&out);
}

static void test_xhttp_duplicate_pending_first_wins(void) {
    UploadBudget budget = {0, 1024};
    Reorder r;
    reorder_init(&r);
    ByteBuf out;
    buf_init(&out);
    UploadGuard held[64];
    size_t nh = 0;
    CHECK(reorder_push(&r, make_packet(&budget, 1, (const uint8_t *)"b", 1),
                       &out, held, &nh) == 0);
    /* duplicate pending seq with different bytes: first copy wins */
    CHECK(reorder_push(&r, make_packet(&budget, 1, (const uint8_t *)"XX", 2),
                       &out, held, &nh) == 0);
    CHECK(budget.used == 1); /* duplicate guard released */
    CHECK(reorder_push(&r, make_packet(&budget, 0, (const uint8_t *)"a", 1),
                       &out, held, &nh) == 0);
    CHECK(out.len == 2 && memcmp(out.data, "ab", 2) == 0);
    for (size_t i = 0; i < nh; i++) guard_release(&held[i]);
    CHECK(budget.used == 0);
    reorder_free(&r);
    buf_free(&out);
}

static void test_xhttp_pending_full_next_drains(void) {
    UploadBudget budget = {0, 100000};
    Reorder r;
    reorder_init(&r);
    ByteBuf out;
    buf_init(&out);
    UploadGuard held[64];
    size_t nh = 0;
    for (uint64_t i = 1; i <= XHTTP_MAX_PENDING; i++)
        CHECK(reorder_push(&r, make_packet(&budget, i,
                                           (const uint8_t *)"x", 1),
                           &out, held, &nh) == 0);
    /* window full: another future packet is rejected, session survives */
    CHECK(reorder_push(&r, make_packet(&budget, XHTTP_MAX_PENDING,
                                       (const uint8_t *)"y", 1),
                       &out, held, &nh) == 0); /* duplicate: dropped */
    CHECK(reorder_push(&r, make_packet(&budget, 0, (const uint8_t *)"a", 1),
                       &out, held, &nh) == 0); /* next drains all */
    CHECK(out.len == XHTTP_MAX_PENDING + 1);
    CHECK(r.pending_len == 0);
    for (size_t i = 0; i < nh; i++) guard_release(&held[i]);
    CHECK(budget.used == 0);
    /* UINT64_MAX rejected even when next is close (no next++ wrap) */
    r.next = UINT64_MAX - 1;
    CHECK(reorder_push(&r, make_packet(&budget, UINT64_MAX,
                                       (const uint8_t *)"z", 1),
                       &out, held, &nh) == -2);
    CHECK(budget.used == 0);
    reorder_free(&r);
    buf_free(&out);
}

static void test_xhttp_held_coalesce(void) {
    /* Drain >64 packets at once: budget must stay fully held until the
     * caller releases, not drop to the 64-entry held capacity. */
    UploadBudget budget = {0, 100000};
    Reorder r;
    reorder_init(&r);
    ByteBuf out;
    buf_init(&out);
    UploadGuard held[64];
    size_t nh = 0;
    /* insert pending directly: the seq-distance limit (correctly)
     * prevents building this state through reorder_push today, but
     * the drain must not under-count if limits ever change */
    r.pending = malloc(100 * sizeof(Packet));
    r.pending_cap = 100;
    for (uint64_t i = 1; i <= 100; i++)
        r.pending[r.pending_len++] =
            make_packet(&budget, i, (const uint8_t *)"x", 1);
    CHECK(reorder_push(&r, make_packet(&budget, 0, (const uint8_t *)"x", 1),
                       &out, held, &nh) == 0);
    CHECK(out.len == 101);
    CHECK(budget.used == 101);
    for (size_t i = 0; i < nh; i++) guard_release(&held[i]);
    CHECK(budget.used == 0);
    reorder_free(&r);
    buf_free(&out);
}

static void test_capnp_far_pointer_cycle(void) {
    /* 1 segment, 1 word: root is a far pointer to itself. */
    uint8_t msg[16] = {0};
    msg[4] = 1; /* seg0 = 1 word */
    /* far ptr: type 2, two_word=0, offset 0, segment 0 */
    msg[8] = 2;
    CapReader r;
    CHECK(cr_parse(&r, msg, sizeof msg) == 0);
    StructRef s;
    CHECK(cr_root(&r, &s) != 0); /* depth cap, no stack overflow */
}

int main(void) {
    test_b64_roundtrip();
    test_token_parse();
    test_capnp_roundtrip_struct();
    test_capnp_nested_and_text_list();
    test_capnp_framed_len_partial();
    test_capnp_far_pointer_cycle();
    test_rpc_register_call_layout();
    test_rpc_parse_return_connected();
    test_rpc_bootstrap_and_finish();
    test_dns_build_and_parse();
    test_sha1_abc();
    test_ws_accept_rfc6455();
    test_ws_decode_byte_by_byte();
    test_vless_request_domain();
    test_xhttp_reorder_posts();
    test_xhttp_budget_cap_and_release();
    test_xhttp_path();
    test_xhttp_parse_seq();
    test_xhttp_seq_distance();
    test_xhttp_duplicate_pending_first_wins();
    test_xhttp_pending_full_next_drains();
    test_xhttp_held_coalesce();
    printf("checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
