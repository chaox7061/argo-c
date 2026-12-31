#include "rpc.h"

#include "capnp.h"

#include <stdlib.h>
#include <string.h>

uint8_t *rpc_bootstrap_message(uint32_t question_id, size_t *out_len) {
    CapBuilder b;
    cb_init(&b);
    size_t msg = cb_struct(&b, 1, 1);
    cb_set_root(&b, msg, 1, 1);
    cb_set_u16(&b, msg, 0, 8); /* Message.bootstrap */
    size_t boot = cb_struct(&b, 1, 1);
    cb_set_struct_ptr(&b, msg + 1, boot, 1, 1);
    cb_set_u32(&b, boot, 0, question_id);
    uint8_t *out = cb_finish(&b, out_len);
    cb_free(&b);
    return out;
}

typedef void (*params_fn)(CapBuilder *b, size_t payload, void *ctx);

static uint8_t *call_message(uint32_t question_id, uint16_t method_id,
                             params_fn fn, void *ctx, size_t *out_len) {
    CapBuilder b;
    cb_init(&b);
    size_t msg = cb_struct(&b, 1, 1);
    cb_set_root(&b, msg, 1, 1);
    cb_set_u16(&b, msg, 0, 2); /* Message.call */
    size_t call = cb_struct(&b, 3, 3);
    cb_set_struct_ptr(&b, msg + 1, call, 3, 3);
    cb_set_u32(&b, call, 0, question_id);
    cb_set_u64(&b, call, 1, REGISTRATION_INTERFACE_ID);
    cb_set_u16(&b, call, 2, method_id);
    /* sendResultsTo discriminant u16@3 = 0 (caller), already zero */
    size_t target = cb_struct(&b, 1, 1);
    cb_set_struct_ptr(&b, call + 3, target, 1, 1);
    cb_set_u16(&b, target, 2, 1); /* promisedAnswer */
    size_t promised = cb_struct(&b, 1, 1);
    cb_set_struct_ptr(&b, target + 1, promised, 1, 1);
    cb_set_u32(&b, promised, 0, 0);
    size_t payload = cb_struct(&b, 0, 2);
    cb_set_struct_ptr(&b, call + 4, payload, 0, 2);
    fn(&b, payload, ctx);
    uint8_t *out = cb_finish(&b, out_len);
    cb_free(&b);
    return out;
}

struct reg_ctx {
    const Credentials *cred;
    const RegisterOptions *opts;
};

static void build_register_params(CapBuilder *b, size_t payload, void *vctx) {
    struct reg_ctx *ctx = vctx;
    const Credentials *cred = ctx->cred;
    const RegisterOptions *opts = ctx->opts;

    size_t params = cb_struct(b, 1, 3);
    cb_set_struct_ptr(b, payload, params, 1, 3);
    cb_set_u8(b, params, 0, opts->conn_index);
    size_t auth = cb_struct(b, 0, 2);
    cb_set_struct_ptr(b, params + 1, auth, 0, 2);
    cb_set_text(b, auth, cred->account_tag);
    cb_set_data(b, auth + 1, cred->tunnel_secret, cred->tunnel_secret_len);
    cb_set_data(b, params + 2, cred->tunnel_id, 16);
    size_t options = cb_struct(b, 1, 2);
    cb_set_struct_ptr(b, params + 3, options, 1, 2);
    cb_set_u8(b, options, 2, opts->num_previous_attempts);
    size_t client = cb_struct(b, 0, 4);
    cb_set_struct_ptr(b, options + 1, client, 0, 4);
    cb_set_data(b, client, opts->connector_id, 16);
    cb_set_text_list(b, client + 1, opts->features, opts->num_features);
    cb_set_text(b, client + 2, opts->version);
    cb_set_text(b, client + 3, opts->arch);
    if (opts->origin_local_ip)
        cb_set_data(b, options + 2, opts->origin_local_ip, opts->origin_local_ip_len);
}

uint8_t *rpc_register_call_message(uint32_t question_id, const Credentials *cred,
                                   const RegisterOptions *opts, size_t *out_len) {
    struct reg_ctx ctx = {cred, opts};
    return call_message(question_id, 0, build_register_params, &ctx, out_len);
}

static void build_empty_params(CapBuilder *b, size_t payload, void *vctx) {
    (void)vctx;
    size_t params = cb_struct(b, 0, 0);
    cb_set_struct_ptr(b, payload, params, 0, 0);
}

uint8_t *rpc_unregister_call_message(uint32_t question_id, size_t *out_len) {
    return call_message(question_id, 1, build_empty_params, NULL, out_len);
}

uint8_t *rpc_finish_message(uint32_t question_id, size_t *out_len) {
    CapBuilder b;
    cb_init(&b);
    size_t msg = cb_struct(&b, 1, 1);
    cb_set_root(&b, msg, 1, 1);
    cb_set_u16(&b, msg, 0, 4); /* Message.finish */
    size_t fin = cb_struct(&b, 1, 0);
    cb_set_struct_ptr(&b, msg + 1, fin, 1, 0);
    cb_set_u32(&b, fin, 0, question_id);
    /* releaseResultCaps / requireEarlyCancellationWorkaround default true:
     * stored bits are XOR with default, zero = true. Leave zero. */
    uint8_t *out = cb_finish(&b, out_len);
    cb_free(&b);
    return out;
}

void registration_outcome_free(RegistrationOutcome *o) {
    free(o->location);
    free(o->cause);
    o->location = NULL;
    o->cause = NULL;
}

int rpc_parse_return(const uint8_t *buf, size_t len, uint32_t answer_id,
                     RegistrationOutcome *out) {
    memset(out, 0, sizeof *out);
    out->kind = RO_NONE;
    CapReader r;
    if (cr_parse(&r, buf, len) != 0) return -1;
    StructRef msg;
    if (cr_root(&r, &msg) != 0) return -1;
    switch (cr_u16(&r, msg, 0)) {
    case 3: break; /* return */
    case 1: return -1; /* rpc abort */
    default: return 0;
    }
    StructRef ret;
    if (cr_ptr_struct(&r, msg, 0, &ret) != 1) return -1;
    if (cr_u32(&r, ret, 0) != answer_id) return 0;
    switch (cr_u16(&r, ret, 3)) {
    case 0: break; /* results */
    case 1: { /* exception */
        StructRef exc;
        if (cr_ptr_struct(&r, ret, 0, &exc) != 1) return -1;
        char *reason = NULL;
        if (cr_ptr_text(&r, exc, 0, &reason) < 0) return -1;
        free(reason);
        return -1; /* rpc exception: reason */
    }
    case 2: return -1; /* rpc call canceled */
    default: return -1;
    }
    StructRef payload, results, response;
    if (cr_ptr_struct(&r, ret, 0, &payload) != 1) return -1;
    if (cr_ptr_struct(&r, payload, 0, &results) != 1) return -1;
    if (cr_ptr_struct(&r, results, 0, &response) != 1) return -1;
    switch (cr_u16(&r, response, 0)) {
    case 0: { /* error */
        StructRef err;
        if (cr_ptr_struct(&r, response, 0, &err) != 1) return -1;
        out->kind = RO_ERROR;
        if (cr_ptr_text(&r, err, 0, &out->cause) < 0) return -1;
        out->retry_after_ns = cr_i64(&r, err, 0);
        out->should_retry = cr_bool_bit(&r, err, 64, 0);
        return 1;
    }
    case 1: { /* connectionDetails */
        StructRef det;
        if (cr_ptr_struct(&r, response, 0, &det) != 1) return -1;
        out->kind = RO_CONNECTED;
        const uint8_t *cid = NULL;
        size_t cid_len = 0;
        if (cr_ptr_bytes(&r, det, 0, &cid, &cid_len) == 1) {
            if (cid_len > sizeof out->connection_id) cid_len = sizeof out->connection_id;
            memcpy(out->connection_id, cid, cid_len);
            out->connection_id_len = cid_len;
        }
        if (cr_ptr_text(&r, det, 1, &out->location) < 0) return -1;
        out->remotely_managed = cr_bool_bit(&r, det, 0, 0);
        return 1;
    }
    default:
        return -1;
    }
}
