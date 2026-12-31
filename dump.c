/* Prints hex of the registration messages with fixed inputs, for
 * byte-level differential testing against the Rust implementation
 * (examples/dump.rs in the argo-rust checkout). */
#include "client.h"
#include "rpc.h"
#include "token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* globals normally provided by main.c */
Args g_args;
SSL_CTX *g_tls_ctx = NULL;
volatile sig_atomic_t g_stop = 0;

static void print_hex(const char *name, const uint8_t *buf, size_t len) {
    printf("%s=%zu:", name, len);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "fakereturn") == 0) {
        /* Return(answerId=1, results=ConnectionResponse{connectionDetails}) */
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
        cb_set_bool(&b, det, 0, 1); /* remotelyManaged */
        uint8_t cid[16];
        memset(cid, 3, 16);
        cb_set_data(&b, det + 1, cid, 16);
        cb_set_text(&b, det + 2, "ORD");
        size_t len = 0;
        uint8_t *buf = cb_finish(&b, &len);
        print_hex("fakereturn", buf, len);
        free(buf);
        cb_free(&b);
        return 0;
    }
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

    size_t len;
    uint8_t *buf;

    buf = rpc_bootstrap_message(0, &len);
    print_hex("bootstrap", buf, len);
    free(buf);

    buf = rpc_register_call_message(1, &cred, &opts, &len);
    print_hex("register", buf, len);
    free(buf);

    buf = rpc_unregister_call_message(2, &len);
    print_hex("unregister", buf, len);
    free(buf);

    buf = rpc_finish_message(1, &len);
    print_hex("finish", buf, len);
    free(buf);

    return 0;
}
