/* Prints hex of the registration messages with fixed inputs, for
 * byte-level differential testing against the Rust implementation
 * (examples/dump.rs in the argo-rust checkout). */
#include "rpc.h"
#include "token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_hex(const char *name, const uint8_t *buf, size_t len) {
    printf("%s=%zu:", name, len);
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");
}

int main(void) {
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
