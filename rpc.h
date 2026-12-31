#ifndef ARGO_RPC_H
#define ARGO_RPC_H

#include "token.h"

#include <stddef.h>
#include <stdint.h>

#define REGISTRATION_INTERFACE_ID 0xf71695ec7fe85497ULL

typedef struct {
    uint8_t conn_index;
    uint8_t connector_id[16];
    const char *const *features;
    size_t num_features;
    const char *version;
    const char *arch;
    const uint8_t *origin_local_ip;
    size_t origin_local_ip_len;
    uint8_t num_previous_attempts;
} RegisterOptions;

uint8_t *rpc_bootstrap_message(uint32_t question_id, size_t *out_len);
uint8_t *rpc_register_call_message(uint32_t question_id, const Credentials *cred,
                                   const RegisterOptions *opts, size_t *out_len);
uint8_t *rpc_unregister_call_message(uint32_t question_id, size_t *out_len);
uint8_t *rpc_finish_message(uint32_t question_id, size_t *out_len);

typedef enum {
    RO_NONE = 0,   /* not a Return for our answer id */
    RO_CONNECTED,  /* ConnectionDetails */
    RO_ERROR       /* ConnectionError */
} RegistrationKind;

typedef struct {
    RegistrationKind kind;
    uint8_t connection_id[64];
    size_t connection_id_len;
    char *location;
    int remotely_managed;
    char *cause;
    int64_t retry_after_ns;
    int should_retry;
} RegistrationOutcome;

/* 1 = outcome decoded, 0 = not ours, -1 = parse error */
int rpc_parse_return(const uint8_t *buf, size_t len, uint32_t answer_id,
                     RegistrationOutcome *out);
void registration_outcome_free(RegistrationOutcome *o);

#endif
