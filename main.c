#include "client.h"
#include "ca_pem.h"

Args g_args;
volatile sig_atomic_t g_stop = 0;
SSL_CTX *g_tls_ctx = NULL;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(void) {
    fprintf(stderr,
            "usage: argo-c --token <TOKEN> [--uuid VLESS_UUID] [--xhttp-path /SECRET]\n"
            "              [--ws-path /PATH] [--forward 127.0.0.1:PORT] [--edge IP:7844]\n"
            "              [--dns 1.1.1.1:53] [--region us] [--conn-index 0] [--ha N]\n"
            "              [--insecure]\n"
            "token also via TUNNEL_TOKEN env. Without --forward and --uuid, data\n"
            "streams get an echo response. --insecure disables edge cert verification\n"
            "(local testing only).\n");
}

static int parse_args(int argc, char **argv) {
    memset(&g_args, 0, sizeof g_args);
    g_args.ha = 2;
    g_args.dns_server = strdup("1.1.1.1:53");
    g_args.region = strdup("");
    const char *env = getenv("TUNNEL_TOKEN");
    if (env) g_args.token = strdup(env);
    const char *uuid_env = getenv("VLESS_UUID");
    if (uuid_env && *uuid_env) {
        if (parse_uuid(uuid_env, g_args.uuid) != 0) return -1;
        g_args.has_uuid = 1;
    }
    const char *xhttp_env = getenv("XHTTP_PATH");
    if (xhttp_env && *xhttp_env) {
        g_args.xhttp_path = xhttp_normalize_path(xhttp_env);
        if (!g_args.xhttp_path) return -1;
    }
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (i + 1 >= argc && strcmp(a, "--insecure") != 0 &&
            strcmp(a, "-h") != 0 && strcmp(a, "--help") != 0) {
            fprintf(stderr, "%s needs a value\n", a);
            return -1;
        }
        const char *v = i + 1 < argc ? argv[++i] : NULL;
        if (strcmp(a, "--token") == 0) {
            free(g_args.token);
            g_args.token = strdup(v);
        } else if (strcmp(a, "--forward") == 0) {
            if (parse_sockaddr(v, &g_args.forward, &g_args.forward_len) != 0)
                return -1;
            g_args.has_forward = 1;
        } else if (strcmp(a, "--uuid") == 0) {
            if (parse_uuid(v, g_args.uuid) != 0) return -1;
            g_args.has_uuid = 1;
        } else if (strcmp(a, "--xhttp-path") == 0) {
            g_args.xhttp_path = xhttp_normalize_path(v);
            if (!g_args.xhttp_path) return -1;
        } else if (strcmp(a, "--ws-path") == 0) {
            g_args.ws_path = strdup(v);
        } else if (strcmp(a, "--edge") == 0) {
            if (parse_sockaddr(v, &g_args.edge, &g_args.edge_len) != 0) return -1;
            g_args.has_edge = 1;
        } else if (strcmp(a, "--dns") == 0) {
            free(g_args.dns_server);
            g_args.dns_server = strdup(v);
        } else if (strcmp(a, "--region") == 0) {
            free(g_args.region);
            g_args.region = strdup(v);
        } else if (strcmp(a, "--conn-index") == 0) {
            g_args.conn_index = (uint8_t)atoi(v);
        } else if (strcmp(a, "--ha") == 0) {
            g_args.ha = atoi(v);
        } else if (strcmp(a, "--insecure") == 0) {
            g_args.insecure = 1;
            i--;
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage();
            exit(0);
        } else {
            fprintf(stderr, "unknown arg %s\n", a);
            return -1;
        }
    }
    if (g_args.ha < 1 || g_args.ha > 8) {
        fprintf(stderr, "--ha must be 1..=8\n");
        return -1;
    }
    if (!g_args.xhttp_path && g_args.ws_path)
        g_args.xhttp_path = xhttp_normalize_path(g_args.ws_path);
    if (!g_args.token || !*g_args.token) {
        fprintf(stderr, "missing --token / TUNNEL_TOKEN\n");
        return -1;
    }
    return 0;
}

static int tls_setup(void) {
    g_tls_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_tls_ctx) return -1;
    X509_STORE *store = SSL_CTX_get_cert_store(g_tls_ctx);
    const char *pems[3] = {CA_PEM_0, CA_PEM_1, CA_PEM_2};
    for (int i = 0; i < 3; i++) {
        BIO *bio = BIO_new_mem_buf(pems[i], -1);
        X509 *x = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        BIO_free(bio);
        if (!x) return -1;
        int r = X509_STORE_add_cert(store, x);
        X509_free(x);
        if (r != 1) return -1;
    }
    SSL_CTX_set_verify(g_tls_ctx, g_args.insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER,
                       NULL);
    return 0;
}

typedef struct {
    int index;
    uint8_t connector_id[16];
} ConnArg;

static void *connection_main(void *p) {
    ConnArg *a = p;
    int failures = 0;
    int next_edge = a->index;
    while (!g_stop) {
        Connection *c = conn_new(a->index, a->connector_id, failures);
        int rc = conn_run(c, next_edge);
        int registered = c ? c->registered : 0;
        if (c) conn_free(c);
        if (rc == 2 || g_stop) break;
        if (registered) failures = 0;
        unsigned shift = failures > 6 ? 6 : (unsigned)failures;
        uint64_t delay = (1ULL << shift) * 1000;
        if (delay > 60000) delay = 60000;
        fprintf(stderr, "[conn %u] reconnecting in %llu s\n",
                (unsigned)(g_args.conn_index + a->index),
                (unsigned long long)(delay / 1000));
        uint64_t end = now_ms() + delay;
        while (!g_stop && now_ms() < end) usleep(100000);
        failures++;
        next_edge += g_args.ha;
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (parse_args(argc, argv) != 0) {
        usage();
        return 1;
    }
    if (tls_setup() != 0) {
        fprintf(stderr, "tls setup failed\n");
        return 1;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    uint8_t connector_id[16];
    if (random_uuid(connector_id) != 0) {
        fprintf(stderr, "random_uuid failed\n");
        return 1;
    }
    Credentials cred;
    if (parse_token(g_args.token, &cred) == 0) {
        char uuid[37];
        format_uuid(cred.tunnel_id, uuid);
        fprintf(stderr, "tunnel %s account %s\n", uuid, cred.account_tag);
        credentials_free(&cred);
    }
    pthread_t threads[8];
    ConnArg args_arr[8];
    for (int i = 0; i < g_args.ha; i++) {
        args_arr[i].index = i;
        memcpy(args_arr[i].connector_id, connector_id, 16);
        if (i > 0) usleep(500000 * (useconds_t)i);
        if (pthread_create(&threads[i], NULL, connection_main, &args_arr[i]) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            return 1;
        }
    }
    for (int i = 0; i < g_args.ha; i++) pthread_join(threads[i], NULL);
    return 0;
}
