// Fuzz the st-server side of the STLK remote protocol: stlink_remote_serve() decodes request
// headers, payload lengths, register wire images and memory/trace sizes sent by a TCP client.
// The fuzz input is the byte stream a (malicious) client sends. It is delivered over a
// socketpair (the server uses send()/recv()); a helper thread writes the input, half-closes
// its end and drains the server's replies so the server never blocks on a full socket.
// The ST-LINK behind the server is a fake backend whose operations succeed without hardware.
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <stlink.h>
#include <stlink_backend.h>
#include <logging.h>
#include <remote.h>

static int32_t f_ok(stlink_t *sl) { (void)sl; return 0; }
static void f_close(stlink_t *sl) { (void)sl; }
static int32_t f_i32(stlink_t *sl, int32_t v) { (void)sl; (void)v; return 0; }
static int32_t f_run(stlink_t *sl, enum run_type t) { (void)sl; (void)t; return 0; }
static int32_t f_core_id(stlink_t *sl) { sl->core_id = 0x2ba01477; return 0; }
static int32_t f_status(stlink_t *sl) { sl->core_stat = TARGET_HALTED; return 0; }
static int32_t f_rd32(stlink_t *sl, uint32_t a, uint32_t *d) { (void)sl; *d = a ^ 0xdeadbeef; return 0; }
static int32_t f_wr32(stlink_t *sl, uint32_t a, uint32_t d) { (void)sl; (void)a; (void)d; return 0; }
static int32_t f_mem(stlink_t *sl, uint32_t a, uint16_t len) {
    // a real probe fills q_buf with the bytes read
    for (uint32_t i = 0; i < len && i < Q_BUF_LEN; i++) { sl->q_buf[i] = (uint8_t)(a + i); }
    sl->q_len = len;
    return 0;
}
static int32_t f_wmem(stlink_t *sl, uint32_t a, uint16_t len) { (void)sl; (void)a; (void)len; return 0; }
static int32_t f_regs(stlink_t *sl, struct stlink_reg *r) { (void)sl; memset(r, 0x5a, sizeof(*r)); return 0; }
static int32_t f_reg(stlink_t *sl, int32_t i, struct stlink_reg *r) { (void)sl; (void)i; memset(r, 0xa5, sizeof(*r)); return 0; }
static int32_t f_wureg(stlink_t *sl, uint32_t v, int32_t i, struct stlink_reg *r) { (void)sl; (void)v; (void)i; (void)r; return 0; }
static int32_t f_wreg(stlink_t *sl, uint32_t r, int32_t i) { (void)sl; (void)r; (void)i; return 0; }
static int32_t f_volt(stlink_t *sl) { (void)sl; return 3300; }
static int32_t f_trace_en(stlink_t *sl, uint32_t f) { (void)sl; (void)f; return 0; }
static int32_t f_trace_rd(stlink_t *sl, uint8_t *buf, uint32_t size) {
    (void)sl;
    uint32_t n = size < 64 ? size : 64;
    memset(buf, 0x77, n);
    return (int32_t)n;
}
static int32_t f_ap(stlink_t *sl, uint8_t ap) { (void)sl; (void)ap; return 0; }

static stlink_backend_t fake_backend = {
    .close = f_close,
    .exit_debug_mode = f_ok,
    .enter_swd_mode = f_ok,
    .enter_jtag_mode = f_ok,
    .exit_dfu_mode = f_ok,
    .core_id = f_core_id,
    .reset = f_ok,
    .jtag_reset = f_i32,
    .run = f_run,
    .status = f_status,
    .version = f_ok,
    .read_debug32 = f_rd32,
    .read_mem32 = f_mem,
    .write_debug32 = f_wr32,
    .write_mem32 = f_wmem,
    .write_mem8 = f_wmem,
    .read_all_regs = f_regs,
    .read_reg = f_reg,
    .read_all_unsupported_regs = f_regs,
    .read_unsupported_reg = f_reg,
    .write_unsupported_reg = f_wureg,
    .write_reg = f_wreg,
    .step = f_ok,
    .current_mode = f_ok,
    .force_debug = f_ok,
    .target_voltage = f_volt,
    .set_swdclk = f_i32,
    .trace_enable = f_trace_en,
    .trace_disable = f_ok,
    .trace_read = f_trace_rd,
    .init_ap = f_ap,
};

struct client {
    int fd;
    const uint8_t *data;
    size_t size;
};

static void *client_thread(void *arg) {
    struct client *c = arg;
    size_t off = 0;
    while (off < c->size) {
        ssize_t w = send(c->fd, c->data + off, c->size - off, MSG_NOSIGNAL);
        if (w <= 0) { break; }
        off += (size_t)w;
    }
    shutdown(c->fd, SHUT_WR);
    uint8_t sink[4096];
    while (recv(c->fd, sink, sizeof(sink), 0) > 0) { }
    return NULL;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    signal(SIGPIPE, SIG_IGN);
    stlink_log_set_level(UERROR);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { return 0; }

    stlink_t *sl = calloc(1, sizeof(stlink_t));
    if (sl == NULL) { close(sv[0]); close(sv[1]); return 0; }
    sl->backend = &fake_backend;
    sl->version.stlink_v = 3;
    sl->version.jtag_api = STLINK_JTAG_API_V3;
    sl->max_trace_freq = 24000000;
    memcpy(sl->serial, "FUZZSERIAL0123456789ABCD", 24);

    struct client c = { sv[0], data, size };
    pthread_t th;
    if (pthread_create(&th, NULL, client_thread, &c) != 0) {
        free(sl); close(sv[0]); close(sv[1]); return 0;
    }

    stlink_remote_serve(sl, sv[1]);

    // wake the client if the server returned before reading everything
    shutdown(sv[1], SHUT_RDWR);
    pthread_join(th, NULL);
    close(sv[1]);
    close(sv[0]);
    free(sl);
    return 0;
}
