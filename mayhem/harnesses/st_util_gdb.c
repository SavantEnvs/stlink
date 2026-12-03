// File-input (AFL) target for st-util's GDB remote protocol server: serve() in
// src/st-util/gdb-server.c with the packet framing/checksums of gdb-remote.c and every packet
// handler (q/qXfer/qRcmd, g/G/p/P, m/M/X, Z/z break- and watchpoints, vFlash*, c/s, R, D, !).
// The input file is the byte stream a GDB client sends.
//
// gdb-server.c is included into this translation unit (its main() renamed st_util_main) so
// serve() can be driven directly. serve() opens its own TCP listener and accept()s one GDB
// connection; accept/bind/listen are mocked here (environment only, no stlink code changed):
// accept() hands back one end of a socketpair whose other end a thread feeds with the input
// file and drains. The ST-LINK is a fake backend with a fixed STM32F4 identity and
// all-zero target memory. Whole-process target because the 'k' packet exit()s when no
// probe can be reopened.
// Usage: st_util_gdb <file>
#define main st_util_main
#define accept fuzz_accept
#define bind fuzz_bind
#define listen fuzz_listen
#include "gdb-server.c"
#undef main
#undef accept
#undef bind
#undef listen

#include <pthread.h>

#ifndef STLINK_FUZZ_CHIPS_DIR
#define STLINK_FUZZ_CHIPS_DIR "/mayhem/config/chips"
#endif

static uint8_t *in_data;
static size_t in_size;

static void *client_thread(void *arg) {
    int fd = *(int *)arg;
    size_t off = 0;
    while (off < in_size) {
        ssize_t w = send(fd, in_data + off, in_size - off, MSG_NOSIGNAL);
        if (w <= 0) { break; }
        off += (size_t)w;
    }
    shutdown(fd, SHUT_WR);
    uint8_t sink[4096];
    while (recv(fd, sink, sizeof(sink), 0) > 0) { }
    return NULL;
}

static int client_fd = -1;

int fuzz_bind(int fd, __CONST_SOCKADDR_ARG addr, socklen_t len) { (void)fd; (void)addr; (void)len; return 0; }
int fuzz_listen(int fd, int n) { (void)fd; (void)n; return 0; }
int fuzz_accept(int fd, __SOCKADDR_ARG addr, socklen_t *__restrict len) {
    (void)fd; (void)addr; (void)len;
    static int used;
    if (used++) { errno = ECONNABORTED; return -1; } // one GDB session per input
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { return -1; }
    client_fd = sv[0];
    pthread_t th;
    if (pthread_create(&th, NULL, client_thread, &client_fd) != 0) { return -1; }
    pthread_detach(th);
    return sv[1];
}

// --- fake ST-LINK: fixed STM32F407 identity, zero memory, every operation succeeds ---
static int32_t f_ok(stlink_t *sl) { (void)sl; return 0; }
static void f_close(stlink_t *sl) { (void)sl; }
static int32_t f_i32(stlink_t *sl, int32_t v) { (void)sl; (void)v; return 0; }
static int32_t f_run(stlink_t *sl, enum run_type t) { (void)t; sl->core_stat = TARGET_RUNNING; return 0; }
static int32_t f_core_id(stlink_t *sl) { sl->core_id = 0x2ba01477; return 0; }
static int32_t f_status(stlink_t *sl) { sl->core_stat = TARGET_HALTED; return 0; }
static int32_t f_rd32(stlink_t *sl, uint32_t a, uint32_t *d) {
    (void)sl;
    switch (a) {
    case 0xE0042000: *d = 0x10076413; break;              // DBGMCU_IDCODE: STM32F4 (0x413)
    case 0xE000ED00: *d = 0x410FC241; break;              // CPUID: Cortex-M4 r0p1
    case 0xE000EDF0: *d = 0x00030003; break;              // DHCSR: halted, debug enabled
    default: *d = 0; break;
    }
    return 0;
}
static int32_t f_wr32(stlink_t *sl, uint32_t a, uint32_t d) { (void)sl; (void)a; (void)d; return 0; }
static int32_t f_mem(stlink_t *sl, uint32_t a, uint16_t len) {
    // flash size register of the F4 (in KiB), everything else reads as zero
    memset(sl->q_buf, 0, len < Q_BUF_LEN ? len : Q_BUF_LEN);
    if (a <= 0x1FFF7A22 && 0x1FFF7A22 < a + len) { sl->q_buf[0x1FFF7A22 - a] = 0x00; sl->q_buf[0x1FFF7A23 - a] = 0x04; }
    sl->q_len = len;
    return 0;
}
static int32_t f_wmem(stlink_t *sl, uint32_t a, uint16_t len) { (void)sl; (void)a; (void)len; return 0; }
static int32_t f_regs(stlink_t *sl, struct stlink_reg *r) { (void)sl; memset(r, 0, sizeof(*r)); r->r[15] = 0x08000100; r->xpsr = 0x01000000; return 0; }
static int32_t f_reg(stlink_t *sl, int32_t i, struct stlink_reg *r) { return f_regs(sl, r) + 0 * i; }
static int32_t f_wureg(stlink_t *sl, uint32_t v, int32_t i, struct stlink_reg *r) { (void)sl; (void)v; (void)i; (void)r; return 0; }
static int32_t f_wreg(stlink_t *sl, uint32_t r, int32_t i) { (void)sl; (void)r; (void)i; return 0; }
static int32_t f_volt(stlink_t *sl) { (void)sl; return 3300; }
static int32_t f_trace_en(stlink_t *sl, uint32_t f) { (void)sl; (void)f; return 0; }
static int32_t f_trace_rd(stlink_t *sl, uint8_t *buf, uint32_t size) { (void)sl; (void)buf; (void)size; return 0; }
static int32_t f_ap(stlink_t *sl, uint8_t ap) { (void)sl; (void)ap; return 0; }
static int32_t f_mode(stlink_t *sl) { (void)sl; return STLINK_DEV_DEBUG_MODE; }

static stlink_backend_t fake_backend = {
    .close = f_close, .exit_debug_mode = f_ok, .enter_swd_mode = f_ok, .enter_jtag_mode = f_ok,
    .exit_dfu_mode = f_ok, .core_id = f_core_id, .reset = f_ok, .jtag_reset = f_i32, .run = f_run,
    .status = f_status, .version = f_ok, .read_debug32 = f_rd32, .read_mem32 = f_mem,
    .write_debug32 = f_wr32, .write_mem32 = f_wmem, .write_mem8 = f_wmem, .read_all_regs = f_regs,
    .read_reg = f_reg, .read_all_unsupported_regs = f_regs, .read_unsupported_reg = f_reg,
    .write_unsupported_reg = f_wureg, .write_reg = f_wreg, .step = f_ok, .current_mode = f_mode,
    .force_debug = f_ok, .target_voltage = f_volt, .set_swdclk = f_i32, .trace_enable = f_trace_en,
    .trace_disable = f_ok, .trace_read = f_trace_rd, .init_ap = f_ap,
};

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <gdb-stream-file>\n", argv[0]); return 2; }
    FILE *fp = fopen(argv[1], "rb");
    if (fp == NULL) { return 2; }
    size_t cap = 1 << 16;
    in_data = malloc(cap);
    in_size = in_data ? fread(in_data, 1, cap, fp) : 0;
    fclose(fp);

    signal(SIGPIPE, SIG_IGN);
    stlink_log_set_level(UERROR);
    init_chipids((char *)STLINK_FUZZ_CHIPS_DIR);

    stlink_t *sl = calloc(1, sizeof(stlink_t));
    if (sl == NULL) { return 2; }
    sl->backend = &fake_backend;
    sl->version.stlink_v = 3;
    sl->version.jtag_api = STLINK_JTAG_API_V3;
    sl->core_stat = TARGET_HALTED;

    st_state_t st;
    memset(&st, 0, sizeof(st));
    st.listen_port = 4242;
    st.logging_level = UERROR;
    st.connect_mode = CONNECT_HOT_PLUG;
    connected_stlink = sl;

    int32_t ret = serve(sl, &st);
    printf("serve returned %d\n", ret);
    free(in_data);
    return 0;
}
