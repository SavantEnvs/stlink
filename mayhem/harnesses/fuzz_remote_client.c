// Fuzz the client side of the STLK remote protocol: what st-flash/st-info/st-util do with
// the bytes an st-server (or anything listening on its port) sends back. stlink_open_remote()
// parses the handshake, then the connect sequence (current mode, SWD clock, target connect,
// core/chip id, device parameter lookup) runs over remote_rpc() replies; afterwards the
// harness reads version, voltage, registers and memory as the tools do.
// The fuzz input is the server's byte stream: a thread accepts the client's TCP connection on
// a loopback listener (created once, kept for the whole run; it holds no per-input state),
// sends the input, half-closes and drains the client's requests.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <stlink.h>
#include <chipid.h>
#include <logging.h>
#include <read_write.h>
#include <remote.h>

#ifndef STLINK_FUZZ_CHIPS_DIR
#define STLINK_FUZZ_CHIPS_DIR "/mayhem/config/chips"
#endif

static int listener = -1;
static int port;

struct server {
    const uint8_t *data;
    size_t size;
};

static void *server_thread(void *arg) {
    struct server *s = arg;
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) { return NULL; }
    size_t off = 0;
    while (off < s->size) {
        ssize_t w = send(fd, s->data + off, s->size - off, MSG_NOSIGNAL);
        if (w <= 0) { break; }
        off += (size_t)w;
    }
    shutdown(fd, SHUT_WR);
    uint8_t sink[4096];
    while (recv(fd, sink, sizeof(sink), 0) > 0) { }
    close(fd);
    return NULL;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    signal(SIGPIPE, SIG_IGN);
    stlink_log_set_level(UERROR);
    // read-only chip database shipped with the source; loaded once, never modified
    init_chipids((char *)STLINK_FUZZ_CHIPS_DIR);

    listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    socklen_t al = sizeof(a);
    if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        listen(listener, 4) != 0 || getsockname(listener, (struct sockaddr *)&a, &al) != 0) {
        perror("fuzz_remote_client: loopback listener");
        abort();
    }
    port = ntohs(a.sin_port);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct server s = { data, size };
    pthread_t th;
    if (pthread_create(&th, NULL, server_thread, &s) != 0) { return 0; }

    // the listener is already listening, so the connect always completes and the thread's
    // accept() always returns
    stlink_t *sl = stlink_open_remote(UERROR, "127.0.0.1", port, CONNECT_NORMAL, 0);
    if (sl != NULL) {
        uint32_t chip_id = 0;
        stlink_version(sl);
        stlink_target_voltage(sl);
        stlink_core_id(sl);
        stlink_chip_id(sl, &chip_id);
        stlink_status(sl);
        struct stlink_reg regs;
        memset(&regs, 0, sizeof(regs));
        stlink_read_all_regs(sl, &regs);
        stlink_read_reg(sl, 15, &regs);
        stlink_read_mem32(sl, 0x08000000, 256);
        stlink_close(sl);
    }
    pthread_join(th, NULL);
    return 0;
}
