// Fuzz the Intel HEX firmware parser used by `st-flash --format ihex` and stlink-gui.
// stlink_parse_ihex() only takes a path, so each input is written to a fresh temp file.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <stlink.h>
#include <logging.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    stlink_log_set_level(UERROR);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const char *tmp = getenv("TMPDIR");
    char path[512];
    snprintf(path, sizeof(path), "%s/stlink-ihex-XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
    int fd = mkstemp(path);
    if (fd < 0) { return 0; }
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) { break; }
        off += (size_t)w;
    }
    close(fd);

    uint8_t *mem = NULL;
    uint32_t msize = 0, begin = 0;
    if (stlink_parse_ihex(path, 0xff, &mem, &msize, &begin) == 0 && mem != NULL && msize > 0) {
        // touch the whole image the parser claims to have produced
        volatile uint8_t acc = 0;
        for (uint32_t i = 0; i < msize; i++) { acc ^= mem[i]; }
        (void)acc;
    }
    free(mem);
    unlink(path);
    return 0;
}
