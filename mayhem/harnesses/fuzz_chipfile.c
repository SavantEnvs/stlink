// Fuzz the .chip device description parser (init_chipids -> process_chipfile), then look the
// parsed entries up the way the tools do (stlink_chipid_get_params + dump_a_chip).
// Each input is written as the only *.chip file of a fresh temp directory; init_chipids()
// resets the device list at the start of every call, so no state carries over.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <stlink.h>
#include <chipid.h>
#include <logging.h>

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    stlink_log_set_level(UERROR);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const char *tmp = getenv("TMPDIR");
    char dir[512], file[600];
    snprintf(dir, sizeof(dir), "%s/stlink-chips-XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
    if (mkdtemp(dir) == NULL) { return 0; }
    snprintf(file, sizeof(file), "%s/fuzz.chip", dir);
    FILE *fp = fopen(file, "wb");
    if (fp == NULL) { rmdir(dir); return 0; }
    fwrite(data, 1, size, fp);
    fclose(fp);

    init_chipids(dir);

    // Look the parsed entry up by the chip id the input declared (the last `chip_id` line
    // wins, as in process_chipfile), dump it, then free it: the database is a process-global
    // list without a free function, and init_chipids() drops (leaks) the old list on every
    // call, so freeing the one entry here keeps memory flat across iterations.
    uint32_t id = 0;
    for (const char *q = data ? memmem(data, size, "chip_id", 7) : NULL; q != NULL;) {
        char buf[32] = {0};
        size_t left = size - (size_t)(q - (const char *)data) - 7;
        memcpy(buf, q + 7, left < sizeof(buf) - 1 ? left : sizeof(buf) - 1);
        unsigned int v;
        if (sscanf(buf, "%i", (int *)&v) == 1) { id = v; }
        left = size - (size_t)(q + 7 - (const char *)data);
        q = memmem(q + 7, left, "chip_id", 7);
    }
    struct stlink_chipid_params *params = stlink_chipid_get_params(id);
    if (params != NULL) {
        dump_a_chip(params);
        if (params->next == NULL) {
            free(params->dev_type);
            free(params->ref_manual_id);
            free(params);
        }
    }

    unlink(file);
    rmdir(dir);
    return 0;
}
