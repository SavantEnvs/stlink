// File-input (AFL) target for the st-flash command line parser, flash_get_opts()
// (src/st-flash/flash_opts.c): commands, --freq (arg_parse_freq), --serial, --area,
// --flash, address and size parsing. flash_get_opts() calls exit() on --help, so this is
// a whole-process target rather than an in-process libFuzzer harness.
// Usage: st_flash_opts <file with one argument per line or NUL-separated>
#include <stdint.h>
#include <stdio.h>

#include <stlink.h>
#include <flash.h>
#include <flash_opts.h>

#include "argv_file.h"

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <argv-file>\n", argv[0]); return 2; }
    char *av[FUZZ_MAX_ARGS + 1];
    char *buf = NULL;
    // flash_get_opts() takes the arguments without the program name (see tests/flash.c)
    int ac = argv_from_file(argv[1], av, 0, &buf);
    if (ac < 0) { return 2; }
    struct flash_opts o;
    int32_t res = flash_get_opts(&o, ac, av);
    printf("res=%d cmd=%d addr=0x%x size=0x%x freq=%d format=%d\n", res, (int)o.cmd,
           (unsigned)o.addr, (unsigned)o.size, (int)o.freq, (int)o.format);
    free(buf);
    return 0;
}
