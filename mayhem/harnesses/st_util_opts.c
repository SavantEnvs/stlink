// File-input (AFL) target for the st-util command line parser, parse_options()
// (src/st-util/gdb-server.c): the getopt_long table, -p port, -v level, -F/--freq through
// arg_parse_freq(), --serial and --remote. gdb-server.c is included into this translation
// unit with its main() renamed to st_util_main, since st_state_t is private to that file. parse_options() exit()s on --help, --version and bad
// values, so this is a whole-process target.
// Usage: st_util_opts <file with one argument per line or NUL-separated>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define main st_util_main
#include "gdb-server.c"
#undef main

#include "argv_file.h"

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <argv-file>\n", argv[0]); return 2; }
    char *av[FUZZ_MAX_ARGS + 1];
    char *buf = NULL;
    av[0] = (char *)"st-util";
    int ac = argv_from_file(argv[1], av, 1, &buf);
    if (ac < 0) { return 2; }
    st_state_t st;
    memset(&st, 0, sizeof(st));
    st.listen_port = 4242;
    parse_options(ac, av, &st);
    printf("port=%d freq=%d level=%d persistent=%d mode=%d serial=%s remote=%s\n", st.listen_port,
           st.freq, st.logging_level, (int)st.persistent, (int)st.connect_mode, st.serialnumber,
           st.remote ? st.remote : "-");
    free(buf);
    return 0;
}
