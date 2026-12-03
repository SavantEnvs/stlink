// Shared by the CLI targets: read the input file and split it into an argv (NUL- or
// newline-separated words), so the fuzzer drives the tools' real option parsers.
#ifndef ARGV_FILE_H
#define ARGV_FILE_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_MAX_ARGS 32

// Fills av[first..] and returns the new argc, or -1 on error. *buf_out must be freed.
static int argv_from_file(const char *path, char **av, int first, char **buf_out) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) { return -1; }
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap + 1);
    if (buf == NULL) { fclose(fp); return -1; }
    size_t n;
    while ((n = fread(buf + len, 1, cap - len, fp)) > 0) {
        len += n;
        if (len == cap) {
            char *nb = realloc(buf, cap * 2 + 1);
            if (nb == NULL) { break; }
            buf = nb;
            cap *= 2;
        }
    }
    fclose(fp);
    buf[len] = '\0';
    int ac = first;
    size_t i = 0;
    while (i < len && ac < FUZZ_MAX_ARGS) {
        size_t j = i;
        while (j < len && buf[j] != '\0' && buf[j] != '\n') { j++; }
        buf[j] = '\0';
        av[ac++] = buf + i;
        i = j + 1;
    }
    av[ac] = NULL;
    *buf_out = buf;
    return ac;
}
#endif
