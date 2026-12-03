#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Everything lands under build/ (gitignored upstream), so `git clean -ffdX` resets it.
OUT="$SRC/build/mayhem-bin"
mkdir -p "$OUT"

FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS"
# UBSan's shift-base check is relaxed (only that one; ASan and the rest of UBSan stay halting):
# libstlink assembles little-endian words as `(buf[3] << 24) | ...` on promoted ints
# (usb.c, read_write.c), so any reply byte >= 0x80 aborts before the reply is used and the
# USB target could not get past the first word. Harmless when no sanitizer is set.
case "$SANITIZER_FLAGS" in *undefined*) FUZZ_CFLAGS="$FUZZ_CFLAGS -fno-sanitize=shift-base" ;; esac
# Release without -DNDEBUG (keep asserts); -Werror (upstream's non-Debug default) stays on.
COMMON_CMAKE=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_RELEASE=-O2 -DSTLINK_GENERATE_MANPAGES=OFF)

# 1) libstlink, instrumented for libFuzzer (sanitizers + SanCov), static.
cmake -S "$SRC" -B "$SRC/build/mayhem-fuzz" "${COMMON_CMAKE[@]}" \
      -DCMAKE_C_FLAGS="$FUZZ_CFLAGS -fsanitize=fuzzer-no-link"
cmake --build "$SRC/build/mayhem-fuzz" -j"$MAYHEM_JOBS" --target stlink-static

# 1b) the same library built with afl-clang-fast for the two whole-process CLI targets.
#     CMake takes the compiler from $CC (no -DCMAKE_C_COMPILER, docs: cache-safe re-runs).
CC=afl-clang-fast cmake -S "$SRC" -B "$SRC/build/mayhem-afl" "${COMMON_CMAKE[@]}" \
      -DCMAKE_C_FLAGS="$FUZZ_CFLAGS"
CC=afl-clang-fast cmake --build "$SRC/build/mayhem-afl" -j"$MAYHEM_JOBS" --target stlink-static

H="$SRC/mayhem/harnesses"
inc() {
    echo "-I$SRC/inc -I$1/inc -I$SRC/src/stlink-lib -I$SRC/src/stlink-env -I$SRC/src/stlink-env/pthreads -I$SRC/src/stlink-env/fs -DSTLINK_HAVE_SYS_MMAN_H -DSTLINK_HAVE_SYS_TIME_H -DSTLINK_HAVE_UNISTD_H -I$SRC/src/st-flash -I$SRC/src/st-util -I/usr/include/libusb-1.0 -I$H"
}
FINC=$(inc "$SRC/build/mayhem-fuzz")
FLIB="$SRC/build/mayhem-fuzz/lib/libstlink.a"

$CC $FUZZ_CFLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
$CC $FUZZ_CFLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
$CC $FUZZ_CFLAGS $FINC -c "$H/libusb_stub.c" -o "$OUT/libusb_stub.o"

# 2) libFuzzer harnesses + their -standalone reproducers.
#    fuzz_usb links the libusb stub instead of the real libusb.
build_fuzzer() {
    local name="$1"; shift
    $CC $FUZZ_CFLAGS $LIB_FUZZING_ENGINE $FINC "$H/$name.c" "$@" "$OUT/lsan_off.o" -lpthread -o "$OUT/$name"
    $CC $FUZZ_CFLAGS $FINC "$OUT/standalone_main.o" "$H/$name.c" "$@" "$OUT/lsan_off.o" -lpthread \
        -o "$OUT/$name-standalone"
}
build_fuzzer fuzz_ihex "$FLIB" -lusb-1.0
build_fuzzer fuzz_chipfile "$FLIB" -lusb-1.0
build_fuzzer fuzz_remote_serve "$FLIB" -lusb-1.0
build_fuzzer fuzz_usb -DSTLINK_FUZZ_CHIPS_DIR="\"$SRC/config/chips\"" "$FLIB" "$OUT/libusb_stub.o"
build_fuzzer fuzz_remote_client -DSTLINK_FUZZ_CHIPS_DIR="\"$SRC/config/chips\"" "$FLIB" -lusb-1.0

# 3) AFL file-input targets for the CLI parsers (they exit() on --help etc.).
AINC=$(inc "$SRC/build/mayhem-afl")
ALIB="$SRC/build/mayhem-afl/lib/libstlink.a"
afl-clang-fast $FUZZ_CFLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off_afl.o"
afl-clang-fast $FUZZ_CFLAGS $AINC "$H/st_flash_opts.c" "$SRC/src/st-flash/flash_opts.c" \
    "$ALIB" "$OUT/lsan_off_afl.o" -lusb-1.0 -lpthread -o "$OUT/st_flash_opts"
afl-clang-fast $FUZZ_CFLAGS $AINC "$H/st_util_opts.c" "$SRC/src/st-util/gdb-remote.c" \
    "$SRC/src/st-util/semihosting.c" "$ALIB" "$OUT/lsan_off_afl.o" -lusb-1.0 -lpthread -lm \
    -o "$OUT/st_util_opts"
afl-clang-fast $FUZZ_CFLAGS $AINC -DSTLINK_FUZZ_CHIPS_DIR="\"$SRC/config/chips\"" "$H/st_util_gdb.c" \
    "$SRC/src/st-util/gdb-remote.c" "$SRC/src/st-util/semihosting.c" "$ALIB" "$OUT/lsan_off_afl.o" \
    -lusb-1.0 -lpthread -lm -o "$OUT/st_util_gdb"

# 4) Upstream's hardware-free tests (st-flash option parsing, progress reporting, logging),
#    built with the project's normal flags in their own tree; mayhem/test.sh runs them.
cmake -S "$SRC" -B "$SRC/build/mayhem-test" "${COMMON_CMAKE[@]}" \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS"
cmake --build "$SRC/build/mayhem-test" -j"$MAYHEM_JOBS" --target test-flash test-progress test-logging

ls -l "$OUT"
