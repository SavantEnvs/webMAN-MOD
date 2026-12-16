#!/usr/bin/env bash
#
# mayhem/build.sh — build the ps3netsrv fuzz harnesses and the ps3netsrv/makeiso oracle binaries.
#
# Only _Projects_/ps3netsrv builds off a PS3 (the webMAN MOD plugin itself needs the Sony Cell
# SDK). The harnesses #include src/main.cpp (its handlers are static and its state file-static),
# so they compile the server sources themselves with $SANITIZER_FLAGS; the remaining sources are
# compiled once into sanitized objects under mayhem/out/fuzz. The oracle binaries are built with
# upstream's Makefile.linux flags (normal, unsanitized) into mayhem/out/test.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
NS="$SRC/_Projects_/ps3netsrv"
OUT="$SRC/mayhem/out"
FZ="$OUT/fuzz"
TS="$OUT/test"
mkdir -p "$FZ" "$TS"

# Upstream's Makefile.linux defines (BUILD_DATE pinned so the build is reproducible).
DEFS=(-I"$NS/include" -D_LARGEFILE64_SOURCE -D_FILE_OFFSET_BITS=64 -DPOLARSSL -Doff64_t=off_t '-DBUILD_DATE="mayhem"')

# 1) Sanitized objects for the sources the harness TU does not include. compat.c's open_file is
#    renamed so the harness can guard write-opens against escaping its scratch root.
FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1"
# SanCov on every fuzzed object (the engine itself is linked only into the fuzzer binaries).
COV="-fsanitize=fuzzer-no-link"
# ps3netsrv copies through uint64_t*/uint16_t* into packed netiso/ISO9660 structs everywhere
# (mem.c _memcpy/_memset, VIsoFile UCS-2 names), so UBSan's alignment check aborts on nearly every
# input. Only that check is relaxed (benign on x86); ASan and the rest of UBSan stay halting.
FLAGS="$FLAGS -fno-sanitize=alignment"
for f in aes padlock compat mem; do
  # shellcheck disable=SC2086
  $CC $FLAGS $COV -std=gnu99 "${DEFS[@]}" -Dopen_file=ps3netsrv_real_open_file -c "$NS/src/$f.c" -o "$FZ/$f.o"
done
for f in File VIsoFile; do
  # shellcheck disable=SC2086
  $CXX $FLAGS $COV "${DEFS[@]}" -c "$NS/src/$f.cpp" -o "$FZ/$f.o"
done
# shellcheck disable=SC2086
$CXX $FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FZ/lsan_off.o"
# shellcheck disable=SC2086
$CC $FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FZ/standalone_main.o"
LIBOBJS=("$FZ"/aes.o "$FZ"/padlock.o "$FZ"/compat.o "$FZ"/mem.o "$FZ"/File.o "$FZ"/VIsoFile.o "$FZ"/lsan_off.o)

# 2) Each harness twice: libFuzzer binary + standalone reproducer.
for h in fuzz_netiso fuzz_merge_ini fuzz_iso_file fuzz_viso; do
  # shellcheck disable=SC2086
  $CXX $FLAGS $COV "${DEFS[@]}" -Dmain=ps3netsrv_main -c "$SRC/mayhem/harnesses/$h.cpp" -o "$FZ/$h.o"
  # shellcheck disable=SC2086
  $CXX $FLAGS $LIB_FUZZING_ENGINE "$FZ/$h.o" "${LIBOBJS[@]}" -lpthread -o "$SRC/$h"
  # shellcheck disable=SC2086
  $CXX $FLAGS "$FZ/standalone_main.o" "$FZ/$h.o" "${LIBOBJS[@]}" -lpthread -o "$SRC/$h-standalone"
done

# 3) Oracle binaries with upstream's normal flags: the ps3netsrv server and the makeiso CLI.
TFLAGS="-O2 -Wall $COVERAGE_FLAGS"
for variant in ps3netsrv makeiso; do
  extra=()
  [ "$variant" = makeiso ] && extra=(-DMAKEISO)
  objs=()
  for f in aes padlock compat mem; do
    # shellcheck disable=SC2086
    $CC $TFLAGS -std=gnu99 "${DEFS[@]}" "${extra[@]}" -c "$NS/src/$f.c" -o "$TS/$variant-$f.o"; objs+=("$TS/$variant-$f.o")
  done
  for f in main File VIsoFile; do
    # shellcheck disable=SC2086
    $CXX $TFLAGS "${DEFS[@]}" "${extra[@]}" -c "$NS/src/$f.cpp" -o "$TS/$variant-$f.o"; objs+=("$TS/$variant-$f.o")
  done
  # shellcheck disable=SC2086
  $CXX $TFLAGS "${objs[@]}" -lpthread -o "$TS/$variant"
done
echo "build.sh: done"
