#!/usr/bin/env bash
#
# mayhem/build.sh — build clip's fuzz harnesses (sanitized) and its test suite (normal flags).
# Runs inside the commit image as `mayhem` in /mayhem; re-runnable and offline (all deps are apt
# packages baked into the image: libxcb1-dev, libpng-dev, xvfb).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# SanitizerCoverage for the project code, always (even with SANITIZER_FLAGS empty):
# $LIB_FUZZING_ENGINE only instruments the harness TU it is compiled with.
FUZZ_COV=-fsanitize=fuzzer-no-link

# 1) The library, instrumented: the X11 backend (clip_x11.cpp + clip_x11_png.h) and image.cpp.
cmake -S . -B mayhem/build-fuzz \
  -DCLIP_EXAMPLES=OFF -DCLIP_TESTS=OFF -DCLIP_INSTALL=OFF \
  -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_COV"
cmake --build mayhem/build-fuzz -j"$MAYHEM_JOBS"
grep -q '^HAVE_PNG_H:INTERNAL=1' mayhem/build-fuzz/CMakeCache.txt \
  || { echo "libpng not found: clip would build without PNG support" >&2; exit 1; }

# 2) The harnesses: libFuzzer binary + run-once standalone reproducer each.
HFLAGS=(-std=c++11 -DCLIP_ENABLE_IMAGE=1 -I"$SRC" -I"$SRC/mayhem/harnesses")
LIBS=("$SRC/mayhem/build-fuzz/libclip.a" -lxcb -lpng -lpthread)
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
for t in get_text set_image; do
  name="clip-${t//_/-}"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${HFLAGS[@]}" \
    "$SRC/mayhem/harnesses/fuzz_$t.cpp" "$OUT/lsan_off.o" "${LIBS[@]}" -o "$OUT/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_COV "${HFLAGS[@]}" \
    "$SRC/mayhem/harnesses/fuzz_$t.cpp" "$OUT/standalone_main.o" "$OUT/lsan_off.o" "${LIBS[@]}" \
    -o "$OUT/$name-standalone"
done

# 3) Test suite with the project's normal flags: upstream's tests + the API oracle.
cmake -S . -B mayhem/build-tests -DCMAKE_BUILD_TYPE=Release \
  -DCLIP_EXAMPLES=OFF -DCLIP_TESTS=ON -DCLIP_INSTALL=OFF \
  -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build mayhem/build-tests -j"$MAYHEM_JOBS"
$CXX -O2 $COVERAGE_FLAGS "${HFLAGS[@]}" "$SRC/mayhem/harnesses/clip_oracle.cpp" \
  "$SRC/mayhem/build-tests/libclip.a" -lxcb -lpng -lpthread -o mayhem/build-tests/clip_oracle
