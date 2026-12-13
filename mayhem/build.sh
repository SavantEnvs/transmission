#!/usr/bin/env bash
#
# mayhem/build.sh — build transmission's fuzz harnesses and its unit-test runner.
#
# Runs inside the commit image as `mayhem` in /mayhem. Every third-party dependency is a git
# submodule (checked out by CI with `submodules: recursive`) and built from the tree, so the build
# never touches the network; system deps (libcurl, OpenSSL) come from apt.
#   mayhem/build-fuzz   libtransmission + vendored deps with $SANITIZER_FLAGS $DEBUG_FLAGS -> harnesses
#   mayhem/build-tests  upstream's ctest suite with the project's normal flags (run by mayhem/test.sh)
# Both build directories are gitignored (mayhem/.gitignore).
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

COMMON_CMAKE=(
  -G Ninja
  -DENABLE_GTK=OFF -DENABLE_QT=OFF -DENABLE_MAC=OFF -DENABLE_DAEMON=OFF -DENABLE_UTILS=OFF
  -DENABLE_CLI=OFF -DENABLE_NLS=OFF -DINSTALL_DOC=OFF -DINSTALL_WEB=OFF -DREBUILD_WEB=OFF
  -DUSE_SYSTEM_DEFAULT=OFF -DRUN_CLANG_TIDY=OFF -DWITH_CRYPTO=openssl
)

# 1) Sanitized library build for the harnesses, with libFuzzer's coverage instrumentation
#    (-fsanitize=fuzzer-no-link) so the fuzzer sees edges inside libtransmission, not just the harness.
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
B="$SRC/mayhem/build-fuzz"
cmake -S "$SRC" -B "$B" "${COMMON_CMAKE[@]}" -DCMAKE_BUILD_TYPE=Debug -DENABLE_TESTS=OFF -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_C_FLAGS_DEBUG="-O1" -DCMAKE_CXX_FLAGS_DEBUG="-O1"
cmake --build "$B" -j"$MAYHEM_JOBS" --target transmission

# every static lib libtransmission pulls in (vendored deps), linked as one group
mapfile -t DEP_LIBS < <(find "$B/third-party" -name '*.a' -not -path '*googletest*' | sort)

# The harnesses use libtransmission's internal headers, as upstream's own unit tests do, so they are
# compiled with exactly the include paths and definitions libtransmission itself is compiled with
# (read from the compile database; this also defines __TRANSMISSION__, which those headers require).
mapfile -t LIB_CFLAGS < <(python3 -I - "$B/compile_commands.json" <<'PY'
import json, shlex, sys
for e in json.load(open(sys.argv[1])):
    if e["file"].endswith("/libtransmission/announcer-http.cc"):
        args = shlex.split(e["command"])
        it = iter(args)
        for a in it:
            if a in ("-isystem", "-I", "-D"):
                print(a); print(next(it))
            elif a.startswith(("-I", "-D")) and not a.startswith("-DPACKAGE_DATA_DIR"):
                print(a)
        break
else:
    sys.exit("announcer-http.cc not in compile database")
PY
)
LINK=("$B/libtransmission/libtransmission.a" -Wl,--start-group "${DEP_LIBS[@]}" -Wl,--end-group
      -lcurl -lssl -lcrypto -latomic -lm -lpthread)

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

HARNESSES=(fuzz_torrent_metainfo fuzz_variant_benc fuzz_variant_json fuzz_magnet
           fuzz_tracker_response fuzz_url fuzz_client_id fuzz_blocklist
           fuzz_rpc fuzz_announcer_udp fuzz_resume fuzz_handshake fuzz_utp)
for h in "${HARNESSES[@]}"; do
  $CXX -std=gnu++20 $FUZZ_FLAGS "${LIB_CFLAGS[@]}" \
    -c "$SRC/mayhem/harnesses/$h.cc" -o "$B/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$h.o" "$B/lsan_off.o" "${LINK[@]}" \
    -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/$h.o" "$B/standalone_main.o" "$B/lsan_off.o" "${LINK[@]}" \
    -o "$SRC/$h-standalone"
done

# 2) Unit tests with the project's normal flags (independent of the sanitized build).
T="$SRC/mayhem/build-tests"
# Everything upstream's CI `ctest` runs without a GUI: libtransmission-test, libtransmission-app-test and
# the transmission-show golden-output tests (ENABLE_UTILS=ON here only; the fuzz build leaves it off).
cmake -S "$SRC" -B "$T" "${COMMON_CMAKE[@]}" -DENABLE_UTILS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo -DENABLE_TESTS=ON \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$T" -j"$MAYHEM_JOBS"
