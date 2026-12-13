#!/usr/bin/env bash
#
# mayhem/test.sh — run transmission's own test suite (built by mayhem/build.sh, normal flags) the way
# upstream CI does: the whole `ctest` set, unfiltered — every libtransmission-test and
# libtransmission-app-test case (RPC, handshake, UDP announcer, blocklist, session, torrent, resume,
# variant, metainfo, ...) plus the transmission-show golden-output tests. The cases assert known
# values, so a neutered library fails them. Nothing is excluded: the suite runs offline (its
# network-dependent cases GTEST_SKIP themselves). Emits a CTRF report.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

T="$SRC/mayhem/build-tests"
if [ ! -x "$T/tests/libtransmission/libtransmission-test" ]; then
  echo "test.sh: $T/tests/libtransmission/libtransmission-test missing — run mayhem/build.sh first" >&2
  emit_ctrf ctest 0 1
  exit 1
fi

OUT="$(mktemp)"
LOG="$(mktemp)"
TMPDIR="${TMPDIR:-/tmp}" ctest --test-dir "$T" -j"${MAYHEM_JOBS:-$(nproc)}" --timeout 300 \
  --output-on-failure --output-junit "$OUT" >"$LOG" 2>&1
rc=$?
tail -n 15 "$LOG"
rm -f "$LOG"

if [ ! -s "$OUT" ]; then
  echo "test.sh: ctest produced no report (rc=$rc)" >&2
  emit_ctrf ctest 0 1
  exit 1
fi
read -r total failed skipped < <(python3 -I -c '
import sys, xml.etree.ElementTree as ET
t=f=s=0
for c in ET.parse(sys.argv[1]).getroot().iter("testcase"):
    t+=1
    st=c.get("status","")
    if c.find("failure") is not None or c.find("error") is not None or st in ("fail","failed"): f+=1
    elif c.find("skipped") is not None or st in ("disabled","notrun","skipped"): s+=1
print(t,f,s)' "$OUT")
rm -f "$OUT"
passed=$(( total - failed - skipped ))
[ "$total" -gt 0 ] || { emit_ctrf ctest 0 1; exit 1; }
[ "$rc" -eq 0 ] || [ "$failed" -gt 0 ] || failed=1
emit_ctrf ctest "$passed" "$failed" "$skipped"
