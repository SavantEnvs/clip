#!/usr/bin/env bash
#
# mayhem/test.sh — run clip's own tests (text, user format, image) and the API oracle
# (mayhem/harnesses/clip_oracle.cpp, golden output in mayhem/oracle_expected.txt), all built by
# build.sh. clip needs an X server, so this starts a private Xvfb.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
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

B="$SRC/mayhem/build-tests"
for f in clip_text_tests clip_user_format_tests clip_image_tests clip_oracle; do
  [ -x "$B/tests/$f" ] || [ -x "$B/$f" ] || { echo "missing $f: run mayhem/build.sh" >&2; emit_ctrf clip-tests 0 1; exit 1; }
done

# Private X server; -displayfd picks a free display.
exec 3< <(Xvfb -displayfd 1 -screen 0 64x64x24 -nolisten tcp -noreset 2>/dev/null)
XVFB_PID=$!
read -r -u 3 DNUM || { echo "Xvfb did not start" >&2; emit_ctrf clip-tests 0 1; exit 1; }
export DISPLAY=":$DNUM"
trap 'kill $XVFB_PID 2>/dev/null' EXIT

passed=0; failed=0
for t in clip_text_tests clip_user_format_tests clip_image_tests; do
  if "$B/tests/$t"; then passed=$((passed+1)); echo "PASS $t"; else failed=$((failed+1)); echo "FAIL $t"; fi
done

# The oracle: every line of output is checked against the golden file.
actual="$(mktemp)"
"$B/clip_oracle" "$SRC/mayhem/oracle_rgb_5x3.png" > "$actual" 2>/dev/null
while IFS= read -r line; do
  if grep -qxF -- "$line" "$actual"; then passed=$((passed+1)); else failed=$((failed+1)); echo "FAIL oracle line: $line"; fi
done < "$SRC/mayhem/oracle_expected.txt"
if diff -u "$SRC/mayhem/oracle_expected.txt" "$actual"; then
  passed=$((passed+1)); echo "PASS clip_oracle golden diff"
else
  failed=$((failed+1)); echo "FAIL clip_oracle golden diff"
fi
rm -f "$actual"

emit_ctrf clip-tests "$passed" "$failed"
