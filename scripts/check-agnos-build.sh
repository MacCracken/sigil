#!/bin/sh
# check-agnos-build.sh — every test, fuzz harness and benchmark must build for agnos (3.14.2).
#
# agnos is where sigil runs as the trust boundary, and no CI host can run these there, so the
# least to hold is that they compile: agnos's syscall layer differs (sys_waitpid takes one
# argument, sys_open three others), and before this gate two tests had stopped building for it
# unnoticed. Compile only; nothing is run.
#
# Usage: sh scripts/check-agnos-build.sh     exit 0 = all build, 1 = some do not
set -eu
cd "$(dirname "$0")/.."
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-agnos.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
jobs=$(nproc 2>/dev/null || echo 2)
ls tests/tcyr/*.tcyr fuzz/*.fcyr tests/bcyr/*.bcyr >"$WORK/list"
# Each failure prints its file and the first errors; the count decides the exit status.
xargs -P "$jobs" -I{} sh -c '
  out="$1/$(basename "$2").bin"
  if cyrius build --agnos "$2" "$out" >"$out.log" 2>&1; then rm -f "$out"; else
    { echo "ERROR: $2 does not build for agnos"; grep -iE "error" "$out.log" | head -3; } >"$out.bad"
    cat "$out.bad"
  fi' _ "$WORK" {} <"$WORK/list"
n=$(wc -l <"$WORK/list"); bad=$(find "$WORK" -name '*.bad' | wc -l)
echo "check-agnos-build: $((n - bad)) of $n files build for agnos"
[ "$bad" -eq 0 ]
