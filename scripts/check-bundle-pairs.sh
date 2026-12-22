#!/bin/sh
# check-bundle-pairs.sh — any two of the dist bundles must compile, and run, in one program (3.14.11).
#
# A bundle inlines its modules, so two bundles that share one declare its names twice. cyrius takes
# a second fn (with a warning), var or enum member of the same value, and refuses a second `const`.
# From 3.14.1, when module constants became `const`, to 3.14.10 more and more pairs stopped
# compiling, 55 of 105 at the end, and nothing here noticed: libro (mldsa + tpm) did
# (docs/development/issues/archive/2026-12-21-libro-two-bundles-no-longer-compile-together.md).
# So a constant in a module that ships in more than one bundle is an enum member, never a `const`
# (docs/architecture/007-constants-shared-by-bundles-are-enum-members.md). An include guard per
# module is not a way out: a program has 16 preprocessor flags in all.
#
# Reads dist/ as it is on disk: run `cyrius distlib --all` first after changing src/.
# Usage: sh scripts/check-bundle-pairs.sh     exit 0 = every pair builds and runs, 1 = some do not
set -eu
cd "$(dirname "$0")/.."
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-pairs.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
jobs=$(nproc 2>/dev/null || echo 2)
set -- dist/*.cyr
while [ $# -gt 1 ]; do
  a=$1; shift
  for b in "$@"; do
    n=$(basename "$a" .cyr)+$(basename "$b" .cyr)
    {
      printf 'include "%s"\ninclude "%s"\nfn main(): i64 {\n' "$a" "$b"
      # Both carry the runtime log: one switch, whichever definition won.
      if grep -q '^fn sigil_observability_enable' "$a" && grep -q '^fn sigil_observability_enable' "$b"; then
        printf '    if (sigil_observability_is_enabled() != 0) { return 2; }\n'
        printf '    sigil_observability_enable();\n    if (sigil_observability_is_enabled() != 1) { return 3; }\n'
      fi
      printf '    return 0;\n}\nvar r = main();\nsys_exit_group(r);\n'
    } >"$WORK/$n.cyr"
    echo "$n" >>"$WORK/list"
  done
done
[ -s "$WORK/list" ] || { echo "ERROR: fewer than two bundles in dist/" >&2; exit 1; }
# Each failure prints its pair and the first errors; the count decides the exit status.
xargs -P "$jobs" -I{} sh -c '
  p="$1/$2"
  if ! cyrius build "$p.cyr" "$p.bin" >"$p.log" 2>&1; then
    { echo "ERROR: $2 does not build"; grep "error:" "$p.log" | head -2; } >"$p.bad"
  else
    rc=0; timeout 60 "$p.bin" >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 0 ] || echo "ERROR: $2 builds, but exits $rc" >"$p.bad"
  fi
  rm -f "$p.bin"
  [ ! -f "$p.bad" ] || cat "$p.bad"' _ "$WORK" {} <"$WORK/list"
n=$(wc -l <"$WORK/list"); bad=$(find "$WORK" -name '*.bad' | wc -l)
echo "check-bundle-pairs: $((n - bad)) of $n pairs build and run"
[ "$bad" -eq 0 ]
