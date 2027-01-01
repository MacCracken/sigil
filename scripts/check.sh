#!/bin/sh
# Full sigil audit: compile, test, bench, fuzz
set -e

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Everything here is built with `cyrius build`, from the project root, as CI and `cyrius test` do:
# it puts cyrius.cyml's [deps].stdlib in scope. Until 3.14.5 each file was piped straight into
# `cycc`, which does not read the manifest, so 55 files stopped compiling here alone when the
# sources began to need lib/slice.cyr.
cd "$ROOT"

pass=0
fail=0
total=0

# Per-run private work directory under $TMPDIR (3.13.8). The binaries used to go to fixed
# names in the shared /tmp (`/tmp/sigil_t_$$` and friends): predictable, so another local
# user could pre-plant a symlink there, and they ignored TMPDIR.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-check.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

check() {
    total=$((total + 1))
    if [ "$2" = "0" ]; then
        printf "  \033[32mPASS\033[0m: %s\n" "$1"
        pass=$((pass + 1))
    else
        printf "  \033[31mFAIL\033[0m: %s\n" "$1"
        fail=$((fail + 1))
    fi
}

echo "=== Sigil Audit ==="
echo ""

# ── 0. Lock ──
# The vendored lib/ must match cyrius.lock; a local edit to lib/ would otherwise run the
# whole suite against code the lock does not describe. (`cyrius deps` re-vendors lib/ from
# the pinned snapshot and refuses a lock that disagrees with it, cyrius >= 6.6.4.)
echo "── Lock ──"
if (cd "$ROOT" && cyrius deps --verify); then
    check "cyrius.lock" 0
else
    check "cyrius.lock" 1
fi
echo ""

# ── 0b. Constant-time census ──
# The branches and divides of the compiled secret-handling code against the reviewed counts
# (3.14.2), in the plain build and in the optimized one (3.16.5). aarch64 needs
# aarch64-linux-gnu-objdump; a host without it fails here, as CI would.
echo "── Constant-time census ──"
for build in plain optimized; do
    if sh "$ROOT/scripts/ct-census.sh" "$build"; then
        check "ct-census $build" 0
    else
        check "ct-census $build" 1
    fi
done
echo ""

# ── 0c. Bundle pairs ──
# Any two of dist/'s bundles compile and run in one program (3.14.11).
echo "── Bundle pairs ──"
if sh "$ROOT/scripts/check-bundle-pairs.sh"; then
    check "bundle-pairs" 0
else
    check "bundle-pairs" 1
fi
echo ""

# ── 1. Test Suite ──
# Twice: the plain build, and the optimized one (3.16.5), which a program built with `cyrius build --release`
# gets of sigil. First the switch must change the smoke's bytes, or the plain build would be tested again.
CYRIUS_RELEASE=0 cyrius build programs/smoke.cyr "$WORK/plain" >/dev/null 2>&1 || true
CYRIUS_RELEASE=1 cyrius build programs/smoke.cyr "$WORK/optimized" >/dev/null 2>&1 || true
if [ -s "$WORK/optimized" ] && ! cmp -s "$WORK/plain" "$WORK/optimized"; then
    check "CYRIUS_RELEASE=1 makes another program" 0
else
    check "CYRIUS_RELEASE=1 makes another program" 1
fi
for release in 0 1; do
echo "── Test Suite (CYRIUS_RELEASE=$release) ──"
for tfile in "$ROOT"/tests/tcyr/*.tcyr; do
    [ -f "$tfile" ] || continue
    name=$(basename "$tfile" .tcyr)
    tmpbin="$WORK/t"
    printf "  %-20s " "$name"
    if CYRIUS_RELEASE=$release cyrius build "$tfile" "$tmpbin" >/dev/null 2>&1; then
        result=$(timeout 120 "$tmpbin" 2>&1 | strings | grep -E "passed.*failed" | tail -1)
        if echo "$result" | grep -q " 0 failed"; then
            echo "$result"
            check "$name" 0
        else
            echo "FAIL: $result"
            check "$name" 1
        fi
    else
        echo "COMPILE FAIL"
        check "$name" 1
    fi
    rm -f "$tmpbin"
done
done
echo ""

# ── 2. Benchmarks ──
echo "── Benchmarks ──"
for bfile in "$ROOT"/tests/bcyr/*.bcyr; do
    [ -f "$bfile" ] || continue
    name=$(basename "$bfile" .bcyr)
    tmpbin="$WORK/b"
    if cyrius build "$bfile" "$tmpbin" >/dev/null 2>&1; then
        brc=0
        timeout 300 "$tmpbin" 2>&1 || brc=$?
        check "bench_$name" "$brc"
    else
        echo "  COMPILE FAIL: $name"
        check "bench_$name" 1
    fi
    rm -f "$tmpbin"
done
echo ""

# ── 3. Fuzz (quick, 5s each) ──
# NOTE: `|| true` used to previously swallow crashes; removed so
# exit codes >= 128 (signal termination) are treated as failures.
# Acceptable exits: 0 (clean), 124 (SIGTERM from timeout).
# The exit code is captured with `|| rc=$?`: under `set -e` a bare
# non-zero command ends the script, so the first harness to outrun its
# budget (fuzz_ed25519 takes ~11 s) aborted the audit with exit 124 and
# no summary — the 124 this block accepts was unreachable. Same for a
# failing bench above. CHANGELOG [3.13.7].
for release in 0 1; do
echo "── Fuzz (5s each, CYRIUS_RELEASE=$release) ──"
for ffile in "$ROOT"/fuzz/*.fcyr; do
    [ -f "$ffile" ] || continue
    name=$(basename "$ffile" .fcyr)
    tmpbin="$WORK/f"
    printf "  %-25s " "$name"
    if CYRIUS_RELEASE=$release cyrius build "$ffile" "$tmpbin" >/dev/null 2>&1; then
        rc=0
        timeout 5 "$tmpbin" >/dev/null 2>&1 || rc=$?
        if [ "$rc" -eq 0 ] || [ "$rc" -eq 124 ]; then
            echo "OK"
            check "$name" 0
        else
            echo "CRASH (exit $rc)"
            check "$name" 1
        fi
    else
        echo "COMPILE FAIL"
        check "$name" 1
    fi
    rm -f "$tmpbin"
done
done
echo ""

# ── Summary ──
echo "═══════════════════════════════════"
printf "  %d passed, %d failed (%d total)\n" "$pass" "$fail" "$total"
echo "═══════════════════════════════════"
[ "$fail" -eq 0 ] || exit 1
