#!/bin/sh
# ct-rsa-trace.sh — RSA signing must execute the same instructions whatever the key (3.14.2,
# architecture note 006).
#
# Runs tests/ct_rsa_trace.cyr under qemu-x86_64 one instruction at a time and compares the whole
# sequence of executed addresses between two keys and two messages, for PKCS#1 v1.5, for PSS, and
# for a key without CRT parameters. One key of each of these pairs has private numbers a byte short.
# A fourth pair makes 32 signatures a key, with 128-bit keys: blinding makes most branches taken once a
# signature a coin toss, which one signature a key often misses. A branch that goes one way in all but a
# few percent of signatures can still be missed.
# Left out of the comparison: bn_modinv, which is variable-time by design and inverts a value blinded
# with fresh randomness (the trace cannot see whether it still is, so the source is checked for that);
# and the marker functions and main, which differ by construction.
# It does NOT compare the data addresses: a load or store whose address depends on a secret passes, as
# it passes scripts/ct-census.sh. Read the diff for those.
#
# CI runs it (the rsa-trace job, 3.15.0). Run it here first when src/bignum.cyr or
# src/rsa.cyr changes, and after a toolchain bump. The four pairs run side by side and take about a
# minute and a half on four cores.
#
# Usage: sh scripts/ct-rsa-trace.sh     exit 0 = identical, 1 = different, or bn_modinv is called
# in another way than below, 2 = cannot run
set -eu
cd "$(dirname "$0")/.."
for tool in qemu-x86_64 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ct-rsa-trace: $tool not found" >&2; exit 2; }
done
# Every line of src/ that names bn_modinv, but its definition and comments, with the file and the four
# lines of code before it: one call, on r times a second factor b that was drawn just before. The text
# is compared, so a rename there fails too: see that the input is still blinded, then update it here.
want='src/rsa.cyr
if (_sigil_random_fill(rand, nlen) != 0) { _rsa_blind_scrub(rand, raw, bm, t1, t2, one); return 0 - 1; }
bn_from_be(raw, limbs, rand, nlen);
_bn_mont_mul(bm, raw, r2n, n, n0, limbs);
_bn_mont_mul(t1, r_out, bm, n, n0, limbs);
if (bn_modinv(t2, t1, n, limbs) == 0) { ok = 1; }'
have=$(awk 'NF == 0 || $1 ~ /^#/ || /^fn bn_modinv\(/ { next }
  { $1 = $1 }
  /bn_modinv/ { print FILENAME; print d; print c; print b; print a; print }
  { d = c; c = b; b = a; a = $0 }' src/*.cyr)
if [ "$have" != "$want" ]; then
  echo "ERROR: bn_modinv is variable-time and may invert only r times a fresh b. In src/ it is now used so:"
  printf '%s\n' "$have"; exit 1
fi
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-trace.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
if ! CYRIUS_SYMS="$WORK/syms" cyrius build tests/ct_rsa_trace.cyr "$WORK/probe" >"$WORK/log" 2>&1; then
  tail -5 "$WORK/log" >&2; echo "ct-rsa-trace: the build failed" >&2; exit 2
fi
# trace <n> <name>: pair n of the probe, its report on stdout. Returns 0, 1 or 2 as above.
trace() {
W="$WORK/$1"
mkdir "$W" || return 2
arc=0
# A plain pipe, so that neither side waits for one that never came up. The probe prints nothing.
{ qemu-x86_64 -one-insn-per-tb -d exec,nochain -D /dev/stdout "$WORK/probe" "$1" || echo $? >"$W/prc"; } |
awk -v out="$W" -v what="$2" '
  function isaddr(s) { return s ~ /^[0-9a-f]+$/ }
  function pad(s) { while (length(s) < 16) s = "0" s; return s }
  # s + 5 for a 16-digit hex string: the return address of the 5-byte call at s
  function plus5(s,   i, d, c, r, H) {
    H = "0123456789abcdef"; c = 5; r = ""
    for (i = 16; i >= 1; i--) { d = index(H, substr(s, i, 1)) - 1 + c; c = (d > 15); if (c) d -= 16; r = substr(H, d + 1, 1) r }
    return r
  }
  # 1: the symbol map, "address name"
  FNR == NR {
    a = pad($1); name[++ns] = $2; start[ns] = a
    if ($2 == "_mark_a") mark[a] = "A"
    if ($2 == "_mark_b") mark[a] = "B"
    if ($2 == "bn_modinv") inv = a
    if ($2 == "main") mainlo = a ""
    next
  }
  # 2: qemu -d exec, "Trace 0: 0x... [flags/pc/...]"
  FNR == 1 { FS = "/"; $0 = $0 }
  NF >= 3 {
    pc = $2 ""
    if (pc in mark) {
      bank()
      region = mark[pc]
      if (region == "A" && ++as > 1) region = ""
      if (region != "") cmd = "sha256sum > " out "/" region
      inmark = 1; prev = pc; next
    }
    if (region == "") { prev = pc; next }
    if (skip != "") { if (pc != skip) { cut[region]++; next } skip = "" }
    if (pc >= mainlo) { inmark = 0; prev = pc; next }   # main is the last function in the image
    if (inmark) { prev = pc; next }                     # the rest of the marker itself
    if (pc == inv) { skip = plus5(prev); cut[region]++; next }
    print pc | cmd
    h[pc]++; prev = pc
  }
  # Files the region just left: its count per address, and its total.
  function bank(   a) {
    if (region == "") return
    for (a in h) { hits[region, a] = h[a]; n[region] += h[a]; seen[a] = 1 }
    delete h
  }
  END {
    for (i = 1; i <= 2; i++) {
      r = substr("AB", i, 1); if (n[r]) close("sha256sum > " out "/" r)
      dig[r] = ""; if ((getline line < (out "/" r)) > 0) { split(line, t, " "); dig[r] = t[1] }
      printf "%s %s  %d instructions  %s  (%d in bn_modinv left out)\n", what, r, n[r], substr(dig[r], 1, 24), cut[r]
    }
    bad = 0; x = "A"; y = "B"
    if (n[x] <= 1000000 || n[y] <= 1000000 || dig[x] == "" || dig[y] == "") {
      bad = 2; print "ERROR: " what ": no full trace of both keys, so nothing was compared"
    } else if (n[x] == n[y] && dig[x] == dig[y]) print what ": identical"
    else {
      bad = 1; print "ERROR: " what ": the two keys ran different instructions"
      for (pc in seen) if (hits[x, pc] != hits[y, pc]) {
        k = 0; for (j = 1; j <= ns; j++) if ((start[j] "") <= pc && (start[j] "") > (start[k] "")) k = j
        dif[name[k]] += hits[x, pc] - hits[y, pc]; touched[name[k]] = 1
      }
      k = 0; for (f in touched) { k++; printf "   %s: %+d instructions\n", f, dif[f] }
      if (!k && dig[x] != dig[y]) print "   each address ran as often for both keys, in another order: run this again to see where"
    }
    exit bad
  }' "$WORK/syms" - || arc=$?
[ ! -e "$W/prc" ] || { echo "ct-rsa-trace: the probe failed on $2 (exit $(cat "$W/prc"))" >&2; return 2; }
return "$arc"
}
trace 1 "PKCS#1 v1.5" >"$WORK/1.out" & P1=$!
trace 2 "PSS" >"$WORK/2.out" & P2=$!
trace 3 "PKCS#1 v1.5 without CRT" >"$WORK/3.out" & P3=$!
trace 4 "32 small signatures" >"$WORK/4.out" & P4=$!
rc=0
for p in $P1 $P2 $P3 $P4; do
  one=0
  wait "$p" || one=$?
  if [ "$one" -gt "$rc" ]; then rc=$one; fi
done
cat "$WORK/1.out" "$WORK/2.out" "$WORK/3.out" "$WORK/4.out" || rc=2
exit "$rc"
