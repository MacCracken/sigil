#!/bin/sh
# ct-rsa-trace.sh — RSA signing must execute the same instructions whatever the key (3.14.2,
# architecture note 006).
#
# Runs tests/ct_rsa_trace.cyr under qemu-x86_64 one instruction at a time and compares the whole
# sequence of executed addresses between two keys and two messages, for PKCS#1 v1.5 and for PSS.
# Left out of the comparison: bn_modinv, which inverts a value blinded with fresh randomness and is
# variable-time by design; and the marker functions and main, which differ by construction.
#
# Run it when src/bignum.cyr or src/rsa.cyr changes, and after a toolchain bump. It takes about
# nine minutes, so CI runs scripts/ct-census.sh instead.
#
# Usage: sh scripts/ct-rsa-trace.sh     exit 0 = identical, 1 = different, 2 = cannot run
set -eu
cd "$(dirname "$0")/.."
for tool in qemu-x86_64 sha256sum mkfifo; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ct-rsa-trace: $tool not found" >&2; exit 2; }
done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-trace.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
if ! CYRIUS_SYMS="$WORK/syms" cyrius build tests/ct_rsa_trace.cyr "$WORK/probe" >"$WORK/log" 2>&1; then
  tail -5 "$WORK/log" >&2; echo "ct-rsa-trace: the build failed" >&2; exit 2
fi
mkfifo "$WORK/fifo"
awk -v out="$WORK" '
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
    if ($2 == "_mark_c") mark[a] = "C"
    if ($2 == "_mark_d") mark[a] = "D"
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
    for (i = 1; i <= 4; i++) {
      r = substr("ABCD", i, 1); if (n[r]) close("sha256sum > " out "/" r)
      dig[r] = ""; if ((getline line < (out "/" r)) > 0) { split(line, t, " "); dig[r] = t[1] }
      printf "%s  %d instructions  %s  (%d in bn_modinv left out)\n", r, n[r], substr(dig[r], 1, 24), cut[r]
    }
    bad = 0
    for (i = 1; i <= 3; i += 2) {
      x = substr("ABCD", i, 1); y = substr("ABCD", i + 1, 1); what = (i == 1) ? "PKCS#1 v1.5" : "PSS"
      if (n[x] > 1000000 && n[x] == n[y] && dig[x] != "" && dig[x] == dig[y]) { print what ": identical"; continue }
      bad = 1; print "ERROR: " what ": the two keys ran different instructions"
      delete dif; delete touched
      for (pc in seen) if (hits[x, pc] != hits[y, pc]) {
        k = 0; for (j = 1; j <= ns; j++) if ((start[j] "") <= pc && (start[j] "") > (start[k] "")) k = j
        dif[name[k]] += hits[x, pc] - hits[y, pc]; touched[name[k]] = 1
      }
      for (f in touched) printf "   %s: %+d instructions\n", f, dif[f]
    }
    exit bad
  }' "$WORK/syms" "$WORK/fifo" &
AWK=$!
prc=0
qemu-x86_64 -one-insn-per-tb -d exec,nochain -D "$WORK/fifo" "$WORK/probe" || prc=$?
rc=0
wait "$AWK" || rc=$?
[ "$prc" = 0 ] || { echo "ct-rsa-trace: the probe failed (exit $prc)" >&2; exit 2; }
exit "$rc"
