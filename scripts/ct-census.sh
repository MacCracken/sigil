#!/bin/sh
# ct-census.sh — constant-time gate: the branches and divides in sigil's compiled secret-handling
# code must be exactly the reviewed ones in scripts/ct-census.txt (3.14.2, architecture note 006).
#
# WHY THIS EXISTS. A branch on a secret put back into the field code changes no result, so no test
# can see it. This compiles the whole library, disassembles it, and for every function reachable
# from the roots listed in the table (key agreement, signing, the AEAD, hash and compare cores, PEM
# and hex conversion) counts the conditional branches and the divide instructions. It fails when a count differs from the
# table's, when a function calls one the table does not list, when a listed function is no longer
# reached, and on any indirect call. The table can name a "leaf", a call from one given function that
# is neither followed nor counted; the same call from anywhere else is judged like any other.
#
# It does NOT see: table lookups indexed by a secret, operand-dependent instruction timing, or a
# swap of one branch for another that leaves the count alone — read the diff of any function
# listed here. The RSA signing path has a stronger check, scripts/ct-rsa-trace.sh.
#
# Usage:  sh scripts/ct-census.sh [x86_64] [aarch64]     default: both
#         sh scripts/ct-census.sh --print x86_64         the measured rows, to update the table
# Needs binutils' objdump and aarch64-linux-gnu-objdump (OBJDUMP_X86_64 / OBJDUMP_AARCH64 override
# them). A missing tool is an error, never a skip. Exit 0 = matches, 1 = differs, 2 = cannot run.
set -eu
cd "$(dirname "$0")/.."
TABLE=scripts/ct-census.txt
PRINT=0
if [ "${1:-}" = "--print" ]; then PRINT=1; shift; fi
[ $# -gt 0 ] || set -- x86_64 aarch64
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-census.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

rc=0
for arch in "$@"; do
  case "$arch" in
    x86_64)  OD="${OBJDUMP_X86_64:-objdump}"; FLAG="" ;;
    aarch64) OD="${OBJDUMP_AARCH64:-aarch64-linux-gnu-objdump}"; FLAG="--aarch64" ;;
    *) echo "ct-census: unknown architecture '$arch'" >&2; exit 2 ;;
  esac
  command -v "$OD" >/dev/null 2>&1 || { echo "ct-census: $OD not found (binutils for $arch)" >&2; exit 2; }
  rm -f "$WORK/bin" "$WORK/syms"
  # No dead-code elimination, so every function is in the binary whether smoke.cyr calls it or not.
  # shellcheck disable=SC2086
  if ! CYRIUS_DCE=0 CYRIUS_SYMS="$WORK/syms" cyrius build $FLAG programs/smoke.cyr "$WORK/bin" >"$WORK/log" 2>&1; then
    tail -5 "$WORK/log" >&2; echo "ct-census: the $arch build failed" >&2; exit 2
  fi
  [ -s "$WORK/syms" ] || { echo "ct-census: the compiler wrote no symbol map (CYRIUS_SYMS)" >&2; exit 2; }
  "$OD" -d "$WORK/bin" >"$WORK/dis" || { echo "ct-census: $OD failed" >&2; exit 2; }
  awk -v arch="$arch" -v doprint="$PRINT" '
    function norm(h) { sub(/^0x/, "", h); sub(/^0+/, "", h); return h }
    FNR == 1 { file++ }
    # 1: the reviewed table
    file == 1 {
      if ($0 ~ /^[ \t]*(#|$)/) next
      if ($1 == "root") { roots[++nroots] = $2; next }
      if ($1 == "leaf") {
        if (NF != 3) { print "ct-census: leaf " $2 " needs one caller"; badtable = 1 }
        leaf[$3, $2] = 1; next
      }
      if ($2 != "both" && $2 != arch) next
      want[$1] = 1; wb[$1] = $3; wd[$1] = $4; next
    }
    # 2: the compiler symbol map, "address name"
    file == 2 { at[norm($1)] = $2; next }
    # 3: the disassembly, "address:\tbytes\tinstruction"
    {
      n = split($0, f, "\t")
      if (n < 3 || f[1] !~ /^ *[0-9a-f]+:$/) next
      a = f[1]; gsub(/[ :]/, "", a); a = norm(a)
      if (a in at) { cur = at[a]; here[cur] = 1 }
      if (cur == "") next
      ins = f[3]; for (i = 4; i <= n; i++) ins = ins " " f[i]
      m = split(ins, w, /[ \t]+/); op = w[1]; arg = (m > 1) ? w[2] : ""
      if (arch == "x86_64") {
        if ((op ~ /^j/ && op !~ /^jmp/) || op ~ /^loop/) br[cur]++
        else if (op ~ /^i?div[bwlq]?$/) dv[cur]++
        else if (op ~ /^(call|jmp)q?$/) target(op, arg)
      } else {
        if (op ~ /^(b\.[a-z]+|cbn?z|tbn?z)$/) br[cur]++
        else if (op ~ /^[us]div$/) dv[cur]++
        else if (op ~ /^(blr|br)$/) ind[cur]++
        else if (op == "bl" || op == "b") target(op, arg)
      }
    }
    function target(op, arg,   t) {
      if (arg ~ /^\*/) { ind[cur]++; return }
      t = norm(arg)
      if (t in at) { if (at[t] != cur || op ~ /^(call|bl)/) { if (!((cur, at[t]) in seen)) { seen[cur, at[t]] = 1; calls[cur] = calls[cur] " " at[t] } } }
      else if (op ~ /^(call|bl)/) ind[cur]++          # a call into the middle of something
    }
    END {
      if (nroots == 0) { print "ct-census: no roots in the table"; exit 1 }
      for (i = 1; i <= nroots; i++) if (!(roots[i] in q)) { q[roots[i]] = 1; queue[++tail] = roots[i] }
      bad = badtable + 0
      for (head = 1; head <= tail; head++) {
        fn = queue[head]
        if (!(fn in here)) { print "ERROR: " arch ": " fn " is not in the binary"; bad = 1; continue }
        b = br[fn] + 0; d = dv[fn] + 0
        if (doprint) { printf "%-24s %-8s %2d %2d\n", fn, arch, b, d }
        else if (!(fn in want)) {
          print "ERROR: " arch ": " fn " (called by " by[fn] ") is not in the table: " b " branches, " d " divides"; bad = 1
        } else if (b != wb[fn] || d != wd[fn]) {
          print "ERROR: " arch ": " fn " has " b " branches and " d " divides; the table says " wb[fn] " and " wd[fn]; bad = 1
        }
        if (fn in ind) { print "ERROR: " arch ": " fn " makes an indirect call or jump"; bad = 1 }
        k = split(calls[fn], c, " ")
        for (j = 1; j <= k; j++) if ((fn, c[j]) in leaf) met[fn, c[j]] = 1; else if (!(c[j] in q)) { q[c[j]] = 1; by[c[j]] = fn; queue[++tail] = c[j] }
      }
      if (!doprint) for (fn in want) if (!(fn in q)) { print "ERROR: " arch ": " fn " is in the table but nothing reaches it"; bad = 1 }
      for (l in leaf) if (!(l in met)) { split(l, p, SUBSEP); print "ERROR: " arch ": " p[1] " does not call the leaf " p[2]; bad = 1 }
      if (!bad && !doprint) print "ct-census: " arch ": " tail " functions match " nroots " roots'"'"' reviewed counts"
      exit bad
    }' "$TABLE" "$WORK/syms" "$WORK/dis" || rc=1
done
if [ "$rc" != 0 ]; then
  echo "ct-census: the compiled code differs from $TABLE. Check that every new branch and divide" >&2
  echo "depends on public values only, then update the row and its reason (--print shows them)." >&2
fi
exit $rc
