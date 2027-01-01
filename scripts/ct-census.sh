#!/bin/sh
# ct-census.sh — constant-time gate: the branches and divides in sigil's compiled secret-handling
# code must be exactly the reviewed ones in scripts/ct-census.txt (3.14.2, architecture note 006).
#
# WHY THIS EXISTS. A branch on a secret put back into the field code changes no result, so no test
# can see it. This compiles the whole library, disassembles it, and for every function reachable
# from the roots in the table (the public functions that take or make a secret, but for those it names
# as outside) counts the conditional branches and the divide instructions. It fails when a count differs from the table's, when a
# function calls one the table does not list, when a listed function is no longer reached, and on
# any indirect call. The table's header says how a call that gets nothing secret is left out.
#
# It also fails when something is missing from the table (3.15.2): when a function that is not in it
# calls one that is followed or outside (but for "core" ones, which public data goes through too), or
# draws random bytes, or has a parameter named like a secret (SECRETS below); and when anything but the
# callers named there calls an "only" function, which is safe with a public value only.
# Through 3.15.1 nothing asked, and for most algorithms the functions between the public API and the
# inner cores had no row.
#
# It does NOT see: table lookups indexed by a secret; operand-dependent instruction timing other than
# a divide's; a swap of one branch for another that leaves the count alone; what is passed to a call
# the table lists (a secret in place of the public argument); what the outside functions do; a secret
# under another name in a function that calls nothing listed here but core, public or leaf functions;
# code compiled only for macOS or cx. Read the diff of any function listed here. RSA signing has a second check, scripts/ct-rsa-trace.sh.
#
# TWO BUILDS (3.16.5). `cyrius build --release`, or CYRIUS_RELEASE=1, makes an optimized build: the compiler
# writes nearly every function a second time. What a program ships can be either, so both are checked.
# "plain" is the table above. "optimized" takes its roots, its lists and its rows, and a second table beside
# it, scripts/ct-census-optimized.txt, with the functions that have other counts there. In the optimized
# build a loop is tested before it and again at its end, so such a function has one branch more for each of
# its loops, and it fails when one has more branches than the plain build's that do not close a loop. Where
# cyrius makes no optimized code (windows, aarch64) it compares the two builds byte for byte: when they
# differ one day, that target needs rows of its own.
#
# Usage:  sh scripts/ct-census.sh [plain|optimized] [x86_64] [windows] [agnos] [aarch64]
#                                                        default: plain, all four targets
#         sh scripts/ct-census.sh --print [plain|optimized] x86_64
#                                                        the measured rows, to update the table
# x86_64 and aarch64 are the Linux builds; windows and agnos are x86_64 too and share its rows.
# Needs binutils' objdump and aarch64-linux-gnu-objdump (OBJDUMP_X86_64 / OBJDUMP_AARCH64 override
# them). A missing tool is an error, never a skip. Exit 0 = matches, 1 = differs, 2 = cannot run.
set -eu
cd "$(dirname "$0")/.."
TABLE=scripts/ct-census.txt
TABLE2=scripts/ct-census-optimized.txt
PRINT=0
if [ "${1:-}" = "--print" ]; then PRINT=1; shift; fi
BUILD=plain
case "${1:-}" in plain|optimized) BUILD=$1; shift ;; esac
[ $# -gt 0 ] || set -- x86_64 windows agnos aarch64
EXTRA=/dev/null; [ "$BUILD" = plain ] || EXTRA=$TABLE2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sigil-census.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# Parameter names that mean a secret. A function of src/ that has one is in the table.
SECRETS="key sk seed sec secret secret_key parent_secret_key priv private_key prk ikm scalar k d_be k_be"
SECRETS="$SECRETS pwd key_ptr sealing_root rnd round_keys sk_out seed_out d_out key_out priv_out"
SECRETS="$SECRETS password passwd passphrase privkey seckey esk okm token plaintext pt master master_secret"
SECRETS="$SECRETS mac_key enc_key shared_secret"

# "name parameter..." for every function of src/, a list over several lines joined, and "& name" for
# every address taken. Code it could misread stops it: "fn" must open the line (after an attribute at
# most), a parameter list has no parentheses but those of a function type, a string ends in its line.
awk '
  function cannot(m) { print "ct-census: " FILENAME ":" FNR ": " m | "cat >&2"; failed = 1; exit }
  # the line without its comment and attributes, each string and character literal as 0
  function code(s,   o) {
    while (match(s, /["#\047]/)) {
      o = o substr(s, 1, RSTART - 1); s = substr(s, RSTART)
      if (match(s, /^("([^"\\]|\\.)*"|\047([^\\]|\\.)\047)/)) o = o "0"
      else if (match(s, /^#((must_use|pure|io|alloc|naked|inline|regalloc)([ \t]+|$)|(assert|deprecated|pe_import)([ \t(]|$))/)) { }
      else if (s ~ /^#/) return o
      else cannot("a string that goes on in the next line, which this check cannot read")
      s = substr(s, RLENGTH + 1)
    }
    return o s
  }
  { t = code($0); while (sub(/\*fn\([^()]*\)/, "*i64", t)) { }; gsub(/&&/, " ", t); rest = t }
  t ~ /^(pub |public )?fn [A-Za-z_]/ { if (on) cannot("a function inside a parameter list"); l = ""; on = 1; sub(/^(pub |public )?fn /, "", rest); t = rest }
  rest ~ /(^|[^A-Za-z0-9_*])fn([^A-Za-z0-9_]|$)/ { cannot("write a function as \"fn name(\" at the start of its line, for this check") }
  amp && rest ~ /[^ \t]/ { rest = "&" rest; amp = 0 }
  { while (match(rest, /&[ \t]*[A-Za-z_][A-Za-z0-9_]*/)) {
      a = substr(rest, RSTART, RLENGTH); sub(/^&[ \t]*/, "", a); rest = substr(rest, RSTART + RLENGTH)
      if (rest !~ /^[ \t]*\(/) print "& " a          # "a & f(x)" is a call, not an address
    } }
  rest ~ /&[ \t]*$/ { amp = 1 }
  on { l = l t; if (l !~ /\)/) next
       on = 0; sub(/\).*/, "", l); if (l ~ /\(.*\(/) cannot("parentheses inside a parameter list, which this check cannot read")
       gsub(/:[^,]*/, "", l); gsub(/=[^,]*/, "", l); gsub(/[(,]/, " ", l); print l }
  END { exit failed }
' src/*.cyr >"$WORK/fns" || exit 2
[ -s "$WORK/fns" ] || { echo "ct-census: no functions found in src/" >&2; exit 2; }

# compile <0 or 1, optimized> <output>: the whole library for $target. No dead-code elimination, so every
# function is in the binary whether smoke.cyr calls it or not.
compile() {
  # shellcheck disable=SC2086
  if ! CYRIUS_RELEASE="$1" CYRIUS_DCE=0 CYRIUS_SYMS="$WORK/syms" cyrius build $FLAG programs/smoke.cyr "$2" >"$WORK/log" 2>&1; then
    tail -5 "$WORK/log" >&2; echo "ct-census: the $target build failed" >&2; exit 2
  fi
}

rc=0
for target in "$@"; do
  arch=x86_64
  case "$target" in
    x86_64)  FLAG="" ;;
    windows) FLAG="--win" ;;
    agnos)   FLAG="--agnos" ;;
    aarch64) FLAG="--aarch64"; arch=aarch64 ;;
    *) echo "ct-census: unknown target '$target'" >&2; exit 2 ;;
  esac
  if [ "$arch" = aarch64 ]; then OD="${OBJDUMP_AARCH64:-aarch64-linux-gnu-objdump}"; else OD="${OBJDUMP_X86_64:-objdump}"; fi
  command -v "$OD" >/dev/null 2>&1 || { echo "ct-census: $OD not found (binutils for $arch)" >&2; exit 2; }
  rm -f "$WORK/bin" "$WORK/plain" "$WORK/syms"
  compile 0 "$WORK/plain"
  if [ "$BUILD" = plain ]; then mv "$WORK/plain" "$WORK/bin"
  else
    rm -f "$WORK/syms"
    compile 1 "$WORK/bin"
    same=0; cmp -s "$WORK/plain" "$WORK/bin" && same=1
    case "$target" in
      windows|aarch64)
        if [ "$same" = 1 ]; then echo "ct-census: $target: the optimized build is the plain one, byte for byte"
        else echo "ERROR: $target: cyrius makes optimized code for it now, and $TABLE2 has no rows for that"; rc=1; fi
        continue ;;
    esac
    if [ "$same" = 1 ]; then
      echo "ERROR: $target: CYRIUS_RELEASE=1 changes nothing, so this would check the plain build twice"; rc=1; continue
    fi
  fi
  [ -s "$WORK/syms" ] || { echo "ct-census: the compiler wrote no symbol map (CYRIUS_SYMS)" >&2; exit 2; }
  "$OD" -d "$WORK/bin" >"$WORK/dis" || { echo "ct-census: $OD failed" >&2; exit 2; }
  LC_ALL=C awk -v arch="$arch" -v target="$target" -v doprint="$PRINT" -v secrets="$SECRETS" -v build="$BUILD" '
    function norm(h) { sub(/^0x/, "", h); sub(/^0+/, "", h); return h }
    function bad_table(m) { print "ct-census: " m; badtable = 1 }
    function error(m) { print "ERROR: " target ": " m; bad = 1 }
    # "function:2" is two calls, "function" is one
    function times(w,   p) { split(w, p, ":"); word = p[1]; if (w !~ /^[A-Za-z_0-9*]+(:[1-9][0-9]*)?$/) bad_table("cannot read: " w); return (p[2] == "") ? 1 : p[2] + 0 }
    # whether address t is a or stands before it; both as norm() leaves them
    function upto(t, a) { return length(t) < length(a) || (length(t) == length(a) && (t "") <= (a "")) }
    BEGIN { n = split(secrets, f, " "); for (i = 1; i <= n; i++) secret[f[i]] = 1 }
    # "file" is set between the files below
    # 1: the functions of src/ and their parameters, and the names whose address is taken
    file == 1 && $1 == "&" { addr[$2] = 1; next }
    file == 1 { nfn++; name[nfn] = $1; np[$1] = NF - 1; for (i = 2; i <= NF; i++) if ($i in secret) takes[$1] = $i; next }
    # 2: the reviewed table
    file == 2 {
      if ($0 ~ /^[ \t]*(#|$)/) next
      if ($1 ~ /^(root|core|random)$/) {
        if (NF < 2) bad_table($1 " needs a function")
        for (i = 2; i <= NF; i++) {
          if ($1 == "random") { ask[$i] = "draws random bytes with "; continue }
          if ($i in list) bad_table($i " is listed twice"); list[$i] = $1
          start[++nstart] = $i; if ($1 == "root") nroots++
        }
        next
      }
      if ($1 == "leaf") {
        if (NF < 3) bad_table("leaf needs a caller and a function")
        for (i = 3; i <= NF; i++) {
          n = times($i); if (($2, word) in leaf) bad_table("leaf " $2 " " word " is there twice"); leaf[$2, word] = n
          if ($2 == "*" && !(word in np && np[word] == 0)) bad_table("leaf * " $i ": only a function of src/ without parameters")
        }
        next
      }
      if ($1 == "only") {
        if (NF < 2) bad_table("only needs a function")
        only[$2] = 1; for (i = 3; i <= NF; i++) { n = times($i); allow[word, $2] = n }
        next
      }
      if ($1 == "outside" || $1 == "public") {
        if (NF < 3) bad_table($1 " " $2 " needs a reason")
        n = split($2, f, ",")
        for (i = 1; i <= n; i++) {
          if (f[i] in list) bad_table(f[i] " is listed twice"); list[f[i]] = $1
          waived[f[i]] = $1; if ($1 == "outside") ask[f[i]] = "calls the outside function "
        }
        next
      }
      if ($2 != "both" && $2 != "x86_64" && $2 != "aarch64") bad_table("cannot read: " $0)
      if ($2 != "both" && $2 != arch) next
      if (NF < 5) bad_table($1 " needs a reason, or -")
      if ($1 in want) bad_table($1 " has two rows")
      want[$1] = 1; wb[$1] = pb[$1] = $3; wd[$1] = $4; next
    }
    # 3: the optimized table: a row replaces the count of the row that the function has above
    file == 3 {
      if ($0 ~ /^[ \t]*(#|$)/) next
      if ($2 != "both" && $2 != "x86_64" && $2 != "aarch64") bad_table("cannot read: " $0)
      if ($2 != "both" && $2 != arch) next
      if (NF < 5) bad_table($1 " needs a reason in the optimized table")
      if (!($1 in want)) { bad_table($1 " is in the optimized table and has no plain row"); next }
      if ($1 in two) bad_table($1 " has two rows in the optimized table")
      if (wb[$1] == $3 && wd[$1] == $4) bad_table($1 " has the plain counts in the optimized table: remove it")
      two[$1] = 1; wb[$1] = $3; wd[$1] = $4; next
    }
    # 4: the compiler symbol map, "address name"
    file == 4 { at[norm($1)] = $2; next }
    # 5: the disassembly, "address:\tbytes\tinstruction"
    {
      n = split($0, f, "\t")
      if (n < 3 || f[1] !~ /^ *[0-9a-f]+:$/) next
      a = f[1]; gsub(/[ :]/, "", a); a = norm(a)
      if (a in at) { cur = at[a]; here[cur] = 1 }
      if (cur == "") next
      ins = f[3]; for (i = 4; i <= n; i++) ins = ins " " f[i]
      m = split(ins, w, /[ \t]+/); op = w[1]; arg = (m > 1) ? w[2] : ""
      if (arch == "x86_64") {
        if (target == "windows" && op == "jbe" && last ~ /^cmp[ \t]+%r11,%rsp/ && !probed[cur]++) { }     # the stack probe every frame there begins with
        else if ((op ~ /^j/ && op !~ /^jmp/) || op ~ /^loop/) { br[cur]++; if (upto(norm(arg), a)) closes[cur]++ }
        else if (op ~ /^(i?div[bwlq]?|v?(div|sqrt)[sp][sd])$/) dv[cur]++
        else if (op ~ /^(call|jmp)q?$/) goes(op, arg)
        last = ins
      } else {
        if (op ~ /^(b\.[a-z]+|cbn?z|tbn?z)$/) br[cur]++
        else if (op ~ /^([us]div|f(div|sqrt))$/) dv[cur]++
        else if (op ~ /^(blr|br)$/) ind[cur]++
        else if (op == "bl" || op == "b") goes(op, arg)
      }
    }
    function goes(op, arg,   t) {
      if (arg ~ /^\*/) { ind[cur]++; return }
      t = norm(arg)
      if (t in at) { if ((at[t] != cur || op ~ /^(call|bl)/) && !ncall[cur, at[t]]++) calls[cur] = calls[cur] " " at[t] }
      else if (op ~ /^(call|bl)/) ind[cur]++          # a call into the middle of something
    }
    END {
      if (nroots == 0) { print "ct-census: no roots in the table"; exit 1 }
      for (i = 1; i <= nstart; i++) if (!(start[i] in q)) { q[start[i]] = 1; by[start[i]] = "the table"; queue[++tail] = start[i] }
      bad = badtable + 0
      for (head = 1; head <= tail; head++) {
        fn = queue[head]
        if (!(fn in here)) { error(fn " is not in the binary"); continue }
        b = br[fn] + 0; d = dv[fn] + 0
        if (doprint) { printf "%-24s %-8s %2d %2d", fn, arch, b, d; printf (build == "plain") ? "\n" : "  %d close a loop\n", closes[fn] }
        else if (!(fn in want)) error(fn " (called by " by[fn] ") is not in the table: " b " branches, " d " divides")
        else if (b != wb[fn] || d != wd[fn]) error(fn " has " b " branches and " d " divides; the table says " wb[fn] " and " wd[fn])
        if (build == "optimized" && (fn in want) && b - closes[fn] > pb[fn]) error(fn " has " b - closes[fn] " branches that close no loop; the plain build has " pb[fn] + 0)
        if (fn in ind) error(fn " makes an indirect call or jump")
        k = split(calls[fn], c, " ")
        for (j = 1; j <= k; j++) {
          m = ncall[fn, c[j]]
          if ((fn, c[j]) in leaf) {
            met[fn, c[j]] = 1
            if (m != leaf[fn, c[j]]) error(fn " calls the leaf " c[j] " " m " times; the table says " leaf[fn, c[j]])
            continue
          }
          if (("*", c[j]) in leaf) { met["*", c[j]] = 1; continue }
          if (!(c[j] in q)) { q[c[j]] = 1; by[c[j]] = fn; queue[++tail] = c[j] }
        }
      }
      if (doprint) exit bad
      for (fn in calls) {
        k = split(calls[fn], c, " ")
        for (j = 1; j <= k; j++) if (c[j] in only) {
          met[fn, c[j]] = 1; m = ncall[fn, c[j]]
          if (!((fn, c[j]) in allow)) error(fn " calls " c[j] ", which is safe with a public value only, and is not among its callers in the table")
          else if (m != allow[fn, c[j]]) error(fn " calls " c[j] " " m " times; the table says " allow[fn, c[j]])
        }
      }
      for (fn in want) if (!(fn in q)) error(fn " is in the table but nothing reaches it")
      for (l in leaf) if (!(l in met)) { split(l, p, SUBSEP); error((p[1] == "*" ? "nothing here calls" : p[1] " does not call") " the leaf " p[2]) }
      for (l in allow) if (!(l in met)) { split(l, p, SUBSEP); error(p[1] " does not call " p[2] ", as the table says") }

      # What the table leaves out. Whatever calls a function that has a row is asked about, unless
      # that function is "core".
      for (fn in q) if (list[fn] != "core") ask[fn] = "calls the covered function "
      for (fn in calls) if (!(fn in q)) {
        k = split(calls[fn], c, " ")
        for (j = 1; j <= k; j++) if (c[j] in ask) {
          why[fn] = 1
          if (!(fn in waived)) error(fn " " ask[c[j]] c[j] " and is not in the table")
        }
      }
      for (i = 1; i <= nfn; i++) if (name[i] in takes && !(name[i] in q)) {
        why[name[i]] = 1
        if (!(name[i] in waived)) error(name[i] " takes \"" takes[name[i]] "\" and is not in the table")
      }
      for (fn in waived) {
        if (fn in q) error(fn " is " waived[fn] ", but the roots reach it")
        else if (!(fn in here)) error(fn " is " waived[fn] ", but not in the binary")
        else if (waived[fn] == "public" && !(fn in why)) error(fn " is public, but nothing asks about it: remove it")
      }
      for (fn in only) ask[fn] = ""          # these too must exist, and be called by name
      for (fn in ask) {
        if (!(fn in here)) error(fn " is not in the binary")
        if (fn in addr) error("src/ takes the address of " fn ", so this check cannot see who calls it")
      }
      if (!bad) {
        n = 0; for (fn in two) n++
        print "ct-census: " target ((build == "plain") ? "" : ", optimized") ": " tail " functions match the reviewed counts, from " nroots " roots" ((build == "plain") ? "" : "; " n " have branches of their own there")
      }
      exit bad
    }' file=1 "$WORK/fns" file=2 "$TABLE" file=3 "$EXTRA" file=4 "$WORK/syms" file=5 "$WORK/dis" || rc=1
done
if [ "$rc" != 0 ]; then
  echo "ct-census: the compiled code differs from $([ "$BUILD" = plain ] || echo "$TABLE2 or ")$TABLE. Check that every new branch and divide" >&2
  echo "depends on public values only, then update the row and its reason (--print shows them)." >&2
fi
exit $rc
