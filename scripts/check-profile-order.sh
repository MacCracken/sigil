#!/bin/sh
# check-profile-order.sh — every [lib.<profile>] module list in cyrius.cyml must be a
# subsequence of [lib]'s (same modules, same order). 3.14.1, audit SWEEP-14: the authenticode
# profile had hmac.cyr before hex.cyr, against the order its own comment promised.
# Usage: sh scripts/check-profile-order.sh   (exit 0 = all in order, 1 = not)
set -eu
cd "$(dirname "$0")/.."
awk '
  /^\[/ { sec = $0; next }
  /^[ \t]*"src\/[^"]+"/ {
    m = $0; sub(/^[ \t]*"/, "", m); sub(/".*/, "", m)
    if (sec == "[lib]") { pos[m] = ++n }
    else if (sec ~ /^\[lib\./) { c[sec]++; list[sec, c[sec]] = m; seen[sec] = 1 }
  }
  END {
    bad = 0; k = 0
    for (s in seen) {
      k++; last = 0
      for (i = 1; i <= c[s]; i++) {
        m = list[s, i]
        if (!(m in pos)) { print "ERROR: " s ": " m " is not in [lib]"; bad = 1 }
        else if (pos[m] <= last) { print "ERROR: " s ": " m " is out of [lib] order"; bad = 1 }
        else last = pos[m]
      }
    }
    if (n == 0 || k == 0) { print "ERROR: no [lib] module lists found in cyrius.cyml"; bad = 1 }
    if (!bad) print k " profiles follow [lib] order"
    exit bad
  }' cyrius.cyml
