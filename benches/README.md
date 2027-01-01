# Benchmark history

`history.csv` is the append-only performance record. One row per
`(timestamp, label, benchmark, estimate, unit)`. It is the baseline
`CONTRIBUTING.md` requires a speed-up claim to be measured against, and a
regression against it is a release blocker.

## Label convention

A label names the change being measured, prefixed with the version that
shipped it — `v3.7.17-karatsuba`, `v3.9.6-auto-banking`,
`v3.12.2-native-mul-pub-modexp`.

Two shapes carry a *comparison* rather than a point measurement:

- **`<benchmark>_<something>_baseline`** — the before-value for an A/B
  measured in the same session, e.g.
  `ecdsa_p256_verify_schoolbook_baseline` alongside `ecdsa_p256_verify` in
  the `v3.7.17-karatsuba` block.
- **`v<version>-baseline-<prior>`** — a whole *block* of before-values, used
  when a release changes many benchmarks at once. `v3.12.2-baseline-3.12.1`
  holds the 3.12.1 numbers re-measured **on the same host at the same
  toolchain pin (6.5.3)** as the 3.12.2 rows, with each benchmark suffixed
  `_3121_baseline`. That is what makes 3.12.2's speed-up factors derivable
  from this file instead of merely asserted in the CHANGELOG — and it
  isolates the source change from the toolchain bump, which landed in the
  same release.

- **`…-optimized-…`** (since 3.16.5) — the same source and pin, built with `CYRIUS_RELEASE=1`, which is what
  `cyrius build --release` sets. A label without it is the plain build.

## The optimized build

User instructions and time of one call in three builds: the last release on its pin, this one plain, and this one
optimized (cyrius 6.8.8, x86_64). One core of an AMD Ryzen AI 9 HX PRO 370. The times are the best of twelve runs with the
builds in turns, on a machine that did other work too. The instructions (`perf stat -e instructions:u`) were counted in
runs of one and of two times the calls, and the difference divided by the calls; a second count gave the same to 0.1 %.

| | 3.16.4, cyrius 6.8.7 | 3.16.5 | 3.16.5, optimized |
|---|--:|--:|--:|
| ECDSA P-256, sign | 20.2 M · 684 µs | 18.0 M · 624 µs | 11.9 M · 394 µs |
| ECDSA P-256, verify | 17.6 M · 591 µs | 15.8 M · 535 µs | 10.6 M · 345 µs |
| Ed25519, sign | 4.85 M · 184 µs | 4.45 M · 172 µs | 2.98 M · 128 µs |
| Ed25519, verify | 7.44 M · 304 µs | 6.75 M · 282 µs | 5.32 M · 230 µs |
| ML-DSA-65, sign | 17.6 M · 551 µs | 14.9 M · 503 µs | 7.60 M · 289 µs |
| ML-DSA-65, verify | 9.32 M · 307 µs | 7.66 M · 277 µs | 4.00 M · 155 µs |
| RSA-2048, sign | 212 M · 7.02 ms | 186 M · 6.35 ms | 133 M · 4.35 ms |
| RSA-2048, verify | 4.72 M · 163 µs | 4.12 M · 144 µs | 2.98 M · 94 µs |
| A chain of four real certificates | 127 M · 4.40 ms | 113 M · 3.99 ms | 77.5 M · 2.49 ms |
| ChaCha20-Poly1305, 1 KB | 130 k · 5.7 µs | 123 k · 5.6 µs | 111 k · 4.0 µs |
| AES-256-GCM, 1 KB, with AES-NI | 49 k · 2.8 µs | 45 k · 2.7 µs | 27 k · 2.2 µs |
| SHA-256, 4 KB, with SHA-NI | 16.9 k · 2.3 µs | 16.6 k · 2.3 µs | 15.8 k · 2.2 µs |

Over all 60 benchmarks, in `history.csv` under `v3.16.5-…`: the plain build takes 7 % less time than 3.16.4 (geometric mean), the
optimized one 33 % less. aarch64, riscv64 and Windows have no optimized build, and were not timed.

## Honest gaps

**There are no 3.10.x or 3.11.x rows.** Those releases did not record
benchmark runs. The gap is left as-is rather than back-filled: inventing
numbers for runs that never happened would corrupt exactly the baseline this
file exists to be. It is tracked in
[`docs/development/roadmap.md`](../docs/development/roadmap.md); fill forward
only.

Comparing across labels from different releases is only meaningful when the
host and toolchain pin match. When in doubt, re-measure both sides — which is
what the `v<version>-baseline-<prior>` shape exists to make routine.

**The machine changed between the 3.14.7 and the 3.15.0 rows.** The 3.15.0 block is from a new development machine (AMD Ryzen AI 9
HX PRO 370), on which 3.14.11 runs in about half the time the 3.14.7 rows show. Compare 3.15.0 with
`v3.15.0-baseline-3.14.11-pin-6.8.0-min-of-6`, measured in alternation with it, and never with the rows above that.
