# `sha512` runs at about 19 MB/s, so Ed25519 over a large file takes seconds per 100 MB: anukulana spends ~54 s signing and ~27 s verifying one GPT-2

**Status:** ✅ **RESOLVED in 3.14.0.**
**Placement:** unpinned.
**Discovered:** 2026-11-09, by anukulana's 1.5.0 `convert` timings, re-measured at anukulana 1.6.1.
**Severity:** Low–Medium. Performance only; no wrong answers. It is most of the wall time of every
signed model file anukulana writes or loads, and it grows linearly with the model.
**Affects:** sigil 3.13.15, the tag tula 1.6.1 pins and cyrius 6.7.18 bundles. Measured on AMD Ryzen 7
5800H (Zen 3), x86_64 Linux. aarch64 was not measured.

## Summary

anukulana signs every file it writes, through tula's `tula_builder_write_file_signed`, and verifies
every file it loads (`tula_verify_required`; an unsigned file is refused). Ed25519 hashes the whole
message with SHA-512: twice to sign (`r = H(prefix ‖ M)`, then `k = H(R ‖ A ‖ M)`) and once to
verify. For a model file the message is hundreds of megabytes, so SHA-512's throughput sets the cost.

Measured over a 64 MiB buffer, one run each:

| Call | 64 MiB | Throughput |
|---|---:|---:|
| `sha512` | 3.54 s | **19 MB/s** |
| `sha256` (SHA-NI path) | 0.21 s | 319 MB/s |
| `ed25519_sign` | 7.06 s | 9.5 MB/s (two SHA-512 passes) |
| `ed25519_verify` | 3.51 s | 19 MB/s (one pass) |

`sha512` is about 17× slower than `sha256` here. Part of that is SHA-NI, which Zen 3 has for SHA-256
only. But a scalar SHA-512 does 80 rounds of 64-bit operations per 128-byte block, and usually runs
near or above scalar SHA-256's speed per byte. So the gap looks like implementation overhead rather
than the algorithm. sigil's code was not profiled for this filing.

## Consumer impact (anukulana 1.6.1, GPT-2 small)

- **`convert` of the F32 checkpoint (497.8 MB):** about 80 s, of which about 54 s is signing.
  Reloading to check the result adds about 27 s of verification.
- **`gpt2-load` of that file:** 28.5 s, of which about 27 s is verification. The forward and the
  check take about 1.5 s.
- **A packed Q8_0 file (134.9 MB):** `convert` 25.4 s, `gpt2-load` 10.6 s. Both are still mostly
  SHA-512.
- **Scaling:** at 19 MB/s, a 1.1B-parameter model stored as F32 (4.4 GB) would take about 8 minutes
  to sign and 4 to verify, on every load.

anukulana carries no workaround and will not fork the hash. Its roadmap lists a "digest-pinned
load" as an alternative, which would accept a file on a caller-pinned SHA-256 instead of verifying
the signature. That changes the trust model, so it is the maintainer's call, and a faster `sha512`
would make it unnecessary.

## Reproduction

The timing loop anukulana used (any tree that includes sigil's bundle and the stdlib's `chrono`):

```cyrius
var n = 64 * 1024 * 1024;
var buf = mmap_anon(n);
var i = 0;
while (i < n) { store64(buf + i, i * 2654435761); i = i + 8; }
var out = alloc(64);
var t0 = clock_now_ns();
sha512(buf, n, out);
var t1 = clock_now_ns();          # (t1 - t0) ns for 64 MiB
```

The same loop around `sha256`, `ed25519_sign(sk, buf, n, sig)` and `ed25519_verify(pk, buf, n, sig)`
gives the other rows.

## Ask

1. **A faster `sha512`, with digests unchanged.** A hash has exactly one correct output, so any speed-up is
   bit-identical by definition, and the existing test vectors hold it. A reasonable target is
   scalar SHA-256's speed per byte (not measured here). Signing and verifying would then speed up
   by the same factor, since SHA-512 is nearly all of their cost on a large message.
2. If sigil keeps a performance table, adding SHA-512 throughput to it would let consumers size
   signed files.

What this does **not** ask for: Ed25519ph (prehashed Ed25519) or any change to the signature
scheme. That would change every signature, so it is tula's format decision, not a speed fix.

## Resolution (3.14.0)

**Ask 1 — a faster `sha512`, digests unchanged — done.** The compression was making ~1,200 function
calls per 128-byte block (`sha512_bsig0/1`, `sha512_ch`, `sha512_maj`, each `_sha512_rotr`), loading
the block a byte at a time, wiping the schedule a byte at a time, and copying every input block into
the context before compressing it. `_sha512_compress` (new) inlines the sigmas as shift pairs, uses
the identities Ch = g ^ (e & (f ^ g)) and Maj = (a & b) | (c & (a | b)), unrolls eight rounds per
loop trip so the working variables rotate by name, reads and byte-swaps a word at a time, compresses
whole input blocks in place, and wipes the schedule with `_sigil_wipe64`. The schedule is a 640-byte
stack array (it was carved 64 ways per crypto lane, 40,960 B, until the same release retired the
lanes). Digests are unchanged: `tests/tcyr/sha512.tcyr` grew 3 → 25 rows (FIPS 180-4 two-block and
one-million-'a', every padding boundary, unaligned input, every split and chunk size), and every
Ed25519 / SHA-384 / HMAC vector holds.

Measured A/B against 3.13.15 at the same pin (cyrius 6.7.18), x86_64 dev host, best of several
runs (the host ran other work at load average 10–30): SHA-512 over 16 MiB **16 → 68 MB/s**; over
a 16 MiB message `ed25519_sign` **5,709 → 1,147 ms**, `ed25519_verify` **2,737 → 680 ms**. Software
SHA-256 on this host runs ~8 MB/s, so the issue's target ("scalar SHA-256's speed per byte") is
passed; SHA-NI SHA-256 is still faster. aarch64 was not measured.

**Ask 2 — a performance table row.** `sha512_4kb` is in `tests/bcyr/sigil.bcyr` and
`benches/history.csv` (3.14.0 rows: bench min 517.7 → 146.7 µs, A/B).
