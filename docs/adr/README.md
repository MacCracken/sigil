# Architecture Decision Records

Decisions about sigil — what we chose, the context, and the
consequences we accept. Use these when a future reader would
reasonably ask *"why did we do it this way?"*

## Conventions

- **Filename**: `NNNN-kebab-case-title.md`, zero-padded to four
  digits. **Never renumber.**
- **One decision per ADR.** If a decision supersedes a prior
  one, add a new ADR and set the old one's status to
  `Superseded by NNNN`.
- **Status lifecycle**: `Proposed` → `Accepted` → (optionally)
  `Superseded` or `Deprecated`.
- Use [`template.md`](template.md) as the starting point.

## ADR vs. architecture note vs. guide

| Kind | Lives in | Answers |
|---|---|---|
| ADR | `docs/adr/` | *Why did we choose X over Y?* |
| Architecture note | `docs/architecture/` | *What non-obvious constraint is true about the code?* |
| Guide | `docs/guides/` | *How do I do X?* |

## When to write an ADR

- Competing approaches with real trade-offs.
- Adopting or rejecting a dependency.
- Changing a public API.
- Accepting a performance or portability trade-off.
- Deliberately leaving an attractive path on the table (e.g.
  deferring a refactor to a future cycle for a documented
  reason).

If the decision could credibly have gone the other way, write
the ADR. Commit messages don't survive the long arc; ADRs do.

## Index

- [0001 — Retain `_sigil_batch_mutex` until caller-scratch lands](0001-retain-batch-mutex-until-caller-scratch.md) — why 3.3 shipped as a cleanup-only cycle and the parallel-verify mutex drop is queued for 3.5. *(Superseded at 3.6.0: the mutex was dropped.)*
- [0002 — ML-DSA-65 ships behind `-D SIGIL_PQC`](0002-mldsa-cmdline-gate.md) — why PQC is opt-in instead of default-on, and what triggers the flip. *(Superseded at 3.7.6: PQC is default-on.)*
- [0003 — Per-call bump-alloc drift in `*_verify_full` orchestrators is acceptable until 3.6](0003-bump-alloc-drift-acceptable-until-3-6.md) — why the seven open LOW findings are batched into one closure rather than fixed incrementally. *(Closed: floor cleared 8→0 at 3.7.3.)*
- [0004 — Per-lane zeroization for banked crypto arrays](0004-per-lane-zeroization-for-banked-crypto-arrays.md) — why banked scratch is plain `var` + per-lane `memset`, never `secret var` (the 3.8.0 cross-lane clobber). *(Superseded by 0010 at 3.14.0.)*
- [0005 — Keep Karatsuba `u256_mul_full`, retain schoolbook as the KAT oracle](0005-keep-karatsuba-u256-mul-full.md) — why a measured ~3–4% on the verify hot path is kept despite under-delivering vs. theory.
- [0006 — Disposition of the EC scalar-mult ≤ 10 ms P-256 verify target](0006-park-ec-scalarmul-10ms-target.md) — **Closed, target met**: parked at a ~10.9 ms floor in 2026-06, reached at 3.12.2 (9.7 ms, native multiply) and 2.4 ms at 3.14.1 (Montgomery field); closed by the maintainer at 3.14.2.
- [0008 — A native asm multiply, and a deliberately non-constant-time modexp](0008-native-asm-multiply-and-public-modexp.md) — **Accepted**: own the 64×64→128 multiply in `asm{}` (no CPUID probe — `MUL r/m64` is baseline x86-64), ship `bn_mont_modexp_pub` with an explicit "public exponents only" rule, and record that ADR 0006's "asm multiply is gated on upstream cyrius" premise was too pessimistic. `ecdsa_p256_verify` then measured below ADR 0006's ≤ 10 ms target, which the maintainer closed as met at 3.14.2.
- [0007 — Auto-assigned crypto banks for concurrent TLS](0007-auto-banking-for-concurrent-tls.md) — **Accepted**: `cbank()` auto-assigns a private lane per thread on first use (atomic counter → lanes 1..63, bank 0 = serial), removing the `crypto_bank_set` cooperation that left concurrent TLS workers colliding on bank 0; `SIGIL_CRYPTO_BANKS` 8→64. The load-bearing decision behind the 3.9.6/3.9.7 thread-safety cycle. *(Superseded by 0010 at 3.14.0.)*
- [0009 — A separate constant-time engine for every secret EC scalar](0009-constant-time-ec-engine-for-secret-scalars.md) — **Accepted** (3.13.8): ECDH and ECDSA signing run on `src/ec_ct.cyr` (Montgomery arithmetic with branch-free carries, complete RCB formulas, a fixed-window masked-lookup scalar multiply); the verify modules stay variable-time and public-input only. Replaces the 3.13.0 fixed-length k_hat and the 3.13.1 blinded ladder input.
- [0010 — Retire the crypto lanes: every working buffer is per call](0010-retire-the-crypto-lanes.md) — **Accepted** (3.14.0): `cbank()`, the lane pool and its scopes are deleted; every crypto working buffer is a stack array of the call that uses it (the handle-less Poly1305 stream a heap block per open stream). No ceiling on concurrent calls, nothing to refuse; each module's race detector mutation-proven. Supersedes 0004 and 0007.
- [0011 — Own the u256 helpers; no sigil bundle requires bayan](0011-own-the-u256-helpers-drop-bayan.md) — **Accepted** (3.14.0): the eleven `u256_*` helpers sigil took from bayan's compat names are `src/u256.cyr` (`_sg_u256_*`), certpin's base64 is local, `ima_status` drops `#derive(Serialize)` (its decoder called bayan's JSON reader); no Requires block names `lib/bayan.cyr` (kybernet's 2026-11-01 issue).
- [0012 — Sigil logs why it refused, once, and only when asked](0012-log-refusals-only-when-asked.md) — **Accepted** (3.14.9): `src/log.cyr` over sakshi, off until `sigil_observability_enable()`; one WARN per refusal at the outermost public verdict, ERROR for a failure of the machine, never in a primitive and never anything secret. sakshi becomes a required leaf of the full bundle and seven profiles.
