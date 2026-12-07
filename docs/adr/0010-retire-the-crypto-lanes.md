# 0010 — Retire the crypto lanes: every working buffer is per call

**Status**: Accepted
**Date**: 2026-12-07

> Scheduled for 3.14.0 by the maintainer on 2026-09-23 (re-slotted from 3.13.0) and
> confirmed for the 3.14.0 release on 2026-12-07. Supersedes the mechanism of
> [0004](0004-per-lane-zeroization-for-banked-crypto-arrays.md) and
> [0007](0007-auto-banking-for-concurrent-tls.md).

## Context

From 3.6 sigil carved its crypto working buffers into per-thread "lanes": a banked array was
declared `N * SIGIL_CRYPTO_BANKS` bytes (finally 64 lanes) and each thread worked in the slice
`cbank()` named. It rested on CLAUDE.md quirk #1 — "a function-scope `var X[N]` is a static
global shared by every thread" — which was true under cyrius 6.0.52 and has been false since
cyrius 6.3.15 put array locals on the per-thread stack (within the 122,880 B per-fn frame
budget; past it the compiler warns that the array went static).

So for a function-scope array the lane bought nothing and cost 64× its stack. Where the memory
really was shared, the lanes were the defect:

- banked arrays that the 64× widening pushed past the frame budget went static (the 3.12 RSA
  verify buffers): two authentication bypasses, v1.5 at 3.12.3 and PSS at 3.12.6, each two
  operands of one decision in one shared lane;
- module-global lane state — the ECDSA P-256 / P-384 verify scratch and the handle-less
  Poly1305 stream — shared a lane once the never-decremented lane counter wrapped:
  CYRIUS-2026-0040 (ChaCha20-Poly1305 accepted forged records; ECDSA rejected every genuine
  signature), fixed at 3.13.14 by a lane pool;
- the pool then had a ceiling: the 65th concurrent lane-scoped call was refused, and a refused
  ECDSA verify returned 0, indistinguishable from "invalid signature" (agnosai,
  2026-11-05: 64 of 100 concurrent genuine verifies accepted).

## Decision

**Every crypto working buffer lives on the stack of the call that uses it, and the lane
mechanism is deleted.** Function-scope banked arrays become plain arrays of their real size; the
module-global lane state becomes function-scope arrays in the functions that use it (the ECDSA
verify scratch) or a heap block per open stream, found through sigil's one thread-local slot
(the handle-less Poly1305 trio). Removed: `cbank()`, `crypto_lane_enter()` /
`crypto_lane_leave()`, `crypto_banks_exhausted()` / `crypto_banks_claimed()`,
`SIGIL_CRYPTO_BANKS`, the lane pool. Kept: `crypto_tls_main_init()` (installs the main thread's
thread-local block; cyrius's `lib/tls.cyr` calls it) and `crypto_bank_set()` (a no-op since
3.13.14). Secret buffers are wiped explicitly before return, at their declared width.

Method, per the 3.14.0 plan: module by module; every module's buffers checked against the frame
budget (no static-storage warning anywhere); a concurrent race detector for every module, each
mutation-proven by putting one of its buffers back in a shared global and watching the detector
go red (CHANGELOG [3.14.0] lists each proof); the ECDSA signers' stack burns re-measured.

## Consequences

- **Positive** — no ceiling on concurrent crypto calls and nothing to refuse; the agnosai burst
  is served in full (100 / 100). A class of defect — two operands of one decision in a shared
  lane — has no place to occur. Stack frames are 64× smaller (the SHA-512 schedule 40,960 →
  640 B), so the signers' dead-stack burns shrank from 128 / 160 KB to 32 KB (the call tree is
  ~5.5 KB, was 82 / 115 KB); the module globals and their per-lane heap blocks are gone.
- **Negative** — removing public API is why this is a minor: a consumer that called `cbank()`,
  the lane scope or the exhaustion probes must drop the calls (none in the AGNOS tree outside
  cyrius's own lane test). The handle-less Poly1305 stream now allocates (168 bytes per open
  stream, `fl_alloc`, freed at finalize), and a thread that never finishes a stream leaks them.
- **Neutral** — correctness now rests on cyrius keeping array locals per-thread. The 6.3.15
  behaviour is guarded by `CYRIUS_STACK_ARRAYS` (=0 reverts every array local to a shared
  global — never in a shipped build) and by the frame-budget warning, which is the one signal to
  trust (CLAUDE.md quirk #1).

## Alternatives considered

- **Keep the pool, add a bounded wait or a distinct "no lane" return** (agnosai's asks). It keeps
  a ceiling and a refusal path in the trust boundary, and the module-global state that every
  lane defect came from. Chosen first for the burst issue; made moot by retiring the lanes.
- **A `threadlocal var X[N]` qualifier in cyrius.** Parked since 3.6 as the gate for retiring the
  lanes; superseded — a plain function-local array already is the per-thread array.
