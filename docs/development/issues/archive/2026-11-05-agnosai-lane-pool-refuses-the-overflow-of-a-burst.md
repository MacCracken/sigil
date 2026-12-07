# A burst of more than 64 concurrent ECDSA verifies fails the overflow instead of waiting for a lane — RESOLVED (3.14.0)

**Discovered:** 2026-11-05, by agnosai (its 2.2.3 audit). **Severity:** Medium for a consumer with more than 64
threads doing TLS: spurious handshake failures under a burst. Never a shared lane, never an exit.
**Affects:** sigil 3.13.15, the lane pool from 3.13.14 (CYRIUS-2026-0040): `_crypto_lane_claim`
(`src/crypto_scratch.cyr:278`), `crypto_lane_enter` (`:311`), `ecdsa_p256_verify` (`src/ecdsa_p256.cyr:4`).
**Status:** ✅ **RESOLVED in 3.14.0** — there is no lane pool any more (below). Measured.

## 1. What happens

3.13.14's pool of `SIGIL_CRYPTO_BANKS` = 64 closes the aliasing bug: no two live threads ever hold one lane.
But a scoped entry point that finds every lane held **refuses**: `ecdsa_p256_verify` returns 0. The return
does not distinguish "no lane free" from "invalid signature". So a TLS caller reads a pool-full refusal as a
bad certificate signature, and fails the handshake.

## 2. Repro

100 threads, released together by a spin barrier, each call `ecdsa_p256_verify_der(pk, msg, 10, sig, 72)` once
on a **valid** P-256 signature. It was made with `openssl ecparam -name prime256v1 -genkey`, then
`openssl dgst -sha256 -sign`, and confirmed with `openssl dgst -verify`. `pk` is the 64-byte `Qx || Qy`.

```cyr
fn worker(arg) {
    while (atomic_load(&go) == 0) { }
    if (ecdsa_p256_verify_der(&PK, "lane-probe", 10, &SIG, 72) == 1) { atomic_fetch_add(&ok, 1); }
    else { atomic_fetch_add(&refused, 1); }
    return 0;
}
# main: cbank(); create 100 threads; atomic_store(&go, 1); join all; print ok, refused, crypto_banks_claimed()
```

## 3. Measured

Five runs: **64 accepted, 36 refused, every time**, and `crypto_banks_claimed()` reads 0 after the joins, so no
lane leaked. With 300 verifies per thread instead of one, about 36% of all verifies are refused.

## 4. Ask

A bounded wait for a free lane, a few milliseconds at most, before refusing. Or a distinct "no lane free"
return, so a caller can retry. Either keeps the never-share guarantee.

## 5. In agnosai

agnosai's outbound native TLS verifies server certificates through these entry points. That covers its
gateway when it is https, its remote registry, its AGNOS and security-audit tools, and OTLP export. It runs
100 pool workers plus a thread per crew, so a burst of more than 64 simultaneous handshakes against ECDSA
certificates fails the overflow. Its own mitigation would be a counting semaphore capping outbound TLS at 64,
which the cyrius stdlib does not have (agnosai roadmap B6).

## 6. Resolution (3.14.0)

**Fixed by retiring the crypto lanes** ([ADR 0010](../../../adr/0010-retire-the-crypto-lanes.md)), the
3.14.0 cycle the maintainer scheduled. ECDSA P-256 / P-384 verify keeps its working state in
per-call stack arrays of the functions that use it — no module-global lane state, no pool, no
lane scope — so a verify never waits and never refuses; the handle-less Poly1305 stream keeps
each thread's state in a heap block of its own. `cbank()`, `crypto_lane_enter` / `_leave`,
`crypto_banks_exhausted` / `_claimed` and `SIGIL_CRYPTO_BANKS` are gone (CHANGELOG [3.14.0],
Breaking).

The maintainer first chose this issue's first ask, a bounded wait before refusing (2026-12-07);
with the lanes retired in the same release there is no pool to wait on, so no wait was added.

**Row:** `tests/tcyr/concurrent_burst.tcyr` is this issue's repro — 100 threads released by a
spin barrier, each verifying a genuine P-256 signature through `ecdsa_p256_verify_der` and a
genuine P-384 one, plus a forged message, then 100 handle-less Poly1305 streams held open at once.
On 3.13.15 (pin 6.7.18): **64 / 100 accepted for each curve, 36 streams refused** — this issue's
numbers. On 3.14.0: 100 / 100, 100 / 100, no forgery accepted, no stream refused, every tag right.
