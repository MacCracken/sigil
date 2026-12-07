# Six byte buffers declared as i64 slots: 89,600 B of static data reserved for 11,200

**Filed:** 2026-12-03 (by soorat's Cyrius port, M8 part e: `soorat/docs/development/port-parity.md` §1.29, probe P33;
ledger row L33) · **Severity:** LOW · **Status:** resolved (3.14.0)

**Where:**

| Buffer | Declared | Used as | Reserved | Used |
|---|---|---|---:|---:|
| `_p1305_state` | `src/poly1305.cyr:460` `var _p1305_state[10752];   # 168 * SIGIL_CRYPTO_BANKS (64)` | `&_p1305_state + bk * 168`, 168 bytes per lane | 86,016 B | 10,752 B |
| `_aes_ni_st_rk` | `src/aes_ni.cyr:56` `var _aes_ni_st_rk[240];` | AES-256 round keys, `store8` over `i < 240` | 1,920 B | 240 B |
| `_sha_ni_st_ctx` | `src/sha_ni.cyr:62` `var _sha_ni_st_ctx[144];` | `store8` over `i < 144` | 1,152 B | 144 B |
| `_aes_ni_st_key` | `src/aes_ni.cyr:55` `var _aes_ni_st_key[32];` | `store8` over `i < 32` | 256 B | 32 B |
| `_aes_ni_st_pt` | `src/aes_ni.cyr:57` `var _aes_ni_st_pt[16];` | one block, `store8` over `i < 16` | 128 B | 16 B |
| `_aes_ni_st_ct` | `src/aes_ni.cyr:58` `var _aes_ni_st_ct[16];` | one block, `store8` over `i < 16` | 128 B | 16 B |

The same lines appear in `dist/sigil.cyr` (`_p1305_state` at 9080) and `dist/sigil-chacha.cyr` (1022), and in the
stdlib's `lib/sigil.cyr` 3.13.15.

## The defect

At the top level, a bare `var g[N]` is **N i64 slots** (N × 8 bytes). Only a local `var g[N]` is N bytes. Each of these
six buffers is sized in bytes and read and written as bytes, so it reserves eight times the bytes it uses: 89,600 B for
11,200. The other per-lane arrays, `_p1305_owner[64]` and `_crypto_lane_busy[64]`, are indexed `bk * 8` and are right
as they are.

DCE drops unreached functions, not global data, so every compile that includes `lib/sigil.cyr` carries the excess. That
includes every `sandhi` consumer, through `tls`. soorat's probe measured sigil at 104,240 B of static data over
soorat's stdlib leaves, out of the compiler's 131,072 B advisory.

## The fix

Declare them as bytes:

```cyrius
var _p1305_state: u8[10752];   # 168 * SIGIL_CRYPTO_BANKS (64)
var _aes_ni_st_key: u8[32];
var _aes_ni_st_rk: u8[240];
var _aes_ni_st_pt: u8[16];
var _aes_ni_st_ct: u8[16];
var _sha_ni_st_ctx: u8[144];
```

This frees 78,400 B in every including compile. Check the alignment each one needs: Poly1305's lane state is read with
`load64`, and a `u8[N]` global's base alignment may differ from an i64 array's.

## Close

The six buffers are declared in bytes, and soorat's probe P33 shows sigil's static data down by 78,400 B.

## Resolution (3.14.0)

- `_aes_ni_st_key` / `_aes_ni_st_rk` / `_aes_ni_st_pt` / `_aes_ni_st_ct` (`src/aes_ni.cyr`) and
  `_sha_ni_st_ctx` (`src/sha_ni.cyr`) are declared `u8[N]`: 2,432 + 1,152 B reserved → 304 + 144.
  The alignment the issue asked to check: a top-level `u8[N]` array is 16-byte aligned like any
  other (probed under cyrius 6.7.18 — the AES-NI self-test's m128 operands need it), and the
  AES-NI / SHA-NI tests pass.
- `_p1305_state` is gone rather than re-declared: the same release retired the crypto lanes, and
  each thread's handle-less Poly1305 stream now lives in a 168-byte heap block of its own.
  `_p1305_owner` and the lane pool's `_crypto_lane_busy` went with it.

Measured (a manifest-free consumer including `dist/sigil-chacha.cyr`, DCE on, 3.13.15's bundle vs
3.14.0's): static data **95,784 → 8,496 B** (−87,288 B, more than the 78,400 B the issue expected,
because the Poly1305 state went entirely). The monolith's static data in the same shape: 490,512 →
29,176 B, most of that bayan's tables (kybernet's 2026-11-01 issue, also closed in 3.14.0).
