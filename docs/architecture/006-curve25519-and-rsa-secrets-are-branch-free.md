# 006 — Curve25519 and RSA secrets run on branch-free arithmetic

**What it affects:** X25519, Ed25519 signing and key generation (`src/x25519.cyr`,
`src/ed25519.cyr`, the field in `src/bigint_ext.cyr`), RSA signing (`src/rsa.cyr` on
`src/bignum.cyr`), and private-key PEM decoding (`src/pem.cyr`). The P-256 / P-384 rule is
[note 004](004-secret-ec-scalars-run-on-ec-ct.md).

Landed 3.14.1 (audit 2026-12-10: EC384-1, EDX-1..3, BIGX-3, X25519-6, RSA-1/2/4/8, PRIVKEY-1).
Until then this code branched on its operands: `fp_add`'s conditional subtract, the Karatsuba
corrections, `sc_reduce`'s fold count, and — worst — `bn_mod` by the secret RSA prime, whose
branch trace is the prime.

## The invariant

| Secret | Runs on | Variable-time and public-only |
|---|---|---|
| X25519 scalar and shared secret; Ed25519 `a`, `r` | `fp_*`, `u512_mod_p`, `u256_mul_full`, `sc_reduce` (Barrett), `sc_muladd`, the comb with a full-table masked lookup | `_ge_scalarmult_vartime`, `_ge_scalarmult_base_vartime` (verify), `src/u256.cyr`'s helpers |
| RSA `d`, `p`, `q`, `dP`, `dQ`, `qInv`, the blinding factor | `bignum.cyr`'s constant-time Montgomery layer (`_bn_mont_mul`, `_bn_ct_modsub`, `_bn_ct_*`) | `bn_mod`, `bn_cmp`, `bn_modinv`, `bn_mont_modexp_pub` |
| The base64 text of a private key | `_pem_b64_decode_ct` | `_pem_b64_decode` / `_pem_b64_walk` (a 256-entry table: certificates only) |

Carries and borrows are the majority-of-MSB form, selections are masks. Public entry points run
their work in a worker and then overwrite the stack below them: `_c25519_burn_stack` (8 KB;
measured tree 3,056 B), `RSA_SIGN_BURN` (32 KB), `_mldsa_burn_stack` (16 KB),
`_sigil_stack_burn` for the AEADs (4 KB).

## How it is checked

- **In the compiled code.** Build with `CYRIUS_SYMS=<file>`, disassemble, count conditional jumps
  per function. At 3.14.1, x86_64 and aarch64 alike: 0 in every `fp_*`, `u512_mod_p`,
  `u256_mul_full`, `_u256k_mul128` and `_pem_b64_ct_sextet`; the rest (`sc_reduce` 1,
  `_sc_mul_trunc` 5, `_sc_csub` 2, `sc_muladd` 2, `_bn_mont_mul` 5, `_bn_ct_modsub` 2) are loop
  bounds on public counts. Re-count after a toolchain bump: codegen is not contract.
- **RSA, by trace.** Under qemu two keys and messages execute the same 54.9 M-instruction sequence
  (the inversion of the blinded product excluded: its input is uniformly random).
- **In the suite.** `c25519_ct.tcyr` and `bignum_ct.tcyr` check the arithmetic against the old
  code and oracles; `c25519_zeroise.tcyr`, `rsa_sign_hardening.tcyr`, `aead_dead_stack.tcyr`,
  `sha_kdf_residue.tcyr` and `mldsa_kat.tcyr` scan the dead stack. ⚠ A branch put back into the
  field code changes no result, so only the census finds it; turning it into a gate is on the
  roadmap.

## Things that are easy to get wrong

- **Equality tests pass on leaky code.** Do not read a green suite as evidence of constant time.
- **A microbenchmark on fixed operands flatters the branching form** (its predictor learns them):
  `bn_mont_mul_32limb` reads about 10% slower than 3.14.0, while RSA signing is 1.5x faster.
- **Operand-value-dependent instruction timing** (the Hertzbleed class) and single-trace power are
  not addressed, here or in `ec_ct.cyr`.
