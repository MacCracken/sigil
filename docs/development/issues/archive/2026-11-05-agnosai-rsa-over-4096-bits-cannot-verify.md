# RSA keys over 4096 bits parse but cannot verify — RESOLVED (3.14.0)

**Discovered:** 2026-11-05, by agnosai (roadmap B16 re-check). **Severity:** Low.
**Affects:** sigil 3.13.15. `_rsa_recover_em` (`src/rsa.cyr:174`) refuses `n_len > 512`, and `BN_MAX_LIMBS = 64`
(`src/bignum.cyr:45`). CHANGELOG 3.6.2 states the RSA ≤ 4096 bound.
**Status:** ✅ **RESOLVED in 3.14.0** — both asks, as the maintainer chose (2026-12-07).

These were measured with openssl-made keys and signatures:
- An RSA-4096 public key parses (`n_len` 512) and verifies.
- An RSA-8192 key parses (`n_len` 1024, since `rsa_pubkey_from_der` honours the caller's `n_max`), but
  `rsa_pkcs1v15_verify_sha256` returns 0.

**Ask:** raise the bound to 8192 bits. Failing that, have `rsa_pubkey_from_der` refuse a key it cannot verify, so
a caller learns at key load instead of at every verify. **agnosai** caps its JWT keys at 4096 bits
(`AGNOSAI_JWT_MAX_MODULUS`, its `src/server/auth.cyr`), where its Rust line took 8192.

## Resolution (3.14.0)

Both asks, as the maintainer chose on 2026-12-07:

- **RSA-8192 verifies.** The verify path is sized for 128 limbs: `_rsa_recover_em` takes
  `n_len <= RSA_VERIFY_MAX_N` (1,024 bytes), its n / s / m buffers, the PKCS#1 v1.5 EM / expected
  buffers and the PSS workspace (EM, DB, dbMask, M') are 1,024-byte (M' 1,040) stack arrays, and
  the bignum engine's public-exponent path — `bn_mont_modexp_pub`, `_bn_mont_mul`'s accumulator,
  `bn_mod` — is sized for 128 limbs (`BN_MAX_LIMBS` 64 → 128). Every loop runs over the key's own
  limb count, so a ≤ 4096-bit key costs what it did. Signing stays at RSA-4096 (the `RSAK` key
  struct and the secret-exponent ladder).
- **A modulus no verify can use is refused at load:** `rsa_pubkey_from_der` returns -1 for a
  modulus longer than `RSA_VERIFY_MAX_N`, however large the caller's `n_max`.

**Row:** `tests/tcyr/rsa_8192.tcyr` — an OpenSSL RSA-8192 key and its PKCS#1 v1.5 SHA-256 / SHA-384
and PSS SHA-256 signatures verify; a changed message or signature and a short signature are
refused; a hand-built 8,200-bit key is refused at `rsa_pubkey_from_der`. Five of its twelve rows
fail on 3.13.15.

Not changed: `x509_parse_into` still hands `rsa_pubkey_from_der` an `n_max` of 512, so an X.509
certificate with an RSA key over 4096 bits is still refused at parse, as before.
