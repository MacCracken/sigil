# Sigil Sources

External specification citations for every cryptographic
primitive sigil implements. Sigil is a domain crate (crypto +
trust), so per the agnosticos first-party-standards a
consolidated source index is required: a reviewer unfamiliar
with the domain should be able to trace any algorithm back to
its origin.

This file is the single index. Per-module headers also cite
their specs inline; this file is the cross-module overview.

## Symmetric primitives

### SHA-256 / SHA-384 / SHA-512 — `src/sha256.cyr`, `src/sha384.cyr`, `src/sha512.cyr`

- **FIPS 180-4** — Secure Hash Standard (NIST, 2015-08).
  Defines SHA-1, SHA-256, SHA-384, SHA-512, SHA-512/224,
  SHA-512/256.
  - https://csrc.nist.gov/publications/detail/fips/180/4/final
- **NIST CAVP test vectors** — used for the known-answer vectors in
  `tests/tcyr/crypto.tcyr` and `sha_ni.tcyr` (SHA-256),
  `sha384.tcyr` and `sha512.tcyr`.
  - https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing

### BLAKE2b — `src/blake2b.cyr`

- **RFC 7693** — The BLAKE2 Cryptographic Hash and Message
  Authentication Code (MAC) (IRTF CFRG, 2015-11). Defines
  BLAKE2b (64-bit, 128-byte blocks, ≤64-byte digest, 12
  rounds), the parameter block, and keyed mode.
  - https://www.rfc-editor.org/rfc/rfc7693
- **Appendix A** — the `"abc"` known-answer vector used in
  `tests/tcyr/blake2b.tcyr`.
- **BLAKE2 KAT** — the reference keyed test vectors
  (`blake2b-kat.txt`) for the keyed-mode assertion.
  - https://github.com/BLAKE2/BLAKE2
- Implemented for Argon2 (RFC 9106), whose `H` and
  variable-length `H'` are BLAKE2b.

### Argon2id / Argon2i / Argon2d — `src/argon2.cyr`

- **RFC 9106** — Argon2 Memory-Hard Function for Password
  Hashing and Proof-of-Work Applications (IRTF CFRG, 2021-09).
  §3.2 H0, §3.3 the variable-length hash H', §3.4 indexing,
  §3.5 the compression function G.
  - https://www.rfc-editor.org/rfc/rfc9106
- **RFC 9106 §5** — the official Argon2d / Argon2i / Argon2id
  test vectors (t=3, m=32, p=4, with secret + associated
  data) asserted in `tests/tcyr/argon2.tcyr`.
- **Password Hashing Competition** — Argon2 reference
  implementation (the `phc-winner-argon2` schedule this
  follows for segment fill and `index_alpha`).
  - https://github.com/P-H-C/phc-winner-argon2
- Cross-checked against **OpenSSL 3.6**'s `ARGON2ID` provider
  (`openssl kdf ... ARGON2ID`) for the non-RFC parameter sets,
  including m=19456/t=2/p=1 (Rust `argon2` 0.5
  `Argon2::default()`).

### SHA-NI hardware dispatch — `src/sha_ni.cyr`

- **Intel SHA Extensions Whitepaper** (2013-07).
  - Defines `SHA256RNDS2`, `SHA256MSG1`, `SHA256MSG2` semantics.
  - https://www.intel.com/content/dam/develop/external/us/en/documents/intel-sha-extensions-white-paper-402097.pdf
- **CPUID Leaf 7 EBX bit 29** — `SHA` feature flag (runtime
  probe in `_sha_ni_cpuid_probe`).

### HMAC-SHA256 — `src/hmac.cyr`

- **RFC 2104** — HMAC: Keyed-Hashing for Message Authentication
  (1997-02).
  - https://www.rfc-editor.org/rfc/rfc2104.txt
- **FIPS 198-1** — The Keyed-Hash Message Authentication Code
  (NIST, 2008-07; reaffirms RFC 2104 with formal validation
  requirements).
  - https://csrc.nist.gov/publications/detail/fips/198/1/final

### HMAC-SHA384 — `src/hmac_sha384.cyr`

- **RFC 2104** / **FIPS 198-1** — same HMAC construction as
  SHA-256, over SHA-384's **128-byte** block / **48-byte** digest.
- **RFC 4231** — Identifiers and Test Vectors for HMAC-SHA-224,
  HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 (2005-12). §4 Test
  Cases 1–7 are sigil's regression vectors (`tests/tcyr/
  hkdf_sha384.tcyr`; TC5 truncation omitted — sigil emits the full
  48-byte tag).
  - https://www.rfc-editor.org/rfc/rfc4231.txt

### HKDF-SHA256 — `src/hkdf.cyr`

- **RFC 5869** — HMAC-based Extract-and-Expand Key Derivation
  Function (HKDF) (2010-05).
  - https://www.rfc-editor.org/rfc/rfc5869.txt
- **NIST SP 800-56C Rev. 2** — Recommendation for Key-Derivation
  Methods in Key-Establishment Schemes (2020-08). Validates
  HKDF for FIPS-mode key derivation.
  - https://csrc.nist.gov/publications/detail/sp/800-56c/rev-2/final

### HKDF-SHA384 — `src/hkdf_sha384.cyr`

- **RFC 5869** — same HKDF extract/expand construction over
  HMAC-SHA384 (HashLen = 48, max OKM = 255×48 = 12240 bytes).
- **RFC 8446 §7.1** — TLS 1.3 key schedule; the
  `TLS_AES_256_GCM_SHA384` (0x1302) ciphersuite drives its key
  schedule off HKDF-SHA384. This is the consumer (cyrius native
  TLS arc) that motivated the 3.5.6 addition.
  - https://www.rfc-editor.org/rfc/rfc8446.txt#section-7.1
- **RFC 8448 §4** — published byte-for-byte TLS 1.3 handshake using
  `TLS_AES_256_GCM_SHA384`; cyrius verifies its key schedule
  against it. Sigil's own HKDF-SHA384 vectors were cross-verified
  against Python `hmac`/`hashlib` and `openssl kdf`.
  - https://www.rfc-editor.org/rfc/rfc8448.txt#section-4

### TLS 1.2 PRF — `src/tls12_prf.cyr`

- **RFC 5246 §5** — The Transport Layer Security (TLS) Protocol
  Version 1.2 (2008-08). Defines `PRF(secret, label, seed) =
  P_<hash>(secret, label || seed)` and `P_hash`; TLS 1.2 uses the
  cipher-suite's negotiated hash (default SHA-256; SHA-384 for the
  `*_SHA384` suites).
  - https://www.rfc-editor.org/rfc/rfc5246.txt#section-5
- **RFC 5288 / RFC 5289** — the AES-GCM / SHA-384 cipher suites that
  select `P_SHA384` for the TLS 1.2 key schedule.
- **Test vectors** — the canonical 2009 IETF TLS WG "Test vectors for
  TLS 1.2 PRF" pair (P_SHA256 + P_SHA384), also used by mbedTLS /
  wolfSSL. Reproduced with a stdlib-only Python `hmac`/`hashlib`
  reference before embedding; the SHA-256 output matched the
  published vector byte-for-byte (the validation anchor for the
  SHA-384 emission).

### RSA PKCS#1 v1.5 verify + sign + key parsing — `src/rsa.cyr`, `src/bignum.cyr`

- **RFC 8017** — PKCS #1: RSA Cryptography Specifications Version 2.2
  (2016-11). §8.2.2 RSASSA-PKCS1-v1_5 verification, §8.2.1 signing,
  §9.2 EMSA-PKCS1-v1_5 encoding (incl. the DigestInfo prefixes),
  §8.1 / §9.1 RSASSA-PSS (3.6.5; the salt a signature holds must be as
  long as the hash since 3.16.0, as RFC 8446 §4.2.3 has it),
  §5.2.1/§5.2.2 RSAVP1/RSASP1, §A.1.1/§A.1.2 the `RSAPublicKey` /
  `RSAPrivateKey` ASN.1 (parsed by `rsa_pubkey_from_der` /
  `rsa_privkey_from_der`, also accepting X.509 SPKI / PKCS#8).
  - https://www.rfc-editor.org/rfc/rfc8017.txt
- **Constant-time signing** — the *secret*-exponent modexp (RSA `d` /
  `dp` / `dq`) uses a Montgomery (CIOS) square-and-multiply-always
  ladder (`_bn_mont_ladder`); cf. Koç, Acar, Kaliski, "Analyzing and
  Comparing Montgomery Multiplication Algorithms" (1996). A
  **verify-after-sign** step (recompute `s^e mod n`) is the
  Boneh–DeMillo–Lipton ("Bellcore") fault-attack guard. **Base
  blinding** (`s=(m·r^e)^d·r^-1 mod n`, random `r`; defends DPA /
  timing-correlation) and **CRT** (Garner recombination, ~4×) shipped
  in 3.6.4; the modular inverse for `r^-1` uses binary inversion
  (`bn_modinv`).
- **Public-exponent modexp** (3.12.2) — verification, the blinding
  factor `r^e`, and the verify-after-sign `s^e` have a public exponent,
  so all three run `_bn_mont_pow_pub` (verification through
  `bn_mont_modexp_pub`): the same CIOS Montgomery core with a high-bit
  scan + conditional multiply in place of the unconditional one. For
  `e = 65537` (the three bytes `01 00 01` that `rsa_pubkey_from_der`
  hands back) that is 20 Montgomery multiplies where the constant-time
  ladder does 51. Its control flow depends on the exponent by
  construction, so it **must never be called with a secret exponent** —
  `d` / `dp` / `dq` run on `_bn_mont_ladder` only.
  The sign/verify split and its reasoning are recorded in
  `docs/adr/0008-native-asm-multiply-and-public-modexp.md`.
- **Limb multiply** — every 64×64→128 limb product under `bn_mul` /
  `_bn_mont_mul` goes through `src/mul64.cyr` (3.12.2): x86-64
  `MUL r/m64` in an `asm{}` block, with a portable aarch64 fallback.
  Unlike SHA-NI and AES-NI this is **not** an ISA extension — `MUL
  r/m64` is baseline long mode — so there is no CPUID probe, no
  feature cache and no runtime dispatch, and it computes exactly the
  product the portable 32-bit-halves code computed (no new citation;
  same arithmetic). It replaced four separate portable copies — under
  `bignum.cyr`, under `ecdsa_p384.cyr`, and twice inlined into
  `bigint_ext.cyr` — so RSA, Ed25519, ECDSA P-256 and ECDSA P-384 all
  inherit it. It is also a side-channel improvement: the portable code
  carries two value-dependent carry-fixup branches per product, and
  `MUL r64` is data-independent. See
  `docs/architecture/002-native-asm-multiply.md` and
  `docs/adr/0008-native-asm-multiply-and-public-modexp.md`.
- **Verify hygiene** — sigil reconstructs the full expected `EM` and
  compares all octets (rather than parsing/skipping), the recommended
  defense against the PKCS#1 v1.5 forgery class (Bleichenbacher 2006 /
  "BERserk": low-exponent forgeries exploiting lax verifiers).
- **Test vectors** — a real RSA-2048 key + SHA-256/SHA-384 PKCS#1 v1.5
  signatures, generated with a pure-Python RSA (seeded keygen + manual
  EMSA-PKCS1-v1_5 encode), each self-checked `pow(s,e,n) == EM`; the
  `bn_modexp` engine is cross-checked against Python `pow(b,e,m)` up to
  RSA-2048 width. (No external crypto lib used.)

### AES-256-GCM — `src/aes_gcm.cyr`

- **FIPS 197** — Advanced Encryption Standard (AES) (NIST,
  2001-11; updated 2023-05).
  - https://csrc.nist.gov/publications/detail/fips/197/final
- **NIST SP 800-38D** — Recommendation for Block Cipher Modes
  of Operation: Galois/Counter Mode (GCM) and GMAC (2007-11).
  - https://csrc.nist.gov/publications/detail/sp/800-38d/final
- **NIST CAVP GCMVS** — test vector format for AES-GCM
  validation.
  - https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes
- **S. Gueron, M. Kounavis, "Intel Carry-Less Multiplication Instruction and its Usage for
  Computing the GCM Mode"**, rev. 2.02 — the PCLMULQDQ GHASH (3.14.1). Length limits: SP 800-38D
  §5.2.1.1; for ChaCha20-Poly1305, RFC 8439 §2.8.

### AES-NI hardware dispatch — `src/aes_ni.cyr`

- **Intel Advanced Encryption Standard New Instructions
  (AES-NI) Whitepaper** (2010-05).
  - https://www.intel.com/content/dam/doc/white-paper/advanced-encryption-standard-new-instructions-set-paper.pdf
- **CPUID Leaf 1 ECX bit 25** — `AESNI` feature flag.

### Poly1305 one-time MAC — `src/poly1305.cyr`

- **RFC 8439** — ChaCha20 and Poly1305 for IETF Protocols
  (2018-06). §2.5 defines the MAC; §2.5.2 is the worked example;
  Appendix A.3 carries the test vectors.
  - https://www.rfc-editor.org/rfc/rfc8439
  - 3.9.7 also exposes a streaming `poly1305_init`/`update`/`finalize`
    computing the identical §2.5 MAC incrementally — it backs
    ChaCha20-Poly1305 `_cp_tag` without a heap `mac_data` buffer (no new
    citation; same algorithm).
- **D. J. Bernstein — "The Poly1305-AES message-authentication
  code"** (FSE 2005): the original construction and the
  one-time-key security argument.
  - https://cr.yp.to/mac/poly1305-20050329.pdf
- **poly1305-donna** (public-domain reference): the 26-bit-limb
  decomposition this implementation follows.
  - https://github.com/floodyberry/poly1305-donna

### ChaCha20 stream cipher — `src/chacha20.cyr`

- **RFC 8439** — ChaCha20 and Poly1305 for IETF Protocols
  (2018-06). §2.1 quarter round, §2.3 block function, §2.3.2 /
  §2.4.2 test vectors.
  - https://www.rfc-editor.org/rfc/rfc8439
- **D. J. Bernstein — "ChaCha, a variant of Salsa20"** (2008): the
  original cipher.
  - https://cr.yp.to/chacha/chacha-20080128.pdf

### ChaCha20-Poly1305 AEAD — `src/chacha20poly1305.cyr`

- **RFC 8439** §2.8 — the IETF AEAD construction (one-time-key
  derivation, mac-data layout); §2.8.2 test vector.
  - https://www.rfc-editor.org/rfc/rfc8439
- TLS 1.3 ciphersuite `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446
  §B.4).

## Asymmetric primitives

### X25519 key agreement — `src/x25519.cyr` (with `src/bigint_ext.cyr` for field arithmetic)

- **RFC 7748** — Elliptic Curves for Security (2016-01). §5 the
  Montgomery ladder + scalar clamp; §5.2 / §6.1 test vectors.
  - https://www.rfc-editor.org/rfc/rfc7748
- **D. J. Bernstein — "Curve25519: new Diffie-Hellman speed
  records"** (PKC 2006). The original X25519 design.
  - https://cr.yp.to/ecdh/curve25519-20060209.pdf
- Constant-time Montgomery ladder with masked `cswap`.
- Field arithmetic (`src/bigint_ext.cyr`) multiplies via a
  Karatsuba 256×256→512 routine (`u256_mul_full`, 3.7.17); a
  schoolbook variant (`_u256_mul_full_schoolbook`) is retained
  as the differential KAT oracle; both take their 64×64→128 limb
  products from `src/mul64.cyr` since 3.12.2 (see the RSA section).
  The same field backs Ed25519 and ECDSA P-256. `x25519` /
  `x25519_base` keep their ladder state in per-call stack arrays,
  wiped before return (3.14.0; per-worker `cbank()` lanes 3.8.0 to
  3.13.15).

### Ed25519 — `src/ed25519.cyr` (with `src/bigint_ext.cyr` for field arithmetic)

- **RFC 8032** — Edwards-Curve Digital Signature Algorithm
  (EdDSA) (2017-01).
  - https://www.rfc-editor.org/rfc/rfc8032.txt
- **Bernstein, Lange et al. — "High-speed high-security
  signatures"** (CHES 2011). Original Ed25519 paper.
  - https://ed25519.cr.yp.to/ed25519-20110926.pdf
- Constant-time scalar multiplication via fixed-base comb.

### ECDSA P-256 — `src/ecdsa_p256.cyr`

- **FIPS 186-4** — Digital Signature Standard (DSS) (NIST,
  2013-07). Defines ECDSA and the P-256 / P-384 curves.
  - https://csrc.nist.gov/publications/detail/fips/186/4/final
- **NIST SP 800-186** — Recommendations for Discrete-Logarithm
  Based Cryptography (2023-02). Updated curve parameters and
  validation requirements.
  - https://csrc.nist.gov/publications/detail/sp/800-186/final
- **SEC 1 v2** — Elliptic Curve Cryptography (Certicom Research,
  2009-05). Defines secp256r1 == NIST P-256 and the
  uncompressed point format used in X.509 SPKI.
  - https://www.secg.org/sec1-v2.pdf

### ECDSA P-384 — `src/ecdsa_p384.cyr`

- **FIPS 186-4** (as above).
- **SEC 1 v2** — secp384r1 == NIST P-384.
- **NIST SP 800-186** Appendix D — Solinas decomposition for
  P-384 modular reduction (`_p384_solinas_reduce`, shipped 3.7.1;
  the P-256 mirror `_p256_solinas_reduce` shipped 3.7.0).
- `u384_mul_full`'s limb products come from `src/mul64.cyr` since
  3.12.2 (see the RSA section), which retired the module-local
  `_p384_mul64`.
- **Explicit-Formulas Database** (Bernstein, Lange) — Jacobian coordinates with a = -3: dbl-2001-b,
  madd-2007-bl and add-2007-bl, for verify on both curves (`_evm_*`, `_p384v_add`).
  - https://www.hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html
- **Hankerson, Menezes, Vanstone — "Guide to Elliptic Curve Cryptography"** (2004), Algorithms 3.35 and
  3.36: the width-w signed digits of a scalar and the multiplication that uses them (`_p384v_naf`,
  `_p384v_var`; w = 5).

### ECDSA P-256 / P-384 deterministic signing — `src/ecdsa_sign.cyr`

- **RFC 6979** — Deterministic Usage of the Digital Signature
  Algorithm (DSA) and ECDSA (2013-08). The per-message nonce `k`
  is derived deterministically via HMAC-DRBG from the private key
  and message hash — no RNG dependency in the signing path, which
  removes the catastrophic nonce-reuse / biased-nonce key-recovery
  class. Emits both raw `r‖s` and DER-encoded signatures.
  - https://www.rfc-editor.org/rfc/rfc6979.txt
- **FIPS 186-4** / **SEC 1 v2** — the ECDSA signing equations and
  curve parameters (as in the verify sections above).

- Since 3.13.8 the signer's secret arithmetic (k·G, k^-1 mod n, r·d mod n)
  runs on `src/ec_ct.cyr` — see the next section.

### Constant-time P-256 / P-384 engine — `src/ec_ct.cyr` (3.13.8)

- **Renes, Costello, Batina — "Complete addition formulas for prime
  order elliptic curves"** (EUROCRYPT 2016). Algorithm 4 (complete
  projective addition, a = -3) and Algorithm 6 (doubling, a = -3).
  - https://eprint.iacr.org/2015/1060
- **Koç, Acar, Kaliski — "Analyzing and Comparing Montgomery
  Multiplication Algorithms"** (IEEE Micro, 1996). The CIOS method
  `_ect_mul` implements.
- **Montgomery — "Modular multiplication without trial division"**
  (Math. Comp. 44, 1985).
- **Warren, *Hacker's Delight*** (2nd ed., §2-16) — carry / borrow out of
  a multi-word add / subtract computed from the operands' top bits, the
  branch-free form used throughout.
- Threat model: **Minerva** (Jancar et al., TCHES 2020/4), **TPM-Fail**
  (Moghimi et al., USENIX Security 2020, CVE-2019-15809 / CVE-2019-11090),
  **LadderLeak** (Aranha et al., CCS 2020) — nonce-bit timing leaks turned
  into key recovery by lattice reduction.

### ECDH P-256 / P-384 — `src/ecdh.cyr` (3.13.8)

- **SEC 1 v2.0 §3.3.1** — the Elliptic Curve Diffie-Hellman primitive;
  §2.3.3 / §2.3.4 — uncompressed point encoding / decoding.
  - https://www.secg.org/sec1-v2.pdf
- **NIST SP 800-56A rev. 3** — §5.7.1.2 (ECC CDH primitive, Z = x(d·Q)),
  §5.6.2.3.3 (full public-key validation).
  - https://csrc.nist.gov/publications/detail/sp/800-56a/rev-3/final
- **FIPS 186-5 Appendix A.2.1** — key-pair generation using extra random
  bits: d = (c mod (n - 1)) + 1 from len(n) + 64 random bits.
  - https://csrc.nist.gov/publications/detail/fips/186/5/final
- **RFC 8422 §5.10** — the ECDHE premaster secret for TLS 1.2 is the
  x-coordinate, full field length. **RFC 8446 §7.4.2** — the same for
  TLS 1.3 (secp256r1 / secp384r1 shared secrets).
- **Test vectors.** **RFC 5903 §8.1 / §8.2** (IKE ECP groups 19 / 20);
  **NIST CAVP "KAS ECC CDH primitive"** (`KAS_ECC_CDH_PrimitiveTest.txt`
  from `ecccdhtestvectors.zip`, all 25 P-256 and 25 P-384 vectors);
  OpenSSL `pkeyutl -derive` cross-checks.
  - https://www.rfc-editor.org/rfc/rfc5903.txt
  - https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/component-testing
- Invalid-curve attacks: **Biehl, Meyer, Müller** (CRYPTO 2000);
  **Jager, Schwenk, Somorovsky** (ESORICS 2015) — why the peer key is
  checked on the curve even with cofactor 1.

### ML-DSA-65 — `src/mldsa*.cyr` (default-on since 3.7.6; `-D SIGIL_PQC` is a back-compat no-op)

- **FIPS 204** — Module-Lattice-Based Digital Signature
  Standard (NIST, 2024-08).
  - https://csrc.nist.gov/publications/detail/fips/204/final
- **CRYSTALS-Dilithium specification** (the algorithm submitted
  to the NIST PQC competition; ML-DSA is FIPS 204's
  standardised form).
  - https://pq-crystals.org/dilithium/

## TEE attestation

### X.509 cert parser + chain walker — `src/x509.cyr`

- **RFC 5280** — Internet X.509 PKI Certificate and CRL Profile
  (2008-05).
  - https://www.rfc-editor.org/rfc/rfc5280.txt
- **ITU-T X.690** — ASN.1 BER / DER encoding rules (2021-02).
  - https://www.itu.int/rec/T-REC-X.690
- **RFC 5758** — Additional Algorithms and Identifiers for DSA
  and ECDSA (2010-01). §3.2 defines the ecdsa-with-SHA256, -SHA384
  and -SHA512 OIDs (the last since 3.14.11).
  - https://www.rfc-editor.org/rfc/rfc5758.txt
- **NIST SP 800-131A Rev. 2** (2019-03) and the **CA/Browser Forum Baseline Requirements**
  §6.1.5 — the 2,048-bit minimum for an RSA key in a certificate (3.15.0).
  - https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
- **RFC 8410** — Algorithm Identifiers for Ed25519, Ed448, X25519,
  and X448 for Use in the Internet X.509 PKI (2018-08). The 32-byte
  raw Ed25519 SPKI (`X509_CURVE_ED25519`, 3.7.9); PureEd25519
  chain-link signatures verify the TBS bytes directly, no pre-hash.
  - https://www.rfc-editor.org/rfc/rfc8410.txt
- Chain-link coverage (`_x509_verify_link`): ECDSA over all six
  {P-256, P-384} × {SHA-256, SHA-384, SHA-512} combos — the hash comes from
  the child's signature-algorithm OID, the curve and verify primitive
  from the issuer SPKI, *independently*, so off-diagonal links verify
  (a digest longer than the curve's order gives its leftmost bits,
  FIPS 186-4 §6.4);
  against an RSA issuer, PKCS#1 v1.5 with SHA-256 / SHA-384 (3.6.5)
  or SHA-512 (3.13.6), and RSASSA-PSS with SHA-256 / SHA-384 (3.14.1 —
  AMD's KDS signs the ARK, ASK and VCEK with RSA-4096, PSS and
  SHA-384) or SHA-512 (3.16.0); Ed25519 (3.7.9).
  Standalone RSA verify lives in `rsa.cyr` (3.6.2).
- Scope cuts deliberately taken: no policy mapping (name
  constraints came in 3.13.14); no CRL fetching. The root is a trust anchor: only
  its self-signature is not checked. Its validity window, CA bit, keyUsage (keyCertSign,
  when it carries one; 3.14.1), pathLenConstraint and nameConstraints are. Trust
  establishment belongs to sigil's caller.
- **RFC 4055 §3.1** (RSASSA-PSS-params and its defaults), **X.690 §10.1** (DER minimal lengths),
  **RFC 5280 §4.2** (one instance per extension: of those sigil reads since 3.14.1, of any since
  3.16.0), **§4.2.1.10** (nameConstraints), **§4.2.1.12** (extendedKeyUsage) and **§6.1.4(n)**
  (keyCertSign), and the **CA/B Forum Baseline Requirements §7.1.3.2** (the RSASSA-PSS
  AlgorithmIdentifier encodings) — 3.14.1.
- **RFC 4055 §5** (the SHA-2 OIDs) and **RFC 5754 §3.2** (the same, for a CMS SignerInfo) — an RSA
  PKCS#1 v1.5 AlgorithmIdentifier carries a NULL parameter, and a reader must also accept one
  without parameters. Sigil accepts both since 3.15.3 (`_xp_parse_sig_algid`); until then it
  required the NULL.
  - https://www.rfc-editor.org/rfc/rfc4055.txt
  - https://www.rfc-editor.org/rfc/rfc5754.txt
- **RFC 5280 §4.2.1.6** — a certificate with an empty subject must mark its subjectAltName critical —
  and **§4.2** — a critical extension that cannot be processed refuses the certificate. Since 3.15.3
  a critical subjectAltName is accepted when it is well formed and holds an e-mail address, DNS name,
  URI or IP address (`_xp_san_valid`); until then it refused the certificate.

### PEM decoder — `src/pem.cyr`

- **RFC 4648 §4** — base64 encoding (the standard alphabet,
  not URL-safe).
  - https://www.rfc-editor.org/rfc/rfc4648.txt
- **RFC 7468** — Textual Encodings of PKIX, PKCS, and CMS
  Structures. Defines the `-----BEGIN CERTIFICATE-----` /
  `-----END CERTIFICATE-----` block format sigil decodes.
  - https://www.rfc-editor.org/rfc/rfc7468.txt

### CMS SignedData — `src/cms.cyr`

- **RFC 5652** — Cryptographic Message Syntax: §5 SignedData, §5.3 SignerInfo (when signed
  attributes are mandatory), §5.4 (what is signed), §11 (contentType, messageDigest).
  - https://www.rfc-editor.org/rfc/rfc5652.txt
- **RFC 3161** (§2.3 the TSA's certificate, §2.4.2 the token) and **RFC 5816** (its ESSCertIDv2 update).
- **RFC 5035** — SigningCertificate and SigningCertificateV2; **RFC 6211** — CMSAlgorithmProtection;
  **RFC 5754** / **RFC 3370** — SHA-2 and RSA algorithm identifiers in CMS; **RFC 8419** — Ed25519.
- **F. Strenzke, "The CMS signedAttributes attack"** (IETF LAMPS, 2023) — a signature over attributes
  presented as one over content; `_cms_looks_like_attrs` refuses the shape.

### Intel SGX DCAP v3 quote — `src/sgx.cyr`

- **Intel SGX TEE Quote Reference Specification (DCAP v3)** —
  the canonical wire format for the quote header, enclave
  report body, and signature section.
- **Intel Software Guard Extensions Data Center Attestation
  Primitives (DCAP) Quote Verification Library Specification.**
- **Intel SGX ECDSA Quote Generation Specification** — the
  PCK chain shape, QE report binding hash, AK signature
  structure.

### Intel TDX v4 / v5 TD-quote — `src/tdx.cyr`

- **Intel Trust Domain Extensions (TDX) Module Specification
  v1.0 and v1.5.** The attestation key type is independent of the TDX version: the real
  TDX 1.5 quotes in `tests/tcyr/tdx_v5.tcyr` use att_key_type 2 (P-256), the only type sigil
  accepts (3.15.0) and the only one in the library below's `ALLOWED_ATTESTATION_KEY_TYPES`.
- **Intel Quote Verification Library** (github.com/intel/confidential-computing.tee.dcap.qvl,
  `QuoteConstants.h`, `QuoteStructures.h`, `Quote.cpp`, `TDRelaunchCheck.cpp`, read 2026-12-11) —
  quote v5: the body types and sizes, the fields of the 1.5 and extended 1.5 bodies, what the
  signature covers, and how the two TCB levels are graded.
- **Intel TDX Quoting Library Specification** — the TD_QUOTE_BODY
  layout (584 bytes, MRTD / MRSEAM / RTMR0..3 / report_data).
- **Intel PCS QE Identity v4** (api.trustedservices.intel.com, `sgx|tdx/certification/v4/qe/identity`, read
  2026-12-10) and Intel DCAP 1.16 QVL `QuoteConstants.h` — the quoting-enclave vendor, MRSIGNER and
  ISVPRODID that `sgx_` / `tdx_quote_verify_full` require, and certification data type 6 (3.14.1).

### AMD SEV-SNP attestation report — `src/sev_snp.cyr`

- **AMD SEV Secure Nested Paging Firmware ABI Specification
  (Publication 56860)** — defines the 1184-byte attestation
  report structure, signature encoding (LE-padded r/s in 72-byte
  slots), and VCEK chain shape.
  - https://www.amd.com/system/files/TechDocs/56860.pdf
- **google/go-sev-guest** `kds/kds.go` — the VCEK's AMD extension OIDs (SPLs, hwID) that
  `snp_report_matches_vcek` reads (3.14.1).

### SGX sealing — `src/seal.cyr`

- **Intel SGX SDK — Data Sealing**: HKDF-bound key derivation
  from EGETKEY-sourced sealing root + policy + measurement +
  ISVSVN + key_id. The EGETKEY instruction is enclave-only;
  sigil's seal surface receives the sealing root from the
  caller's enclave-side bridge (Gramine, Occlum, TDX TDG_MR_REPORT).

## Code signing / Secure Boot

### Authenticode PE signing + verification — `src/authenticode.cyr`

- **Microsoft — "Windows Authenticode Portable Executable Signature
  Format"** (v1.0). Defines `SpcIndirectDataContent`, the PKCS#7
  SignerInfo shape firmware expects, and the "Calculating the PE Image
  Hash" algorithm: hash the image, skipping the 4-byte optional-header
  CheckSum and the 8-byte Certificate-Table data-directory entry, and
  stop at the attribute-certificate table. Implemented by
  `_ac_pe_hash_range` / `authenticode_pe_hash` (unsigned image) and
  `authenticode_pe_hash_signed` (already-signed image).
- **RFC 5652** — Cryptographic Message Syntax (CMS) (2009-09). §5
  `SignedData` / `SignerInfo` / `issuerAndSerialNumber`. **§5.4** is
  the rule the verifier implements for third-party binaries: when
  `signedAttrs` is present, the signature covers `DER(SET OF
  Attribute)` — the same bytes as the `[0] IMPLICIT` span with tag
  `0xA0` re-encoded as `0x31`, length bytes unchanged — and the
  attributes' own `messageDigest` must equal SHA-256 of the
  `SpcIndirectDataContent` TLV, without which signedAttrs would be a
  signed statement about content nothing binds to this image. Sigil's
  own signer emits no signedAttrs; both shapes verify.
  - https://www.rfc-editor.org/rfc/rfc5652.txt
- **Microsoft PE/COFF Specification** — the attribute certificate
  table: `IMAGE_DIRECTORY_ENTRY_SECURITY` (data-directory index 4, a
  file offset + size, *not* an RVA), its 8-byte alignment, and the
  `WIN_CERTIFICATE` header (`wRevision = WIN_CERT_REVISION_2_0`
  `0x0200`, `wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA`
  `0x0002`). The verifier additionally requires the optional-header
  magic to be an allow-listed `0x10B` / `0x20B`, `NumberOfRvaAndSizes
  >= 5`, `e_lfanew >= 0x40`, and the certificate table to be the file
  trailer with a single entry that fills it.
  - https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
- **RFC 5758 §3.2** — ecdsa-with-SHA256 takes **ABSENT** parameters,
  not NULL. `authenticode_pkcs7_sign_p256` builds that
  AlgorithmIdentifier directly rather than through `der_algid_null`
  for exactly this reason.
  - https://www.rfc-editor.org/rfc/rfc5758.txt
- **RFC 8017** — the RSA PKCS#1 v1.5 SignerInfo signature, and
  **RFC 6979** — the P-256 SignerInfo variant signs deterministically.
  Both as cited in the RSA and ECDSA signing sections above.
- **RFC 3161** — `unsignedAttrs` may carry a countersignature /
  timestamp. Sigil parses past it and does not interpret it: it is by
  definition outside the signature.
  - https://www.rfc-editor.org/rfc/rfc3161.txt
- Signing shipped 3.10.0. Verification (`authenticode_pe_verify`,
  `_verify_ex`, `_verify_chain`, `_verify_chain_ex`), the
  already-signed image hash, and the P-256 signer shipped 3.12.2 —
  which also corrected the signer's hash range: the spec hashes up to
  the attribute-certificate table, **including** the zero pad that
  8-aligns it, which the 3.10.0–3.12.1 signer omitted. 8-aligned
  inputs are unaffected; unaligned ones previously produced a
  structurally valid signature over a byte range no spec verifier
  recomputes.

### UEFI Secure Boot enrollment artifacts — `src/efi_sigdb.cyr`

- **UEFI Specification** — Secure Boot. §32.4.1 `EFI_SIGNATURE_LIST` /
  `EFI_SIGNATURE_DATA` — the `.esl` a user installs into the db / KEK
  / PK variables, with `EFI_CERT_X509_GUID`
  `{a5c059a1-9469-4aa7-87b5-ab155c2bf072}` for an X.509 entry (GUID
  mixed-endian byte order). The signed form,
  `EFI_VARIABLE_AUTHENTICATION_2`, frames a detached PKCS#7 in a
  `WIN_CERTIFICATE_UEFI_GUID` (`wCertificateType =
  WIN_CERT_TYPE_EFI_GUID` `0x0EF1`, `CertType =
  EFI_CERT_TYPE_PKCS7_GUID`) over SHA-256 of `VariableName` (UCS-2)
  ‖ `VendorGuid` ‖ `Attributes` ‖ `TimeStamp` ‖ ESL, signed by the
  parent key (KEK signs db, PK signs KEK).
  - https://uefi.org/specifications
- **RFC 5652** — that detached `SignedData` carries plain `pkcs7-data`
  content, *not* `SpcIndirectData` (the one place the enrollment path
  diverges from `authenticode.cyr`'s PKCS#7).
- Shipped 3.11.1.

## Constant-time comparison

- **lib/ct.cyr** (Cyrius stdlib) — `ct_eq_bytes` /
  `ct_eq_bytes_lens` use bitwise-OR accumulation with no
  early exit. Migrated from sigil's own `src/ct.cyr` at the
  3.0.2 cycle.
- **Reference**: Daniel J. Bernstein, "Cache-timing attacks on
  AES" (2005).
  - https://cr.yp.to/antiforgery/cachetiming-20050414.pdf

## Cryptographic RNG

- **Single entropy boundary** — `_sigil_random_fill`
  (`src/random.cyr`, since 3.7.15) is the *only* entropy source.
  Every keygen / nonce / blinding draw — `generate_keypair`
  (`src/trust.cyr`), RSA base blinding, `tpm_random`
  (`src/tpm.cyr`) — funnels through it. It delegates to the
  stdlib `random_bytes` (`lib/random.cyr`), which dispatches
  per-target: **getrandom(2)** on Linux/AGNOS, **getentropy(3)**
  on macOS, **ProcessPrng** on Windows (cyrius 6.2.12). It is
  **fail-closed** — a short read or syscall error aborts the
  operation; there is no weak fallback (CVE-class invariant).
  (Replaced the prior direct `/dev/urandom` open, which was
  non-functional on Windows.)
- **NIST SP 800-90A Rev. 1** — Recommendation for Random Number
  Generation Using Deterministic Random Bit Generators
  (2015-06). Reference standard; sigil delegates the actual
  bit-source to the Linux kernel's CRNG which validates against
  this spec.
  - https://csrc.nist.gov/publications/detail/sp/800-90a/rev-1/final

## Threat-model / industry context

- **NSA Commercial National Security Algorithm Suite 2.0 (CNSA
  2.0)** — informs the PQC migration timeline that motivates
  ML-DSA-65's inclusion in sigil.
  - https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
- **CVE database (general)** — every audit pass cross-checks
  sigil's primitives against CVE patterns for that algorithm
  family. See `docs/audit/YYYY-MM-DD-*.md` for per-cycle CVE
  review notes.

## Process references

- **agnosticos first-party-standards** — sigil's domain-crate
  requirements (audit cadence, source citation, perf
  benchmarks).
  - https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/first-party-standards.md
- **agnosticos first-party-documentation** — doc-tree
  conventions sigil follows.
  - https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/first-party-documentation.md
