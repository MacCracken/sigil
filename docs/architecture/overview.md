# Sigil Architecture

## Module Map

Single-file compilation via `include` (Cyrius flat-library shape).
The map follows the include order of `src/lib.cyr`: the log and the
operating-system modules, then the primitives, with the trust engine
last.

```
lib.cyr (entry point)
  │
  ├── log.cyr           Runtime log over sakshi (3.14.9, ADR 0012): off until asked, one event per
  │                       refusal at the outermost verdict; first, since the modules below call it
  │
  ├── sys_error.cyr     Errors for the operating-system modules, with errno mapping
  ├── sys_util.cyr      Shared agnosys_* helpers: running tools, whole writes, path and name checks
  ├── certpin_core.cyr  TLS certificate pins: SPKI SHA-256 (RFC 7469), computed in-process
  ├── tpm_core.cyr      TPM 2.0 through the tpm2-tools commands: PCRs, seal / unseal, measured boot
  ├── ima_core.cyr      Linux IMA: policy rules, measurement lists, status, xattr file check
  ├── secureboot_core.cyr  UEFI Secure Boot state, EFI variables, enrolled keys, module signatures
  ├── dmverity.cyr      dm-verity integrity of a read-only root filesystem, through veritysetup
  ├── luks.cyr          LUKS2 encrypted loopback volumes, through cryptsetup
  │
  ├── types.cyr         Enums, structs, constructors, accessors
  ├── error.cyr         SigilError codes, error objects
  ├── random.cyr        The one entropy boundary, over the kernel CSPRNG; fail-closed (3.7.15)
  ├── crypto_scratch.cyr Per-thread slot, race-free one-time init, 8-byte wipe (no lanes since 3.14.0)
  ├── mul64.cyr         64x64 -> 128 multiply: x86-64 MUL, portable elsewhere (3.12.2; note 002)
  ├── u256.cyr          256-bit integer helpers, variable-time (3.14.0; ADR 0011)
  │
  ├── sha_ni.cyr        SHA-256-NI hardware dispatch (runtime probe)
  ├── sha256.cyr        FIPS 180-4 SHA-256
  ├── hex.cyr           Hex encode/decode
  │
  ├── hmac.cyr          HMAC-SHA256 (RFC 2104)
  ├── hkdf.cyr          HKDF-SHA256 (RFC 5869)
  ├── aes_ni.cyr        AES-NI hardware dispatch (runtime probe)
  ├── aes_gcm.cyr       AES-256/128-GCM AEAD (FIPS 197 + NIST SP 800-38D)
  ├── poly1305.cyr      Poly1305 MAC (RFC 8439 §2.5) — one-shot + streaming (3.9.7)
  ├── chacha20.cyr      ChaCha20 stream cipher (RFC 8439 §2.3/§2.4)
  ├── chacha20poly1305.cyr  ChaCha20-Poly1305 AEAD (RFC 8439 §2.8)
  │
  ├── sha512.cyr        FIPS 180-4 SHA-512 (Ed25519 key expansion)
  ├── sha384.cyr        FIPS 180-4 SHA-384 (P-384 ECDSA)
  ├── blake2b.cyr       BLAKE2b, keyed + unkeyed (RFC 7693)
  ├── argon2.cyr        Argon2id/i/d password hashing (RFC 9106), on blake2b
  ├── hmac_sha384.cyr   HMAC-SHA384 (RFC 4231 / FIPS 198-1)
  ├── hkdf_sha384.cyr   HKDF-SHA384 (RFC 5869)
  ├── tls12_prf.cyr     TLS 1.2 PRF P_SHA256/P_SHA384 (RFC 5246 §5)
  ├── bigint_ext.cyr    256-bit field arithmetic (mod p = 2^255-19; Karatsuba u256_mul_full)
  ├── bignum.cyr        General variable-width big-int + modexp (RSA engine)
  ├── ed25519.cyr       Ed25519 sign/verify (RFC 8032)
  ├── x25519.cyr        X25519 ECDH key agreement (RFC 7748)
  ├── ecdsa_p256.cyr    ECDSA verify on secp256r1 (FIPS 186-4) — variable-time, public inputs only
  ├── ecdsa_p384.cyr    ECDSA verify on secp384r1 (FIPS 186-4) — variable-time, public inputs only
  ├── ec_ct.cyr         Constant-time P-256/P-384 engine for every SECRET scalar (3.13.8;
  │                       Montgomery field ops, complete RCB formulas, fixed-window
  │                       masked-lookup scalar mult; note 004 / ADR 0009)
  ├── ecdh.cyr          ECDH P-256/P-384 keygen + shared secret (3.13.8; SEC 1, SP 800-56A,
  │                       FIPS 186-5 A.2.1 keygen) on ec_ct
  ├── ecdsa_sign.cyr    ECDSA P-256/P-384 RFC 6979 deterministic sign (on ec_ct since 3.13.8)
  │
  ├── x509.cyr          Minimal X.509 parser + chain walker
  │                       — P-256, P-384, Ed25519 and RSA SPKIs
  │                       — links: ECDSA P-256 / P-384, Ed25519, RSA PKCS#1 v1.5, RSASSA-PSS (3.14.1)
  ├── pem.cyr           RFC 4648 base64 + PEM block decoder
  │                       — strict (chains) + lenient (trust bundles, 3.13.7)
  ├── privkey.cyr       EC + Ed25519 private-key parsers (PEM + DER)
  ├── rsa.cyr           RSA PKCS#1 v1.5 + PSS verify + sign, keys (RFC 8017)
  ├── cms.cyr           CMS SignedData verify (RFC 5652): timestamp tokens, detached signatures
  │                       — cms_verify (signer + path + purpose), cms_verify_signer
  │                       — shares x509's signature check (_x509_sig_ok) and chain walk
  ├── authenticode.cyr  UEFI Authenticode PE signing + verification (PKCS#7 SignedData)
  ├── efi_sigdb.cyr     EFI signature lists (.esl) and signed enrollment variables (.auth)
  ├── sgx.cyr           Intel SGX DCAP v3 quote parse + verify
  │                       — sgx_quote_verify_with_pck (per-piece)
  │                       — sgx_quote_verify_full (PCK chain + Intel QE identity; TCB Info /
  │                         CRLs stay with the caller, read through sgx_quote_qe_*)
  ├── sev_snp.cyr       AMD SEV-SNP attestation report verify
  │                       — snp_report_verify (per-piece)
  │                       — snp_report_verify_full (KDS chain + snp_report_matches_vcek)
  ├── tdx.cyr           Intel TDX v4 / v5 TD-quote verify (TDX 1.0, 1.5, extended 1.5 bodies)
  │                       — P-256 attestation key only (att_key_type 3, P-384, refused since 3.15.0)
  │                       — tdx_quote_verify_with_pck (per-piece)
  │                       — tdx_quote_verify_full (PCK chain + Intel TD-QE identity; TCB Info /
  │                         CRLs stay with the caller, read through tdx_quote_qe_*)
  ├── seal.cyr          SGX sealing-key derivation (HKDF-bound)
  │
  ├── ML-DSA-65         FIPS 204 PQC signing — default-on since 3.7.6 — 8 files
  │   ├── mldsa_params, mldsa_reduce, mldsa_ntt, mldsa_poly,
  │   ├── mldsa_rounding, mldsa_encode, mldsa_sample, mldsa
  │
  ├── trust.cyr         PublisherKeyring, sign/verify, key management
  ├── integrity.cyr     IntegrityVerifier, file hash measurement
  ├── policy.cyr        RevocationList, CRL
  ├── audit.cyr         AuditLog, structured events
  ├── tpm.cyr           TPM interface (runtime detection), over tpm_core
  ├── ima.cyr           Linux IMA state (active, measurement count, policy), over ima_core
  ├── secureboot.cyr    Secure Boot state, over secureboot_core
  ├── certpin.cyr       TLS cert SPKI pinning, over certpin_core
  └── verify.cyr        SigilVerifier (main trust engine,
                        single + parallel-batch entry points)
```

## Data Flow

### Trust-store / publisher verification

```
Artifact on disk
  → hash_file()       → content_hash (SHA-256 hex)
  → trust_store lookup → TrustedArtifact
  → signature verify  → Ed25519, under the signer's key from the keyring
  → revocation check  → key + content_hash
  → key pin check     → path-prefix authorization
  → policy compliance → enforcement mode + minimum trust
  → VerificationResult (passed/failed + per-check status)
  → AuditEvent logged
```

### TEE remote attestation (SGX / TDX / SEV-SNP)

The 3.4 cycle added end-to-end orchestrators that close the
"caller must walk the X.509 chain themselves" gap from 3.2.x.

```
SGX / TDX quote bytes              SEV-SNP report bytes (1184 B)
  │                                  │
  ▼                                  ▼
sgx_quote_parse                    snp_report_parse
tdx_quote_parse                      │
  │                                  │
  ▼                                  ▼
*_quote_verify_full(quote,         snp_report_verify_full(report,
  intel_sgx_root_der,                vcek_chain_pem, ark_root_der,
  now_unix)                          now_unix)
  │                                  │
  ├─► pem_decode_certs       ◄──────┤
  │   (qe_cert_data → PCK)           (out-of-band VCEK chain → leaf)
  │
  ├─► x509_parse each + root
  ├─► drop self-issued top-of-chain (embedded root copy)
  ├─► x509_verify_chain (anchored on caller's external root)
  │
  ├─► extract leaf pubkey (64 B for SGX/TDX PCK, 96 B for SNP VCEK)
  │
  ├─► *_quote_verify_with_pck        snp_report_verify
  │     (3 internal sig checks:        (SHA-384 + P-384 ECDSA over
  │      PCK→QE-report, AK binding,    signed body)
  │      AK→quote-body)
  │
  └─► returns 1 on full success, 0 on any failure
```

Since 3.14.1 there is one more check on each side: the QE report must
be from Intel's quoting enclave, and the VCEK must be the one for the
report's TCB and chip id (`snp_report_matches_vcek`).

### Parallel batch verify

`verify.cyr:sv_verify_batch` fans the artifact list out across
worker threads. Each worker runs the checks of `sv_verify_artifact_into`
with a pre-allocated artifact scratch buffer, so workers allocate
nothing. That is for speed: the allocators are thread-safe (CLAUDE.md
quirk #7). No mutex has serialised the verification since **3.6.0**,
which gave each worker a private *bank* of every crypto primitive's
transient working state via thread-local storage (`crypto_scratch.cyr`),
so concurrent workers no longer shared the static `var X[N]` scratch the
old `_sigil_batch_mutex` serialised. Result then: ~3.4× at 64 artifacts /
4 workers. See `docs/audit/2026-06-03-3.6.0-parallel-verify-audit.md`.
Since 3.14.1 the verifier's own state (trust store, revocations, key
pins, audit log) has a lock, held only while it is read or changed,
never while hashing or checking a signature.

**3.14.0 retired the banking described here and below**: every crypto working
buffer is now a stack array of the call that uses it (the ECDSA verify scratch
included), so concurrent workers share no working buffer and there is no lane ceiling
([ADR 0010](../adr/0010-retire-the-crypto-lanes.md)). The history follows.

**Banking was plain `var` + per-lane wipe, never `secret var`.** A banked
array holding secret state (x25519's clamped scalar `k`, chacha20's
keystream) must zeroize **only the calling worker's own lane** on exit —
a `secret var` whole-array wipe would zero *all* lanes and clobber a
concurrent worker (a real corruption caught by `tests/tcyr/
banking_concurrent.tcyr`; CLAUDE.md quirk #9 / ADR 0004). 3.8.0 extended
the bank scheme from the verify primitives to `chacha20_block` /
`chacha20_xor` / `x25519` / `x25519_base`.

**3.9.6** made `cbank()` **auto-assign** a private lane per thread on first
use (atomic counter → lanes 1..63, bank 0 = serial) — no `crypto_bank_set`
call is required, so concurrent cyrius `tls_native` / sandhi TLS workers get
disjoint lanes (`SIGIL_CRYPTO_BANKS` 8→64). This closed the
concurrent-TLS-handshake crash ([ADR 0007](../adr/0007-auto-banking-for-concurrent-tls.md);
`docs/audit/2026-06-29-3.9.6-concurrent-tls-handshake-banking-audit.md`).
**3.9.7** completed the banking across every remaining reachable concurrent
path — HKDF/HMAC, `ed25519_sign`, the one-shot SHA-2 hashes, the AES-GCM AEAD
path, ECDSA P-256/P-384 sign+verify (incl. the RFC 6979 DRBG and the DER
wrappers), `bignum`/`rsa`/`tls12_prf`, and a new **streaming Poly1305**
(`poly1305_init`/`update`/`finalize`) that removed the last `fl_alloc` on the
AEAD record path. The 3.9.7 audit called every reachable concurrent crypto path
race-free, which was wrong: two threads on one lane gave the RSA verify bypasses
fixed at 3.12.3 and 3.12.6, and CYRIUS-2026-0040, fixed at 3.13.14. A 3.9.7
gotcha: `secret var X[N]` *arrays* were themselves static globals that raced
(only scalar `secret var x` was per-call), so the ECDSA DER wrappers had to be
banked too — see
[`001-var-array-static-semantics.md`](001-var-array-static-semantics.md).
See audits `2026-06-16-3.8.0-…`, `2026-06-29-3.9.6-…`, `2026-06-29-3.9.7-…`.

## Consumers

`daimon`, `kavach`, `ark`, `aegis`, `phylax`, `mela`, `stiva`,
`argonaut`, and any AGNOS application needing trust verification.

## Dependencies

- **Cyrius stdlib**: `syscalls`, `alloc`, `freelist`, `assert`, `vec`,
  `hashmap`, `str`, `string`, `io`, `fs`, `fmt`, `result`, `fnptr`,
  `chrono`, `tagged`, `process`, `slice`, `sys`. (`bayan`, into which
  cyrius 6.1.25 folded `json` and `bigint`, left at 3.14.0:
  [ADR 0011](../adr/0011-own-the-u256-helpers-drop-bayan.md).)
- **Cyrius stdlib, opt-in** (cyrius does not include these by itself):
  `lib/ct.cyr`, `lib/keccak.cyr`, `lib/thread.cyr`,
  `lib/thread_local.cyr`, `lib/random.cyr`. Since 3.13.10 the bundle
  includes them itself, with every other leaf of `dist/sigil.deps`;
  through 3.13.9 the consumer had to
  ([README → Usage](../../README.md#usage--stdlib-include-order-36)). A
  missing one that the program reaches now stops the build; older
  compilers left a `ud2` trap there, a SIGILL at run time.
- **AGNOS first-party**: `sakshi` (structured tracing), one of the
  toolchain's stdlib modules and not a git dependency. `src/log.cyr`
  writes through it since 3.14.9, so it is a required leaf of
  `dist/sigil.cyr` and of the seven profiles that carry `src/log.cyr`
  ([ADR 0012](../adr/0012-log-refusals-only-when-asked.md)). (The former
  `agnosys` kernel-interface dep was
  **dropped at 3.8.1** — its `agnosys_*` / `SYSE_*` helpers are internalized
  in `src/sys_error.cyr` / `src/sys_util.cyr`.)
- **External**: none

## Single-pass compilation notes

`src/lib.cyr` includes every module into a single compilation unit.
Consumers include the `dist/sigil.cyr` bundle, or a
`dist/sigil-<profile>.cyr` for one primitive; sigil's own tests also
pick individual modules (e.g. `tests/tcyr/x509.tcyr` includes
only what the test needs). The ML-DSA modules were historically
gated behind `#ifdef SIGIL_PQC` to stay under cyrius's 1 MB
preprocessor output cap (CLAUDE.md quirk #8); **cyrius 6.0.87
raised the cap and 3.7.6 dropped the gate** — PQC is now
unconditional and `-D SIGIL_PQC` is a back-compat no-op.
