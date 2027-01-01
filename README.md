# Sigil

**System-wide trust verification for AGNOS.**

Sigil (Latin: seal) is the single crypto / trust boundary for the
AGNOS operating system — boot chain integrity, agent binary
signing, package verification, TEE remote attestation, and
revocation management.

## Language

Cyrius (ported from Rust v1.0.0; original Rust source removed in
2.7.0). **Zero external _crypto_ dependencies** — every primitive is
implemented in-house. The whole dependency set is the cyrius stdlib, which
since 3.12.7 also carries the AGNOS first-party tracing library `sakshi`; there
are **zero git deps**. See [Dependencies](#dependencies). (The former `agnosys`
kernel-interface dep was dropped at 3.8.1; its helpers are internalized.)

**Cyrius pin:** `cyrius.cyml` `[package].cyrius` is the single source of truth.
CI reads it from there, and this file deliberately does not repeat the number:
it drifted here for six releases while it was hard-coded.

## Crypto stack

All cryptography implemented in Cyrius — no external crypto libraries:

- **Ed25519** (RFC 8032) — asymmetric signing/verification
- **ECDSA P-256 / P-384** (FIPS 186-4) — secp256r1 / secp384r1
  verify **and** RFC 6979 deterministic signing (raw + DER); signing is
  constant-time in the nonce and the key (3.13.8)
- **ECDH P-256 / P-384** (SEC 1 §3.3.1, NIST SP 800-56A) — key generation
  from caller-supplied randomness (FIPS 186-5 A.2.1) and the shared secret,
  with full peer-key validation, constant-time in the private key (3.13.8);
  the TLS ECDHE premaster on secp256r1 / secp384r1 (RFC 8422 §5.10)
- **X25519** (RFC 7748) — Curve25519 ECDH key agreement
- **SHA-256 / SHA-384 / SHA-512** (FIPS 180-4) — hashing
- **HMAC-SHA256 / HMAC-SHA384** (RFC 2104 / FIPS 198-1) — keyed hashing
- **HKDF-SHA256 / HKDF-SHA384** (RFC 5869) — key derivation
- **BLAKE2b** (RFC 7693) — hashing / keyed hashing; the primitive Argon2 is built on
- **Argon2id / Argon2i / Argon2d** (RFC 9106) — memory-hard **password hashing**
- **TLS 1.2 PRF** (RFC 5246 §5) — P_SHA256 / P_SHA384 key schedule
- **RSA PKCS#1 v1.5** (RFC 8017) — signature verify **and** sign,
  SHA-256/384, with DER/PEM key parsing (PKCS#1, SPKI, PKCS#8); on a
  general big-integer engine — constant-time Montgomery modexp for the
  secret exponent, a separate **public-exponent** Montgomery modexp for the
  three public-exponent call sites (3.12.2), **base blinding + CRT**, and a
  verify-after-sign (Bellcore) fault guard
- **AES-256-GCM / AES-128-GCM** (FIPS 197 + NIST SP 800-38D) — AEAD
  with runtime-detected AES-NI dispatch
- **ChaCha20-Poly1305** (RFC 8439) — AEAD (ChaCha20 cipher + Poly1305
  one-time MAC; Poly1305 also exposes a streaming `init`/`update`/`finalize` API)
- **ML-DSA-65** (FIPS 204) — post-quantum signing, **default-on since
  3.7.6** (`-D SIGIL_PQC` is now a back-compat no-op; needs `lib/keccak.cyr`).
  Return conventions: `mldsa65_keypair` returns 1 = ok / 0 = failed;
  `mldsa65_keypair_from_seed` and `mldsa65_sign` return 0 = ok / 1 = failed;
  `mldsa65_verify` returns 0 = VALID. Every failure path zeroes its outputs
- **Private-key parsers** — PEM + DER for ECDSA P-256/P-384 (SEC1 /
  PKCS#8) and Ed25519 (PKCS#8); X.509 + PEM cert parsing, plus a
  definite-length DER **encoder** (3.10.0)
- **UEFI Authenticode** (PKCS#7 / CMS `SignedData` +
  `SpcIndirectDataContent`) — PE32+ EFI binary **signing** (RSA, and
  ECDSA P-256 since 3.12.2) **and verification** (3.12.2), plus
  `EFI_SIGNATURE_LIST` (`.esl`) and `EFI_VARIABLE_AUTHENTICATION_2`
  (`.auth`) Secure Boot enrollment artifacts
- **Native 64×64 → 128 multiply** — x86-64 `MUL r/m64` (baseline long
  mode, no CPUID probe) with a portable aarch64 fallback, under every
  big-integer path; data-independent, so it also removes two
  value-dependent branches per product (3.12.2)
- **Constant-time comparison** — bitwise-OR accumulation; no
  early-exit branches on secret data
- **Cryptographic RNG** — kernel CSPRNG via the stdlib `random_bytes`
  (getrandom / getentropy / ProcessPrng), fail-closed (no weak fallback)

> **Concurrency (since 3.14.0):** every crypto working buffer is a stack array
> of the call that uses it, so any number of threads can run any primitive at
> once — no caller mutex, no per-thread lane, no ceiling, nothing refused
> ([ADR 0010](docs/adr/0010-retire-the-crypto-lanes.md); 3.9.7 to 3.13.15 used
> per-thread `cbank()` lanes, retired at 3.14.0). **Since 3.13.6 first use is
> race-free too**: every lazily-built table is claimed and published
> atomically. Calling `crypto_tls_main_init()` (and, for ECDSA,
> `ecdsa_p256_warm()` / `ecdsa_p384_warm()`) once on the main thread before
> spawning workers is optional: it moves the one-time table builds off the
> first request.
>
> **A `SigilVerifier` can be shared between threads (since 3.14.1).** The state
> it owns (trust store, revocation list, key pins, audit log) is locked; the
> caller's keyring and policy must not change while a verify runs. Read the
> audit log through `sv_audit_count` / `sv_audit_save` / `sv_audit_clear`
> while verifies run, not through `sv_audit_log(sv)`.
>
> **Check what `sv_add_key_pin` returns (since 3.14.2).** 0 means nothing was
> pinned: the prefix was relative, held `..` or could not match for another
> reason. And the keyring is a flat set of trust anchors unless the policy says
> otherwise: `policy_set_require_issuer_chain(p, 1)` makes every signer prove
> its issuance chain up to a Root key.

## Modules

### Crypto primitives

- **`sha256.cyr`**, **`sha384.cyr`**, **`sha512.cyr`** — hashing
- **`sha_ni.cyr`** — SHA-256-NI hardware dispatch (runtime probe)
- **`hmac.cyr`**, **`hkdf.cyr`** — HMAC/HKDF-SHA256
- **`hmac_sha384.cyr`**, **`hkdf_sha384.cyr`** — HMAC/HKDF-SHA384
- **`blake2b.cyr`** — BLAKE2b (RFC 7693)
- **`argon2.cyr`** — Argon2id/i/d password hashing (RFC 9106); `[lib.argon2]` profile
- **`tls12_prf.cyr`** — TLS 1.2 PRF (RFC 5246 §5), P_SHA256/P_SHA384
- **`mul64.cyr`** — native 64×64 → 128 unsigned multiply (x86-64 `MUL r/m64`
  in an `asm{}` block, portable aarch64 fallback); the one operation every
  big-integer path is built on (3.12.2 — [ADR 0008](docs/adr/0008-native-asm-multiply-and-public-modexp.md))
- **`bignum.cyr`** — general variable-width big integers + modexp
  (constant-time Montgomery ladder for secret exponents; a separate
  public-exponent modexp for verify)
- **`rsa.cyr`** — RSA PKCS#1 v1.5 verify + sign + key parsing (RFC 8017)
- **`bigint_ext.cyr`** — 256-bit field arithmetic (Karatsuba `u256_mul_full`)
  backing Ed25519 / X25519 and ECDSA P-256
- **`ed25519.cyr`** — Ed25519 signatures
- **`x25519.cyr`** — X25519 ECDH key agreement
- **`ecdsa_p256.cyr`**, **`ecdsa_p384.cyr`** — ECDSA verify (variable-time:
  public inputs only)
- **`ec_ct.cyr`** — the constant-time P-256 / P-384 engine every secret
  scalar runs on (3.13.8)
- **`ecdh.cyr`** — ECDH P-256 / P-384: `ecdh_p256_keygen` / `ecdh_p256_shared`,
  `ecdh_p384_keygen` / `ecdh_p384_shared` (3.13.8)
- **`ecdsa_sign.cyr`** — ECDSA P-256/P-384 RFC 6979 deterministic sign
- **`privkey.cyr`** — EC + Ed25519 private-key parsers (PEM + DER)
- **`aes_gcm.cyr`**, **`aes_ni.cyr`** — AES-256/128-GCM AEAD
- **`chacha20.cyr`**, **`poly1305.cyr`** (one-shot + streaming
  `init`/`update`/`finalize`), **`chacha20poly1305.cyr`** — ChaCha20-Poly1305 AEAD
- **`mldsa_*.cyr`** — ML-DSA-65 (PQC, default-on since 3.7.6)
- **`hex.cyr`** — hex encode/decode

### Trust engine

- **`types.cyr`** — TrustLevel, TrustPolicy, TrustedArtifact, etc.
- **`error.cyr`** — SigilError codes, error objects
- **`trust.cyr`** — PublisherKeyring, signing, key management
- **`integrity.cyr`** — file hash measurement and verification
- **`policy.cyr`** — revocation lists and CRL
- **`audit.cyr`** — structured audit logging
- **`verify.cyr`** — SigilVerifier main trust engine (single +
  parallel-batch entry points)
- **`certpin.cyr`** — TLS cert SPKI pinning

### TEE remote attestation (3.2.x + 3.4 cycles)

- **`x509.cyr`** — minimal X.509 cert parser + chain walker (P-256, P-384,
  RSA and Ed25519 SPKIs; ECDSA-SHA256/384/512, RSA-PKCS#1-SHA256/384/512,
  RSASSA-PSS-SHA256/384/512 and Ed25519 chain-link signatures)
- **`pem.cyr`** — RFC 4648 base64 + PEM block decoder: `pem_decode_certs_into` (all-or-nothing,
  for attestation chains and any caller that wants a specific certificate) and, since 3.13.7,
  `pem_decode_certs_lenient_into` for trust bundles (a malformed block is skipped and counted,
  every other block decodes; size `out_chain` with `pem_count_cert_blocks`)
- **`sgx.cyr`** — Intel SGX DCAP v3 quote parser +
  `sgx_quote_verify_with_pck` + `sgx_quote_verify_full`: the PCK chain to the
  caller's Intel root **and** Intel's QE3 identity (3.14.1; both entry points,
  and a debug QE refused, since 3.14.2). TCB Info, the PCK
  CRLs and the enclave policy stay the caller's
- **`tdx.cyr`** — Intel TDX v4 and v5 TD-quote parser (Intel's type-6 certification
  data since 3.14.1; v5's TDX 1.0, 1.5 and extended 1.5 bodies) + verify orchestrators for a P-256
  attestation key (a P-384 one is refused since 3.15.0, as by Intel's own verifier);
  `tdx_quote_verify_full` requires Intel's TD-QE identity.
  A quote must be trimmed to `636 + signature_data_len` (configfs-tsm pads it)
- **`sev_snp.cyr`** — AMD SEV-SNP attestation report parser (version 2) +
  `snp_report_verify` + `snp_report_verify_full`, which takes a real AMD KDS
  chain (RSASSA-PSS) since 3.14.1 and binds the VCEK to the report's TCB and
  chip id (`snp_report_matches_vcek`)
- **`seal.cyr`** — SGX sealing-key derivation (HKDF-bound)

### UEFI Secure Boot (3.10 + 3.11 cycles)

- **`cms.cyr`** — CMS / PKCS#7 SignedData verification (RFC 5652): `cms_parse`, then
  `cms_verify` (signer, certificate path to your root, purpose) or `cms_verify_signer` (a
  certificate you already trust). `CMS_PURPOSE_TIMESTAMPING` holds an RFC 3161 timestamp token
  to its rules. It says who signed the bytes, not what they mean: check the token's
  TSTInfo (the hash, the nonce) yourself. One signer; SHA-1 is refused; revocation is not
  checked. `dist/sigil-cms.cyr` is the small bundle for it alone
- **`authenticode.cyr`** — native UEFI Authenticode PE signing (the sovereign
  `sbsign`): a bottom-up definite-length DER encoder, PKCS#7 / CMS
  `SignedData`, the `SpcIndirectDataContent`, the Authenticode PE hash, and
  the attribute-certificate-table embed. **3.12.2** added PE *verification*
  (`authenticode_pe_verify` / `_ex` / `_chain` / `_chain_ex`, which also accept
  CMS `signedAttrs` binaries of other signers, but not every one: a file with
  several signatures or with padding counted in `dwLength` is refused, and
  Microsoft-signed shims have one or the other. With `_chain`, the given root
  must have issued the signer itself: no intermediate is used) and an ECDSA P-256 signer
  (`authenticode_pkcs7_sign_p256` / `authenticode_pe_sign_p256`, RFC 6979), whose
  certificate EDK2 firmware does not enroll
- **`efi_sigdb.cyr`** — the enrollment half: `EFI_SIGNATURE_LIST` (`.esl`) from
  an X.509 cert (byte-identical to efitools' `cert-to-efi-sig-list`) and
  `EFI_VARIABLE_AUTHENTICATION_2` (`.auth`) signed enrollment variables for the
  db / KEK / PK chain (KEK signs db, PK signs KEK)

### System integration

- **`tpm.cyr`** — TPM interface (runtime detection, seal / unseal, random bytes) over `tpm_core.cyr`, which reads and extends PCRs
- **`ima.cyr`** — Linux IMA state: active, measurement count, policy (over `ima_core.cyr`,
  which reads the measurement lists)
- **`secureboot.cyr`** — Secure Boot state (over `secureboot_core.cyr`: EFI variables, enrolled
  keys, module signatures)

## Architecture overview

```
                    ┌─────────────────┐
                    │  consumer apps  │  daimon, kavach, ark, aegis,
                    │   (AGNOS)       │  phylax, mela, stiva, argonaut
                    └────────┬────────┘
                             │
                  ┌──────────▼──────────┐
                  │  verify.cyr         │  SigilVerifier
                  │  trust.cyr          │  PublisherKeyring
                  │  integrity.cyr      │  file hash verify
                  │  policy.cyr         │  revocation
                  │  certpin.cyr        │  SPKI pinning
                  └──────────┬──────────┘
                             │
        ┌────────────────────┼────────────────────┐
        │                    │                    │
┌───────▼────────┐  ┌────────▼────────┐  ┌────────▼────────┐
│  TEE attest    │  │ system integ    │  │  primitives     │
│  sgx / tdx /   │  │  tpm / ima /    │  │  ed25519, ecdsa,│
│  sev_snp /     │  │  secureboot     │  │  sha2, hmac,    │
│  seal / x509 / │  │                 │  │  hkdf, aes-gcm, │
│  pem           │  │                 │  │  mldsa          │
└────────────────┘  └─────────────────┘  └─────────────────┘
```

See [`docs/architecture/overview.md`](docs/architecture/overview.md)
for the full module map and data flow.

## Dependencies

Sigil implements **all cryptography itself** — there are no external crypto
libraries. The complete dependency set (declared in [`cyrius.cyml`](cyrius.cyml)
`[deps].stdlib`) is the Cyrius standard library, taken from the pinned toolchain's
snapshot:

### Cyrius stdlib — from the pinned toolchain's snapshot

- **Auto-included** (cyrius pulls these on symbol reference — nothing for a
  consumer to do): `syscalls`, `alloc`, `freelist`, `assert`, `str`,
  `string`, `vec`, `hashmap`, `io`, `fs`, `fmt`, `result`, `fnptr`,
  `chrono`, `tagged`, `process`, `slice` (`bench` for the benchmark harness).
  `sys` (for `sys_uname`) joined the set at 3.12.18. **bayan left at 3.14.0**
  ([ADR 0011](docs/adr/0011-own-the-u256-helpers-drop-bayan.md)): sigil's 256-bit
  helpers are its own (`src/u256.cyr`), so no sigil bundle requires
  `lib/bayan.cyr` and its ~300 KB of Unicode tables any more. A consumer that
  called bayan itself and got it through sigil's Requires block must now
  include it.
- **Opt-in** (*not* in the cyrius auto-prepend union). Since **3.13.10**
  `dist/sigil.cyr` includes them itself, in the compile-verified `# Requires`
  block the cyrius 6.6.18 `distlib` writes at its top (the leaves of
  `dist/sigil.deps`); through 3.13.9 the consumer had to `include` them:
  - `lib/ct.cyr` — constant-time compares (`ct_eq_bytes_lens` / `ct_select`),
    every verify path
  - `lib/keccak.cyr` — `shake256` for ML-DSA-65 (default-on since 3.7.6)
  - `lib/thread.cyr` — `thread_create` / `thread_join`, parallel batch verify
  - `lib/thread_local.cyr` — sigil's one per-thread slot (the handle-less
    Poly1305 stream, and `crypto_tls_main_init`'s main-thread block; the
    per-thread crypto lanes until 3.14.0)
  - `lib/random.cyr` — `random_bytes` (kernel CSPRNG: getrandom / getentropy /
    ProcessPrng), every keygen / nonce / blinding draw (since 3.7.15)

  See [Usage](#usage--stdlib-include-order-36) below for the include order and
  why omitting these is a **runtime** crash under cyrius 6.1.x. Requires
  **cyrius ≥ 6.7.21** (since 3.14.7), and 6.7.23 for the three JSON writers
  (3.15.0).

### AGNOS first-party libraries — no git deps

[**sakshi**](https://github.com/MacCracken/sakshi) (structured tracing / spans)
arrives with the toolchain snapshot as a `[deps].stdlib` entry. It moved there from a
`[deps.sakshi]` git pin at 3.12.7, because that pin silently downgraded every consumer's
`lib/sakshi.cyr`. Since 3.14.9 sigil's [runtime log](#runtime-log-3149) writes through it, so
`lib/sakshi.cyr` is a required leaf of `dist/sigil.cyr` and of the ed25519, mldsa, x509, cms,
authenticode, secureboot and tpm profiles (each bundle's Requires block includes it); argon2,
sha, hmac, hkdf, aes, chacha and ecdsa do not need it.

> The former **agnosys** kernel-interface dep was **dropped at 3.8.1**: the
> kernel-layer helpers it provided (the `agnosys_*` / `SYSE_*` surface) were
> internalized into sigil's own `src/sys_error.cyr` / `src/sys_util.cyr`.

**`dist/sigil.cyr` is self-contained** — since 3.13.10 including the five
opt-in stdlib modules above: it references no *external* crate symbols (the `agnosys_*` helpers it
uses are now defined internally). Since 3.9.0 the bundle is no longer crypto-only
— it carries the full trust + kernel-integration surface too (TPM seal/unseal,
IMA, Secure Boot, cert-pin, dm-verity, LUKS — internalized `*_core.cyr`), so a
consumer gets the crypto **and** trust engine from the one bundle.

## Runtime log (3.14.9)

Sigil prints nothing. A program that wants to know why something was refused asks once:

```cyrius
sigil_observability_enable();     # _disable() turns it off, _is_enabled() says which
```

From then on every refusal is one sakshi event, at the outermost function called, with its reason:

```
[WARN] x509_verify_chain: a certificate's signature does not verify under its issuer's key
[WARN] sv_load_trust_store: refused: its group or others can write it: /etc/agnos/trust.json
[WARN] sv_verify_agent: refused: signature (Signature invalid), policy (Below minimum trust level): /bin/agent
[ERROR] veritysetup verify failed: could not be started: /usr/sbin/veritysetup
```

WARN is a refusal; ERROR is the machine failing (no random bytes, no memory, a tool that did not
start or finish). Where the events go, and from which level up, is sakshi's business
(`sakshi_set_output`, `sakshi_set_level`, `SAKSHI_DISABLE_WARN`, ...). A verification that tries
several candidates and succeeds logs nothing, and no event ever holds a key, nonce, tag, shared
secret or plaintext. [ADR 0012](docs/adr/0012-log-refusals-only-when-asked.md) has the rules.

Cyrius's native TLS walks certificate chains itself and reports its own `TLS_ERR_*` codes, so a
refused native handshake is not logged by sigil.

## Usage — stdlib include order (3.6+)

Sigil is consumed as a vendored distlib: `cyrius deps` resolves it into your
`lib/sigil.cyr`, which you then `include`.

> **Since 3.13.10 the five includes below are optional.** The bundle opens with a
> compile-verified `# Requires` block (written by the cyrius 6.6.18 `distlib`) that
> includes them and every other stdlib leaf in `dist/sigil.deps`, so
> `include "lib/sigil.cyr"` alone compiles (`tests/tcyr/sigil_raw_include.tcyr`);
> repeating an include is harmless. What follows is what a 3.13.9-or-older bundle
> needs.

**Through 3.13.9, five stdlib modules had to be `include`d _before_ `lib/sigil.cyr`.**
They are *not* part of the cyrius auto-prepend union — cyrius stdlib is **opt-in**, not
auto-associated. The base stdlib (`string`/`alloc`/`str`/`vec`/`io`/…) *is* in
the auto union, so those stay automatic; these five are not, and sigil's bundle
did **not** carry them before 3.13.10 (it bundled only sigil's own crypto/trust
modules, leaving lib selection to you). This is the same opt-in pattern as
[mabda](https://github.com/MacCracken/mabda)'s manual deps:

```cyrius
include "lib/ct.cyr"             # ct_eq_bytes / ct_eq_bytes_lens / ct_select — every constant-time compare (all verify paths)
include "lib/keccak.cyr"         # shake256 / _keccak_* — ML-DSA-65 post-quantum signing (default-on since 3.7.6)
include "lib/thread.cyr"         # thread_create / thread_join — parallel-batch verify
include "lib/thread_local.cyr"   # thread_local_init/get/set — sigil's per-thread slot
include "lib/random.cyr"         # random_bytes — kernel CSPRNG for keygen/nonce/blinding (getrandom/getentropy/ProcessPrng)
include "lib/sigil.cyr"          # sigil itself — MUST come last

fn main(): i64 {
    alloc_init();
    # build a PublisherKeyring + TrustPolicy, then:
    var sv = sigil_verifier_new(keyring, policy);
    var r = sv_verify_agent(sv, "/path/to/agent");
    # single OR sv_verify_batch parallel verify — both now safe, no caller mutex
    return 0;
}
```

**Why these five are required:**

- **`lib/ct.cyr`** — `ct_eq_bytes_lens` / `ct_select` back **every** constant-time
  comparison: Ed25519/ECDSA verify, HMAC/AEAD tag checks, hash compares.
- **`lib/random.cyr`** — `random_bytes` is sigil's only entropy source; every
  keygen / nonce / blinding draw funnels through `_sigil_random_fill`
  (`src/random.cyr`). It dispatches per-target — getrandom on Linux/AGNOS,
  getentropy on macOS, ProcessPrng on Windows (cyrius 6.2.12) — and is
  fail-closed (no weak fallback). Omitting it is the same runtime-crash footgun
  as the others. (Replaced the prior direct `/dev/urandom` path in 3.7.15, which
  was non-functional on Windows.)
- **`lib/keccak.cyr`** — `shake256` drives ML-DSA-65, which is **default-on since
  3.7.6** (the `-D SIGIL_PQC` gate was dropped). Required even if you never call
  the PQC surface, unless you DCE it out (`CYRIUS_DCE=1`).
- **`lib/thread.cyr` / `lib/thread_local.cyr`** — `thread_create` /
  `thread_join` run `sv_verify_batch`'s parallel workers; thread-local storage
  holds sigil's one slot, which the handle-less Poly1305 stream and
  `crypto_tls_main_init` (called by `sv_verify_batch` and cyrius's
  `lib/tls.cyr`) reach. Until 3.14.0 every banked primitive read its crypto
  lane from that slot, so even a serial `sha256` needed it; since 3.14.0 the
  hashes, MACs, AEADs and curves do not touch it.

> ⚠️ **Omitting one that your program reaches stops the build**: `undefined function
> 'ct_eq_bytes_lens' (reachable call site)`, then `refusing to emit binary`. Older compilers
> only warned and compiled the call site to a `ud2` trap. Under **cyrius 6.1.x** that means the program builds, then **SIGILLs
> (exit 132)** the moment a crypto path touches the missing symbol — e.g.
> `sha256("abc")` dies while software `sha1` runs fine. Add the five includes
> above and the crash disappears. (This was the 3.7.8 fix; see
> `docs/development/issues/archive/2026-06-09-cyrius-6120-rebreaks-ni-paths-sigill.md`.)

`lib/sys.cyr` (`sys_uname` / `uname_release`, the Secure Boot kernel-version read) is
**not** on that list: since 3.13.3 the bundle includes it itself, so a hand-written include
list does not need it.

**The optimized build** is your program's own switch, and sigil is optimized with it: build the program with
`cyrius build --release`, or put `release = true` under `[build]` in its manifest (cyrius 6.8.8 and later; x86_64 Linux,
Intel macOS and AGNOS).

Requires **cyrius ≥ 6.7.21** since 3.14.7 (`auxv_get`), and **6.7.23** since 3.15.0 for a program
that writes JSON: `certpin_info_to_json`, `dmverity_status_to_json` and
`ima_status_to_json` come from `#derive(Serialize, writer)`, a line an older compiler skips as a
comment, so a program that calls one of them does not build there.

### Per-primitive distlib profiles

If you only need one primitive, take one of the fourteen `[lib.<type>]`
profiles instead of the full bundle — each is a compile-verified
self-contained closure, so a consumer stays inside its initialised-globals
budget:

```sh
cyrius distlib sha          # dist/sigil-sha.cyr — and likewise:
# argon2  hmac  hkdf  aes  chacha  ed25519  ecdsa  mldsa  x509
# cms  authenticode  secureboot  tpm
```

Each profile includes the stdlib modules it needs (its Requires block, since
3.13.10), so an `include` of the profile is enough.

Any two bundles compile in one program since 3.14.11. Where they share a module
the compiler warns `duplicate fn` and the last definition wins, so take them
from the same tag. Two copies of `dist/sigil.cyr` do not compile. To add to a
profile, take another profile rather than `src/*.cyr` files: many of those
include `src/log.cyr` or `src/error.cyr`, paths a consumer does not have.

## Tests

The current assertion and file counts (`.tcyr` suite and `fuzz/*.fcyr`)
live in [`docs/development/state.md`](docs/development/state.md), rewritten
from a measured run by `sh scripts/state-sync.sh --write --count` each
release (CI's `state-sync.sh --check` fails while they name an older
version). This README carried a 3.12.2 count for a whole minor, so it no
longer repeats one. Crypto suites use published
known-answer vectors (RFC / FIPS / NIST); the TEE attestation arc ships
synthesised end-to-end fixtures plus production vectors (a real TDX quote
against Intel's root, a real AMD Milan report with its KDS chain).
`tests/tcyr/batch_parallel.tcyr` doubles
as the parallel-verify race detector — run mutex-off since 3.6. Tests and
fuzz harnesses write only inside a private per-run directory under
`$TMPDIR` (`tests/scratch.cyr`). The whole suite ran on aarch64 Linux, arm64
and x86_64 macOS and Windows at 3.13.8, 3.13.9, 3.15.1, 3.15.3, 3.16.0 and 3.16.2; other releases ran
at most single tests there (state.md, "Bootstrap / verification hosts"); `sh scripts/cass-rooted-paths.sh` is the planted
Windows run of `rooted_paths.tcyr`.

```sh
cyrius build programs/smoke.cyr build/sigil   # full build
for t in tests/tcyr/*.tcyr; do cyrius test "$t"; done
```

## Roadmap

**v3.7 (perf + x509) — CLOSED at 3.7.17.** Shipped highlights: Solinas
word-level field reduction for P-256/P-384 (3.7.0/.1), AES-GCM arbitrary-length
IVs (3.7.2), the `_into` caller-scratch API + audit-floor clear 8→0 (3.7.3),
off-diagonal ECDSA x509 chain-link verify (3.7.4/.5), **ML-DSA-65 PQC default-on**
(3.7.6), the bundle-consumer opt-in-include fix (3.7.8), the **Windows-entropy
single-boundary fix** routing all keygen/nonce/blinding through
`_sigil_random_fill` (3.7.15), and the **EC verify scalar-mult squeeze** —
fixed-base comb + windowed mul (~2×), then inversion addition-chains, affine-comb
mixed-add, `u2·Q` batch-inversion mixed-add, and Karatsuba `u256_mul_full`,
taking `ecdsa_p256_verify` 24.7 → ~10.9 ms. The 3.6 cyrius-native-TLS arc closed
at 3.6.8 (parallel batch verify, full RSA PKCS#1 v1.5 + PSS, RSA/P-384 x509
chain-link).

**v3.8.x — CLOSED at 3.8.1.** ChaCha20 + X25519 per-worker banking, a
backlog-accuracy sweep, the Windows-entropy issue archived after
wine/ProcessPrng runtime verification, and the **agnosys dependency drop**
(trust primitives internalized as `*_core.cyr`).

**v3.9.x — concurrent-crypto thread-safety, CLOSED at 3.9.9.** 3.9.0 promoted
the full trust API into `dist/sigil.cyr`. **3.9.6** fixed a
concurrent-TLS-handshake crash — `cbank()` now **auto-assigns** a per-thread
lane (no `crypto_bank_set` call), `SIGIL_CRYPTO_BANKS` 8→64. **3.9.7**
completed the banking across **every reachable concurrent crypto path**:
streaming Poly1305 (the last `fl_alloc` on the AEAD record path removed), full
ECDSA P-256/P-384 sign+verify banking (incl. RFC 6979 DRBG + the DER wrappers +
`*_warm` prewarm), and bignum/RSA/TLS-1.2-PRF — and closed a pre-existing
RSA-sign secret-residue gap. See [ADR 0007](docs/adr/0007-auto-banking-for-concurrent-tls.md).
The ≤ 10 ms P-256 verify target was **closed as not-reachable with the
approaches then available** (ADR 0006) — exotic levers parked to the backlog.
Two patches followed the arc proper: 3.9.8, and 3.9.9, which moved the
crypto-bank thread-local slot off 0 (it collided with patra's, corrupting TLS
handshakes in a server linking both).

**v3.10.x — UEFI Authenticode PE signing, CLOSED at 3.10.1.** `src/authenticode.cyr`
is the sovereign equivalent of `sbsign`: it signs a PE32+ EFI Application with
AGNOS-owned keys, no shell-out to `sbsign` / `osslsigncode` / host openssl. New
surface is only the UEFI packaging — a definite-length DER *encoder* (sigil had
only a parser), PKCS#7 / CMS `SignedData`, the `SpcIndirectDataContent`, the
Authenticode PE hash, and the attribute-certificate-table embed — everything else
rides the existing RSA / X.509 / SHA-256 floor. Validated end-to-end against
openssl on a real gnoboot `BOOTX64.EFI`. 3.10.1 fixed a 1–2 byte OOB read of the
PE optional-header magic on a truncated image.

**v3.11.x — per-primitive distlib profiles + Secure Boot enrollment, CLOSED at
3.11.1.** 3.11.0 added twelve `[lib.<type>]` profiles so a downstream that only
needs SHA-256 or ChaCha20-Poly1305 stops dragging the whole crypto suite (CI
regenerates them all and fails on drift); `[lib.argon2]` joined at 3.12.0 and
`[lib.cms]` at 3.14.3, for fourteen today. 3.11.1 added `src/efi_sigdb.cyr` — `.esl` signature lists and
`.auth` signed enrollment variables — so sigil now covers **both halves** of the
UEFI Secure Boot arc, signing binaries *and* enrolling keys.

**v3.12.x — password hashing, then the big-integer floor.** 3.12.0 brought
**BLAKE2b (RFC 7693) + Argon2id/i/d (RFC 9106)** in-house rather than escape to
libcrypto for a consumer's login path (all RFC 9106 §5 vectors pass, reconfirmed
against OpenSSL 3.6). 3.12.1 moved the crypto-bank thread-local slot onto
cyrius's `thread_local_alloc` allocator, retiring the 3.9.9 hand-picked index.
**3.12.2** replaced four portable 32-bit-halves copies of the 64×64 multiply with
one native `MUL r/m64` (`src/mul64.cyr`) and split RSA's modexp into
secret-exponent (constant-time ladder) and public-exponent forms — `rsa2048_verify_sha256`
**3.276 → 1.178 ms (2.78×)**, `rsa2048_sign_sha256_crt` 70.132 → 41.276 ms,
`ed25519_verify` 6.425 → 5.146 ms, and `ecdsa_p256_verify` **9.732 ms — below the
≤ 10 ms target ADR 0006 had parked as not reachable** (ML-DSA and SHA-256 held
flat as controls). **ADR 0006 is deliberately not superseded by that**: the
crossing is narrow (~7 %) and single-host. The maintainer closed the target as met
at 3.14.2 (2.43 ms at 3.14.1). What changed
is the ADR's *premise* — it named a hand-written asm multiply as gated on
upstream cyrius work, and a leaf multiply turned out to need no such gate. See
[ADR 0008](docs/adr/0008-native-asm-multiply-and-public-modexp.md).
The same cut added **Authenticode PE verification** + an ECDSA P-256 signer, and
fixed a **shipped-code signing bug**: the signer hashed `pe[0, pe_len)` while
firmware hashes through the 8-byte pad up to the certificate table, so any image
whose length was not 8-aligned got a structurally valid signature that firmware
would reject.

**v3.13.x — cyrius 6.6.6 → 6.7.9, security fixes, constant-time EC (3.13.8:
ECDH and ECDSA signing on `src/ec_ct.cyr`).** **v3.14.0 — no crypto lanes.**
`cbank()` and its lane pool are retired (every working buffer is per call; ADR
0010), sigil owns its u256 helpers and no bundle requires bayan (ADR 0011),
RSA verify takes 8,192-bit keys, SHA-512 is about 4× faster, and the pin is
cyrius 6.7.18. See [CHANGELOG `[3.14.0]`](CHANGELOG.md).
**v3.14.1 — a whole-tree audit and its repairs** (157 findings, 7 HIGH):
X25519, Ed25519 and RSA signing made constant-time, TEE quote verification
checks the quoting enclave's identity, fail-closed policy handling, and large
speedups (AES-GCM 9×, SHA-256 4×, Ed25519 verify 4.7×, P-256 verify 3.3×).
**Several fixes change behaviour** — read
[CHANGELOG `[3.14.1]`](CHANGELOG.md) "Breaking" before upgrading: images signed
by sigil ≤ 3.14.0 must be re-signed.
**v3.14.2 — what that audit left open**: a debug quoting enclave is refused, key
pins that cannot match are refused, issuer chains can be required, and the
constant-time code is gated in CI. See [CHANGELOG `[3.14.2]`](CHANGELOG.md).
**v3.14.3 — CMS signature verification** (`src/cms.cyr`: RFC 3161 timestamp
tokens, detached signatures) **and TDX quote v5.** See
[CHANGELOG `[3.14.3]`](CHANGELOG.md).
**v3.14.4 — P-384 signature verify 2.2× faster** (13.39 → 6.01 ms), with no
change in any answer. See [CHANGELOG `[3.14.4]`](CHANGELOG.md).
**v3.14.5 — sigil keeps working after `alloc_reset()`.** Through 3.14.4 a program
that reset the default heap after its first use of sigil got wrong SHA-256 (on
SHA-NI), HMAC and BLAKE2b results with no error. See
[CHANGELOG `[3.14.5]`](CHANGELOG.md).

See [`docs/development/roadmap.md`](docs/development/roadmap.md) for the full
forward-looking work + backlog, and [`CHANGELOG.md`](CHANGELOG.md) for
per-version detail.

## Documentation

- [`CHANGELOG.md`](CHANGELOG.md) — every release entry
- [`CLAUDE.md`](CLAUDE.md) — development process + cyrius quirks
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — work loop and submission
  checklist
- [`SECURITY.md`](SECURITY.md) — supported versions, reporting,
  scope, crypto implementations
- [`docs/architecture/overview.md`](docs/architecture/overview.md)
  — module map, data flow, consumers
- [`docs/development/roadmap.md`](docs/development/roadmap.md)
  — forward-looking work
- [`docs/audit/`](docs/audit/) — security audit reports per cycle

## License

GPL-3.0-only
