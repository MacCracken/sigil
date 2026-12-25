# Sigil Roadmap

What is still open, by version, and nothing else. Shipped work is in [CHANGELOG.md](../../CHANGELOG.md) (per version),
[state.md](state.md) ("Recently shipped") and the closed-cycle documents ([3.0](3.0-scope.md), [3.2](3.2-scope.md),
[3.2 TEE arc](3.2-tee-arc.md)). Grouped by version after 3.14.11 (2026-12-21), each item checked against the source,
cyrius 6.8.0 and the consumers' repositories. 3.15.x and 3.16.0 to 3.16.2 are finished.
3.16.x was sized against the code, OpenSSL 4.1.1, EDK2 and 10,472 public CA certificates on 2026-12-22, and its entries
below say what that corrected.

**The version order is a plan, not a schedule**, approved by the maintainer on 2026-12-21. Nothing starts, moves or drops
without their approval (CLAUDE.md). In each version, *Decide* needs a yes or no before its work can start, *Build* is ready,
and *Run* is a check on a host the dev machine is not. IDs in brackets are findings of the
[3.14.1 audit](../audit/2026-12-10-3.14.1-deep-audit.md).

| Version | Theme | Why there |
|---|---|---|
| [3.16.x](#316x--certificates-signatures-and-keys) | Certificates, signatures and keys | Stricter parsing, on fixtures that 3.18.x needs too |
| [3.17.x](#317x--operating-system-integrity) | Operating-system integrity | TPM, IMA, LUKS, Secure Boot: mostly needs real hosts |
| [3.18.x](#318x--tee-attestation) | TEE attestation | New collateral and report versions |
| [3.19.x](#319x--speed-and-memory) | Speed and memory | Nothing is wrong today; measured gains |
| [3.20.x](#320x--p-521-and-x448) | P-521 and X448 | Large, a minor of its own; cyrius's TLS asks for it |
| [3.x, on demand](#3x-on-demand) | On demand | Built when a consumer needs it |
| [4.0](#towards-v40) | Towards v4.0 | Breaking removals |

Not tied to a version: [waiting on cyrius](#waiting-on-cyrius), [consumers](#consumers),
[accepted residuals](#accepted-residuals).

## 3.16.x — Certificates, signatures and keys

Two releases are left, in this order (approved 2026-12-22). 3.16.0, X.509, 3.16.1, the riscv64 repairs, and 3.16.2, the repairs for a clock
that cannot be read, are in the CHANGELOG. The maintainer gave 3.16.1 to repairs on 2026-12-23 and 3.16.2 on 2026-12-25, so each of the two
moved up by two numbers, its items unchanged.

### 3.16.3 — CMS and private keys

**Decide**

- [ ] **The older SigningCertificate attribute.** Not compared today, so a time-stamp token that carries only this one verifies
      under another certificate for the same key, an expired token included. Six of 18 current public tokens carry only it, and
      in all of them it matches. Compare it, with a private SHA-1 in `cms.cyr` (55 lines, no new requirement) or the stdlib's (2
      of 15 bundles gain a requirement)? Or refuse such tokens, or leave it?
- [ ] **An embedded public key that is not the private key's.** Checking it costs 1.1 ms (P-256) or 3.3 ms (P-384) a parse, and
      cyrius parses a DER key on every accept (a PEM key once). Always, or only the cheap shape checks? It closes no key leak.
      `fuzz_privkey` must then do fewer rounds, and CI must stop counting its timeout as a pass.
- [ ] **Multi-prime RSA keys.** "Can never sign" has been wrong since 3.14.1: OpenSSL's 3- and 4-prime keys sign and verify,
      about 3.6 times slower. Only a key whose first two primes nearly fill the modulus does not, and two lines repair it.
      Repair, refuse them all, or drop the item?
- [ ] **RSA private-key containers.** `rsa_privkey_from_der` accepts trailing bytes and any version number, which the EC and
      Ed25519 parsers refuse; OpenSSL accepts about half of the same shapes. How strict?
- [ ] **CMS signed attributes:** refuse a signingTime given twice or with two values, and an attribute with no value (7 lines)?
      `openssl cms` refuses them, `openssl ts` accepts the first two.
- [ ] **The rest of the signing-certificate attribute.** Only the first certificate's hash is read. A wrong issuerSerial, later
      certificates that are not in the path, policies and bytes after the hash are signed and ignored; `openssl ts` refuses all
      four. Refuse, or leave it documented as now?
- [ ] **Accessors for names.** A program cannot read the signer's certificate from a CMS message, nor a certificate's subject or
      subjectAltName, so it cannot check who signed except by naming the certificate to `cms_verify_signer`. Add them?
- [ ] **Two certificates for one signer.** `cms_verify` takes the first certificate that matches the SignerInfo and never tries
      another, so a message that lists an expired or untrusted twin first is refused; OpenSSL refuses it too. Try each? It
      multiplies the path search; the constraint work of one message is bounded since 3.16.0, its signature checks are not.
- [ ] **Public functions that derive the public key** from a P-256 or P-384 scalar, so that a TLS server can check its key against
      its certificate when it loads them?

**Build**

- [ ] **Refuse a scalar no signer takes** at parse: empty, zero, or at least the group order. Signing already refuses them.

### 3.16.4 — Authenticode and the firmware boot

**Decide**

- [ ] **EDK2's remaining header checks**, and sections that overlap or leave a gap [AUTH-1]. sigil signs such images and firmware
      then refuses them. EDK2 checks more fields than SizeOfHeaders and SizeOfOptionalHeader. Refuse them when signing only, or
      when verifying too? Hashing a gap as EDK2 does is not advised: it leaves the gap's bytes unsigned.
- [ ] **Images signed by Microsoft.** sigil refuses the signed shim 15.8 (zero padding counted in dwLength) and 16.1 (two
      signatures), which EDK2 accepts, and it never uses an intermediate certificate embedded in the signature. AUTH-1
      says third-party images verify. Accept the padding, several signatures, embedded intermediates? Debian 11's grub is refused
      too: pesign 0.112 wrote a wrong object identifier, which EDK2 does not look at.
- [ ] **Padding after the signature.** The up to 7 bytes that align the certificate table are neither signed nor read, so a file
      changed there still verifies. They are no part of the program. Require zeros?
- [ ] **`.auth` files for older firmware.** EDK2 before stable202302 refuses the ContentInfo wrapper sigil writes; the bare form
      works on both. Change the output?
- [ ] **UEFI Secure Boot under OVMF** [AUTH-1]: boot a sigil-signed image with AGNOS keys enrolled, an unsigned and a wrongly
      signed one beside it, and a signed key update. No tool is missing: the keys can be written into a copy of the variable
      store, or enrolled by systemd-boot. It needs permission to boot QEMU here, and a decision whether CI runs it.

**Build**

- [ ] **Check AlgorithmIdentifier parameters** in the SignerInfo, which only the object identifier decides today.
- [ ] **`der_int_small`** cuts a value of more than 32 bits without a word. Every caller passes 1. Encode it whole.

EDK2's own verifier, built on the host, accepts sigil's signature on 7 real images; sbverify, pesign and osslsigncode have not
read one.

## 3.17.x — Operating-system integrity

**Run first, before the code under it changes**

- [ ] **A TPM** [TPM-1]: `SIGIL_TPM_HW_TEST=1 cyrius test tests/tcyr/tpm_hardening.tcyr`, as root or in the tss group (it uses
      PCR 16). Sealing was rewritten and has only met stand-in tools.
- [ ] **IMA, live** [OSI-5]: `ima_binary_log.tcyr` as root against a live log. pi runs IMA (Ubuntu 7.0.0-1024-raspi). Also
      `policy_loaded` after a custom policy has been loaded, which 3.14.11 took from the kernel's source.
- [ ] **LUKS as root on Linux:** format, open and close, counting loop devices [OSI-12].

**Decide**

- [ ] **IMA without a SHA-256 bank** [OSI-5]. Those kernels get an Err. Keep, or read the SHA-1 list?
- [ ] **Compressed kernel modules** [POLSYS-1]. `.ko.zst` / `.xz` / `.gz` return not-supported, because the signature is inside the
      stream. Keep, or add decompression?
- [ ] **`mokutil --import` cannot ask for a password** [OSI-7], since tools get no stdin: pass `--root-pw`, a `--hash-file`, or the
      password on stdin.
- [ ] **Setup mode** reads `SB_SETUP_MODE` through mokutil but `SB_DISABLED` through efivars. Neither is enforcing. Make them agree?
- [ ] **Cache the Secure Boot state** per process [OSI-14]? It is fixed per boot, but firmware reads are rate-limited for non-root
      callers. It would add `crypto_scratch` to the secureboot profile.

**Build**

- [ ] **A swtpm-backed CI test**: the subprocess helpers need a way to pass one environment variable.
- [ ] **TPM:** lower `TPM_SEAL_MAX_BYTES` to what a TPM takes (128 B); an Err instead of a cut secret on unseal; flush transient
      objects without a resource manager; pin the primary template.
- [ ] **Integrity:** verify module signatures and IMA signatures for real; replay PCR 10 against a quote.
- [ ] **`*_timeout` variants** for the LUKS verbs, as dm-verity has.
- [ ] **`keyring_load`** (it must not believe a `retired_after` read from disk).

## 3.18.x — TEE attestation

- [ ] **Evaluate Intel TCB Info and CRLs** in sigil. kavach already does (`src/attest_collateral.cyr`, 995 lines); move that,
      share it, or write a second one?
- [ ] **Accept a zero-padded configfs-tsm quote.**
- [ ] **SEV-SNP** report v3+, VLEK and a minimum TCB. A genuine Turin VCEK is refused too: it lacks one of the eight SPL extensions
      `snp_report_matches_vcek` asks for and has an 8-byte hwID.
- [ ] **SGX** CPUSVN / MISCSELECT accessors.

## 3.19.x — Speed and memory

**Speed**

- [ ] **A constant-time fixed-base comb for k·G**: about 4× on EC key generation and signing, for ~320 KB of tables.
- [ ] **RSA signing with a fixed window**: about 1.4×.
- [ ] **An aarch64 `UMULH`** for `_nmul64_hi`, if `asm{}` takes the parameters.
- [ ] Smaller: AES-CTR XOR by words, ChaCha20 word loads, the inlined ML-DSA Montgomery reduce (~2%), an `asm{}` CIOS loop, one
      allocation instead of two per audit event.
- [ ] **A per-key revocation index** for merging the same large CRL twice [POLSYS-12].

**Memory in long-running processes**

- [ ] `sv_stats`, `sv_compliance_report`, the trust-store snapshot, diff and save build a key vec per call; `IntegrityReport` has no
      free (304 B per run) [POLSYS-13]; Authenticode signing leaves 7.4 KB of DER nodes per signature [AUTH-7].
- [ ] **Decide: static curve tables.** 3.14.5 gave the 336 KB of tables mappings of their own because cyrius stored an array of zeros
      in the binary. It no longer does (1 MB of zeros is a 4.5 KB program on 6.7.24 and 6.8.0), but such an array still prints
      `large static data` in every build. Make them static, or leave them?

## 3.20.x — P-521 and X448

- [ ] **X448 and P-521 key exchange**, constant-time. cyrius's native TLS waits on it (its capability item 6).
- [ ] **ECDSA P-521** certificates (one root in a stock store needs it). They share the field code.

## 3.x, on demand

- [ ] **RSASSA-PSS keys** (id-RSASSA-PSS in the public key itself). None of the 10,472 public CA certificates has one and Go, Firefox
      and Chromium refuse them. If one is ever needed: a key type of its own, the key's hash and least salt length enforced,
      PKCS#1 v1.5 refused under it, and `x509_cert_rsa_pubkey` still answering 0, since cyrius and agnosai take a non-zero
      answer to mean a general RSA key. cyrius's `_tn_sig_cost` changes in the same fold. Moved here on 2026-12-22.
- [ ] **ML-KEM-768**, when a consumer needs post-quantum key agreement.
- [ ] **CMS: several signers, and revocation**, if a consumer needs them.

## Towards v4.0

- [ ] **Remove the heap-allocating trust constructors** (`verification_result_new`, `trusted_artifact_new`, `trust_check_new`) for
      in-place slots. Decided at 3.2.0; no 4.0 is scheduled.

## Waiting on cyrius

Checked against 6.8.0, the riscv64 entry against 6.8.3. Each is picked up by whichever version is open when cyrius ships it.

- [ ] **A riscv64 compiler in the release archive.** cyrius has it since 6.8.2, and sigil's pin since 3.16.2, so this is ready and waits for a
      version: a CI job that builds the suite for riscv64 and runs it under qemu, and riscv64's code in `secret_epilogue.tcyr`, which marks
      the registers a function's exit saves. Until then it fails on riscv64, the only one of the 167 test files.
- [ ] **Windows file-type query** [VT-6]. With no `sys_fstat` on PE, a named pipe at a hashed path can still block there.
- [ ] **Wrappers:** `pipe2(O_CLOEXEC)`, `close_range`, `setrlimit`, a per-target `O_NOCTTY`, realpath, and a way to make
      `alloc()` itself fail in a test (`test_allocator` covers only code that takes an Allocator).

## Consumers

- [ ] **cyrius**, when it next folds sigil: its `removed_symbol_census` gate wants a row in `docs/retired-symbols.allow` for each
      public function 3.15.x removed: `mldsa_power2round`, `mldsa_decompose`, `der_ctx`, `der_int_bytes`,
      `agnosys_read_fd_to_str` and `agnosys_uname` (3.15.0); `der_set`, `agnosys_cstr_starts_with` and
      `agnosys_json_emit_cstr_or_null` (3.15.1); and the 18 in 3.16.0's Breaking section (CHANGELOG). None has a caller there.
      The gate sees them only after `cyrius api-surface --update`. The version in its `README.md` and `docs/ecosystem.md` moves too.
      The fold brings its users 3.15.3's certificates: its live client refuses Let's Encrypt's two short-lived test hosts with
      3.14.10 and connects with 3.15.3. It also refuses peer and CA certificates with RSA keys under 2,048 bits (3.15.0), which
      is breaking. No cyrius test covers either; `fuzz/sigil_x509.fcyr` lacks 3.15.3's four seeds.
      ⚠ 3.16.0 refuses a time of 0, which cyrius's TLS passes for a program that called `tls_native_set_time_unchecked`: that mode
      then refuses every certificate, and 67 rows of two cyrius tests fail. One line in the same commit repairs it; filed in
      cyrius as `docs/development/issues/2026-12-22-sigil-3-16-0-refuses-time-0-tls-time-unchecked-mode.md`.
      The same fold needs a look at its own constraint total, `_TN_CHAIN_NC_MAX`: a check over sigil's limit is charged at the
      limit, so two of them use the total up (`2026-12-22-sigil-3-16-0-over-limit-constraint-checks-use-up-the-tls-path-budget.md`
      there). It can drop its own clientAuth reader (`_tn_cert_eku_client_auth`) for `x509_cert_eku_purposes`. A server's own
      certificate meets 3.16.0's stricter parser too.
      Four findings in its TLS that do not depend on the fold are filed there as well (2026-12-22, all Low): the hostname check
      reads past a malformed subjectAltName (whether that is a ledger entry is cyrius's to judge), a key that is not the
      certificate's loads without a word, the log blames nameConstraints for a bad signature, and a DER key is parsed on every
      accept (under a microsecond; it matters only if 3.16.3's key check is taken).
- [ ] **libro** pins `[deps.sigil]`, `[deps.sigil_tpm]` (3.13.15) and `[deps.sigil_tsa]` (3.14.8) to one tag, 3.14.11 or
      later. That gives its TPM build 3.14.1's repairs, and FreeTSA's tokens verify. `dist/sigil-cms.cyr` must replace its
      eight source modules: since 3.14.9 two of them include `src/log.cyr`, which a consumer does not have.
- [ ] **kavach** (3.13.15) moves its synthetic SGX / TDX fixtures to Intel's quoting-enclave identity (since 3.14.2 its
      ATTRIBUTES too: flags `0x11` or `0x15`). These are two jobs: `attest_vectors.cyr` is a copy of sigil's own fixture,
      and `attest_collateral_vectors.cyr` has a generator, whose TDX quotes carry the SGX quoting enclave's MRSIGNER. It
      drops the type-6 workaround (`_attest_tdx_parse`); its real-quote tests already pass. It adds the two real v5 quotes
      to its tests, and grades `TEE_TCB_SVN2` beside `TEE_TCB_SVN` for a TDX 1.5 body (Intel's "TD relaunch advised"). Its
      P-384 TDX vector has no type-6 wrapper, so it stops parsing at any pin from 3.14.1 on, and 3.15.0 refuses the key
      type itself: two assertions (`kavach.tcyr` 6677 and 6678) and its P-384 benchmark change.
- [ ] **kybernet, argonaut, nein and t-ron** also pin 3.13.15 and compile it from that tag, as aegis does through nein, so a new
      cyrius does not update them. Moving means reading 3.14.1's Breaking section; kybernet's `mldsa` + `tpm` + `argon2` needs
      3.14.11. **daimon and stiva** (and kavach) pin 3.13.15 too, but get the copy in cyrius's snapshot whatever the tag says.
- [ ] **abaco** (`test_ccy_tls.tcyr`) and **bote** (`bote_jwt.tcyr`) stop reading sigil's private init flags. 3.14 removed several
      (`_ecq_inited`, `_p256_ninv_inited`, `_p256si_inited`), so both test files stop compiling when their pin leaves
      cyrius 6.7.18. bote's also drops its three calls of `crypto_banks_claimed()`, which 3.14.0 removed. Then sigil can drop
      `_ecs256_inited` and `_ecs384_inited`, kept for abaco's test alone.
- [ ] **agnosai** decodes private-key PEM with `_pem_b64_decode`, which indexes a table by the key's characters;
      `pem_decode_privkey` does not.
- [ ] **agnodrm** prefixes `is_syscall_err`, `result_print_err` and `wrap_syscall`, which sigil defines too. It is on agnodrm's
      own roadmap; sigil keeps its names. No repository checked loads both today.
- [ ] **AGNOS boot artifacts** signed by sigil 3.14.0 or older need re-signing (3.14.1's Authenticode digest); `cyrsign-efi` writes
      the new form.
- [ ] **Volumes opened by 3.14.0's `luks_open`** keep a loop device that 3.14.1's `luks_close` does not detach; detach it by hand
      once.

## Accepted residuals

Re-checked at 3.14.1 and accepted by the maintainer.

- **ML-DSA signing** shows through timing why a candidate was rejected, and indexes memory by the challenge
  [MLDSA-2]; it is deterministic only, with no hedged entry point [MLDSA-5].
- **An ECDSA AlgorithmIdentifier with a NULL parameter** is accepted when both copies carry it [X509-IDENT-1], against RFC 5758 §3.2.
  Three real roots and older embedded devices have it, it is inside the signed part, and Go refused it in November 2026 and
  took that back within days. Decided 2026-12-22.
- **ECDSA [EC384-4] and Ed25519 [SWEEP-7] signing have no fault countermeasure**; RSA signing verifies
  after it signs.
- **AES** key expansion indexes the S-box with key bytes on every host [AEAD-6]. Every timing exception is
  listed in [SECURITY.md](../../SECURITY.md#known-timing-exceptions).
- **SHA working-variable residue.** The message schedules are wiped per call; the eight working variables are not.
- **Operand-dependent instruction timing** other than a divide's (Hertzbleed class) and single-trace power analysis.
- **The fixed-base comb is indexed by public scalars only**; scatter-store matters only if a secret ever reaches it.
- **x86 kernels before 5.9** (no FSGSBASE): `crypto_tls_main_init` replaces a thread block the program installed.
- **`fork()` during a first-use build** leaves the child waiting for a table that is never published.
- **`benches/history.csv` has no 3.10 / 3.11 rows**; they were never recorded.
