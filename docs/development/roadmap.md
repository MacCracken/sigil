# Sigil Roadmap

What is still open, by version, and nothing else. Shipped work is in [CHANGELOG.md](../../CHANGELOG.md) (per version),
[state.md](state.md) ("Recently shipped") and the closed-cycle documents ([3.0](3.0-scope.md), [3.2](3.2-scope.md),
[3.2 TEE arc](3.2-tee-arc.md)). Grouped by version after 3.14.11 (2026-12-21), each item checked against the source,
cyrius 6.8.0 and the consumers' repositories.

**The version order is a plan, not a schedule**, approved by the maintainer on 2026-12-21. Nothing starts, moves or drops
without their approval (CLAUDE.md). In each version, *Decide* needs a yes or no before its work can start, *Build* is ready,
and *Run* is a check on a host the dev machine is not. IDs in brackets are findings of the
[3.14.1 audit](../audit/2026-12-10-3.14.1-deep-audit.md).

| Version | Theme | Why there |
|---|---|---|
| [3.15.x](#315x--tighten-and-tidy) | Tighten and tidy | Security answers first, then work cyrius unblocked |
| [3.16.x](#316x--certificates-signatures-and-keys) | Certificates, signatures and keys | Stricter parsing, on fixtures that 3.18.x needs too |
| [3.17.x](#317x--operating-system-integrity) | Operating-system integrity | TPM, IMA, LUKS, Secure Boot: mostly needs real hosts |
| [3.18.x](#318x--tee-attestation) | TEE attestation | New collateral and report versions |
| [3.19.x](#319x--speed-and-memory) | Speed and memory | Nothing is wrong today; measured gains |
| [3.20.x](#320x--p-521-and-x448) | P-521 and X448 | Large, a minor of its own; cyrius's TLS asks for it |
| [3.x, on demand](#3x-on-demand) | On demand | Built when a consumer needs it |
| [4.0](#towards-v40) | Towards v4.0 | Breaking removals |

Not tied to a version: [waiting on cyrius](#waiting-on-cyrius), [consumers](#consumers),
[accepted residuals](#accepted-residuals).

## 3.15.x — Tighten and tidy

3.15.0 shipped the public changes and the cleanups (CHANGELOG). What is left:

**Decide**

- [ ] **Should Authenticode chain mode accept a CA certificate that is itself the anchor?** [AUTH-4] The decision of 2026-12-21,
      "refuse a CA signer unless it is the anchor", rested on a wrong sentence in this file: chain mode has refused every CA
      signer, the anchor included, since 3.14.1. So only the exception is new, and it would accept what is refused today. Direct
      mode (`authenticode_pe_verify`) already accepts that exact certificate. 3.15.0 changed nothing here and has rows for it.
- [ ] **Remove three more public functions nothing calls?** `agnosys_json_emit_cstr_or_null` (since 3.15.0's derived JSON),
      `der_set` and `agnosys_cstr_starts_with`: no caller in sigil, cyrius or the 19 consumers looked at.

**Build: small**

- [ ] **CI greps** for an allocation inside a once-claim, and for `privkey.cyr` calling the table decoder.
- [ ] **A length-checked Argon2 arena entry.**
- [ ] **Two checks nothing makes today.** A CI build of `secureboot_core` with `--no-deps`, the only one that fails if its own
      `include "lib/sys.cyr"` is lost (the manifest supplies that module here). And a row in `rooted_paths.tcyr` for
      `secureboot_sign_module`: its Windows guard could go and the test on cass would stay green.

**Run**

- [ ] **The whole suite natively on pi and ecb (aarch64) and ach (macOS).** The 3.14.1 suite ran under qemu and as a compile check
      only; also the 3.13.11 tests (`secret_epilogue`, `sha_oneshot_wipe`). At 3.14.11 five tests ran on pi.
- [ ] **cass (Windows), since the 6.6.6 pin:** `alog_save()` twice must grow the file; a smaller trust store saved over a larger one
      leaves no tail; `file_read_whole` works on a read-only volume. Also a native run of the entropy probe (green under wine).

## 3.16.x — Certificates, signatures and keys

**Decide**

- [ ] **The name-constraint work cap** [X509-NC-1]. `X509_NC_CHECK_MAX` is 2^16, which refuses some real but expired chains (Dell,
      Bavaria, Deutsche Post DHL); 2^19 fits every one found. It was held down until cyrius's TLS path builder had one budget
      for a whole search, which it has since 6.7.19. Raise it?
- [ ] **RFC 5758 strictness** [X509-IDENT-1]. An ECDSA AlgorithmIdentifier with a NULL parameter is accepted when both copies carry
      it, as OpenSSL does; the RFC says to omit it.

**Build**

- [ ] **In-tree generators** for the TEE and X.509 fixtures. First: the rest of this version and 3.18.x need new ones.
- [ ] **X.509 names that differ only in string type.** A permitted directoryName is compared byte for byte, so a PrintableString
      constraint refuses a UTF8String subject with the same text. OpenSSL accepts it, and RFC 5280 §7.1 asks for it; a real
      Virginia Tech chain (crt.sh 2993758) is refused. It fails closed, and is older than 3.14.1.
- [ ] **X.509:** PSS with SHA-512 and RSASSA-PSS keys; enforce the PSS salt length; refuse any repeated extension, not only the
      five sigil reads; codeSigning as an EKU bit.
- [ ] **CMS:** compare the older SigningCertificate attribute. Its hash is SHA-1; the stdlib has one, but using it would add a
      stdlib requirement to the bundles.
- [ ] **Private keys:** refuse an empty scalar at parse (signing already does); check an embedded public key against the private
      one; refuse multi-prime RSA keys, which can never sign.
- [ ] **Authenticode:** EDK2's remaining header checks (SizeOfHeaders, SizeOfOptionalHeader), and hashing images whose sections
      overlap or leave gaps as it does.

**Run**

- [ ] **UEFI Secure Boot under OVMF** [AUTH-1]: boot a sigil-signed image with AGNOS keys enrolled. The signature passes the OpenSSL
      call EDK2 makes, on three real EFI images; the boot needs key-enrollment tooling (virt-fw-vars). Also cross-check with
      sbsign, osslsigncode and pesign.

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

- [ ] **Evaluate Intel TCB Info and CRLs** in sigil.
- [ ] **Accept a zero-padded configfs-tsm quote.**
- [ ] **SEV-SNP** report v3+, VLEK and a minimum TCB.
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

- [ ] **ML-KEM-768**, when a consumer needs post-quantum key agreement.
- [ ] **CMS: several signers, and revocation**, if a consumer needs them.

## Towards v4.0

- [ ] **Remove the heap-allocating trust constructors** (`verification_result_new`, `trusted_artifact_new`, `trust_check_new`) for
      in-place slots. Decided at 3.2.0; no 4.0 is scheduled.

## Waiting on cyrius

Checked against 6.8.0. Each is picked up by whichever version is open when cyrius ships it.

- [ ] **Windows file-type query** [VT-6]. With no `sys_fstat` on PE, a named pipe at a hashed path can still block there.
- [ ] **Wrappers:** `pipe2(O_CLOEXEC)`, `close_range`, `setrlimit`, a per-target `O_NOCTTY`, realpath, and a way to make
      `alloc()` itself fail in a test (`test_allocator` covers only code that takes an Allocator).

## Consumers

- [ ] **cyrius**, when it next folds sigil: its `removed_symbol_census` gate wants a row in `docs/retired-symbols.allow` for each
      public function 3.15.0 removed (`mldsa_power2round`, `mldsa_decompose`, `der_ctx`, `der_int_bytes`,
      `agnosys_read_fd_to_str`, `agnosys_uname`). None has a caller there.
- [ ] **libro** pins `[deps.sigil]`, `[deps.sigil_tpm]` (3.13.15) and `[deps.sigil_tsa]` (3.14.8) to one tag, 3.14.11 or
      later. That gives its TPM build 3.14.1's repairs, and FreeTSA's tokens verify. `dist/sigil-cms.cyr` can replace its
      eight source modules.
- [ ] **kavach** (3.13.15) regenerates its synthetic SGX / TDX fixtures with Intel's quoting-enclave identity (since 3.14.2 its
      ATTRIBUTES too: flags `0x11` or `0x15`) and drops the type-6 workaround (`_attest_tdx_parse`); its real-quote tests already
      pass. It adds the two real v5 quotes to its tests, and grades `TEE_TCB_SVN2` beside `TEE_TCB_SVN` for a TDX 1.5 body
      (Intel's "TD relaunch advised").
      Its P-384 TDX vector has no type-6 wrapper, so it stops parsing at any pin from 3.14.1 on, and 3.15.0 refuses the key
      type itself: two assertions (`kavach.tcyr` 6677 and 6678) and its P-384 benchmark change.
- [ ] **kybernet, argonaut, daimon and stiva** also pin 3.13.15. Moving means reading 3.14.1's Breaking section; kybernet's
      `mldsa` + `tpm` + `argon2` needs 3.14.11.
- [ ] **abaco** (`test_ccy_tls.tcyr`) and **bote** (`bote_jwt.tcyr`) stop reading sigil's private init flags. 3.14 removed several
      (`_ecq_inited`, `_p256_ninv_inited`, `_p256si_inited`), so both test files stop compiling when their pin leaves
      cyrius 6.7.18.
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
- **ECDSA [EC384-4] and Ed25519 [SWEEP-7] signing have no fault countermeasure**; RSA signing verifies
  after it signs.
- **AES** key expansion indexes the S-box with key bytes on every host [AEAD-6]. Every timing exception is
  listed in [SECURITY.md](../../SECURITY.md#known-timing-exceptions).
- **SHA working-variable residue.** The message schedules are wiped per call; the eight working variables are not.
- **Operand-dependent instruction timing** (Hertzbleed class) and single-trace power analysis.
- **The fixed-base comb is indexed by public scalars only**; scatter-store matters only if a secret ever reaches it.
- **x86 kernels before 5.9** (no FSGSBASE): `crypto_tls_main_init` replaces a thread block the program installed.
- **`fork()` during a first-use build** leaves the child waiting for a table that is never published.
- **`benches/history.csv` has no 3.10 / 3.11 rows**; they were never recorded.
