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
| [3.15.x](#315x--decide-and-tidy) | Decide and tidy | Security questions first, then work cyrius unblocked |
| [3.16.x](#316x--certificates-signatures-and-keys) | Certificates, signatures and keys | Stricter parsing, on fixtures that 3.18.x needs too |
| [3.17.x](#317x--operating-system-integrity) | Operating-system integrity | TPM, IMA, LUKS, Secure Boot: mostly needs real hosts |
| [3.18.x](#318x--tee-attestation) | TEE attestation | New collateral and report versions |
| [3.19.x](#319x--speed-and-memory) | Speed and memory | Nothing is wrong today; measured gains |
| [3.20.x](#320x--p-521-and-x448) | P-521 and X448 | Large, a minor of its own; cyrius's TLS asks for it |
| [3.x, on demand](#3x-on-demand) | On demand | Built when a consumer needs it |
| [4.0](#towards-v40) | Towards v4.0 | Breaking removals |

Not tied to a version: [waiting on cyrius](#waiting-on-cyrius), [consumers](#consumers),
[accepted residuals](#accepted-residuals).

## 3.15.x — Decide and tidy

**Decide: security**

- [ ] **RSA key floor** [X509-RSAKEY-1]. Certificates need a modulus of at least 128 bytes, so 1,017-1,024 bits pass. Raise
      to 2,048 bits?
- [ ] **CA certificates as Authenticode signers** [AUTH-4]. Chain mode accepts a cA=TRUE signer, as EDK2 does. Refuse it
      unless it is the anchor?
- [ ] **TDX attestation key type 3** [TEE-1]. sigil accepts a P-384 attestation key, and no real quote has ever exercised it.
      Keep, or refuse?
- [ ] **SECURITY.md** lists co-located cache timing as out of scope, while constant time on secrets is a hard rule here.
      Which should it say?

**Decide: API**

- [ ] **Policy setters** [EDX-4]. `policy_set_min_trust` / `_enforcement` store an unknown value, and verification fails
      closed on it. Should the setters refuse instead?
- [ ] **ML-DSA's single-coefficient helpers** [MLDSA-9]. `mldsa_power2round` / `mldsa_decompose` return their second value
      through module globals, so they are not thread-safe. No caller in sigil. (a) remove them; (b) add out-pointer forms and
      deprecate; (c) leave them documented.
- [ ] **Unused public functions**: `ge_scalarmult` (its one caller moved), `der_ctx`, `der_int_bytes`,
      `agnosys_read_fd_to_str`. Keep or deprecate?
- [ ] **Public names that collide with agnodrm's.** `is_syscall_err`, `result_print_err` and `wrap_syscall` are in both; its own
      issue (2026-11-15) plans the rename there and has not landed. Renaming here is a public change.

**Build: unblocked by cyrius**

- [ ] **Three hand-written JSON writers go**: `certpin_info_to_json`, `dmverity_status_to_json` and `ima_status_to_json` become
      `#derive(Serialize, writer)`, which takes C-string fields (cyrius 6.7.10) and needs no bayan (6.7.23). Their output must
      not change.
- [ ] **`src/sysinfo.cyr` goes** (the agnosys → agnodrm decomposition). `lib/sys.cyr` has `sys_uname` and `uname_release` for
      Linux, macOS and agnos; `secureboot_core` is the one caller. Windows stays an Err.
- [ ] **CI's lint exemption for `src/mldsa_ntt.cyr:43` goes**: `#skip-lint` on a line covers its length now.

**Build: small**

- [ ] **CI greps** for an allocation inside a once-claim, and for `privkey.cyr` calling the table decoder.
- [ ] **A length-checked Argon2 arena entry.**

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

- [ ] **libro** pins `[deps.sigil]`, `[deps.sigil_tpm]` (3.13.15) and `[deps.sigil_tsa]` (3.14.8) to one tag, 3.14.11 or
      later. That gives its TPM build 3.14.1's repairs, and FreeTSA's tokens verify. `dist/sigil-cms.cyr` can replace its
      eight source modules.
- [ ] **kavach** (3.13.15) regenerates its synthetic SGX / TDX fixtures with Intel's quoting-enclave identity (since 3.14.2 its
      ATTRIBUTES too: flags `0x11` or `0x15`) and drops the type-6 workaround (`_attest_tdx_parse`); its real-quote tests already
      pass. It adds the two real v5 quotes to its tests, and grades `TEE_TCB_SVN2` beside `TEE_TCB_SVN` for a TDX 1.5 body
      (Intel's "TD relaunch advised").
- [ ] **kybernet, argonaut, daimon and stiva** also pin 3.13.15. Moving means reading 3.14.1's Breaking section; kybernet's
      `mldsa` + `tpm` + `argon2` needs 3.14.11.
- [ ] **abaco** (`test_ccy_tls.tcyr`) and **bote** (`bote_jwt.tcyr`) stop reading sigil's private init flags. 3.14 removed several
      (`_ecq_inited`, `_p256_ninv_inited`, `_p256si_inited`), so both test files stop compiling when their pin leaves
      cyrius 6.7.18.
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
- **AES** key expansion indexes the S-box with key bytes on every host [AEAD-6].
- **SHA working-variable residue.** The message schedules are wiped per call; the eight working variables are not.
- **Operand-dependent instruction timing** (Hertzbleed class) and single-trace power analysis.
- **The fixed-base comb is indexed by public scalars only**; scatter-store matters only if a secret ever reaches it.
- **x86 kernels before 5.9** (no FSGSBASE): `crypto_tls_main_init` replaces a thread block the program installed.
- **`fork()` during a first-use build** leaves the child waiting for a table that is never published.
- **`benches/history.csv` has no 3.10 / 3.11 rows**; they were never recorded.
