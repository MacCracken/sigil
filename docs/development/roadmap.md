# Sigil Roadmap

What is still open, and nothing else. Shipped work is in [CHANGELOG.md](../../CHANGELOG.md)
(per version), [state.md](state.md) ("Recently shipped") and the closed-cycle documents
([3.0](3.0-scope.md), [3.2](3.2-scope.md), [3.2 TEE arc](3.2-tee-arc.md)). Cleaned up and
regrouped at 3.14.1.

**No cycle is scheduled.** Nothing here moves without the maintainer's approval (CLAUDE.md). IDs in
brackets are findings of the [3.14.1 audit](../audit/2026-12-10-3.14.1-deep-audit.md).

| Section | What is in it |
|---|---|
| [1. Decisions](#1-decisions-for-the-maintainer) | Needs a yes / no; work follows the answer |
| [2. Verification](#2-verification-on-other-hosts) | Work is done; needs hardware the dev host lacks |
| [3. Cyrius](#3-waiting-on-cyrius) | Needs a change in cyrius or its stdlib |
| [4. Consumers](#4-consumers) | Changes other repos need because of sigil |
| [5. Backlog](#5-backlog) | Ready to build when wanted |
| [6. Accepted residuals](#6-accepted-residuals) | Known, accepted, re-checked each audit |
| [7. Towards v4.0](#7-towards-v40-and-possible-future-surfaces) | Decided or demand-gated |

## 1. Decisions for the maintainer

**Security — decide first**

- [ ] **The name-constraint limit against real certificates** [X509-NC-1 residual]. `X509_NC_CHECK_MAX` is
      2^16 (the maintainer's choice at 3.14.1; ~9 ms a check). It fits every live public TLS CA found, the
      heaviest at 126 units, but refuses expired chains that were valid: Dell (275,831 units of work),
      Bavaria (up to 212,812) and Deutsche Post DHL (110,975). A private CA with hundreds of domains or
      directoryNames would be refused today. (a) keep 2^16; (b) 2^18: all of those but one Dell
      leaf, an estimated ~34 ms a check; (c) 2^19: all of them, ~69 ms.
      *Recommended: (a) until cyrius bounds the whole path search (section 3), then (c).*
- [ ] **A clock that reads 0 skips certificate validity** [X509-TIME-1]. `now_unix == 0` means "skip"
      by contract, and a failed clock also returns 0. (a) cyrius's `_tn_now_unix` fails the handshake on
      a clock ≤ 0; (b) sigil refuses 0 and adds an explicit opt-out, every caller moving in the same
      release. *Recommended: (a).*
- [ ] **Issuer signatures on the verify path** [VT-8]. Revocation follows the issuance chain, but a
      publisher key with a missing or forged `issuer_sig` still verifies artifacts. (a) an opt-in policy
      flag requiring a valid chain; (b) always, which breaks keyrings that name an unsigned issuer;
      (c) document the keyring as a flat set of trust anchors. *Recommended: (a).*
- [ ] **Key pins with no normal form, and symlinks** [SWEEP-5]. A pin prefix that is relative or holds
      `..` covers nothing. (a) `sv_add_key_pin` refuses it; (b) it covers everything. Symlinked directories are not
      resolved (the stdlib has no realpath), so pins must name real directories. *Recommended: (a).*
- [ ] **RSA key floor** [X509-RSAKEY-1]. Certificates need a modulus of at least 128 bytes, so 1,017-1,024
      bits pass. Raise to 2,048 bits?
- [ ] **CA certificates as Authenticode signers** [AUTH-4]. Chain mode accepts a cA=TRUE signer, as EDK2
      does. Refuse it unless it is the anchor?
- [ ] **Software GHASH leaves key residue.** On aarch64, and on x86 without PCLMULQDQ, 2-3 words of H or of the
      final accumulator stay in dead stack after AES-GCM. Found while repairing 3.14.1; older than it.
      (a) wipe them; (b) accept. *Recommended: (a), a small change.*
- [ ] **TEE policy** [TEE-1]: check the masked MISCSELECT / ATTRIBUTES of Intel's QE identity (refuses a
      debug QE); require the QE identity in `*_verify_with_pck` too; keep or refuse TDX attestation key type 3
      (no real quote has ever exercised it).

**API**

- [ ] **ML-DSA's single-coefficient helpers** [MLDSA-9]. `mldsa_power2round` / `mldsa_decompose` return
      their second value through module globals, so they are not thread-safe. No caller in sigil.
      (a) remove them; (b) add out-pointer forms and deprecate; (c) leave them documented.
- [ ] **Public names that collide with other repos'.** `is_syscall_err`, `result_print_err`,
      `wrap_syscall` (also agnodrm's) and `_hex_nibble` (also agnostik's). Renaming is a public change.
- [ ] **Policy setters** [EDX-4]. `policy_set_min_trust` / `_enforcement` store an unknown value, and
      verification fails closed on it. Should the setters refuse instead?
- [ ] **Unused public functions**: `ge_scalarmult` (its one caller moved), `der_ctx`, `der_int_bytes`,
      `agnosys_read_fd_to_str`. Keep or deprecate?
- [ ] **RFC 5758 strictness** [X509-IDENT-1]. An ECDSA AlgorithmIdentifier with a NULL parameter is accepted
      when both copies carry it, as OpenSSL does; the RFC says to omit it.

**OS integrity**

- [ ] **Compressed kernel modules** [POLSYS-1]. `.ko.zst` / `.xz` / `.gz` return not-supported, because the
      signature is inside the stream. Keep, or add decompression?
- [ ] **IMA without a SHA-256 bank** [OSI-5]. Those kernels get an Err. Keep, or read the SHA-1 list?
- [ ] **`mokutil --import` cannot ask for a password** [OSI-7], since tools get no stdin: pass
      `--root-pw`, a `--hash-file`, or the password on stdin.
- [ ] **Setup mode** reads `SB_SETUP_MODE` through mokutil but `SB_DISABLED` through efivars. Neither is
      enforcing. Make them agree?
- [ ] **Cache the Secure Boot state** per process [OSI-14]? It is fixed per boot, but firmware reads are
      rate-limited for non-root callers. It would add `crypto_scratch` to the secureboot profile.

**Housekeeping**

- [ ] **Close ADR 0006 (P-256 verify ≤ 10 ms)?** Met at 3.12.2 (9.7 ms); 2.4 ms at 3.14.1.
      *Recommended: close.*
- [ ] **Close the two 3.12.8 record-keeping items?** The catch-up audit for 3.12.3-3.12.7 (the 3.14.1
      audit read every module in the tree) and the 3.12.7 assertion count that did not reproduce
      (1,730 against 1,665). *Recommended: close both.*
- [ ] **A CI gate that every test compiles for agnos.** Two do not: `lazy_init_race` and
      `cbank_main_lane` (a three-argument `waitpid`). All compile for Windows.
- [ ] **sakshi in sigil's own builds.** `[deps].stdlib` brings its 69 KB of static data into every build
      here, and no `src/` file uses it. Drop it? Bundle consumers never get it.
- [ ] **CLAUDE.md** quirk #7 says `fl_alloc`'s large path does not check its `mmap`; it does at
      6.7.18. The Goal section could name note 006.
      SECURITY.md lists co-located cache timing as out of scope, while constant time on secrets is a hard rule here.

## 2. Verification on other hosts

Nothing here is known to be broken; it has not been run where it matters.

- [ ] **cass (Windows), required by CLAUDE.md for 3.14.1:** `sh scripts/cass-rooted-paths.sh`, because
      `tpm_core`, `ima_core`, `secureboot_core`, `dmverity` and `luks` changed.
- [ ] **cass, since the 6.6.6 pin:** `alog_save()` twice must grow the file; a smaller trust store saved over a
      larger one leaves no tail; `file_read_whole` works on a read-only volume. Also a native run of the
      entropy probe (green under wine).
- [ ] **A TPM** [TPM-1]: `SIGIL_TPM_HW_TEST=1 cyrius test tests/tcyr/tpm_hardening.tcyr`, as root or
      in the tss group (it uses PCR 16). Sealing was rewritten and has only met stand-in tools.
- [ ] **A host with IMA enabled:** `ima_binary_log.tcyr` as root against a live log [OSI-5], and the open
      [`policy_loaded` LOW](issues/2026-09-23-ima-policy-loaded-needs-ima-host.md).
- [ ] **UEFI Secure Boot under OVMF** [AUTH-1]: boot a sigil-signed image with AGNOS keys enrolled. The
      signature now passes the OpenSSL call EDK2 makes, on three real EFI images; the boot needs key-enrollment
      tooling (virt-fw-vars). Also cross-check with sbsign, osslsigncode and pesign.
- [ ] **Root on Linux:** LUKS format, open and close, counting loop devices [OSI-12].
- [ ] **Real aarch64 (pi, ecb) and macOS (ach):** the 3.14.1 suite ran under qemu and as a compile check only;
      also the 3.13.11 tests (`secret_epilogue`, `sha_oneshot_wipe`).

## 3. Waiting on cyrius

- [ ] **TLS path builder: one work budget for the whole search** [X509-NC-1 residual]. `_tn_verify_chain`
      repeats the name-constraint check for every candidate CA, and `_tn_nc_below_ok` repeats it again for
      the certificates already on the path, all before the peer is authenticated. sigil caps one check; only
      the builder can cap the sum, which has not been measured. rustls's webpki does this (one budget for
      comparisons, one for signatures). Not checking the leaf twice is a smaller first step.
- [ ] **TLS path builder: a clock ≤ 0 fails the handshake**, if section 1's clock item goes to (a); and
      compare Disallowed-store certificates by `x509_cert_tbs`, since a second valid encoding of an
      ECDSA signature always exists.
- [ ] **`thread_local_alloc` as an atomic fetch-add** [AEAD-8]. Sigil's and patra's lazy slot claims can
      still race unless `crypto_tls_main_init()` runs first on the main thread.
- [ ] **Keccak** [MLDSA-8]: unroll rho-pi and keep the round constants static in `lib/keccak.cyr`. It is most of
      ML-DSA's time.
- [ ] **Windows file-type query** [VT-6]. With no `sys_fstat` on PE, a named pipe at a hashed path can
      still block there.
- [ ] **Wrappers:** `pipe2(O_CLOEXEC)`, `close_range`, `setrlimit`, a per-target `O_NOCTTY`, realpath, and an
      allocation-failure hook for tests.
- [ ] **`thread_create` never frees a thread's handle and TLS block** (~23 KB per 4-worker batch verify).
- [ ] **`#derive(Serialize)` for C-string fields**, without a decoder that needs bayan. Then
      `certpin_info_to_json`, `dmverity_status_to_json` and `ima_status_to_json` stop being hand-written.
- [ ] **A portable uname**, so `src/sysinfo.cyr` can go (the agnosys → agnodrm decomposition).
- [ ] **Tools:** cyrfmt refuses `dist/sigil.cyr` for size (`_MAX_FILE`); cyrlint has no per-line allow, so CI
      exempts `src/mldsa_ntt.cyr:43` by name.
- [ ] **Native TLS on Windows:** re-verify the handshake once cyrius re-folds sigil (its half of the 3.7.15
      entropy fix).

## 4. Consumers

- [ ] **cyrius** re-vendors `lib/sigil.cyr`. `cyrsign-efi` output changes, so boot artifacts need
      re-signing. `tls_crypto_lanes_reclaimed.tcyr` has been red since 3.14.0 and should be retired.
- [ ] **kavach** regenerates its synthetic SGX / TDX fixtures with Intel's quoting-enclave identity and drops
      the type-6 workaround (`_attest_tdx_parse`); its real-quote tests already pass.
- [ ] **abaco** (`test_ccy_tls.tcyr`) and **bote** (`bote_jwt.tcyr`) stop reading sigil's private init flags.
- [ ] **Volumes opened by 3.14.0's `luks_open`** keep a loop device that 3.14.1's `luks_close` does not
      detach; detach it by hand once.

## 5. Backlog

**Assurance**

- [ ] **Constant time as a gate.** A branch put back into the field code changes no test result; only the
      compiled-code census finds it ([note 006](../architecture/006-curve25519-and-rsa-secrets-are-branch-free.md)).
      Put the census, and the qemu trace comparison for RSA, into `scripts/` or CI.
- [ ] **`fuzz/fuzz_privkey.fcyr`** for the private-key parsers; in-tree generators for the TEE and X.509 fixtures.
- [ ] **A swtpm-backed CI test**: the subprocess helpers need a way to pass one environment variable.
- [ ] **CI greps** for an allocation inside a once-claim, and for `privkey.cyr` calling the table decoder.

**Performance**

- [ ] **P-384 verify in Montgomery form**, as P-256's is: about 2× more.
- [ ] **A constant-time fixed-base comb for k·G**: about 4× on EC key generation and signing, for ~320 KB
      of tables.
- [ ] **RSA signing with a fixed window**: about 1.4×.
- [ ] **An aarch64 `UMULH`** for `_nmul64_hi`, if `asm{}` takes the parameters.
- [ ] Smaller: AES-CTR XOR by words, ChaCha20 word loads, the inlined ML-DSA Montgomery reduce (~2%), an
      `asm{}` CIOS loop, one allocation instead of two per audit event.

**Memory in long-running processes**

- [ ] `sv_stats`, `sv_compliance_report`, the trust-store snapshot, diff and save build a key vec per call;
      `IntegrityReport` has no free (304 B per run) [POLSYS-13]; Authenticode signing leaves 7.4 KB of DER nodes
      per signature [AUTH-7].

**Features and checks**

- [ ] **X.509 names that differ only in string type.** A permitted directoryName is compared byte for byte, so
      a PrintableString constraint refuses a UTF8String subject with the same text. OpenSSL accepts it, and RFC 5280
      §7.1 asks for it; a real Virginia Tech chain (crt.sh 2993758) is refused. It fails closed, and is older
      than 3.14.1.
- [ ] **X.509:** PSS with SHA-512 and RSASSA-PSS keys; enforce the PSS salt length; refuse any repeated
      extension, not only the five sigil reads; codeSigning as an EKU bit; **ECDSA P-521** (one root in a
      stock store needs it).
- [ ] **TEE:** evaluate Intel TCB Info and CRLs in sigil; accept a zero-padded configfs-tsm quote; SEV-SNP report v3+,
      VLEK and a minimum TCB; SGX CPUSVN / MISCSELECT accessors.
- [ ] **Private keys:** refuse an empty scalar at parse (signing already does); check an embedded public key against the
      private one; refuse multi-prime RSA keys, which can never sign.
- [ ] **TPM:** lower `TPM_SEAL_MAX_BYTES` to what a TPM takes (128 B); an Err instead of a cut secret on unseal; flush
      transient objects without a resource manager; pin the primary template.
- [ ] **Integrity:** verify module signatures and IMA signatures for real; replay PCR 10 against a quote.
- [ ] **Trust:** `keyring_load` (it must not believe a `retired_after` read from disk); a per-key revocation index for
      merging the same large CRL twice [POLSYS-12]; a length-checked Argon2 arena entry.
- [ ] **Authenticode:** EDK2's remaining header checks (SizeOfHeaders, SizeOfOptionalHeader), and hashing images whose
      sections overlap or leave gaps as it does.
- [ ] **`*_timeout` variants** for the LUKS verbs, as dm-verity has.

## 6. Accepted residuals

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
- **EC public helpers** ignore a refused init allocation if one is the first call in the process [EC256-6].
- **`benches/history.csv` has no 3.10 / 3.11 rows**; they were never recorded.

## 7. Towards v4.0, and possible future surfaces

- [ ] **Remove the heap-allocating trust constructors** (`verification_result_new`, `trusted_artifact_new`,
      `trust_check_new`) for in-place slots. Decided at 3.2.0; no 4.0 is scheduled.
- [ ] **ML-KEM-768**, when a consumer needs post-quantum key agreement.
