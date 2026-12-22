# Sigil — Claude Code Instructions

> **Core rule**: this file is **preferences, process, and procedures** — durable rules that change rarely. Volatile state (current version, test counts, in-flight slots, consumers, recently shipped releases) lives in [`docs/development/state.md`](docs/development/state.md), bumped every release. **Do not inline state here.**

## Project Identity

**Sigil** (Latin: seal) — system-wide trust verification for AGNOS.

- **Type**: Flat library (single-file compilation via `include`)
- **License**: GPL-3.0-only
- **Language**: Cyrius (toolchain pin in `cyrius.cyml [package].cyrius`)
- **Version**: `VERSION` at project root is the source of truth — do not inline the number here
- **Genesis repo**: [agnosticos](https://github.com/MacCracken/agnosticos)
- **Standards**: [first-party-standards.md](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/first-party-standards.md) · [first-party-documentation.md](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/first-party-documentation.md)
- **Shared crates**: [shared-crates.md](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/shared-crates.md)

## Goal

Sigil is the **single crypto / trust boundary** for AGNOS. It owns:

- Ed25519 signing and verification (publisher keyring)
- ECDSA P-256 / P-384 verification (TEE attestation chains) **and** RFC 6979 deterministic signing (`src/ecdsa_sign.cyr`)
- ECDH P-256 / P-384 key generation + shared secret (`src/ecdh.cyr`, 3.13.8) — TLS ECDHE on secp256r1 / secp384r1
- The constant-time P-256 / P-384 engine (`src/ec_ct.cyr`) that every secret EC scalar runs on — signing and ECDH. The verify modules (`ecdsa_p256.cyr` / `ecdsa_p384.cyr`) are variable-time and must never be handed a secret ([architecture note 004](docs/architecture/004-secret-ec-scalars-run-on-ec-ct.md))
- Constant-time Curve25519 and RSA signing (3.14.1): secrets there run on branch-free arithmetic only ([architecture note 006](docs/architecture/006-curve25519-and-rsa-secrets-are-branch-free.md)). `scripts/ct-census.sh` gates that, and the other functions that handle a secret but for those its table names as outside (3.15.2), in CI against the reviewed counts in `scripts/ct-census.txt`: a new one gets its row and reason there in the same change; and `scripts/ct-rsa-trace.sh` compares RSA signing's instructions between keys there (3.15.0; run it yourself first when `src/bignum.cyr` or `src/rsa.cyr` changes)
- SHA-256 / SHA-384 / SHA-512 hashing (file integrity, signature schemes)
- HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869)
- BLAKE2b (RFC 7693) hashing, and Argon2id/i/d (RFC 9106) memory-hard password hashing
- AES-256-GCM (FIPS 197 + NIST SP 800-38D) AEAD
- ML-DSA-65 (FIPS 204) post-quantum signing (default-on since 3.7.6; `-D SIGIL_PQC` is now a back-compat no-op)
- X.509 + PEM parsing for TEE attestation
- CMS / PKCS#7 SignedData verification (RFC 5652, `src/cms.cyr`): RFC 3161 timestamp tokens, detached signatures. What the signed content means (a token's TSTInfo) is the caller's
- TEE attestation orchestrators for Intel SGX DCAP v3, Intel TDX v4 / v5, AMD SEV-SNP
- Trust chain: boot chain → agent binaries → configs → packages
- Revocation list management
- Trust levels, policies, and enforcement modes

## Current State

> Volatile state lives in [`docs/development/state.md`](docs/development/state.md) — current version, test/assertion counts, in-flight work, recently shipped releases, consumers, audit floor. Refreshed every release.
> Historical release narrative lives in [`CHANGELOG.md`](CHANGELOG.md) (per-tag chronology).

This file (`CLAUDE.md`) is durable rules only.

## Scaffolding

Sigil was scaffolded as a port from Rust v1.0.0 (original Rust source removed in 2.7.0 after parity closeout). New crypto primitives go in their own module under `src/`; new consumer-facing surface goes through `src/verify.cyr`. **Do not manually create project structure** — follow the existing module layout and `src/lib.cyr` include order.

## Quick Start

```bash
cyrius build programs/smoke.cyr build/sigil          # full build (smoke probe)
for t in tests/tcyr/*.tcyr; do cyrius test "$t"; done # full test suite
cyrius bench tests/bcyr/sigil.bcyr                    # benchmarks (where applicable)
CYRIUS_DCE=1 cyrius build ...                         # DCE release build
```

## Key Principles

- **Sigil IS the trust boundary** — every crypto decision lives here. Don't push crypto choices onto consumers.
- **Own the crypto** — Ed25519 (RFC 8032), ECDSA P-256/P-384 (FIPS 186-4), SHA-2 family (FIPS 180-4), HMAC (RFC 2104), HKDF (RFC 5869), AES-256-GCM (FIPS 197 + NIST SP 800-38D), ML-DSA-65 (FIPS 204), BLAKE2b (RFC 7693), Argon2 (RFC 9106) implemented in Cyrius, no external deps. See [`docs/sources.md`](docs/sources.md) for the citation index.
- **Constant-time on secret data** — bitwise-OR accumulation for hash/signature/MAC compares; no early-exit branches on key material.
- **Key zeroization** — every private key, HMAC key, PRK, and intermediate secret buffer overwritten before free. Prefer `secret var` (cyrius 5.3.5) for compiler-guaranteed zeroization on scope exit; a buffer that is plain `var` is wiped explicitly (`memset` / `_sigil_wipe64`) at its declared width on every exit path. **Since 3.14.0 there is no banked scratch** ([ADR 0010](docs/adr/0010-retire-the-crypto-lanes.md)): `cbank()`, the lanes and the lane pool are gone, and every crypto working buffer is an array local of the call that uses it — per call and per thread while it fits the per-fn frame budget (quirk #1). That holds for `secret var X[N]` arrays too (re-probed 3.13.8, quirk #9). Two rules remain from the banking era: **never keep a crypto working buffer in a module global** (every lane defect — CYRIUS-2026-0040, the 3.12.3 / 3.12.6 RSA bypasses — came from shared memory), and **treat the compiler's frame-budget warning as a hard stop** (an array local past the budget is silently one shared static).
- **Zero external dependencies** — Cyrius stdlib only (`sakshi`, for tracing, is one of its folded modules). The `agnosys` kernel-interface dep was **internalized at 3.8.1** — the `agnosys_*` / `SYSE_*` helpers now live in `src/sys_error.cyr` / `src/sys_util.cyr`, and `cyrius.cyml [deps]` names stdlib modules only, with no git dependency.
- **Anything kept for the life of the process stays off the bump heap** (3.14.5), because `alloc_reset()` gives that memory away. Use a static `u8[N]` array, or `_sigil_table_alloc` for tens of KB or more. `fl_alloc` + `fl_free` for per-call scratch. Never `free()` an `alloc()` block (heaps don't cross).
- **All types JSON-serializable** — `#derive(Serialize)` on every public type for cross-process logging.
- **Runtime feature detection** over compile-time gating — AES-NI, SHA-NI dispatchers detect at boot, not at compile time.
- **Test after every change** — `cyrius build` then the relevant `.tcyr` file. Zero failures.

## Rules (Hard Constraints)

- **NO UNILATERAL DECISIONS — every decision is the user's (maintainer), and must be approved BEFORE acting (added 2026-06-03).** The assistant has no standing authority to decide scope, what ships, what is "good enough," or what is left out. **No deferral, descope, split, reorder, cut, or "defer to a later version" of ANY work item without first requesting approval and receiving an explicit go-ahead.** Surface every option and the full set of affected/remaining items, then wait. Never bury a deferred or backlog item — name it explicitly and get sign-off. When in doubt, ask; do not assume.
- **Read the genesis repo's CLAUDE.md first** — [agnosticos/CLAUDE.md](https://github.com/MacCracken/agnosticos/blob/main/CLAUDE.md).
- **Do not commit or push** — the user handles all git operations.
- **NEVER use `gh` CLI** — use `curl` against the GitHub API if needed.
- Do not add unnecessary dependencies (close to zero).
- Do not store private keys in plaintext.
- Do not branch on secret data in crypto paths.
- Do not use `sys_system()` with unsanitized input — command-injection risk. Use `exec_vec()` with explicit argv.
- Do not trust external data (signatures, hashes, file content, keys, X.509/PEM bytes, TEE quote bytes) without validation.
- Do not skip key zeroization — every secret buffer overwritten before free.
- Do not skip benchmarks before claiming performance improvements.
- Do not hardcode the toolchain version anywhere outside `cyrius.cyml [package].cyrius`.
- **No raw syscalls (added 3.13.0).** Every syscall goes through the stdlib's per-target helpers — the `sys_*` wrappers, and `lib/io.cyr`'s `file_*` / `x*` set (`file_open`, `xopen`, `xunlink`, …) for file operations — never `syscall(N, …)` with a hand-spelled number, and never a bare `sys_open` on a path agnos can reach (agnos's is `(name, namelen, flags)`). Open flags are per-target `O_*` names, never numeric literals: `577` is `O_WRONLY|O_CREAT|O_TRUNC` only on x86_64 Linux, and on Darwin it silently drops `O_TRUNC`. This covers `tests/`, `fuzz/`, benches and `programs/` too, and since 3.13.9 CI's security scan enforces the file half: a bare `sys_open` / `sys_unlink` / `sys_mkdir` / `sys_rmdir` / `sys_stat` / `sys_rename` / `sys_readlink` (the calls agnos takes as `(path, pathlen)`) anywhere in `src/`, `tests/`, `fuzz/` or `programs/` fails it — `tests/scratch.cyr`'s three stopped eleven tests building for agnos before it existed. **No exception remains (3.13.11):** the `syscall(SYS_FCNTL, …)` pair in `src/sys_util.cyr`, tracked here until cyrius shipped a wrapper, now calls the stdlib's `fd_set_nonblocking` and checks its answer, and CI's security scan fails on any raw `syscall(` in `src/`, `tests/`, `fuzz/`, `programs/` or `benches/`.
- **No rooted POSIX path on Windows (added 3.13.9).** On Windows `"/dev/tpmrm0"` is `C:\dev\tpmrm0`, a drive-relative path any local user can plant. Code that probes, opens or spawns a fixed rooted path (a device node, sysfs / securityfs, a tool directory, a `/tmp` staging file) asks `agnosys_rooted_paths_untrusted()` (`src/sys_util.cyr`) first and fails closed on Windows. `tests/tcyr/rooted_paths.tcyr` is the shape of the test. **`sh scripts/cass-rooted-paths.sh` must be green whenever `tpm_core`, `ima_core`, `secureboot_core`, `dmverity` or `luks` changes**: it runs the test on cass unplanted and then planted (`SIGIL_PLANT_ROOT=1` from a `subst` drive over a per-run directory, never `C:\`), and the planted run is the one that catches a dropped per-site guard, all but `ima_read_measurements`' (its code is not compiled there); the unplanted run misses the six that need something at the drive root to find. A new guard needs a row that fails without it: a second refusal behind it often answers with the same kind of Err (3.15.1).
- **Tests and fuzz harnesses write only inside their private per-run directory (added 3.13.9)** — `tests/scratch.cyr` (`scratch_init` / `scratch_path` / `scratch_cleanup`), under `$TMPDIR` with an unpredictable name, removed before exit. Never a fixed name in the shared `/tmp`; CI's security scan fails on a `"/tmp/..."` literal in `tests/*.cyr`, `tests/tcyr`, `tests/bcyr` or `fuzz/`, and each exemption it carries pins a single line (a `$TMPDIR` fallback, fd_hygiene's reads of the library's own LUKS staging dir, rooted_paths' Windows plant), never a whole file.
- **No `defer` in a Result-returning fn (added 3.13.0).** cyrius 6.6.0–6.6.6 skip a `defer` block when the fn returns a value-form Result pair (`return Ok(x);`, `return Err(e);`, or a tail call to a pair-returning fn), with no diagnostic — every one of sigil's 8 `defer`s sat in such a fn and none ever ran (the LUKS key was left in `/tmp` on every format and open). Release every resource explicitly on each exit path instead. Lift this only once cyrius fixes the defect AND a sigil test proves a `defer` runs on a Result return. The first half is met: cyrius 6.6.7 fixed it (cyrius `docs/development/issues/archived/2026-09-22-agnodrm-defer-skipped-on-value-form-result-return.md`; probed on 6.7.21, x86_64 and aarch64: `Ok`, `Err` and a tail call). No sigil test proves it yet, so the rule stands; `tests/tcyr/fd_hygiene.tcyr` is the shape of that test.

## Process

### P(-1): Scaffold Hardening (before any new features)

0. Read roadmap, CHANGELOG, and open issues — know what was intended.
1. Cleanliness check: `cyrius build`, `cyrlint`, all tests pass.
2. Benchmark baseline: `cyrius bench`.
3. Internal deep review — gaps, optimizations, correctness, docs.
4. External research — vidya entry, domain completeness, crypto best practices (relevant RFCs / FIPS).
5. **Security audit** — review all crypto paths, key handling, constant-time comparisons, buffer sizes, pointer validation. Run against known CVE patterns for Ed25519 / SHA-256 / HMAC / AES-GCM / X.509. File findings in `docs/audit/YYYY-MM-DD-audit.md` (or `YYYY-MM-DD-<version>-audit.md` for multi-cycle days).
6. Additional tests / benchmarks from findings.
7. Post-review benchmarks — prove the wins.
8. Documentation audit — see [`docs/doc-health.md`](docs/doc-health.md).
9. Repeat if heavy.

### Work Loop (continuous)

1. **P(-1)** — Research: vidya entry before implementation.
2. Work phase — implement in Cyrius, test, benchmark.
3. `cyrius build` — verify compilation.
4. `cyrius test` — run the relevant `.tcyr` file(s).
5. `cyrius bench` — run benchmarks if perf-sensitive.
6. Internal review — performance, memory, correctness.
7. **Security check** — any new crypto code, key-material handling, or input parsing reviewed for timing side-channels, buffer safety, and zeroization.
8. Documentation — update CHANGELOG, roadmap, `docs/development/state.md`, any ADR the change earned.
9. Version check — `VERSION` and `cyrius.cyml` in sync.
10. Return to step 1.

### Security Hardening (before release)

Run a dedicated security audit pass before any version release. Sigil IS the trust boundary — this is non-negotiable:

1. **Input validation** — every function that accepts external data (signatures, hashes, file content, keys) validates bounds, lengths, and formats before use.
2. **Buffer safety** — every `var buf[N]` and `alloc(N)` verified: N is in BYTES, max access offset < N, no adjacent-variable overflow.
3. **Constant-time audit** — every hash / signature / MAC comparison uses bitwise OR accumulation with no early exit; no branches on secret data.
4. **Key material zeroization** — every private key, HMAC key, and intermediate secret buffer overwritten with zeros before free.
5. **Syscall review** — every `syscall()` and `sys_*()` call reviewed: arguments validated, return values checked, error paths handled.
6. **Pointer validation** — no raw pointer dereference of untrusted input without bounds checking.
7. **No command injection** — no `sys_system()` or `exec_cmd()` with unsanitized input. Use `exec_vec()` with explicit argv.
8. **No path traversal** — file paths from external input validated against allowed directories. No `../` escape.
9. **Known CVE check** — review Ed25519 / SHA-256 / HMAC / AES-GCM / X.509 implementations against current CVE databases.
10. **File findings** — all issues documented in `docs/audit/YYYY-MM-DD-audit.md` with severity, file, line, and fix.

Severity levels:

- **CRITICAL** — exploitable immediately; remote or privilege escalation; key leakage; signature forgery.
- **HIGH** — exploitable with moderate effort; timing side-channel on secret data.
- **MEDIUM** — exploitable under specific conditions.
- **LOW** — defense-in-depth improvement.

### Closeout Pass (before every minor/major bump)

Run a closeout pass before tagging `x.Y.0` or `x.0.0`. Ship as the last patch of the current minor (e.g. `0.3.5` before `0.4.0`):

1. **Full test suite** — all `.tcyr` pass, zero failures.
2. **Benchmark baseline** — `cyrius bench`, save CSV; compare against the prior closeout.
3. **Dead code audit** — check for unused functions, remove dead source code.
4. **Stale comment sweep** — grep for old version refs, outdated TODOs.
5. **Security re-scan** — grep for new `sys_system`, unchecked writes, non-constant-time compares, missing zeroization, buffer size mismatches.
6. **Downstream check** — all consumers listed in `docs/development/state.md` still build and pass tests with the new version.
7. **CHANGELOG / roadmap / state.md sync** — all docs reflect current state, version numbers consistent.
8. **Version verify** — `VERSION`, `cyrius.cyml`, CHANGELOG header all match.
9. **Full build from clean** — `rm -rf build && cyrius deps && cyrius build` passes clean.

### Task Sizing

- **Low / Medium**: batch freely — multiple items per work loop cycle.
- **Large**: small bites only — break into sub-tasks, verify each before moving on.
- **If unsure**: treat it as large.

### TDD Discipline

- Write tests **first** for new modules / features, then implement until they pass. The 3.4.0 PEM decoder and 3.4.1 `snp_report_verify_full` shipped this way — match the pattern.
- Benchmarks alongside, not after — regressions vs `benches/history.csv` are a release blocker.

## Known Cyrius Compiler Quirks

Most cc3-era workarounds documented in earlier sigil versions are now resolved under cc5/cc6. Quirks still worth knowing live as numbered architecture notes under [`docs/architecture/`](docs/architecture/) so they're discoverable from the affected module's docs:

1. ⚠ **SUPERSEDED AS OF 3.12.3 / cycc 6.5.11 — `var X[N]` inside a function IS a per-thread stack local, and believing otherwise shipped an authentication bypass.** **cyrius 6.3.15 flipped array locals from `.bss` globals to the stack** (`_STACK_ARRAYS = 1`, cyrius `src/frontend/parse.cyr:287` at 6.3.15, `:1000` at 6.6.6), and this quirk — confirmed under **6.0.52** — was never revisited across eight releases. The banking it justified on the RSA *verify* path put **both operands of `ct_eq_bytes(rem, rexp, n_len)` in one shared lane**, so a lane collision made a forged signature verify: **888 of 400,000 accepted**, reported by agnosai. See [`docs/development/issues/archive/2026-08-08-rsa-verify-shared-lane-accepts-forged-signature.md`](docs/development/issues/archive/2026-08-08-rsa-verify-shared-lane-accepts-forged-signature.md).
   **What is true under 6.5.11**, re-probed rather than assumed: an array local **inside the per-fn stack budget of 122,880 bytes** (15,360 slots — cyrius `src/frontend/parse_decl.cyr:89` at 6.5.11, `:122` at 6.6.6; counted cumulatively over params + scalars + prior arrays) is per-call and per-thread — non-tail recursion gives four distinct frames 576 B apart, two threads land ~2 MB apart. **Past the budget it really does become a shared global**, and the compiler says so. Since cyrius **6.6.5** that is a `warning:` naming the declaration's file:line — `array local over the per-fn frame budget gets STATIC storage: one buffer shared by all calls and all threads; use alloc() for per-call storage`; before 6.6.5 it was `note: oversized array local kept in shared global (not per-thread)`, so a grep for the old text finds nothing. Treat that warning as the only reliable signal.
   ⚠ Two traps. **`CYRIUS_STACK_ARRAYS=0` reverts every array local to a shared global**, so the per-thread guarantee is one environment variable wide — never set it in a build that ships. And a probe using `return f(depth-1)` proves nothing: that is a tail call and the frame is reused, so every depth reports the same address. Use non-tail recursion.
   **3.14.0 acted on this: the banking is retired** ([ADR 0010](docs/adr/0010-retire-the-crypto-lanes.md)). Every banked array became a plain array local of its real size, the ~150 module-global ECDSA verify lane buffers became array locals of the functions that use them, and `cbank()` / `crypto_lane_enter` / `crypto_lane_leave` / `crypto_banks_*` / `SIGIL_CRYPTO_BANKS` were removed. `src/crypto_scratch.cyr` keeps only the thread-local slot, the `_sigil_once_*` lazy-init helpers, `_sigil_lazy_scratch` and `_sigil_wipe64`. ⚠ **Array locals are not zero-initialised** (probed under 6.7.18): read nothing you have not written. The history of the banking (the 3.6 mutex removal, ADR 0001; the 3.9.6 auto-assigned lanes, ADR 0007; the 3.13.14 lane pool) is in [architecture note 001](docs/architecture/001-var-array-static-semantics.md) and the CHANGELOG.
2. **`fl_alloc` vs bump `alloc` discipline (revised 3.14.5)** — `fl_alloc` + `fl_free` for per-call scratch. Never `free()` an `alloc()` block — separate heaps. **Nothing kept in a global for the life of the process may come from `alloc()`**: `alloc_reset()` zeroes the memory and hands it out again while the "published" flag survives, so the table is never rebuilt. Until 3.14.5 this quirk said `alloc()` was for init-once tables, and after a reset SHA-256 (SHA-NI), HMAC and BLAKE2b returned wrong bytes with no error. Use a static `u8[N]` array (a bare top-level `var x[N]` is 8N bytes, [architecture note 003](docs/architecture/003-global-arrays-are-eight-bytes-per-element.md)), or `_sigil_table_alloc` (`src/crypto_scratch.cyr`) for tens of KB or more, since cyrius stores static data in every binary. `tests/tcyr/alloc_reset.tcyr` holds it: add a row for a new table.
3. **`var buf[N]` is N bytes, not N elements** — for 80 i64 values declare `var buf[640]`. Intentional, not a bug.
4. **Reserved keywords as identifiers** — `match`, `in`, `default`, `shared`, `object`, `case`, `else`, and `secret` (the `secret var` qualifier) all reject as variable / field / fn / **parameter** names. The error names the word, `expected identifier, got reserved keyword 'match' (cannot be used as an identifier; …)`, at its line and column (3.6.1: a `secret` parameter in `tls12_prf.cyr` tripped this — renamed to `sec`).
5. **No fixup-table cap to work around any more** — it was 16384; the table grows since cyrius 6.2.0 (40,000 entries in one unit probed on 6.7.21). `src/aes_gcm.cyr` still decodes its S-box from a hex string literal, which is also the smaller form.
6. **Array globals are 16-byte-aligned on x86_64 (since 5.5.21)** — any `var X[N]` with N > 8 lands on a 16-byte boundary there (re-probed on 6.7.21, Linux and Windows), which removes the prior SSE-load #GP shape sensitivity for AES-NI round-key globals. ⚠ Not on aarch64: a `u8[17]` global landed 8 bytes off in the same probe, so code for that target never assumes it.
7. **Stdlib thread-safety (revised 3.13.0, re-read against the 6.6.6 snapshot)** — atomics + race-free mutex are available; `string.cyr` is safe by construction. **The allocators ARE thread-safe now:** bump `alloc()` / `alloc_reset()` take a process-wide CAS spinlock since cyrius **6.0.64** (`lib/alloc.cyr`), and `fl_alloc` / `fl_calloc` / `fl_free` / `fl_init` since **6.5.19** (`lib/freelist.cyr`; its >4096-byte path takes no lock because it touches no shared state). This quirk said "`alloc` is NOT thread-safe" from 5.5.31 until 3.13.0 — stale for most of that time. **Still NOT thread-safe: `vec` and `hashmap`** — no locking at all, so a vec or map shared across threads must not be mutated concurrently. Sigil's own lazy one-time table inits are race-free since 3.13.6: every one is claimed and published through `_sigil_once_*` (and lazily-allocated scratch through `_sigil_lazy_scratch`, `src/crypto_scratch.cyr`), and CI's security scan fails on a check-then-set init. Pre-warming on the main thread (`crypto_tls_main_init`, `ecdsa_p256_warm` / `ecdsa_p384_warm`, `sv_verify_batch`'s own) is now a latency choice, not a correctness one. Through 3.13.5 most of these inits were plain flags, and first use from two threads at once corrupted them (cyrius issue 2026-09-30-tls-first-use-thread-race); this sentence used to say only AES / BLAKE2b / SHA-512 / Ed25519 had flags, when those four were in fact the ones already made safe at 3.13.1. `fl_alloc`'s large path returns 0 on exhaustion since cyrius 6.6.7 (it used to fault at address -12), so check its answer like `alloc`'s; `argon2id_into` over a caller arena stays the entry that allocates nothing.
8. **Preprocessor output cap (was 1 MB, raised in cyrius 6.0.87)** — through 3.7.5 the sigil + stdlib + agnosys + mldsa expansion sat just over the 1 MB cap, so PQC was a `-D SIGIL_PQC` cmdline opt-in. **6.0.87 raised the cap**: the full unconditional build now compiles clean, so **3.7.6 made PQC default-on** (dropped the `#ifdef SIGIL_PQC` in `src/lib.cyr`; the flag is now a no-op). The `dist/sigil.cyr` bundle always included mldsa (via `[lib].modules`), so this only changed the `src/lib.cyr` build path. The cap is 24 MB of expanded source at 6.7.21; `dist/sigil.cyr` is under 2 MB.
9. ✅ **RETIRED at 3.14.0 — "banked per-worker secret scratch = plain `var` + per-lane `memset`, never `secret var`" (3.8.0 – 3.13.15).** The rule existed because a `secret var` array's whole-array wipe on exit cleared every `cbank()` lane, clobbering a sibling worker's live lane (ADR 0004), and its 3.9.7 corollary because a function-scope `secret var X[N]` array was a static under pin 6.3.5. Both premises are gone: there are no lanes (ADR 0010), and **a function-scope `secret var X[N]` within the per-fn frame budget is per-call stack storage like any array local and is zeroed on return** (re-probed 3.13.8 under 6.6.9 with non-tail recursion; `src/ec_ct.cyr`, `src/ecdh.cyr` and `src/ecdsa_sign.cyr` rely on it, and `tests/tcyr/ecdh.tcyr` runs them from 8 threads and scans the dead stack for key limbs afterwards). What still holds: a `secret var` array past the frame budget would be a shared static like any other (the compiler warns), and a plain `var` secret buffer needs its explicit wipe on every exit path. Each module's concurrent race detector from 3.14.0 (`concurrent_burst`, `lane_free_concurrent`, `banking_concurrent`, `ecdsa_concurrent`, …) was mutation-proven by putting one buffer back in a shared global; keep that method when adding one.
10. ✅ **LIFTED at 3.13.11 — a `secret var` function's epilogue no longer spills the return registers into dead stack after its wipe.** Found 3.13.8 under cyrius 6.6.9: the wipe is a `defer` block, and the defer walker saved rax / rdx / r8 / xmm0 / xmm1 (aarch64: x0–x3 / q0 / q1) in the 64 bytes below the frame and never cleared them (cyrius `EDEFER_SAVE`); half of the ECDSA nonce reached memory that way. cyrius 6.6.15 zeroes that area in `EDEFER_RESTORE`, and `tests/tcyr/secret_epilogue.tcyr` proves it under sigil's pin (red under 6.6.14, green under 6.7.5, x86_64 and aarch64). What stays: a public entry point that burns the stack (`_ect_burn_stack`) still keeps its `secret var` block in a callee and burns from a plain wrapper, and an `asm {}` block that put secret state in vector registers still clears them before it ends (`sha_ni.cyr`, `aes_ni.cyr`) — a register outlives the function whoever spills it. What changed: a zeroisation test can no longer rely on a `secret var` call to spill registers into the region it scans (none happens now), so it calls `regdump_spill()` from `tests/regdump.cyr`, which stores the vector and scratch registers there explicitly. See [architecture note 005](docs/architecture/005-secret-var-epilogue-spills-registers.md).

## CI / Release

- **Toolchain pin**: `cyrius = "X.Y.Z"` in `cyrius.cyml [package]`. **No separate `.cyrius-toolchain` file** and no hardcoded version strings elsewhere.
- **Dead code elimination**: release builds run with `CYRIUS_DCE=1`. Binary size is a release metric.
- **Tag filter**: release workflow triggers on semver-only tags. Non-numeric tags do not ship.
- **Version-verify gate**: release asserts `VERSION == cyrius.cyml version == git tag` before building.
- **State sync**: the hook is `scripts/state-sync.sh`. `sh scripts/state-sync.sh --write --count` rewrites the fields of `docs/development/state.md` that other files own (version, pin, counts), and CI's *state.md in sync* step fails on a stale one. The prose is written by hand.
- **⚠ REGENERATE `dist/` LAST, AFTER `cyrius fmt` AND AFTER THE VERSION BUMP — AND REGENERATE ALL FIFTEEN.** Two ways to get a red CI here, both hit on the 3.12.11 cut:
  1. **fmt after generating.** The bundles are produced from `src/` verbatim, so running `cyrius fmt` on a source file afterwards leaves every bundle containing that module stale by exactly the reformatted lines. CI regenerates and diffs, so it fails on a change that is invisible in `src/`. Order is: edit -> `cyrius fmt` -> bump `VERSION` -> regenerate.
  2. **Every bundle carries a `# Version:` header, so a VERSION bump alone makes ALL FOURTEEN profiles stale**, not just the ones whose modules you touched. `cyrius distlib` alone regenerates only the monolith: run `cyrius distlib --all`, which regenerates the monolith and all fourteen profiles. (One profile is `cyrius distlib <prof>`; several names in one call are refused.)
- **⚠ A new public fn in a bundled module needs a doc comment IMMEDIATELY above its `fn`.** `cyrius doc --check dist/sigil.cyr` requires 0 undocumented, and the association breaks if anything sits between the comment and the `fn` — an `enum`, a blank line, or a comment that documents a neighbouring wrapper instead. Both 3.12.11 additions tripped this.

## Docs

- [`docs/adr/`](docs/adr/) — architecture decision records. *Why did we choose X over Y?*
- [`docs/architecture/`](docs/architecture/) — module map + non-obvious invariants. *What can't I derive from the code alone?*
- [`docs/audit/`](docs/audit/) — per-cycle security audit reports.
- [`docs/development/roadmap.md`](docs/development/roadmap.md) — forward-looking work + closed cycles.
- [`docs/development/state.md`](docs/development/state.md) — **live state snapshot, refreshed every release.**
- [`docs/doc-health.md`](docs/doc-health.md) — fresh / stale / archive ledger across the doc tree.
- [`docs/sources.md`](docs/sources.md) — RFC / FIPS / NIST citation index for every crypto primitive.
- [`CHANGELOG.md`](CHANGELOG.md) — source of truth for all changes.

New quirks and constraints land in `docs/architecture/` as numbered items (`NNN-kebab-case.md`). New decisions land in `docs/adr/` using [`template.md`](docs/adr/template.md). **Never renumber either series.**

## Documentation Structure

```
Root files (required):
  README.md, CHANGELOG.md, CLAUDE.md, CONTRIBUTING.md,
  SECURITY.md, CODE_OF_CONDUCT.md, LICENSE,
  VERSION, cyrius.cyml

docs/ (minimum):
  adr/                      ADR series (README + template + NNNN-*.md)
  architecture/             Module map + numbered invariants (README + NNN-*.md)
  audit/                    Per-cycle security audits (YYYY-MM-DD-*.md)
  development/
    roadmap.md              Forward-looking work
    state.md                Live state snapshot (refreshed per release)
  doc-health.md             Whole-tree doc-currency ledger
  sources.md                RFC / FIPS / NIST citation index

docs/ (when earned):
  security/                 Threat model + security architecture (broader than SECURITY.md)
  guides/                   Task-oriented how-tos
  examples/                 Runnable examples
  benchmarks.md             Perf history (current: benches/history.csv + benchmarks-rust-v-cyrius.md)
```

## CHANGELOG Format

Follow [Keep a Changelog](https://keepachangelog.com/). Performance claims **must** include benchmark numbers. Breaking changes get a **Breaking** section with migration guide. Security fixes get a **Security** section with CVE references where applicable. Maintain an `[Unreleased]` section at the top for in-flight changes between releases.
