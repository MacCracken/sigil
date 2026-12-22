# Sigil — Live State

> **Refresh cadence**: every release. Per agnosticos
> [first-party-documentation § state.md](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/first-party-documentation.md),
> this file holds volatile data that would rot if inlined in
> CLAUDE.md. Historical release narrative lives in
> [`CHANGELOG.md`](../../CHANGELOG.md); forward-looking work
> lives in [`roadmap.md`](roadmap.md); per-cycle audit findings
> live in [`docs/audit/`](../audit/).

## Version

| Field | Value |
|---|---|
| Current version | **3.14.11** (`VERSION`) |
| Cyrius toolchain pin | **6.8.0** (`cyrius.cyml [package].cyrius`) |
| Dependencies | **Zero git deps.** sakshi **2.7.1** arrives with the toolchain snapshot (moved from `[deps.sakshi]` into `[deps].stdlib` at 3.12.7); since 3.14.9 the runtime log (`src/log.cyr`) writes through it, so the full bundle and seven profiles require it (before that its only trace was the `lib/sakshi.cyr` hash in `cyrius.lock`). **bayan dropped at 3.14.0** — sigil owns its u256 helpers (`src/u256.cyr`) and no bundle requires `lib/bayan.cyr` ([ADR 0011](../adr/0011-own-the-u256-helpers-drop-bayan.md)). agnosys dropped at 3.8.1 (trust primitives internalized). |
| Last release date | 2026-12-21 |
| Last release audit | **3.14.11: no separate audit report** — three open issues repaired. Accepting ecdsa-with-SHA512 widens what verifies, so each new accept (generated P-256 and P-384 messages and chains, a real FreeTSA token) has altered copies refused, and each new line was mutation-checked; the constants moved from `const` to enum members keep their values and every function its code. Before it, **3.14.10: no separate audit report** — one defect (a Win64 ABI violation in the asm blocks, cyrius 6.8.0's find), every `asm` block in `src/` swept for writes to a Win64-nonvolatile register, each offender fixed and held by a row red on the 3.14.9 blocks (under wine and on Windows hardware); the System V build byte-identical. Before it, **3.14.9: no separate audit report** — one addition, the runtime log, reviewed by a reader who did not write it: no changed answer, no secret in an event, no event in a forked child, every refusal's row mutation-checked. Before it, **3.14.5: no separate audit report** — one defect (bayan's 2026-12-10 issue, HIGH), repaired in every place a scan of `src/` found it, held by a test that each single table put back on the heap turns red, and reviewed by a reader who did not write it. Before it, **3.14.4: no separate audit report** — one change, P-384 verify's arithmetic, held to the old path, OpenSSL and 113 hand-built vectors, and mutation-checked. Before it, **3.14.3: no separate audit report** — two additions, each proven by its own tests, mutation-checked, and for CMS fuzzed and compared with OpenSSL. Before it, **3.14.2: no separate audit report** — the release closes named 3.14.1 findings; each change is proven by its own tests, mutation-checked. Before it, **3.14.1: whole-tree P(-1) audit, 157 findings (7 HIGH, 32 MEDIUM, 81 LOW, 37 INFO)** — 149 fixed, 1 partly, 5 accepted residuals, 2 open ([`2026-12-10-3.14.1-deep-audit.md`](../audit/2026-12-10-3.14.1-deep-audit.md)). Before it, **3.14.0: no audit report filed** — the release took its named work only (pin, deps, the open issues, the `cbank()` retirement); its own changes are proven by tests (every retired module's race detector mutation-proven, the signers' dead-stack burn re-measured, CI's security scan green). Before it, **3.13.14: cyrius's full security audit of 2026-10-22** (cyrius `docs/audit/2026-10-22-security-audit.md`) — its sigil findings, all **fixed in the release**: CYRIUS-2026-0040 (P2, ChaCha20-Poly1305 forged records on a shared lane), CYRIUS-2026-0042 (P2, nameConstraints ignored), Finding 20 (LOW, an empty-TBS over-read); met on the way and fixed: certpin's empty-certificate over-read and the pathLen decode. Its ECDSA half (the verify scratch rejected every genuine signature on a shared lane) is fixed at the cause too: crypto lanes are a pool, held only while used, so no two live threads share one; the review's follow-ups — a trailing-dot dNSName escaping an excluded subtree, and `rsa_pubkey_from_der`'s reads (D1) — are fixed in the release as well. Before it, **3.13.13: [`2026-10-19-3.13.13-subprocess-redirect-audit.md`](../audit/2026-10-19-3.13.13-subprocess-redirect-audit.md)** — not a full pass (the release's diff): one finding, F1 LOW (a fold defect: the four subprocess verbs closed the std fd their child redirect had just made when the caller started with a std fd closed), **fixed in the release**; no security finding. Before it, **3.13.12: [`2026-10-11-3.13.12-hash-file-read-buffer-audit.md`](../audit/2026-10-11-3.13.12-hash-file-read-buffer-audit.md)** — not a full pass (the release's diff): one finding, F1 LOW (build hygiene: `hash_file_into`'s banked read buffer, made static by the compiler, warned on every build that included sigil), **fixed in the release**; no security finding. Before it, **3.13.11: [`2026-10-08-3.13.11-w2-pin-privkey-residue-audit.md`](../audit/2026-10-08-3.13.11-w2-pin-privkey-residue-audit.md)** — not a full pass (the W2 scope): four findings, all **fixed in the release** — F1 **MEDIUM** (`pem_decode_privkey` never wiped the decoded key DER), F2–F4 LOW (unchecked PEM scratch allocations, the capture drain's unchecked `O_NONBLOCK`, the SHA-256 / SHA-384 one-shot context residue) — and R1 (lifting quirk #10 had silently disabled the zeroisation tests' register check; fixed). 3.13.10 filed no audit (pin and dist only). Before them, **3.13.9: [`2026-10-03-3.13.9-pin-bump-windows-rooted-paths-audit.md`](../audit/2026-10-03-3.13.9-pin-bump-windows-rooted-paths-audit.md)** — one **MEDIUM** found at the pin bump (§F8: on Windows the trust cores probed drive-relative rooted POSIX paths), **fixed in the release**; the 3.13.8 constant-time branch counts re-checked on cycc 6.6.14 (unchanged) and the suite and timing smoke checks re-run on every host. Before it, **3.13.8: [`2026-10-02-3.13.8-ct-ecdh-ecdsa-sign-audit.md`](../audit/2026-10-02-3.13.8-ct-ecdh-ecdsa-sign-audit.md)** — one **HIGH** (ECDSA signing ran the secret nonce and key through variable-time arithmetic; Welch t 6.34 → 0.69) and one **MEDIUM** found by the review of the first draft (every signature left its nonce k in dead stack and in xmm1; pre-existing in 3.13.7), **both fixed in the release**; no other finding at or above LOW in the new ECDH / constant-time engine code; INFO residuals named. Before it, **3.13.7: [`2026-10-02-3.13.7-pem-trust-bundle-audit.md`](../audit/2026-10-02-3.13.7-pem-trust-bundle-audit.md)** — no findings at or above LOW; one INFO on the unchanged strict PEM decode (kept on purpose). Before that, **3.13.6: [`2026-10-01-3.13.6-first-use-races-x509-root-algorithms-audit.md`](../audit/2026-10-01-3.13.6-first-use-races-x509-root-algorithms-audit.md)** — no findings at or above LOW; three residuals named in the roadmap. Before that, **none filed for 3.13.0 / 3.13.1 / 3.13.2 / 3.13.3 / 3.13.4 / 3.13.5** (nor for 3.12.10–3.12.18). 3.13.2's closeout pass ran a grep-level security re-scan, recorded in the CHANGELOG `[3.13.2]` Changed section. 3.13.0's security fixes are in the CHANGELOG `[3.13.0]` Security section; the items it left open were filed as issues and fixed in 3.13.1 (`docs/development/issues/archive/2026-09-23-*`), except one that needs an IMA host (`docs/development/issues/2026-09-23-ima-policy-loaded-needs-ima-host.md`). Last filed: [`2026-08-14-3.12.9-rsa-sign-debanking-audit.md`](../audit/2026-08-14-3.12.9-rsa-sign-debanking-audit.md) (RSA sign/blind/CRT + bignum de-banking, per-call secret scrub, `cbank()` exhaustion detection — **no findings; audit floor stays empty**). Same-day prior: [`2026-08-14-3.12.8-err-namespace-toolchain-audit.md`](../audit/2026-08-14-3.12.8-err-namespace-toolchain-audit.md) (`err_*` → `sigil_err_*` rename + toolchain 6.5.21). ⚠ **The audit practice lapsed for 3.12.3–3.12.7** — five releases filed no report, including 3.12.6, which fixed an authentication bypass; neither of today's audits covers that range. Prior full audit: [`2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md`](../audit/2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md). |

> **State sync (since 3.13.2).** `scripts/state-sync.sh --write --count` writes the
> fields above that other files own (version, pin, release date, sakshi / bayan) and the
> Test surface rows below; CI's lint job runs `--check`, which fails when any of them
> disagrees with `VERSION`, `cyrius.cyml`, `CHANGELOG.md`, `lib/` or the test tree.
> Before 3.13.2 there was no hook at all — nothing in `scripts/` or `.github/` touched
> this file — and these fields drifted three times (3.9.0–3.9.5, 3.9.6–3.11.0,
> 3.12.0–3.12.1, the last with three different versions asserted in one section). The
> prose (the Phase row, "Recently shipped", the in-flight table) is still written by
> hand: `--check` fails until the Phase row and the top "Recently shipped" row name the
> current version, but it cannot tell whether the words are right.
| Phase | Released. **3.14.11 — any two bundles compile together again, ECDSA with SHA-512 is accepted, and IMA's `policy_loaded` is 1 only when the kernel shows it** (shared constants are enum members, [architecture note 007](../architecture/007-constants-shared-by-bundles-are-enum-members.md); ⚠ three answers change, one Breaking: `ima_get_status` is an Err where the count cannot be opened; pin 6.7.24 → 6.8.0); 3.14.10 made every asm block keep the caller's nonvolatile registers on Windows |

## Test surface

| Metric | Value |
|---|---|
| `.tcyr` test files | **155** (`ls tests/tcyr/*.tcyr`) @3.14.11 (65 at 3.12.18 + 13 new at 3.13.0; 3.13.1 added groups to existing files; 3.13.2 added none; 3.13.3 added `errno_peer.tcyr`; 3.13.6 added `lazy_init_race.tcyr` and `cbank_main_lane.tcyr`; 3.13.7 added groups to `pem.tcyr`; 3.13.8 added `ecdh.tcyr` and rewrote `ecdsa_sign_timing.tcyr`; 3.13.9 added `rooted_paths.tcyr`; 3.13.10 added `sigil_raw_include.tcyr`; 3.13.11 added `sha_oneshot_wipe.tcyr` and `secret_epilogue.tcyr`; 3.13.12 added `hash_file_concurrent.tcyr`; 3.13.13 added `subprocess_closed_std_fds.tcyr`; 3.13.14 added `chacha20poly1305_lane_race.tcyr`, `x509_name_constraints.tcyr`, `x509_guard_page.tcyr`, `x509_pathlen_integer.tcyr`, `ecdsa_lane_alias.tcyr` and `crypto_lane_exhaustion.tcyr`) 3.14.0 added `concurrent_burst.tcyr`, `lane_free_concurrent.tcyr` and `rsa_8192.tcyr` and retired `crypto_lane_exhaustion.tcyr` (the lane pool's refusal); 3.14.7 added `fsgsbase_probe.tcyr`. 3.14.8 added `poison_arena_header.tcyr`. 3.14.9 added `runtime_log.tcyr` and `runtime_log_trust.tcyr`. 3.14.10 added `win64_nonvolatile.tcyr`. 3.14.11 added `ima_status.tcyr`. |
| Total assertions | **7449** / 0 failures @3.14.11 across all 155 files, by `state-sync.sh --count`'s serial pass (the timing smokes in `ecdh` and `ecdsa_sign_timing` can fail when the suite runs in parallel on a loaded host) (7391 @3.14.10 across 154, 7380 @3.14.9 across 153, 6299 @3.14.8 across 151, 6269 @3.14.7 across 150, 6265 @3.14.6 across 149, 5799 @3.14.2 across 144, 5710 @3.14.1 across 143, 3490 @3.13.15 across 95, 3479 @3.13.14 across 95, 3357 @3.13.13 across 89, 3307 @3.13.12 across 88, 3303 @3.13.11 across 87, 3248 @3.13.10 across 85, 3247 @3.13.9 across 84, 3229 @3.13.8 across 83, 2797 @3.13.7, 2678 @3.13.6, 2645 @3.13.5, 2610 @3.13.2, 2610 @3.13.1, 2433 @3.13.0). Earlier: **1672** / 0 @3.12.9 across 65 files (+7 at 3.12.9: RSA sign lane-race 3, cbank exhaustion 4). Measured two independent ways — `scripts/check.sh` and CLAUDE.md's canonical `for t in tests/tcyr/*.tcyr; do cyrius test "$t"; done` loop — which agree exactly. ⚠ 3.12.7's CHANGELOG claimed **1,730**; that number reproduces under neither method and no test was removed. Treat **1665** as the measured figure at 3.12.8, **1672** at 3.12.9. |
| Fuzz harnesses | 9 (`fuzz/*.fcyr`) — `fuzz_cms` (7), new at 3.14.3; `fuzz_privkey` (17), new at 3.14.2; `fuzz_ed25519` (11), `fuzz_integrity` (7), `fuzz_revocation` (8), `fuzz_rsa_privkey` (6), `fuzz_tee` (8) and `fuzz_x509_pss` (7), new at 3.14.1; `fuzz_x509` (6, 3.13.14 — 200,000 X.509 / DER and RSA public-key mutants; green under `cyrius fuzz --poison` too): **77 / 0 failures @3.14.11** (77 @3.14.9) (77 @3.14.8) (77 @3.14.7) (77 @3.14.6) (31 @3.13.15) (25 @3.13.13). |
| Benchmark suite | `benches/` — `history.csv`; RSA via `tests/bcyr/rsa.bcyr`, P-256/P-384 verify via `tests/bcyr/ecdsa_p256.bcyr` / `ecdsa_p384.bcyr` |

> Counting note (revised @3.12.0): the 3 `*_verify_full.tcyr` tests
> (sgx 17 + snp 11 + tdx 16 = 44) **no longer** drop their `N passed`
> summary under a pipe — re-measured under cycc 6.4.62, all three emit it
> through a redirect. The scripted `grep`-sum therefore now covers all 64
> files and **includes** those 44; do NOT add them back (that was the
> pre-3.12.0 correction and would double-count).
> (Each verify_full still prints its summary on an interactive run; it's
> only the redirected/scripted sum that loses them.)

Per-cycle assertion delta:

- **3.12.2 ship**: **+74** (1587 → 1661; file count unchanged at 64).
  `bignum.tcyr` **14 → 33** (+19): a 17-vector differential KAT of the new
  `_nmul64` / `_nmul64_hi` against bayan's portable `_mul64` in both argument
  orders, the `(2^64-1)²` maximum, a pure-low product proving `*out_hi` is
  written rather than left stale, an aliased-output case pinning the store
  order, an equivalence check of the aarch64 fallback against the asm path,
  and 8 `bn_mont_modexp_pub` cases (256-bit and RSA-2048-size KATs vs both
  the schoolbook and the CT ladder, a dense 256-bit exponent, leading-zero
  exponent bytes, `e = 0` in one and four bytes, `e = 1`, and `0^e`).
  `authenticode.tcyr` **5 → 60** (+55): sign→verify round trip, the
  skip-region proof, `hash_signed(signed) == hash(unsigned)`, the
  **mutation-proven** 253-byte unaligned round trip (F1 regression lock), ~20
  negative cases across image/digest binding, cert-table framing,
  `WIN_CERTIFICATE` framing, malformed/truncated PE, PKCS#7 structure,
  signature tampering and wrong-anchor rejection, a restored-intact check that
  proves the negative sweep left the blob clean, chain-mode verification
  against a CA anchor (plus the two cross-rejections that prove the two trust
  modes are distinct), and the ECDSA P-256 signer round trip with its own
  tamper and cross-algorithm rejections.
- **3.12.1 / 3.12.0 ships**: see CHANGELOG — 3.12.0 +34 (blake2b 14 +
  argon2 20, 1553 → 1587); 3.12.1 +0 (thread-local slot allocator migration,
  covered by the existing concurrency race-detectors).
- **3.9.7 ship**: +new race-detectors & streaming/AEAD coverage (thread-safety
  banking completion). New `ecdsa_concurrent.tcyr` (concurrent P-256/P-384
  sign+verify incl. the DER wrappers — caught the latent `secret var`-array
  DER-wrapper race, red→green) + `bignum_tls12_concurrent.tcyr` (concurrent
  bignum/rsa/tls12_prf race-detector, red→green); extended `poly1305.tcyr`
  (streaming `poly1305_init`/`update`/`finalize`) + `banking_concurrent.tcyr`
  (ChaCha20-Poly1305 streaming AEAD coverage). Running total → **1576 / 60
  files** (+2 files since 3.9.6: `ecdsa_concurrent.tcyr`,
  `bignum_tls12_concurrent.tcyr`).
- **3.9.6 ship**: +concurrent-TLS race-detector (concurrent-TLS-handshake crash
  fix). New `concurrent_tls_handshake.tcyr` — 16 auto-banked TLS workers
  (`cbank()` auto-assign, banks 8→64) vs the serial path, stable 30/30; caught
  2 live races (HKDF/AEAD bank-0 collision). +1 test file (→ 58 files).
- **3.9.0–3.9.5 ships**: +0 net new `.tcyr` assertions on the housekeeping/
  bundling/trust-chain bites (dist via `cyrius distlib`, trust-API bundling,
  the trust-chain work for cyrius's seed-chain and release-integrity hardening items — correctness covered by the existing trust/x509/
  ed25519 KATs); suite held at the 3.8.x basis across the run. See CHANGELOG.
- **3.8.0 ship**: +2 (ChaCha20 + X25519 banking — new `banking_concurrent.tcyr`
  race-detector: 4 concurrent workers on banks 1–4 vs serial, validating the
  `cbank()` lane isolation. Caught a cross-lane `secret var` clobber bug, fixed
  with plain `var` + per-lane zeroize. +1 test file.)
- **3.7.17 ship**: +2 (EC-squeeze lever 3 — Karatsuba `u256_mul_full` —
  `ecdsa_p256.tcyr`: `u256_mul_full == _u256_mul_full_schoolbook` over 200 random
  256×256 + 14 carry-boundary/adversarial edges. The crown-jewel multiply under
  Ed25519/X25519/ECDSA; conclusively verified (KAT + full sig suite + a 5-lens
  adversarial carry review over millions of differential cases). ~3–4% across all
  256-bit ECC; ≤ 10 ms still not reached (~10.9 ms floor, levers exhausted).)
- **3.7.17 ship**: +1 (EC-squeeze lever 2b — `ecdsa_p256.tcyr`:
  `p256_scalarmul_var == pt_scalarmul` over 16 random `(k,Q)`, validating the
  `u2·Q`-window affine table + Montgomery batch inversion against the CT ladder.
  `ecdsa_p256_verify` ~11.00 → ~10.89 ms — marginal; batch-inversion overhead
  nearly cancels the mixed-add win.)

- **3.7.16 ship**: +3 (P-256 verify mixed Jacobian+affine
  addition — `ecdsa_p256.tcyr`: `pt_add_mixed == pt_add` over 24 (P,Q) pairs +
  the `P==Q` double / `P==-Q` infinity edges. Affine comb-G table; isolated A/B
  general-add 11.32 → mixed 11.00 ms. Verify-path / non-CT.)
- **3.7.16 ship**: +7 (P-256 verify inversion speedup —
  `ecdsa_p256.tcyr`: the fixed-chain field inverse `fp_p256_inv` and 4-bit-window
  scalar inverse `fn_p256_inv` each KAT-gated `chain/window == generic` + `a*inv ≡ 1`
  over 64 random field elems / scalars + edges. `ecdsa_p256_verify` 12.50 → 11.37 ms,
  clean A/B on 6.2.12.)
- 3.7.15 ship: +9 (new `random.tcyr` — entropy-boundary regression for the
  Windows `/dev/urandom`→`random_bytes` fix: full-fill success, fresh entropy,
  two-draw uniqueness, the `n == 0` no-op edge, and the > 256-byte
  internal-loop / no-truncation path. The 5 converted keygen/sign sites stay
  correctness-covered by the existing ed25519/rsa/mldsa/sigil/verify KATs,
  which now also include `lib/random.cyr` + `src/random.cyr`.)
- 3.7.8 ship: +0 (two items, both correctness-covered by existing KATs — no new `.tcyr` assertions. **(a) cyrius-6.1.20 bundle-consumer SIGILL fix** — README docs for the four required opt-in stdlib includes + NI `param_load` structural migration + pin 6.0.87→6.1.20. **(b) EC scalar-mult speedup** — fixed-base comb for `u1·G` + windowed `u2·Q`, verify-only / non-CT (signing stays on the CT ladder): `ecdsa_p256_verify` 24.675→11.600 ms (2.13×), `ecdsa_p384_verify` 54.6→26.263 ms (2.08×), `history.csv` row `v3.7.8-ec-comb-window`. Suite unchanged at 53 files / 1459 assertions, 0 failures; the ecdsa/x509/sgx/tdx/snp KATs validate the new verify paths, signing KATs byte-identical)
- 3.7.7 ship: +0 (buried-deferral sweep — comment-only; genuine deferrals promoted to the roadmap Backlog, stale comments marked shipped, false positives allowlisted; no source-logic or test change)
- 3.7.6 ship: +0 (PQC default-on — build-config change, no new `.tcyr` assertions; the 8 `mldsa*.tcyr` suites were already counted, and `programs/smoke.cyr` gained a runtime ML-DSA round-trip that is not a `.tcyr` assertion)
- 3.7.5 ship: +28 (off-diagonal ECDSA chain-link verify — `ecdsa_p256.tcyr` +4 / `ecdsa_p384.tcyr` +4: OpenSSL-ground-truth off-diagonal primitive KATs (P-256 key/SHA-384, P-384 key/SHA-256), each `openssl dgst -verify`-confirmed, incl. leftmost-bits truncation; `x509_offdiag.tcyr` +20, new — two real off-diagonal OpenSSL cert chains (`openssl verify` OK): link-verify, full-chain, issuer-curve `sig_len` 96/64, tamper + cross-issuer width rejects)
- 3.7.4 ship: +0 (x509 off-diagonal **parse**-side fix — `ec_fw` widened to 48 on r,s overflow so a P-384/SHA-256 self-signed anchor (SSL.com Root ECC class) parses; verified against existing `x509`/`x509_p384`/`snp_verify_full` suites, no new assertions)
- 3.7.3 ship: +14 (`_into` arena no-drift tests with a **global-heap witness** (`alloc_used()` delta == 0 across 50 reset+parse iterations): `sgx_verify_full.tcyr` +6 (orchestrator path), `x509_rsa.tcyr` +4 (RSA 544-byte block arena-routing), `x509_p384.tcyr` +4 (P-384 raw_sig arena-routing); proves no residual global-bump alloc)
- 3.7.2 ship: +24 (`aes_gcm_iv.tcyr` +24, new — AES-256/128 GCM arbitrary-IV KATs vs OpenSSL at 60/8/1-byte IVs (60-byte = McGrew-Viega TC6/TC18), decrypt roundtrips, tamper reject, 12-byte consistency, iv_len validation)
- 3.7.1 ship: +3 (`ecdsa_p384.tcyr` +3 — Solinas-vs-long-div differential KAT over 64 SHA-384-seeded random 768-bit inputs + 2^768−1 / high-half-all-ones edges)
- 3.7.0 ship: +3 (`ecdsa_p256.tcyr` +3 — Solinas-vs-long-div differential KAT over 64 SHA-256-seeded random 512-bit inputs + 2^512−1 / high-half-all-ones edges)
- 3.6.8 ship: +0 (closeout — stale-comment/doc fixes only; no source-logic or test change)
- 3.6.7 ship: +18 (`x509_p384.tcyr` +9 — P-384 CA→leaf SHA-384 chain verify, tamper reject, SHA256-vs-P384-issuer regression; `seal.tcyr` +9 — AES-128 derive/seal/unseal, width validation, 256-bit back-compat)
- 3.6.6 ship: +5 (`rsa.tcyr` +1 — even-modulus reject for the Montgomery verify precondition; `privkey.tcyr` +4 — PEM RSA → RSAK struct emit + modulus match)
- 3.6.5 ship: +30 (`rsa.tcyr` +10 — RSA-PSS: external pure-Python PSS KAT verify SHA-256/384, sign→verify roundtrips, tamper/wrong-message/wrong-length/cross-hash/cross-scheme rejects. `x509_rsa.tcyr` +20, new — OpenSSL RSA-2048 CA signing SHA-256 + SHA-384 leaves, green chain + tamper/wrong-key/DN-mismatch rejects)
- 3.6.4 ship: +5 (`bignum.tcyr` +5 — `bn_modinv` self-check `r·r^-1 ≡ 1 mod n` at 256/2048-bit + the non-coprime `-1` path; the blinded+CRT signer reuses the existing `rsa.tcyr` deterministic-KAT assertions)
- 3.6.3 ship: +24 (`rsa.tcyr` +21 — pubkey/privkey DER parse incl. p·q==n, deterministic PKCS#1 v1.5 sign matching an external Python RSA byte-for-byte SHA-256/384, sign→verify roundtrips; `bignum.tcyr` +3 — CT Montgomery modexp == schoolbook at 256/2048-bit)
- 3.6.2 ship: +12 (`bignum.tcyr` 6 — modexp KATs incl. full RSA-2048-size `s^65537 mod n`, all vs Python `pow`; serialize round-trip; `base^0`/`0^e` edges. `rsa.tcyr` 6 — real RSA-2048 PKCS#1 v1.5 SHA-256/384 verify accept + tamper/wrong-message/wrong-length/hash-mismatch reject)
- 3.6.1 ship: +9 (`tls12_prf.tcyr` 9 — canonical RFC 5246 §5 PRF vectors: P_SHA256 100-byte + P_SHA384 148-byte (Python `hmac`/`hashlib`-reproduced; SHA-256 matched the published vector), truncation prefixes (12 + 48 byte), determinism, over-cap guard)
- 3.6.0 ship: +0 (parallel-verify refactor — no new test assertions; correctness is covered by the full suite at bank 0 plus `batch_parallel.tcyr` (228 assertions) run **mutex-off as the race detector**: 35/35 consecutive clean runs. The first mutex-off run failed and surfaced the un-banked `fp_inv` / `hash_file_into` buffers.)
- ≤ 3.5.9 and earlier: trimmed — see [`CHANGELOG.md`](../../CHANGELOG.md) (3.5 modern-crypto arc + 3.4.x TEE arc + 3.3.0).

## Consumers (AGNOS first-party)

Consumers that link or rely on sigil for trust verification:

- `daimon` — daemon supervisor + signing
- `kavach` — TEE attestation backend
- `ark` — package publisher / repository
- `aegis` — runtime trust enforcement
- `phylax` — anomaly detection
- `mela` — package archive verification
- `stiva` — secure boot orchestrator
- `argonaut` — agent identity / signing

**How they receive sigil (checked at 3.13.2):** none is on 3.13.x. `lib/sigil.cyr` comes
from cyrius's stdlib snapshot, which wins over a same-named `[deps.sigil]` (the 6.6.6
snapshot carries 3.12.18, 6.6.2's carries 3.12.16), so a sigil release reaches them when
cyrius re-vendors it. phylax and argonaut also take sigil pieces through libro, which pins
its own sigil (libro 2.10.0 → 3.12.9, 2.10.3 → 3.12.18). ark, aegis, phylax, mela and stiva
pin cyrius 6.6.2, below the 6.6.6 that sigil 3.13.x needs. A downstream check therefore
has to overlay the new bundle on a scratch `CYRIUS_HOME` and compare at one toolchain; the
3.13.2 run is in the CHANGELOG `[3.13.2]`.

## Recently shipped

| Version | Date | Headline |
|---|---|---|
| 3.14.11 | 2026-12-21 | **Three open issues repaired.** (1) Any two of the 15 bundles compile and run together: 3.14.1's module `const`s, and 3.14.9's in `log.cyr`, broke 55 of 105 pairs, because cyrius refuses a second `const`; the 172 constants in the 20 modules that bundles share are enum members ([architecture note 007](../architecture/007-constants-shared-by-bundles-are-enum-members.md)), and CI builds every pair (`scripts/check-bundle-pairs.sh`). (2) ecdsa-with-SHA512 on P-256 and P-384 verifies, in CMS and in certificate chains; FreeTSA's timestamp tokens need it. (3) `ima_get_status`'s `policy_loaded` is 1 only when the kernel shows a loaded policy; it was backwards on Debian and Ubuntu kernels. ⚠ (2) and (3) change answers, and **Breaking**: `ima_get_status` is an Err for a caller who may not open the measurement count (root's), not Ok with 0. Pin 6.7.24 → 6.8.0. |
| 3.14.10 | 2026-12-20 | **On Windows every asm block keeps the caller's nonvolatile registers.** Win64 makes xmm6-xmm15, rdi and rsi the callee's to keep; the SHA-NI compress and the PCLMULQDQ GHASH multiply wrote xmm6, xmm7, rdi and rsi, the AES-NI block encrypts and `_nmul64` rdi and rsi, the three CPUID probes rdi, so a C or Windows caller of a cyrius function that hashed, MACed or sealed on PE got its own registers back changed. Each block saves what it writes under `CYRIUS_TARGET_WIN` (`_nmul64` uses r8 / r9 there); the System V build is byte-identical. `win64_nonvolatile.tcyr` (new; 11 rows red with the 3.14.9 blocks, under wine and on cass). Pin 6.7.22 → 6.7.24. No answer and no signature changes. |
| 3.14.9 | 2026-12-19 | **Sigil can log why it refused something.** `sigil_observability_enable()` (and `_disable`, `_is_enabled`) turns on one sakshi event per refusal, at the outermost function called, with its reason: WARN for a refusal (chain, signature, quote, pin, trust file, boot component, a tool that said no), ERROR for the machine (no entropy, no memory, a tool that did not run). Off by default: a program that calls nothing prints nothing. No event holds a secret and no primitive logs ([ADR 0012](../adr/0012-log-refusals-only-when-asked.md)). `runtime_log.tcyr` and `runtime_log_trust.tcyr` (new). ⚠ `lib/sakshi.cyr` is a required leaf of the full bundle and of ed25519, mldsa, x509, cms, authenticode, secureboot and tpm. Pin 6.7.21 → 6.7.22. No answer and no signature changes. |
| 3.14.8 | 2026-12-18 | **A verify's on-stack arena header is as large as the allocator's in poison mode.** cyrius 6.7.19 grew a `CYRIUS_POISON` build's arena header from 64 to 72 bytes; `_ac_arena_on`'s three callers still declared 64, so the allocator wrote the word behind the array: on x86_64 `out_reason` in the Authenticode verify, which then crashed; on aarch64 the content's length in the two CMS verifies, which then refused valid signatures. One constant, `_AC_ARENA_HDR_BYTES`, sizes all three. `poison_arena_header.tcyr` (new; red on the 3.14.7 source). Normal builds unchanged; pin unchanged (6.7.21). |
| 3.14.7 | 2026-12-14 | **The FSGSBASE probe reads the kernel's auxv through the stdlib.** `_sigil_fsgsbase` opened `/proc/self/auxv` itself, so in a chroot without `/proc`, with no free descriptor or in a non-dumpable process it answered "no" (speed, never correctness); it now asks cyrius's `auxv_get(26)`, which reads the vector from the initial stack. `fsgsbase_probe.tcyr` (new; red with the 3.14.6 probe). ⚠ Pin 6.7.18 → 6.7.21, load-bearing (`auxv_get` is 6.7.21's). CI's bare-`sys_open` rule loses its last exemption. |
| 3.14.6 | 2026-12-12 | **Two hardening fixes found by cyrius 6.7.19.** `sha_ni_available` reads CPUID leaf 7 only where CPUID.0:EAX >= 7 (a capped maximum leaf sent a CPU without SHA-NI into the self-test: SIGILL); the agnosys I/O loops ask for at most 1 GiB per call (macOS refused a count over INT_MAX, Windows wrapped 2^32 to 0). Comments on cyrius's memset and thread-local blocks brought to 6.7.19. Pin unchanged (6.7.18). |
| 3.14.5 | 2026-12-10 | **One-time tables off the bump heap.** `alloc_reset()` zeroed them while their flags still said "built": wrong SHA-256 (SHA-NI), HMAC and BLAKE2b with no error, and Ed25519, ECDSA, ECDH and PEM failing (bayan's issue, HIGH). The small tables (3 KB) are static; the three curve tables have an `fl_alloc` mapping each, because cyrius stores static data in the binary (+343 KB in every consumer otherwise). `alloc_reset.tcyr`; four refusal tests now pin first use with the heap refusing. No benchmark row slower. DCE smoke 244,120 → 243,032 B. Pin unchanged. |
| 3.14.4 | 2026-12-10 | **P-384 verify in Montgomery form.** `ecdsa_p384_verify` 13.39 → 6.01 ms: the engine's field operations, signed digits over eight cached points for u2·Q, an affine comb for u1·G (144 KB, was 216 KB), and `r` checked without an inversion. First verify 62 → 44 ms, with 27 KB of stack while it builds the table. `p384_verify_fast.tcyr`: the old path as reference, 113 vectors agreed with OpenSSL, 8 threads. P-256's code is unchanged. Pin unchanged. |
| 3.14.3 | 2026-12-10 | **CMS SignedData verification, and TDX quote v5.** `src/cms.cyr` (RFC 5652): signer, certificate path, dates and an RFC 3161 timestamping purpose; nine of ten public timestamp authorities' tokens verify, the tenth is SHA-1 and refused; stricter than `openssl cms -verify` on 24 test messages. New bundle `dist/sigil-cms.cyr`. TDX v5 with TDX 1.0, 1.5 and extended 1.5 bodies, on two real quotes; 13 accessors. `cms.tcyr`, `cms_real_tokens.tcyr`, `tdx_v5.tcyr`, `fuzz_cms.fcyr`. DCE smoke 242,528 → 244,120 B. Pin unchanged. |
| 3.14.2 | 2026-12-10 | **What the 3.14.1 audit left open, and gates so it stays closed.** Debug quoting enclaves refused, and the QE identity checked by `*_verify_with_pck` too (**breaking** for non-Intel fixtures); `sv_add_key_pin` returns 0 for a pin that cannot match (**breaking**); `policy_set_require_issuer_chain`; no H or GHASH residue on hosts without PCLMULQDQ. CI: the constant-time census over 97 functions on x86_64 and aarch64, and the agnos build of every test. `fuzz_privkey.fcyr`; `verify_pins_and_chain.tcyr`. ADR 0006 closed as met. Four issues filed in cyrius. DCE smoke 238,336 → 242,528 B. Pin unchanged. |
| 3.14.1 | 2026-12-10 | **Whole-tree audit: 157 findings, 7 HIGH, and their repairs.** Constant-time Curve25519 and RSA signing; QE identity on SGX / TDX; a work limit on nameConstraints; headerless Authenticode digest (**breaking**: re-sign); fail-closed policies; `sv_verify_fd`; RSASSA-PSS certificates; `const` / `bool`. AES-GCM 9×, SHA-256 4.2-4.6×, Ed25519 verify 4.7×, P-256 verify 3.3×, RSA verify 1.9×. DCE smoke 191,600 → 238,336 B. 46 new test files, 3 new fuzz harnesses. Pin unchanged. |
| 3.14.0 | 2026-12-07 | **No crypto lanes; no bayan; RSA-8192 verify; SHA-512 ~4×; pin 6.7.18.** `cbank()` and its pool retired — every working buffer per call (ADR 0010), each module mutation-proven; the signers' burns 128 / 160 KB → 32 KB. `src/u256.cyr` replaces bayan's compat names (ADR 0011): `dist/sigil-mldsa.cyr` consumer 409,152 → 33,392 B, the monolith's static data 490,512 → 29,176 B. agnosai's burst served in full (100 / 100, was 64); `rsa_pubkey_from_der` refuses moduli over 1,024 bytes. New `concurrent_burst.tcyr`, `lane_free_concurrent.tcyr`, `rsa_8192.tcyr`; `crypto_lane_exhaustion.tcyr` retired. **Breaking** (see CHANGELOG). |
| 3.13.15 | 2026-10-23 | **A CA's commonName is no longer read as a host name under a dNSName constraint.** A sub-CA named like a host outside its issuer's constraint (`CN=ca.other.test` under `permitted;DNS:allowed.test`) refused every valid chain through it; the commonName is read for the leaf only, as OpenSSL does; `x509_name_constraints_check_ca` added; 12 assertions in `x509_name_constraints.tcyr`. Pin unchanged. |
| 3.13.14 | 2026-10-23 | **The sigil findings of cyrius's 2026-10-22 security audit.** ChaCha20-Poly1305's tag no longer runs on a shared crypto lane, and crypto lanes are a pool no two live threads share (CYRIUS-2026-0040; ECDSA verify had rejected genuine signatures); X.509 nameConstraints parsed, enforced and exported, a trailing-dot dNSName included (CYRIUS-2026-0042); the empty-TBS over-read (Finding 20) and its certpin twin; pathLen range; D1 slices in the X.509 / DER parsers and the RSA SPKI reader + `fuzz_x509`. Pin unchanged. |
| 3.13.13 | 2026-10-19 | **A subprocess redirect never closes the std fd it just made.** `agnosys_run_capture[_timeout]` / `agnosys_run_checked[_timeout]` skip the `dup2` and the close when the source fd already is the target, so a caller started with a std fd closed gets the child's output and a child with stdout and stderr open; new `subprocess_closed_std_fds.tcyr`. Pin unchanged; public API unchanged. |
| 3.13.12 | 2026-10-11 | **Toolchain pin 6.7.5 → 6.7.9 + `hash_file_into`'s read buffer on the stack.** The banked 256 KB buffer the compiler made static (two warnings on every build that included sigil) is a per-call 4 KB stack local; the bundle's static data 367,664 → 105,520 B; new `hash_file_concurrent.tcyr`. Public API unchanged. |
| 3.13.11 | 2026-10-08 | **Toolchain pin 6.6.18 → 6.7.5 (cyrius W2 wave) + the decoded private key wiped.** `pem_decode_privkey` zeroes its DER scratch on every return and answers PKCS#1 RSA's sentinel without decoding (MEDIUM); PEM scratch allocations checked; the capture drain uses `fd_set_nonblocking`, checked; `sha256()` / `sha384()` wipe their context; quirk #10 lifted (`secret_epilogue.tcyr`) and the zeroisation tests spill registers explicitly (`tests/regdump.cyr`). Public API unchanged. |
| 3.13.10 | 2026-10-06 | **Toolchain pin 6.6.14 → 6.6.18 + `dist/` regenerated by the 6.6.18 `distlib` (option-2 sidecars + a compile-verified requires block in every bundle).** No `src/` change; `dist/sigil.deps` 26 → 19 leaves; `include "dist/sigil.cyr"` alone compiles (`sigil_raw_include.tcyr`). |
| 3.13.9 | 2026-10-03 | **Toolchain pin 6.6.9 → 6.6.14 + the trust cores fail closed on Windows (for the cyrius 6.6.15 fold, with 3.13.8).** On Windows the TPM / Secure Boot / IMA / dm-verity / LUKS helpers no longer probe drive-relative rooted POSIX paths (MEDIUM, fixed; new `agnosys_rooted_paths_untrusted()`); tests and fuzz harnesses in a private per-run directory; the arm64-macOS fork-per-trial tests restored; every `.tcyr` exits 0 on the pi, ecb, ach and cass. The constant-time engine compiles to the same instructions under 6.6.14. |
| 3.13.8 | 2026-10-02 | **Constant-time ECDH on P-256 / P-384 + constant-time ECDSA signing (for the cyrius 6.6.15 fold).** New `ecdh_p{256,384}_keygen` / `ecdh_p{256,384}_shared` on the new engine `src/ec_ct.cyr`; signing moved onto it after the premise check found it ran the nonce through variable-time arithmetic (HIGH, fixed; Welch t 6.34 → 0.69), and after review no longer leaves the nonce in dead stack or xmm1 (MEDIUM, fixed; pre-existing). Byte-identical signatures, 4–5x faster signing. Pin stays 6.6.9. |
| 3.13.7 | 2026-10-02 | **A trust bundle survives one malformed PEM block (for the cyrius 6.6.14 fold).** New `pem_decode_certs_lenient_into` skips an unmatched-BEGIN or bad-base64 block, keeps every other one and counts what it skipped (`pem_count_cert_blocks` sizes the chain); the strict `pem_decode_certs_into` is unchanged. One corrupt block in an OS store used to install zero roots in cyrius's native TLS. Pin stays 6.6.9. |
| 3.13.6 | 2026-10-01 | **Race-free first use + the main thread's block + SHA-512 / SHA-1 roots (for the cyrius 6.6.13 fold).** Every lazy table init is a claim / publish, so concurrent first use no longer corrupts them; a worker's first crypto call no longer kills the main thread; sha512WithRSA roots and links verify and SHA-1-self-signed roots can anchor (SHA-1 links are never verified). Pin stays 6.6.9. |
| 3.13.5 | 2026-09-30 | **Darwin errno values + checked subprocess allocs (for the cyrius 6.6.12 fold).** Eight errno names that differ on Darwin now carry the Darwin values there (they were Linux values program-wide on macOS); the subprocess helpers' argv/envp allocs are checked, so a refusal is an Err, not a SIGSEGV. Pin stays 6.6.9. |
| 3.13.4 | 2026-09-28 | **A subprocess deadline ends the child's whole tree (for the cyrius 6.6.10 fold).** `agnosys_run_capture_timeout` / `agnosys_run_checked_timeout` killed only the forked pid, so a helper the tool started (`cryptsetup`, `veritysetup`, tpm2) outlived the deadline; the child now `setsid()`s and the kill takes its process group. Toolchain 6.6.6 → 6.6.9. |
| 3.13.3 | 2026-09-27 | **Platform `EAGAIN` + self-contained uname path (for the cyrius 6.6.7 fold).** sigil's global `EAGAIN = 11` no longer overrides Darwin's 35 program-wide; the value now comes from the platform peer, and Windows and agnos keep sigil's 11. The capture drain uses `EAGAIN`, not -11; on macOS a child that wrote late was killed by SIGPIPE. `src/sysinfo.cyr` includes `lib/sys.cyr`. Verified on real ecb and ach, where the old bundle fails 5 of 9 probe checks and the new one passes 9 of 9. New `errno_peer.tcyr`. |
| 3.13.2 | 2026-09-25 | **Closeout pass before 3.14.0.** The benchmark 3.13.1 shipped without, as an interleaved A/B against 3.13.0: `sha512_4kb` +16–19% (the L19 schedule wipe), the rest near noise, and the 4–7% gap to the `v3.13.0-closeout` rows is the host. New `scripts/state-sync.sh` keeps this file's derivable fields in step (CI runs `--check`); CI and `check.sh` run `cyrius deps --verify`. One unreferenced private function removed; the 4.0 constructor removal is tracked in the roadmap again. No behaviour change. |
| 3.13.1 | 2026-09-23 | **Cleanup of the issues filed at 3.13.0.** X.509 chain-link race (a forged link verified under concurrency) fixed with a per-call digest; stored `TRUST_REVOKED` no longer lifted by a valid signature; `certpin_compute_spki_pin` computed in-process (was a fail-open openssl pipeline); ECDSA sign ladder blinded (one-bit residual); Ed25519 small-order keys refused; canonical-DER / exact-length quote parsing; atomic, checked trust-store and keyring saves; per-call JSON parser state; CAS-guarded AES / BLAKE2b / SHA-512 / Ed25519 inits. Breaking: see the CHANGELOG. |
| 3.13.0 | 2026-09-23 | **Toolchain 6.6.6 + known-issue repairs.** Pin 6.6.4 → 6.6.6, deps refreshed. LUKS keyfile no longer left in `/tmp` — cyrius skips a `defer` on a value-form Result return, so all 8 `defer`s were removed and every exit releases explicitly (`fd_hygiene.tcyr`). No raw syscalls in any tree; numeric open flags → per-target `O_*`. 429 public fns documented (6.6.6 doc gate). Security fixes and one breaking change (`keyring_validate_chain` needs issuer signatures) — see the CHANGELOG. AES-GCM 11× faster; `ed25519_sign` 1.84× slower (public-key re-derivation). |
| 3.12.2 | 2026-07-30 | **Native asm multiply + public-exponent modexp + Authenticode verify.** `src/mul64.cyr` puts an x86-64 `MUL r/m64` in an `asm{}` block under **all four** big-integer engines, replacing four copies of a portable 32-bit-halves multiply — no CPUID probe, because `MUL r/m64` is baseline x86-64 ([ADR 0008](../adr/0008-native-asm-multiply-and-public-modexp.md), [note 002](../architecture/002-native-asm-multiply.md)). `bn_mont_modexp_pub` gives RSA verify a public-exponent schedule (51 → 20 Montgomery multiplies), closing agnosai's filed issue — both "pieces". **Authenticode P4 closed**: `authenticode_pe_verify` / `_verify_chain` / `_ex`, `authenticode_pe_hash_signed`, and the ECDSA P-256 signer; interoperable with third-party binaries (CMS `signedAttrs`, `sha256WithRSAEncryption`). **Security F1 HIGH**: `authenticode_pe_sign` hashed the wrong byte range for unaligned images (fails closed, not open; aligned inputs byte-identical) — fixed + mutation-proven regression test; plus 4 PE-parser hardenings and a per-call 144-byte leak. RSA verify **2.78×**, RSA sign **1.70×**, Ed25519 verify **1.25×**, `ecdsa_p256_verify` **10.539 → 9.732 ms** (below ADR 0006's parked target — that ADR left open deliberately). Full doc-currency pass repaired ~3 minors of pre-existing drift. Pin **6.4.65 → 6.5.3**, sakshi 2.4.3 → 2.4.7, bayan 1.1.0 → 1.3.0. Suite **1661/0 across 64 files**; fuzz 24/0. Audit: `2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md`. |
| 3.12.1 | 2026-07-17 | **Crypto-bank thread-local slot moved off a hardcoded literal.** `_SIGIL_CBANK_SLOT` is claimed from cyrius's `thread_local_alloc` (≥ 6.4.65) instead of the hand-picked literal `8` the 3.9.9 stopgap used, so it can never alias patra's 0–4 or an app's frozen 0–15 slot. Pin 6.4.48 → 6.4.65. Concurrency suite green. |
| 3.12.0 | 2026-07-14 | **Sovereign password hashing — BLAKE2b + Argon2id.** `src/blake2b.cyr` (RFC 7693, keyed/unkeyed, streaming + one-shot, `cbank()`-banked) and `src/argon2.cyr` (RFC 9106 Argon2id/i/d, with an allocator-free `argon2id_into` safe for concurrent callers). Verified against **all three RFC 9106 §5 official vectors** and reconfirmed byte-for-byte against **OpenSSL 3.6's** ARGON2 providers, including the m=19456/t=2/p=1 parameters Rust's `argon2` 0.5 default emits. New `[lib.argon2]` distlib profile (4 modules, 44 KB) so a login endpoint need not pull the full bundle. 244 ms/hash vs OpenSSL's ~30 ms (scalar vs SIMD) — inside RFC 9106's interactive budget, but ~19 MiB touched per hash, so a login endpoint **must** rate-limit. Driven by the SecureYeoman Cyrius port. +34 assertions. |
| 3.11.1 | 2026-07-10 | **UEFI Secure Boot enrollment (P3 of the Authenticode arc).** `src/efi_sigdb.cyr`: `efi_signature_list_from_cert` builds an `EFI_SIGNATURE_LIST` (`.esl`) **byte-identical to efitools' `cert-to-efi-sig-list`**, and `efi_auth_from_esl` + `efi_time` sign an enrollment variable into a `.auth` (`EFI_VARIABLE_AUTHENTICATION_2`). Lets the sovereign installer enroll AGNOS-owned PK/KEK/db. |
| 3.9.7 | 2026-06-29 | **Thread-safety banking completed (3.9.6 follow-up).** Banked every remaining concurrent-path crypto scratch → every reachable concurrent crypto path is race-free. **ChaCha20-Poly1305:** new streaming `poly1305_init`/`update`/`finalize`; `_cp_tag` streams the mac_data in place — last concurrent `fl_alloc` gone (AEAD encrypt marginally faster). **ECDSA P-256/P-384 sign+verify:** ~150 scratch buffers + RFC 6979 DRBG + per-sign `k·G` + sign secret scratch banked (plain `var` + per-lane wipe, quirk #9); P-384 `_p384_mul64` return slots restructured; `ecdsa_p256_warm`/`ecdsa_p384_warm` main-thread prewarm (quirk #7). **bignum/rsa/tls12_prf:** banked for completeness (off TLS-1.3 path). **Security:** latent race fixed in the ECDSA DER wrappers (`*_sign_der`/`verify_der` — `secret var X[N]` arrays are shared statics that race, proven by probe; this is the TLS CertificateVerify path); closed a pre-existing RSA-sign secret-residue gap. New `ecdsa_concurrent.tcyr` + `bignum_tls12_concurrent.tcyr` race-detectors (red→green); +streaming/AEAD coverage. Suite **1576/0 across 60 files**. Static `.bss` +~14 MB from 64-lane banking (lazy zero-pages; informational). Pin **6.3.5** (unchanged). |
| 3.8.0 | 2026-06-16 | **3.8.x open — housekeeping bookend to 3.7.x.** **ChaCha20 + X25519 per-worker banking**: their static working arrays (chacha20 st/ws/ks, x25519 W/ub/base) are banked via `cbank()` lanes so concurrent callers can't race; plain `var` + **per-lane** zeroize (a `secret var` whole-array wipe clobbers concurrent lanes — bug caught by the new `banking_concurrent.tcyr` race-detector, 5/5 clean post-fix). Defensive (no concurrent caller yet). **Backlog-accuracy sweep**: TDX/SGX in-quote PCK walk already-shipped (stale note → DONE); `bn_modexp` KEEP (modexp test-oracle); scatter-store MOOT/parked (public-data). **Windows-entropy issue archived** after **wine/ProcessPrng runtime verification** (Windows-PE via `--win`, run under wine: entropy + ed25519 keygen + the consumer `dist` probe all exit 0); issues folder **clear** (12 archived). 3.7.x EC-squeeze closed (≤10ms unreached, parked; bench re-run clean). +2 assertions. Audit: `docs/audit/2026-06-16-3.8.0-chacha-x25519-banking-audit.md`. |
| 3.7.17 | 2026-06-16 | **EC-squeeze close — Karatsuba `u256_mul_full` (lever 3) + `u2·Q`-window mixed add (lever 2b).** The 256×256→512 multiply under all 256-bit ECC (Ed25519/X25519/ECDSA) moved schoolbook → Karatsuba (12 × 64×64): **~3–4% across the board** (Ed25519 verify 6.90 → 6.63 ms, P-256 verify ~11.58 → ~11.25 ms) — not the hoped ~15–25%, because at 256-bit fast hardware multiply caps Karatsuba. Thread-safe (scalar-local, batch-path safe); schoolbook retained as the KAT oracle. **Conclusively verified** (differential KAT 200 random + 14 carry-boundary/adversarial edges + full RFC-vector suite + concurrent batch path + a **5-lens adversarial carry-propagation review** over millions of differential cases vs arbitrary-precision multiply + structural proofs — zero discrepancies). CT posture unchanged from the schoolbook (no new side-channel class). Lever 2b (`u2·Q`-window batch-inversion mixed add) was marginal (~11.00 → ~10.89 ms; kept). **≤ 10 ms NOT reached — ~10.9 ms floor (12.50 → ~10.9, ~13% cumulative); known levers exhausted.** +3 assertions. Audit: `docs/audit/2026-06-16-3.7.17-karatsuba-multiply-audit.md`. |
| 3.7.16 | 2026-06-16 | **P-256 verify EC-squeeze (levers 1 + 2a) — `ecdsa_p256_verify` 12.50 → ~11.00 ms (~12%).** Both verify-path modular inversions moved off generic Fermat: field `fp_p256_inv` (`a^(p-2)`) → fixed `2^k-1`-block addition chain (~255 sq + 12 mul), scalar `fn_p256_inv` (`a^(n-2)`) → 4-bit fixed window (each saved mul avoids an expensive long-division `n_reduce`). The fixed-base `u1·G` comb table is now **affine** with a new `pt_add_mixed` (Jacobian+affine, madd-2007-bl, ~7M+4S vs ~11M+5S) on its 64 adds; isolated A/B 11.32 → 11.00 ms. **Verify-only / non-CT** (public data; signing untouched). **≤ 10 ms still open** — verify is doubling/inversion-bound; lever 2b (`u2·Q` batch-inversion mixed-add) + lever 3 (Karatsuba, security-reviewed) → 3.7.17. +10 assertions (`a*inv≡1` + `pt_add_mixed==pt_add`, both over random inputs + edges). Also: the buried-deferral gate is now `cyrlint`-native. Audit: `docs/audit/2026-06-16-3.7.16-ec-inversion-mixedadd-audit.md`. |
| 3.7.15 | 2026-06-15 | **Windows entropy fix — keygen/nonce/blinding route through the stdlib CSPRNG, not `/dev/urandom`.** sigil opened `/dev/urandom` directly at every entropy site (`generate_keypair`, `ed25519_generate_keypair`, `mldsa65_keypair`, `_rsa_gen_blind`, `_rsa_pss_rand`); on Windows there is no `/dev/urandom`, so those paths fell **closed** (fail-CLOSED, not fail-weak — the invariant of cyrius's entropy-fallback hardening item held) and sigil RSA/Ed25519/ML-DSA keygen + RSA-PSS salt/blinding + (transitively) `tls_native` nonces were **unusable** on Windows. **Medium, Windows-only** (Linux/macOS/aarch64/AGNOS unaffected). Fixed by funneling all entropy through one boundary — `_sigil_random_fill` (`src/random.cyr`) over the stdlib `random_bytes` (per-target getrandom/getentropy/**ProcessPrng**, cyrius 6.2.12). Fail-closed preserved verbatim (no weak fallback; `secret var` seed zeroization intact). New required opt-in include `lib/random.cyr` (now five; README "Usage"). Pin 6.2.11→6.2.12. +9 assertions (new `random.tcyr`). `tpm.cyr` `tpm_random` also converted (a 6th, AGNOS-only / off-dist site) — **zero raw `/dev/urandom` opens remain in `src/`**. **Linux green; Windows path pending `cass` verification** (issue stays open until confirmed). Issue: `docs/development/issues/archive/2026-06-15-sigil-windows-entropy-not-via-getrandom.md`. |
| 3.7.8 | 2026-06-09 | **EC scalar-mult speedup (~2× both curves) + cyrius-6.1.20 bundle-consumer SIGILL fix.** **EC:** verify's `R = u1·G + u2·Q` now uses a fixed-base 4-bit comb for `u1·G` (precomputed table, zero hot-path doublings) + a 4-bit windowed double-and-add for the variable `u2·Q`, both **verify-only / non-CT** (verify is public data; secret-nonce signing stays on the CT Montgomery ladder). `ecdsa_p256_verify` 24.675→11.600 ms (2.13×), `ecdsa_p384_verify` 54.6→26.263 ms (2.08×); transitively speeds the SEV-SNP/TDX/SGX chains. ≤ 10 ms P-256 target still open (tracked: inversion-chain / mixed-add / Karatsuba). **SIGILL:** reported NI re-break was mis-diagnosed — A downstream hit SIGILL/exit-132 on `sha256`/`ed25519_*` (software `sha1` fine) building against `dist/sigil.cyr` under cycc 6.1.x. gdb proved the fault is a cyrius `ud2`, not asm `[rbp-N]` drift: the banked crypto hot path runs `cbank()`→`thread_local_*` on every call, verify runs `ct_eq_bytes_lens`, ML-DSA runs `shake256` — all **opt-in** cyrius stdlib the bundle doesn't carry, so a bundle-only consumer leaves them undefined and cyrius 6.1.x compiles each to `ud2`. **Fix: README "Usage" now documents all four required includes** (`lib/ct.cyr`, `lib/keccak.cyr`, `lib/thread.cyr`, `lib/thread_local.cyr`) and warns it's a runtime crash, not a build error. Belt-and-suspenders: the queued NI structural fix landed — `sha_ni.cyr`/`aes_ni.cyr` moved off hardcoded `mov r__, [rbp-N]` loads to the `param_load(reg,idx)` pseudo (6.0.67+). Pin 6.0.87→6.1.20. Suite 1459/1459, bundle repro exits 0 with correct digests. Issue: `docs/development/issues/archive/2026-06-09-cyrius-6120-rebreaks-ni-paths-sigill.md`. |
| 3.7.7 | 2026-06-07 | **Buried-deferral sweep.** Triaged all 19 deferral-vocabulary hits in `src/`. Genuine pending work **surfaced to the roadmap Backlog (not deleted)**: ChaCha20/X25519 parallel-path banking, the TDX/SGX in-quote PCK X.509 chain walk, the scalar-inversion addition-chain, and a `bn_modexp` dead-code decision. Stale comments referencing shipped work (Solinas, RSA sign, Montgomery, `_into`, `pem_decode_privkey`) updated to mark them shipped. False positives reduced to a documented `\uXXXX` allowlist for the future buried-deferral gate. Comment-only — no code change, suite unchanged at 53 files / 1459 assertions. |
| 3.7.6 | 2026-06-07 | **ML-DSA-65 post-quantum signing is now default-on.** Dropped the `#ifdef SIGIL_PQC` gate in `src/lib.cyr` — cyrius 6.0.87 raised the 1 MB preprocessor cap that had forced the `-D SIGIL_PQC` opt-in. The `dist` bundle already bundled mldsa (via `[lib].modules`), so this only changed the `src/lib.cyr` build path; `-D SIGIL_PQC` is now a back-compat no-op. +~40 KB smoke binary (mldsa code + `.bss` NTT tables, retained under DCE). `programs/smoke.cyr` gains an ML-DSA keygen→sign→verify round-trip. No mldsa code change; the 8 `mldsa*.tcyr` suites unchanged. Closes the roadmap "PQC-default builds" item; updates CLAUDE.md quirk #8. |
| 3.7.5 | 2026-06-07 | **Off-diagonal ECDSA chain-link verification (P1 complete) + toolchain pin 6.0.62 → 6.0.87.** `_x509_verify_link` decouples the signature hash (child sig-algo OID) from the issuer curve, verifying all four `{P-256, P-384} × {SHA-256, SHA-384}` combos — off-diagonal links included (P-384 issuer + SHA-256 child, P-256 issuer + SHA-384 child). New `_ecdsa_p{256,384}_verify_digest` cores apply the FIPS 186-4 §6.4 leftmost-bits digest→scalar mapping; the public 4-arg `ecdsa_p{256,384}_verify` entries stay byte-for-byte hashing wrappers (sgx/tdx/snp/dist unchanged). `x509_parse_into` sizes `sig_len` by the issuer curve (64/96), not the hash, and reuses one 96-byte scratch across the widen retry (no drift). +28 assertions (off-diagonal primitive KATs + new `x509_offdiag.tcyr` with two real OpenSSL cert chains). 4-lens adversarial review: no false-accept, diagonals byte-identical. Pin 6.0.62→6.0.87. Audit: `docs/audit/2026-06-07-3.7.5-offdiag-ecdsa-audit.md`. |
| 3.7.4 | 2026-06-06 | **x509 off-diagonal ECDSA parse-side fix.** `x509_parse_into` derived the ECDSA signature width `ec_fw` from the signature *hash*, but the r,s width is the *issuer key's curve* — so a P-384 key self-signing with ecdsa-with-SHA256 (the **SSL.com Root ECC CA** + ~12 OS-trust-store roots, which root Cloudflare's `one.one.one.one` chain) overflowed `ec_fw=32` and was silently dropped from the trust store. Fixed by starting at the hash-derived width and retrying once at 48 on r,s overflow — discovering the issuer curve from the signature itself (not the cert's own key, which would mis-size the SEV-SNP VCEK). The off-diagonal **verify** side remained a P1 follow-up (shipped 3.7.5). +0 assertions (Fixed-only; verified against existing x509/x509_p384/snp suites). Issue: `docs/development/issues/archive/2026-06-06-x509-off-diagonal-ecdsa-verify.md`. |
| 3.7.3 | 2026-06-04 | **Caller-scratch `_into` API — audit floor cleared (8 LOW → 0).** `x509_parse_into`/`x509_cert_alloc_into` + `sgx`/`tdx`/`snp` `*_verify_full_into` draw per-call scratch from a caller arena (stdlib `arena_new`; `arena_reset` between calls) — drift-free for a looping consumer; the original entries are byte-for-byte `arena==0` wrappers. 4 genuine-drift LOWs resolved via `_into`; 4 init-once LOWs reclassified as correct. +14 assertions (50× no-drift loops with `alloc_used()` global-heap witness across the orchestrator + RSA + P-384 paths). Audit: `docs/audit/2026-06-04-3.7.3-into-api-audit.md`. |
| 3.7.2 | 2026-06-04 | **AES-GCM arbitrary-length IVs** (backlog cleanup in the v3.7 arc). `_gcm_compute_j0` adds the NIST SP 800-38D §7.1 GHASH-based J0 for non-96-bit IVs; new `aes_gcm_encrypt_iv`/`_decrypt_iv` + AES-128 variants take `iv_len`; the 8-arg entries stay byte-for-byte 12-byte wrappers. Interop-verified vs OpenSSL (AES-256/128 at 60/8/1-byte IVs; 60-byte = McGrew-Viega TC6/TC18). +24 assertions (new `aes_gcm_iv.tcyr`). Pin 6.0.61→6.0.62. Audit: `docs/audit/2026-06-04-3.7.2-gcm-arbitrary-iv-audit.md`. |
| 3.7.1 | 2026-06-04 | **Solinas reduction for P-384.** `_p384_solinas_reduce` (FIPS 186-4 App. D, `p384 = 2^384−2^128−2^96+2^32−1`), the mirror of the 3.7.0 P-256 work; the 11-term layout was derived from the prime's folding relation + verified 5000/5000 vs `x mod p`. **`ecdsa_p384_verify` 339.2 → 54.6 ms (6.21×)** (`history.csv` row `v3.7.1-p384-solinas`, new `tests/bcyr/ecdsa_p384.bcyr`), transitively speeding the SEV-SNP P-384 chain. +3 assertions (differential KAT). Audit: `docs/audit/2026-06-04-3.7.1-p384-solinas-audit.md`. |
| 3.7.0 | 2026-06-04 | **Opens v3.7 perf — Solinas reduction for P-256.** `_p256_solinas_reduce` (FIPS 186-4 App. D) replaces the bit-by-bit long division on the field reduction (`_p256_reduce_longdiv` retained as the differential-KAT reference). **`ecdsa_p256_verify` 147.5 → 26.1 ms (5.65×)** on 6.0.61 (`history.csv` row `v3.7.0-p256-solinas`), transitively speeding all P-256 chain verifies. The ≤ 10 ms target needs the (carried-forward) EC scalar-mult speedup — reduction alone reached 26 ms. Pin 6.0.58→6.0.61. +3 assertions. Audit: `docs/audit/2026-06-04-3.7.0-p256-solinas-audit.md`. |
| 3.6.8 | 2026-06-04 | **cyrius-native-TLS arc closeout** (last 3.6.x tag). CLAUDE.md Closeout Pass over 3.6.0–3.6.7: full suite green, bench baseline re-captured (no regressions), dead-code + security re-scan clean, stale-comment/doc sweep. Fixed the `_into`-in-3.6 comments (`sgx.cyr`/`tdx.cyr` → gated v3.7) and the stale `benches/sigil.bcyr` path in CLAUDE.md. No functional change; 3.6.x verified API-additive. +0 assertions. Audit: `docs/audit/2026-06-04-3.6.8-closeout-audit.md`. |
| 3.6.7 | 2026-06-04 | **x509 P-384 chain-link verify + AES-128 seal keys.** `_x509_verify_link` dispatches `ecdsa-with-SHA384` issuers (`X509_SIG_ECDSA_SHA384`, `X509_CURVE_P384`) to `ecdsa_p384_verify`; width-parameterized `_ecdsa_der_int_w` (32/48). `sgx_derive_seal_key_n`/`sgx_seal_key_n`/`sgx_unseal_key_n` add a 16-byte AES-128 option (`SGX_SEAL_KEY_SIZE_128`); the 7-arg fns stay byte-for-byte 256-bit wrappers. Cut after a 29-agent adversarial review; its real finding (a latent pre-3.6.7 DER-strictness `sb_np` clobber on the shared ECDSA parse) fixed in-cycle for both curves. +18 assertions. Audit: `docs/audit/2026-06-04-3.6.7-p384-chainlink-aes128-seal-audit.md`. |
| 3.6.6 | 2026-06-04 | **Montgomery on the public-exponent modexp + pem→RSAK.** `bn_modexp`→`bn_mont_modexp` at the verify RSAVP1 + sign-path `r^e`/`s^e` (verify **3.43×**: 11.68→3.40 ms; new `tests/bcyr/rsa.bcyr`, `history.csv` row `v3.6.6-rsa-montgomery`). `pem_decode_privkey` now emits the RSAK struct into `key_out` when `key_max>=RSAK_SIZE` (sentinel = buffer-too-small). Cut after a 24-agent adversarial review; its 1 confirmed LOW (unenforced odd-modulus precondition on the verify ladder) fixed in-cycle (even/zero `n` rejected). +5 assertions. Audit: `docs/audit/2026-06-04-3.6.6-montgomery-pem-rsak-audit.md`. |
| 3.6.5 | 2026-06-04 | **RSA-PSS + x509 RSA chain-link verify.** `rsa_pss_{verify,sign}_sha{256,384}` (RFC 8017 §8.1/§9.1 — MGF1, salt=hLen sign, salt-agnostic verify; shares `_rsa_recover_em`/`_rsa_raw_sign` with the v1.5 surface). `x509_parse` now handles rsaEncryption SPKI (`X509_CURVE_RSA`) + rsa-with-SHA256/384, and `_x509_verify_link` dispatches RSA issuers to `rsa_pkcs1v15_verify_*` (unblocks AMD ARK/ASK RSA-4096+SHA-384). Debt pass: wrote the overdue **3.5.6 audit doc**; surfaced 3 deferrals prior cycles buried in source comments into the roadmap. +30 assertions (rsa +10, new `x509_rsa.tcyr` +20). Pin 6.0.53→6.0.58. Audit: `docs/audit/2026-06-04-3.6.5-pss-x509-rsa-audit.md` (+ retrospective `2026-06-04-3.5.6-hmac-hkdf-sha384-audit.md`). |
| 3.6.4 | 2026-06-03 | **RSA sign hardening + security audit pass.** Base **blinding** (`s=(m·rᵉ)ᵈ·r⁻¹ mod n`, fresh `/dev/urandom` `r`; `bn_modinv` via binary inversion) + **CRT** (Garner, ~4×) on top of the CT Montgomery ladder + verify-after-sign. Signatures unchanged (still match the external Python ref byte-for-byte). Consolidated audit over verify+keys+sign; resolves 3.6.3 LOW-1; caught+fixed a `bn_modinv` non-coprime infinite loop. +5 assertions. Audit: `docs/audit/2026-06-03-3.6.4-rsa-hardening-audit.md`. |
| 3.6.3 | 2026-06-03 | **RSA key parsing + PKCS#1 v1.5 sign** (`src/rsa.cyr`, `src/bignum.cyr`). `rsa_pubkey_from_der` (PKCS#1 + SPKI) + `rsa_privkey_from_der` (PKCS#1 + PKCS#8, reusing x509's audited `der_walk`); `bn_mont_modexp` (constant-time Montgomery/CIOS, == schoolbook KAT); `rsa_pkcs1v15_sign_sha256/384` (CT ladder for secret `d` + verify-after-sign/Bellcore; matches an external Python RSA byte-for-byte). +24 assertions. **CRT + base blinding + security audit pass → 3.6.4.** Audit: `docs/audit/2026-06-03-3.6.3-rsa-keys-sign-audit.md`. |
| 3.6.2 | 2026-06-03 | **RSA PKCS#1 v1.5 verify** (`src/rsa.cyr`, RFC 8017) + general big-integer/modexp engine (`src/bignum.cyr`). `rsa_pkcs1v15_verify_sha256/384`: `m=s^e mod n` via square-and-multiply modexp, then full-EM reconstruction + compare (defeats the Bleichenbacher/BERserk forgery class). Verify-only, public-data (no CT/zeroization need); not on the batch path so unbanked. modexp KAT-validated to RSA-2048 size vs Python `pow`; verify validated vs a real RSA-2048 key (SHA-256/384) + negative cases. +12 assertions. Audit: `docs/audit/2026-06-03-3.6.2-rsa-verify-audit.md`. |
| 3.6.1 | 2026-06-03 | **TLS 1.2 PRF** (`src/tls12_prf.cyr`, RFC 5246 §5) — `tls12_prf_sha256` / `tls12_prf_sha384` (`PRF = P_hash(secret, label‖seed)`) on the existing HMAC primitives. Resolves the cyrius-native-TLS "ship-or-decline" PRF item on the **ship** side. +9 assertions (canonical IETF PRF vectors, Python-reproduced). Pin bump 6.0.52→6.0.53. Audit: `docs/audit/2026-06-03-3.6.1-tls12-prf-audit.md`. |
| 3.6.0 | 2026-06-03 | **Parallel batch verify** — `sv_verify_batch` drops `_sigil_batch_mutex`; crypto runs concurrently across workers. **3.42×** at 64 artifacts / 4 workers (422.867 → 123.563 ms vs `v3.2.0-allocfree`). New `src/crypto_scratch.cyr` gives each worker a private *bank* (lane) of every racing crypto working array (sha256/512 schedules, SHA-NI block scratch, Ed25519 field/group/verify temporaries, `fp_*`/`u512_mod_p` incl. `fp_inv`, `hash_file_into` buffers) via cyrius 6.0.52 thread-local storage — no signature churn. `ge_identity` made alloc-free. Maintenance bump: cyrius 6.0.14→6.0.52, agnosys 1.2.7→1.3.2, sakshi 2.2.5→2.2.6. Race surface verified closed (`batch_parallel.tcyr` mutex-off 35/35). Audit: `docs/audit/2026-06-03-3.6.0-parallel-verify-audit.md`. |
| ≤ 3.5.9 | 2026-05-28 ↓ | **Trimmed** — the 3.5 modern-crypto arc (Poly1305 / ChaCha20 / ChaCha20-Poly1305 / X25519, HMAC-/HKDF-SHA384, AES-128-GCM, EC + Ed25519 key parsers, ECDSA P-256/P-384 sign) and the 3.4.x / 3.3.0 cycles. See [`CHANGELOG.md`](../../CHANGELOG.md) for per-version detail. |

See [`CHANGELOG.md`](../../CHANGELOG.md) for the full history
back to v2.0.0.

## In-flight slots

Open slots only. Shipped 3.5.x / 3.6.0–3.6.5 bites are trimmed here on
completion — see "Recently shipped" above, CHANGELOG, and the roadmap's
"Outstanding work — full inventory" block (the authoritative remaining
list).

| Slot | State | Notes |
|---|---|---|
| 3.14.0 — retire `cbank()` | **SHIPPED at 3.14.0** | Every crypto working buffer is per call; `cbank()`, the pool, the lane scopes, the exhaustion probes and `SIGIL_CRYPTO_BANKS` are gone ([ADR 0010](../adr/0010-retire-the-crypto-lanes.md), CHANGELOG [3.14.0]). |
| 3.12.x — RSA de-banking | **CLOSED at 3.12.9** | 3.12.3–3.12.6 took the RSA/PSS **verify** surface off shared lanes after two authentication bypasses; **3.12.9** finished the **sign** path (23 globals) and the bignum engine (17), closing and archiving the 2026-08-08 forged-signature issue — `docs/development/issues/` is **clear again (0 open, 17 archived)**. Static data 10,779,648 → **785,408 B (−92.7%)**. Audit `2026-08-14-3.12.9-rsa-sign-debanking-audit.md`. |
| 3.12.x — perf + Authenticode-verify | **CLOSED at 3.12.2** | 3.12.0 BLAKE2b + Argon2id; 3.12.1 crypto-bank slot allocator; **3.12.2** native asm multiply ([ADR 0008](../adr/0008-native-asm-multiply-and-public-modexp.md)), `bn_mont_modexp_pub`, Authenticode verify + P-256 signer (P4 closed), F1 HIGH signer fix. Both open issues resolved and archived — `docs/development/issues/` is **clear again (0 open, 16 archived)**. |
| ADR 0006 — P-256 verify ≤ 10 ms | **CLOSED at 3.14.2, met** | 9.732 ms at 3.12.2, **2.43 ms** at 3.14.1; closed by the maintainer ([ADR 0006](../adr/0006-park-ec-scalarmul-10ms-target.md)). |
| 3.9.x — thread-safety banking arc | **COMPLETED at 3.9.7** | Every reachable concurrent crypto path is now race-free. 3.9.6 fixed the concurrent-TLS-handshake crash (`cbank()` auto-assigns a per-thread lane, `SIGIL_CRYPTO_BANKS` 8→64; banked HKDF/HMAC/`ed25519_sign`/one-shot-SHA/AES-GCM/Poly1305) — see [ADR 0007](../adr/0007-auto-banking-for-concurrent-tls.md). 3.9.7 closed out the carried items: streaming Poly1305 (`_cp_tag` last `fl_alloc` gone), ECDSA P-256/P-384 sign+verify incl. DER wrappers + RFC 6979 DRBG, bignum/rsa/tls12_prf; fixed the latent `secret var`-array DER-wrapper race (TLS CertificateVerify path) + closed an RSA-sign secret-residue gap. Audits: `2026-06-29-3.9.6-…` + `2026-06-29-3.9.7-…`. |
| 3.8.x — housekeeping bookend | **CLOSED at 3.8.1** | 3.8.0 ChaCha20 + X25519 per-worker banking + backlog-accuracy sweep + Windows-entropy issue archived. **3.8.1 dropped the `agnosys` dependency** — trust primitives internalized as `src/*_core.cyr` + `src/sys_error.cyr` / `src/sys_util.cyr`; `cyrius.cyml [deps]` now lists **only sakshi (2.3.0)**. |
| 3.7.x — EC scalar-mult ≤ 10 ms squeeze | **CLOSED 2026-06-16 — not reachable with current approaches ([ADR 0006](../adr/0006-park-ec-scalarmul-10ms-target.md))** | Levers 1 (inversion chains), 2a (comb-G mixed add), 2b (`u2·Q` batch-inv mixed add), 3 (Karatsuba `u256_mul_full`, ~3–4% across all 256-bit ECC) all shipped. `ecdsa_p256_verify` 12.50 → **~10.9 ms** (~13% cumulative). **≤ 10 ms unreached — known approaches exhausted** (verify is doubling/inversion-bound; Karatsuba caps at ~3–4% at 256-bit). **Closed (the maintainer, 2026-06-16) as "not reachable with current approaches."** Exotic levers (asm multiply / alt point representation) **parked to the roadmap Backlog, not a current priority** (revisit only on a hard consumer latency requirement). |
| 3.7.x — buried-deferral gate | **completed (superseded by `cyrlint`)** | Built natively into `cyrlint` instead of a sigil-local script — covers every AGNOS repo. Flags any untracked deferral (must cross-reference a CHANGELOG/issue/roadmap entry, or carry `#skip-lint`). The 2 `\uXXXX` false positives (`src/policy.cyr`) are `#skip-lint`-suppressed; `cyrlint src/*.cyr` = 0 untracked deferrals. |

**Nothing is in flight.** The ADR 0006 ≤ 10 ms target was closed as met at 3.14.2. The 3.14.0
`cbank()` retirement shipped at 3.14.0, and the W2 items left out of it (`const` tables, `bool`
predicates, constant-time RSA signing) at 3.14.1. The 3.12.x cycle **closed** at 3.12.2; the 3.6.x
cyrius-native-TLS arc **closed**
(3.6.0–3.6.8); the v3.7 EC-squeeze cycle **closed** at 3.7.17 (≤ 10 ms not
reached, ~10.9 ms floor, parked per ADR 0006); the 3.8.x housekeeping bookend
**closed** at 3.8.1 (ChaCha20/X25519 banking, backlog-accuracy sweep,
Windows-entropy issue archived, **agnosys dependency dropped**); and the 3.9.x
thread-safety-banking arc **completed** at 3.9.7 — **every reachable concurrent
crypto path is race-free** (concurrent-TLS crash fixed at 3.9.6 via auto-lane
banking; streaming Poly1305 / ECDSA P-256/P-384 sign+verify+DER / bignum / rsa /
tls12_prf banked at 3.9.7; latent DER-wrapper race + RSA-sign residue closed).

**Carried-forward roadmap Backlog (genuinely open — do NOT bury), as of 3.13.2:**
retire-sysinfo;
scatter-store (parked, moot); CLMUL-GHASH (re-scope); ML-KEM-768; the
`#derive(Serialize)` switch (two hand-written serializers); the 4.0 removal of the
heap-allocating trust constructors; the Windows `cass` runs (the 3.7.15 entropy
acceptance and the three 6.6.6-pin checks) and the mabda / yukti re-vendor; the UEFI
Secure Boot firmware-interop gate; the honest 3.10/3.11 gap in `benches/history.csv`;
a possible full `asm{}` CIOS inner loop; the cyrlint line-length carve-out (waits on a
per-line allow); the cyrfmt size cap on `dist/sigil.cyr` (upstream);
and the one open issue, L23 (needs an IMA host). (Closed at 3.14.2 by the maintainer: the
ADR 0006 target, met; the catch-up audit for 3.12.3–3.12.7, since the 3.14.1 audit read every
module; and 3.12.7's assertion count, which stays recorded as not reproduced: 1,730 claimed,
1,665 measured.) (Until 3.13.2 this list still named
the TDX/SGX in-quote PCK chain walk, found already shipped at 3.8.0, and
retire-bank-indexing, folded into 3.14.0.) **Note the gate correction:** several of these were recorded
as "blocked on the cyrius `asm` global-symbol pseudo" — 3.12.2 showed a *leaf*
`asm{}` block needs no such pseudo, so that gate is weaker than recorded and
each affected item needs re-scoping rather than continued parking. CLMUL-GHASH
is the one that may genuinely still need it (a precomputed H-table wants
global-symbol access, unlike a leaf multiply), and PCLMULQDQ *is* an optional
ISA extension, so it also needs the full CPUID-probe machinery `mul64.cyr`
could skip. See [`roadmap.md`](roadmap.md) "Outstanding work" for the
authoritative list.

When a cycle is opened, list each work-item bite here as it
moves through `pending → in_progress → completed`. The release
post-hook (or release author) trims the rows on minor close.

## Bootstrap / verification hosts

Dev host: Linux x86_64 (Arch). Releases since 3.13.3 are also run on the
cyrius verification hosts over SSH, each `.tcyr` cross-built locally with the
pinned toolchain's cross-compilers (`cycc_aarch64`, `CYRIUS_MACHO_ARM=1
cycc_aarch64`, `CYRIUS_MACHO=1 cycc`, `CYRIUS_TARGET_WIN=1 cycc` — `cycc_win` is
the compiler that runs ON Windows and resolves the stdlib differently; on ecb each
binary needs an ad-hoc `codesign -s - -f` before it will run):
**pi** (Raspberry Pi 4, aarch64 Linux), **ecb** (Apple M5 Pro, arm64 macOS),
**ach** (Intel i7-7820HQ, x86_64 macOS) and **cass** (Windows, x86_64 PE; run
under `C:\cyrius-tests\`, where Defender is excluded). Apart from the one driver
below there is no scripted wrapper in this repo: the 3.13.8 run compared every file's exit
status against a 3.13.7 build on each host (CHANGELOG `[3.13.8]` Verification), and the 3.13.9
runs re-ran the whole suite at pin 6.6.14 (CHANGELOG `[3.13.9]` Verification). Ship `tests/data/` beside the binaries (`ed25519` and
`authenticode` read fixtures by relative path). Threads: real on Linux, ecb and
**cass** (`CreateThread`, although cyrius 6.6.14 sets `THREADS_CONCURRENT = 0`
there), inline on **ach** — a test that waits on a spin barrier gates on
`tests/threads.cyr`. **`sh scripts/cass-rooted-paths.sh` is mandatory whenever
`src/tpm_core.cyr`, `ima_core.cyr`, `secureboot_core.cyr`, `dmverity.cyr` or `luks.cyr`
changes:** it builds `rooted_paths.tcyr` for PE, runs it on cass unplanted, then planted
(`SIGIL_PLANT_ROOT=1` from a `subst` drive mapped onto a per-run directory under
`C:\cyrius-tests\`, never from `C:\`), checks the plants are gone and removes the
directory. Only the planted run catches a dropped per-site guard: with `tpm_detect`'s
guard removed, unplanted stays 22/0 and planted goes 24/2.

## Audit floor

**Empty since 3.14.11.** L23 of the 3.13.0 list, a LOW open since 3.13.1, is repaired:
`ima_get_status`'s `policy_loaded` read backwards on kernels that remove the policy file after a
load (`docs/development/issues/archive/2026-09-23-ima-policy-loaded-needs-ima-host.md`). Its answer
after a load follows the kernel's source and has not been seen on a running kernel. Before L23 the floor was **empty —
cleared at 3.7.3, held through 3.12.9.** **3.12.2's audit
(`2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md`) found
F1 HIGH** — `authenticode_pe_sign` hashed a byte range no spec verifier
checks, for images whose length is not a multiple of 8 — **plus F2 LOW** (a
144-byte SHA-256 context leak per `authenticode_pe_hash` call, on the
non-thread-safe freelist) and **four PE-header hardenings**. **Every one was
fixed in the same release**, so nothing is carried forward; F1 is
regression-locked by a mutation-proven test. F4/F5 are INFO records (the asm
multiply *improves* the constant-time posture; `bn_mont_modexp_pub`'s
non-CT-by-design reachability proven across all six modexp call sites). The 3.9.6 and 3.9.7 banking audits resolved **every**
finding in-cycle: 3.9.6 (`2026-06-29-3.9.6-concurrent-tls-handshake-banking-audit.md`)
closed the concurrent-TLS-handshake crash via auto-lane banking; 3.9.7
(`2026-06-29-3.9.7-ecdsa-bignum-banking-audit.md`) found and fixed **F1 MEDIUM**
(latent `secret var`-array race in the ECDSA `*_sign_der`/`verify_der` wrappers —
the TLS CertificateVerify path) and **F2 LOW** (pre-existing RSA-sign
secret-residue gap), both **fixed before ship**, with F3 (`secret var` arrays =
shared statics) documented; red→green race-detectors. Earlier, the 3.7.5
off-diagonal ECDSA change passed a 4-lens adversarial review with no
false-accept and only one confirmed finding (a stale `dist/` bundle) + one LOW
(parse scratch reuse), **both resolved in-cycle** — see
`docs/audit/2026-06-07-3.7.5-offdiag-ecdsa-audit.md`. The eight prior LOWs (all
bump-allocator-lifetime shape) were resolved as follows:

**Resolved via the `_into` caller-scratch API (3.7.3)** — genuine
per-call drift, now with a drift-free path (the one-shot bump wrappers
remain, documented as one-shot-suitable):

- 3.2.2 LOW-1: `x509_parse` raw_sig alloc → `x509_parse_into`
- 3.6.5 LOW-1: `x509_parse` RSA pubkey side block → `x509_parse_into`
- 3.4.0 LOW-1: `sgx`/`tdx_quote_verify_full` drift → `*_verify_full_into`
- 3.4.1 LOW-1: `snp_report_verify_full` drift → `snp_report_verify_full_into`

**Reclassified as correct (3.7.3)** — init-once-guarded singletons, the
`alloc()`-for-init-once-tables pattern CLAUDE.md endorsed until 3.14.5 (quirk #2);
they were over-conservatively flagged and never drifted. (They did not
survive `alloc_reset()`. 3.14.5 repaired that and reversed the rule: no
one-time table is on the bump heap any more.)

- 3.2.4 LOW-1: `_snp_v_init` (init-once, guarded)
- 3.4.0 LOW-2: `_pem_init` lookup tables (init-once, guarded)
- 3.2.3 / 3.2.5: `_sgxv_init` / `_tdxv_init` (init-once, guarded)

Outstanding: one LOW (L23, above). Zero CRITICAL / HIGH / MEDIUM. (3.13.8's audit found one
HIGH — ECDSA signing on variable-time arithmetic — and one MEDIUM — the signing nonce left in
dead stack and xmm1 — and fixed both in the same release; 3.13.9's found one MEDIUM — the trust
cores' rooted POSIX paths on Windows — and fixed it.)

## Open architectural blockers

**None on the critical path.** The modern-crypto surface that was once
"gated on the cyrius native-TLS slot" — Poly1305, ChaCha20, ChaCha20-Poly1305
AEAD, X25519 — has all **shipped** (3.5 arc), and the concurrent-crypto banking
arc (3.6 parallel verify → 3.9.7 full thread-safety) is **complete**: every
reachable concurrent crypto path is race-free. The remaining items are roadmap
**Backlog**, not blockers — the exotic EC ≤ 10 ms levers (asm / alt point
representation, ADR 0006 — whose asm-multiply premise 3.12.2 disproved) and
the TDX/SGX in-quote PCK X.509 chain walk, plus retire-bank-indexing /
scatter-store / CLMUL-GHASH / ML-KEM-768. Of the items recorded as "blocked on
absent cyrius `asm` global-symbol / thread-local-array features", the
`asm`-global-symbol half is **weaker than recorded** — see the Backlog note
above. See
[`roadmap.md`](roadmap.md) for the full Backlog inventory.
