---
name: Sigil Documentation Health
description: Living ledger of doc currency in the sigil repo — fresh / stale / archive / open-question, refreshed as docs are touched.
type: state
---

# Documentation Health — sigil

> **Last refresh**: 2027-01-01 (**3.16.5 — the optimized build of cyrius 6.8.8**). Rows refreshed: `README.md` (how a program gets the
> optimized build), `SECURITY.md` (the exceptions are the same in both builds), `CHANGELOG.md`, `VERSION`, `cyrius.cyml` (the pin),
> architecture note 006, `benches/README.md`, `roadmap.md` (3.16.5 and 3.16.6 became 3.16.6 and 3.16.7), `state.md`, and the new audit. The
> rest were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-30 (**3.16.4 — the pin of cyrius 6.8.7**). Rows refreshed: `CHANGELOG.md`, `VERSION`, `cyrius.cyml` (the pin),
> `roadmap.md` (3.16.4 and 3.16.5 became 3.16.5 and 3.16.6), `state.md`, and the new audit. The rest were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-29 (**3.16.3 — the pin of cyrius 6.8.6**). Rows refreshed: `CHANGELOG.md`, `VERSION`, `cyrius.cyml` (the pin),
> `roadmap.md` (3.16.3 and 3.16.4 became 3.16.4 and 3.16.5, the riscv64 entry closed), `state.md`, and the new audit. The rest were **not**
> re-inventoried.
>
> **Prior refresh**: 2026-12-25 (**3.16.2 — where the clock cannot be read**). Rows refreshed: `README.md` (one line), `CHANGELOG.md`, `VERSION`,
> `cyrius.cyml` (the pin), `roadmap.md` (3.16.2 and 3.16.3 became 3.16.3 and 3.16.4), `state.md`, and the new audit. The rest were **not**
> re-inventoried.
>
> **Prior refresh**: 2026-12-23 (**3.16.1 — riscv64**). Rows refreshed: `CHANGELOG.md`, `VERSION`, `cyrius.cyml` (the pin), `SECURITY.md` (one
> word), `roadmap.md` (3.16.1 and 3.16.2 became 3.16.2 and 3.16.3), `state.md`, and the new audit. The rest were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-22 (**3.16.0 — X.509**). Rows refreshed: `README.md`, `SECURITY.md`, `CLAUDE.md` and `docs/sources.md`
> (the changed rules), `CHANGELOG.md`, `VERSION`, `roadmap.md` (3.16.0 closed, cyrius's entry), `state.md`, and the new audit. The rest
> were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-22 (**3.15.3 — the closeout of 3.15.x**). Re-read in full: `SECURITY.md`, `docs/sources.md`, `overview.md`,
> the architecture notes and their index. Rows refreshed: those, `README.md`, the ADR index, `CHANGELOG.md`, `VERSION`, `roadmap.md`
> (3.16.x sized), `state.md` (how consumers receive sigil), and the new audit. The rest were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-22 (**3.15.2 — the census over every algorithm**). Rows refreshed: `SECURITY.md` (what is public, the
> exceptions), `CLAUDE.md` (one line), `CHANGELOG.md`, `VERSION`, architecture note 006, `roadmap.md` (two sentences), `state.md`, and the new
> audit. The rest were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-22 (**3.15.1 — the rest of 3.15.x**). Rows refreshed: `README.md` and `CLAUDE.md` (one sentence each),
> `CHANGELOG.md`, `VERSION`, architecture note 006, `roadmap.md` (3.15.x closed), `state.md`, and the new audit. The rest were
> **not** re-inventoried.
>
> **Prior refresh**: 2026-12-22 (**3.15.0 — stricter parsers, removals, cache timing in scope**). Rows refreshed: `README.md`,
> `SECURITY.md` (scope, threat model, the list of timing exceptions), `CHANGELOG.md`, `VERSION`, `cyrius.cyml`,
> `docs/sources.md`, `overview.md`, architecture note 006, ADR 0011, `CLAUDE.md` (one line), `roadmap.md`, `state.md`, and the new audit. The rest were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-21 (**the roadmap by version**, after 3.14.11). Rows refreshed: `roadmap.md` (rewritten: 16
> finished items removed, the rest under 3.15.x to 3.20.x), `state.md` (its own copy of the backlog removed), one stale
> sentence in `README.md`.
>
> **Prior refresh**: 2026-12-21 (**3.14.11 — bundles that compile together, ECDSA with SHA-512, IMA's `policy_loaded`**).
> Rows refreshed: `README.md` and `SECURITY.md` (one line each), `CHANGELOG.md`, `VERSION`, `cyrius.cyml`, `docs/sources.md`,
> the architecture README and the new note 007, `roadmap.md`, `state.md`, and Tier 6 (three issues archived, none open). The
> rest of the per-file Tier tables were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-10 (**3.14.5 — tables that survive `alloc_reset()`**). Rows refreshed: `README.md`,
> `CHANGELOG.md`, `VERSION`, `roadmap.md` (two items waiting on cyrius), `state.md`, and the issue, filed and
> archived. `CLAUDE.md` (Key Principles, quirk #2) and `CONTRIBUTING.md` no longer say "`alloc()` for init-once
> tables", the rule this release found wrong. The rest of the per-file Tier tables were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-10 (**3.14.4 — P-384 verify speed**). Rows refreshed: `README.md`, `CHANGELOG.md`,
> `VERSION`, `docs/sources.md`, architecture note 004, `roadmap.md` (the finished item removed), `state.md`. The
> rest of the per-file Tier tables were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-10 (**3.14.3 — CMS verify, TDX quote v5**). Rows refreshed: `README.md`,
> `CHANGELOG.md`, `CLAUDE.md` (Goal, the bundle count), `cyrius.cyml`, `docs/sources.md`, the architecture
> overview, `roadmap.md`, `state.md`. The rest of the per-file Tier tables were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-10 (**3.14.2 — what the 3.14.1 audit left open**). Rows refreshed:
> `README.md`, `CHANGELOG.md`, `CLAUDE.md` (the constant-time gate in Goal, quirk #7's `fl_alloc` line),
> `VERSION`, ADR 0006 (closed) and the ADR README, architecture note 006, `roadmap.md`, `state.md`. The rest of
> the per-file Tier tables were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-10 (**3.14.1 — whole-tree audit and its repairs**). Rows refreshed:
> `README.md`, `CHANGELOG.md`, `CLAUDE.md` (the Key Principles exception and quirks #1 / #9, which still
> described banked scratch), `VERSION`, `cyrius.cyml`, `docs/sources.md`, the architecture README / 004 /
> overview and the new 006, `roadmap.md` (rewritten: open work only), `state.md`, and the new audit. The
> rest of the per-file Tier tables were **not** re-inventoried.
>
> **Prior refresh**: 2026-12-07 (**3.14.0 — no crypto lanes, no bayan, RSA-8192 verify, SHA-512
> ~4×, pin 6.7.18**: `cbank()` retired (ADR 0010), `src/u256.cyr` (ADR 0011). Rows refreshed:
> `CHANGELOG.md`, `VERSION`, `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `cyrius.cyml`,
> `docs/sources.md`, the architecture README / 001 / 002 / 003 / 004 / overview, the ADR README /
> 0004 / 0007 and the new 0010 / 0011, `roadmap.md`, `state.md`, and Tier 6 (five issues archived,
> one open). `CLAUDE.md` was **not** touched: its Key Principles exception and quirks #1 / #9
> still describe banked scratch, which 3.14.0 retired — the maintainer's call. 3.13.14 / 3.13.15
> had no ledger refresh. The rest of the per-file Tier tables were **not** re-inventoried.)
>
> **Prior refresh**: 2026-10-19 (**3.13.13 — a subprocess redirect never closes
> the std fd it just made**: `agnosys_run_capture[_timeout]` /
> `agnosys_run_checked[_timeout]` guard each child redirect when the source fd
> already is the target; new `subprocess_closed_std_fds.tcyr`. Rows refreshed:
> `CHANGELOG.md`, `VERSION`, `roadmap.md`, `state.md`, and the new audit. The
> rest of the per-file Tier tables were **not** re-inventoried.)
>
> **Prior refresh**: 2026-10-11 (**3.13.12 — the pin to 6.7.9, and
> `hash_file_into`'s read buffer on the stack**: the banked 256 KB buffer the
> compiler made static, warning on every build that included sigil, is a
> per-call 4 KB stack local. Rows refreshed: `CHANGELOG.md`, `VERSION`,
> `roadmap.md`, `state.md`, and the new audit. The rest of the per-file Tier
> tables were **not** re-inventoried.)
>
> **Prior refresh**: 2026-10-08 (**3.13.11 — the cyrius W2 pin to 6.7.5**: the
> decoded private-key DER wiped in `pem_decode_privkey`, the PEM scratch
> allocations checked, quirk #10 lifted with a proving test, the cyrius
> `CVE-NN` citations rewritten to the cyrius ledger's 2026-10-08 ids. Rows
> refreshed: `CHANGELOG.md`, `CLAUDE.md`, `VERSION`, the architecture README
> and note 005, `roadmap.md`, `state.md`, and the new audit. Both 2026-10-05
> issues archived. The rest of the per-file Tier tables were **not**
> re-inventoried.)
>
> **Prior refresh**: 2026-08-14 (**3.12.9 — RSA sign de-banking**: the sign /
> blind / CRT workspace (23 globals) and the whole bignum engine (17 more) are
> now function-scope stack locals, closing the last two wider-scope items of the
> 2026-08-08 forged-signature issue, which is **CLOSED**. The Bellcore
> verify-after-sign guard had both compare operands in one shared lane — the
> same shape as the v1.5 verify bypass. Secret zeroization moved per-lane →
> per-call. New `crypto_banks_exhausted()` / `crypto_banks_claimed()` make lane
> exhaustion detectable. Static data **10,779,648 → 785,408 B (−92.7%)**, which
> surfaced a new invariant: a module-level `var X[N]` costs **8N** bytes, not N
> — [note 003](architecture/003-global-arrays-are-eight-bytes-per-element.md).
> Suite **1,672 / 0 across 65 files**; fuzz 3/3; no perf change. Header rows
> only — the per-file Tier tables were **not** re-inventoried.)
>
> **Prior refresh**: 2026-08-14 (**3.12.8 — `err_*` → `sigil_err_*`
> namespace rename + toolchain 6.5.21**: the 14 bare error constructors in
> `src/sys_error.cyr` are now `sigil_err_*` across 124 call sites in 9
> files — name-only, no behavioural change, but **breaking** for any
> consumer that calls them. Motivated by a live collision, not style:
> kavach pins `[deps.sigil]` *and* defines the same 14 bare names in its
> own `src/sys_error.cyr`, for 14 duplicate definitions in one link.
> Toolchain pin 6.5.17 → 6.5.21, `lib/` re-synced (107 files byte-identical
> to the snapshot), `cyrius.lock` hand-refreshed (10 hashes). Suite
> **1,665 / 0 across 65 files**; fuzz 3/3; doc-check 0 undocumented; audit
> floor stays **empty**. This refresh updated the header rows only — the
> per-file Tier tables below were **not** re-inventoried. Prior refresh
> prose follows.)
>
> **Prior refresh**: 2026-07-30 (**3.12.2 — native `asm{}` multiply +
> public-exponent modexp + Authenticode verify**: new `src/mul64.cyr`
> puts the 64×64→128 unsigned multiply in an x86-64 `asm{}` block
> (`MUL r/m64`, no CPUID probe — it's baseline x86-64; portable
> aarch64 fallback), replacing four separate 32-bit-halves copies
> under `bignum.cyr` / `bigint_ext.cyr` / `ecdsa_p384.cyr`; new
> `bn_mont_modexp_pub` runs a **deliberately** non-constant-time
> square-and-multiply for public exponents only (e = 65537:
> 51 → 20 Montgomery multiplies), with `bn_mont_modexp` retained for
> RSA `d`/`dp`/`dq`; `src/authenticode.cyr` gains the verify half
> (`authenticode_pe_verify` / `_ex` / `_chain` / `_chain_ex`,
> `authenticode_pe_hash_signed`) plus an RFC 6979 P-256 signer.
> **Security, in shipped code**: `authenticode_pe_sign` hashed
> `pe[0, pe_len)` while writing the cert table at the 8-aligned
> `cert_start`, so for any unaligned image sigil signed a byte range
> firmware / `sbverify` / Windows never recompute — fixed, and
> regression-locked by a mutation-proven 253-byte round-trip test;
> aligned inputs still produce byte-identical signatures to 3.12.1.
> Plus PE-parser hardening on untrusted input (the audit's F3 —
> optional-header magic allow-list, `NumberOfRvaAndSizes` /
> `e_lfanew` minima, cert-table placement and `WIN_CERTIFICATE`
> checks) and the removal of `authenticode_pe_hash`'s 144-byte
> per-call SHA-256 context leak. Perf, same host
> and same pin on both sides: `rsa2048_verify_sha256` 3.276 → **1.178
> ms** (2.78×), `rsa2048_sign_sha256_crt` 70.132 → **41.276 ms**
> (1.70×), `ed25519_verify` 6.425 → **5.146 ms** (1.25×),
> `ecdsa_p256_verify` 10.539 → **9.732 ms** — **below the 10 ms target
> ADR 0006 parked as "not reachable with current approaches"**; ML-DSA
> and SHA-256 controls unmoved. Prior arcs: the 3.6 cyrius-native-TLS
> arc closed at 3.6.8; the v3.7 EC-squeeze cycle closed at 3.7.17; the
> 3.8.x housekeeping bookend closed at 3.8.1 (**agnosys dependency
> dropped**); the 3.9.x thread-safety-banking arc completed at 3.9.7.
> Per-version detail lives in
> [`CHANGELOG.md`](../CHANGELOG.md) and per-cycle audit docs in
> [`docs/audit/`](audit/) — the daily-stack notes that used to live here
> were retired in favour of those sources.
>
> **Headline changes since the last full row-refresh (3.4.1 inventory):**
> - **Version `3.12.9`**, cyrius pin **`6.5.21`** (was 3.5.4 / 6.0.3 at
>   the 3.4.1 inventory). Deps: **ZERO git deps** — sakshi moved from
>   `[deps.sakshi]` into `[deps].stdlib` at 3.12.7, so **sakshi `2.4.10`**
>   and **bayan `1.4.1`** now both arrive with the toolchain snapshot and
>   their only machine-visible trace is the `lib/sakshi.cyr` /
>   `lib/bayan.cyr` hashes in `cyrius.lock` — deliberately absent from the
>   dependency tables in README / state.md. **agnosys was DROPPED at
>   3.8.1** (its trust primitives were internalized as `src/*_core.cyr` +
>   `src/sys_error.cyr` / `src/sys_util.cyr`); `cyrius.cyml [deps]` no
>   longer references agnosys. **3.12.8 renamed the 14 bare `err_*`
>   constructors in `src/sys_error.cyr` to `sigil_err_*`** — a breaking
>   but name-only change, motivated by a live 14-way duplicate-symbol
>   collision in kavach.
> - **Audit floor: EMPTY** as of the 2026-08-14 3.12.8 audit
>   ([`2026-08-14-3.12.8-err-namespace-toolchain-audit.md`](audit/2026-08-14-3.12.8-err-namespace-toolchain-audit.md)),
>   a **scoped** maintenance pass (rename blast-radius, toolchain/lock
>   integrity, and a full-tree quirk #1 cumulative-stack-budget re-probe)
>   that found nothing. **Gap, named plainly and now WIDER than the note
>   below records:** on top of 3.10.0 → 3.12.1, releases **3.12.3 →
>   3.12.7 also filed no audit doc** — including **3.12.6, which fixed an
>   RSA-PSS authentication bypass**. The 3.12.8 audit explicitly does not
>   cover that range; a catch-up pass is tracked in the roadmap as
>   the maintainer's call. Historical detail follows.
> - **Audit floor: EMPTY** as of the 2026-07-30 3.12.2 audit — every
>   finding of that cycle was resolved in-cycle (F1 HIGH signer
>   pad-in-hash + F2 LOW `authenticode_pe_hash` allocator leak both
>   fixed, F3's four PE-header hardenings applied; F4/F5 are INFO). The
>   floor had been EMPTY since 3.7.3. **Gap, named plainly:** there is
>   **no per-cycle audit doc for 3.10.0 → 3.12.1** — the 3.12.2 audit is
>   the first since 2026-06-29, so the floor for those six releases was
>   never independently re-verified. See Tier 4.
> - **65 `.tcyr` files (`ls tests/tcyr/*.tcyr`) / 1672 assertions**, 0
>   failures @3.12.9 (was ~1178 at the 3.4.1 inventory), confirmed by two
>   independent counting methods that agree exactly. ⚠ 3.12.7's CHANGELOG
>   claimed **1,730**, which reproduces under neither method — see the
>   roadmap item. Fuzz: **24 / 0** across
>   3 `fuzz/*.fcyr` files (`fuzz_ed25519` 11, `fuzz_integrity` 6,
>   `fuzz_revocation` 7). **The old assertion-count caveat is DEAD —
>   do not re-add it.** Through 3.11.x this file said the 3
>   `*_verify_full` tests drop their summary under a pipe and their 44
>   assertions must be added back to a scripted grep-sum; `state.md`'s
>   "Counting note" (revised @3.12.0) says the opposite. **state.md is
>   right**: re-measured under the current pin, all 64 files emit their
>   `N passed` line through a redirect, so the grep-sum already
>   **includes** those 44 and adding them back double-counts. The two
>   docs disagreed from 3.12.0 until this refresh; this file was the
>   wrong one. New modules/surfaces since the 3.9.x banking arc:
>   `authenticode.cyr` (3.10.0), `efi_sigdb.cyr` (3.11.1),
>   `blake2b.cyr` + `argon2.cyr` (3.12.0), `mul64.cyr` (3.12.2) — with
>   `tests/tcyr/{authenticode,efi_sigdb,blake2b,argon2}.tcyr` the four
>   files added since the 60 at 3.9.7.
> - **Audit docs**: **38 dated artifacts** under `docs/audit/`, running
>   3.5.6-retro → 3.6.x → 3.7.x → 3.8.0 → the two 2026-06-29 banking
>   audits → the 2026-07-30 3.12.2 audit.
> - **`dist/` now carries 14 bundles** — the full `sigil.cyr` plus 13
>   per-profile cuts (`argon2`, `sha`, `hmac`, `hkdf`, `aes`, `chacha`,
>   `ed25519`, `ecdsa`, `mldsa`, `x509`, `authenticode`, `secureboot`,
>   `tpm`), each with its `.deps` sidecar, all emitted by
>   `cyrius distlib` from the `[lib.*]` profiles in `cyrius.cyml`.
> - **`docs/architecture/` numbered notes are no longer empty** — `001`
>   (`var X[N]` static semantics + banked crypto scratch) and `002` (the
>   native `asm{}` 64×64→128 multiply, 3.12.2) both exist.
> - **`docs/architecture/` runs 001 → 003** (003 = the 8N global-array
>   sizing rule, 3.12.9).
> - **ADRs run 0001 → 0008**; `0008` (native asm multiply + the
>   public-exponent modexp) was accepted 2026-07-30.
> - **CHANGELOG / roadmap / state.md / sources.md are all current through
>   3.12.2** (all four were refreshed in this pass; this ledger was the
>   most stale doc in the tree, frozen at 3.9.7 / 2026-06-29).
>   `docs/development/issues/` is **clear again — 0 open, 16 archived**;
>   both issues open through 3.12.1 closed at 3.12.2. Two items stay
>   open and are named here so they don't get buried: ADR 0006's parked
>   **"≤ 10 ms"** target, which 3.12.2 measured at 9.732 ms and which
>   the roadmap now carries as **DECISION NEEDED** (the maintainer's call —
>   declare met, re-measure on a second host, or set a new target), and
>   the **release post-hook state-drift**, now on its third recorded
>   occurrence.
> - **`docs/architecture/overview.md` is the one stale doc left** — its
>   module map predates five modules. See Tier 2.
>
> **Refresh cadence**: when docs are touched, update the
> affected row inline. Full audit at minor closeout
> (next: the 3.12.x cycle close).
>
> **Scope**: this repo only (`sigil`) — the entire `docs/` tree
> plus root-level files (README, CHANGELOG, CLAUDE.md, VERSION,
> cyrius.cyml, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT,
> benchmarks-rust-v-cyrius). Cross-repo state lives in
> agnosticos.

This is a **ledger**, not a one-time audit. Rewrite-in-place as
docs change.

---

## At a glance — 2026-05-22 inventory (3.4.1)

> Historical 3.4.1 snapshot; for current counts see the 3.12.2 header
> refresh above and the per-tier tables. The audit-doc count alone has
> grown from ~6 to **38** files since this snapshot, and the whole tree
> from ~38 markdown files to **82** (75 of them under `docs/`).

**~38 markdown files** across the repo (post-sweep).

| Bucket | Count | What it means |
|---|---|---|
| ✅ **Fresh / touched in current cycle** | ~25 | Touched within the 3.4.x cycle. See per-tier tables. |
| 🟡 **Stale — refresh in place** | 0 | None flagged. |
| 🟠 **Read-through outstanding** | 0 | None. |
| 🔵 **Probably evergreen** | ~7 | ADRs (3) + closed-cycle scope docs (3) + `benchmarks-rust-v-cyrius.md`. Re-read at minor closeout. |
| 📦 **Archive — frozen by design** | ~6 | `docs/development/issues/archive/` + closed-cycle scope docs (3.0, 3.2, 3.2-tee-arc). |
| ❓ **Open strategic question** | 0 | None. |

Numbers approximate; rolls up from the per-tier tables below.

**Why now**: doc-health convention adopted 2026-05-22 alongside
the agnosticos first-party-standards drift sweep. Sigil's doc
tree was actively maintained per-release (CHANGELOG + roadmap +
audit docs are current per cycle) but the **aggregate**
currency had no surface. This file is that surface.

**2026-05-22 sweep summary** — three classes of finding:

1. **CLAUDE.md drift from template** (largest fix): inlined
   volatile state (consumers, test counts, port-history),
   wrong agnosticos planning path (`applications/` → `planning/`),
   missing pointer-block to `state.md`. Restructured to the
   `example_claude.md` template shape; state moved to
   `docs/development/state.md` (new).
2. **README + architecture/overview stale** (six minor
   versions of drift): README claimed "206 tests" (actual:
   1178); module list missing aes_gcm, ecdsa, sha384, hkdf,
   x509, pem, sgx, tdx, sev_snp, seal, mldsa, certpin, ima,
   secureboot. Same drift in `docs/architecture/overview.md`.
   Both rewritten.
3. **CONTRIBUTING + SECURITY supported-version drift**:
   CONTRIBUTING.md still said `cargo test`; SECURITY.md
   supported-versions table topped at 2.8.x (we're on 3.4.x).
   Both rewritten.

Three new scaffolding directories created at this pass: `adr/`
(3 seed ADRs covering retained batch mutex, ML-DSA cmdline
gate, and bump-alloc-drift-until-3.6); `architecture/` ADR-
sibling index (README seed; numbered notes deferred to first
grep-from-the-wild); `sources.md` consolidated RFC/FIPS/NIST
citation index for every crypto primitive.

---

## Tier 1 — Structural docs (root)

| File | Last touched | Status | Notes |
|---|---|---|---|
| `README.md` | 2027-01-01 | ✅ Fresh | 3.16.5: how a program gets the optimized build. 3.16.2: which releases ran the whole suite on other machines. 3.16.0: SHA-512 with RSASSA-PSS, what `tpm.cyr` holds. 3.15.3: the signatures a chain link takes, the profile count, the IMA and Secure Boot lines. 3.15.1: which releases ran the whole suite on other machines. 3.15.0: the TDX line, the cyrius 6.7.23 requirement. 3.14.11: SHA-512 in the X.509 line. 3.14.1: sharing a verifier between threads, ML-DSA return conventions, what TEE `verify_full` covers, the release paragraph. |
| `CHANGELOG.md` | 2027-01-01 | ✅ Fresh | Source of truth per CLAUDE.md. **Through 3.16.5** (3.16.2: `key_version_new` can answer 0 without a clock; 3.16.0's Breaking: a time of 0, RSASSA-PSS salts, unused functions removed; none in 3.15.3 or 3.15.2; 3.15.1's Breaking: three unused functions removed; 3.15.0's: RSA-2048 in certificates, TDX key type 3, removals; 3.14.1's Breaking: Authenticode digest, TEE quotes, fail-closed policies and parsers; 3.14.11's: `ima_get_status` on an unreadable count). |
| `CLAUDE.md` | 2026-12-22 | ✅ Fresh | 3.16.0: two lines. 3.15.2: a function that handles a secret gets its census row in the same change (one line). 3.15.1: what the two Windows runs catch. 3.15.0: the RSA trace runs in CI (one line). agnosticos `example_claude.md` template; durable rules only. 2026-12-18: its toolchain facts re-tested on cyrius 6.7.21 (x86_64, aarch64, PE) and the outdated ones corrected — the fixup cap (quirk #5), array alignment (#6, x86_64 only), the reserved-word message (#4), the preprocessor cap (#8), the state hook, `distlib --all`, `[deps]`; the no-`defer` rule stands, its first condition now met. 3.14.5: process-lifetime memory stays off the bump heap (Key Principles, quirk #2). 3.14.1: the banking text retired (Key Principles, quirks #1 and #9). |
| `CONTRIBUTING.md` | 2026-12-10 | ✅ Fresh | Cyrius work loop + commit/hook rules. 3.14.5: the table-memory rule. 3.14.0: the array-local rule now states the per-call / frame-budget truth (quirk #1 revised) and the banked-scratch rule is gone with the lanes. |
| `SECURITY.md` | 2027-01-01 | ✅ Fresh | 3.16.5: the exceptions are the same in the optimized build. 3.16.1: riscv64 beside aarch64 in the software AES line. 3.16.0: the X.509 line and the supported versions. 3.15.3: re-read whole; the audit trail no longer says nothing is carried forward, ECDH and CMS are in the list, RSA-SHA512 and RSASSA-PSS in the X.509 line. 3.15.2: what sigil treats as public, divides in scope, two fixed leaks. 3.15.0: cache timing in scope, with the known exceptions and the two fixed. 3.14.11: SHA-512 in the X.509 line. 3.14.0 touched one line (the 3.12.2 F2 history, now noting the lanes are retired). 3.15.0 also corrected the supported-versions table. |
| `CODE_OF_CONDUCT.md` | (per upstream) | 🔵 Evergreen | Standard contributor covenant. |
| `LICENSE` | (per upstream) | 🔵 Evergreen | GPL-3.0-only. |
| `VERSION` | 2027-01-01 | ✅ Fresh | **`3.16.5`**. Bumped every release. |
| `cyrius.cyml` | 2027-01-01 | ✅ Fresh | Pin **6.8.8**; `[lib].modules` lists **69** modules (`src/log.cyr` first, in seven profiles too, ADR 0012). 3.14.1: profile module counts corrected, the authenticode profile in `[lib]` order (checked by `scripts/check-profile-order.sh`). |
| `dist/sigil.deps` + `cyrius distlib` | 2026-07-30 | ✅ Fresh | **@3.9.5+**: the bash `scripts/regen-dist.sh` retired — the sovereign `cyrius distlib` (≥6.2.48) folds `dist/sigil.cyr` AND emits the `dist/sigil.deps` sidecar (stdlib leaves, captured from the modules + the `src/lib.cyr` umbrella). `dist/` now holds **14 `.cyr` bundles + 14 `.deps` sidecars**: the full `sigil.cyr` plus the 13 `[lib.*]` profile cuts (`argon2`, `sha`, `hmac`, `hkdf`, `aes`, `chacha`, `ed25519`, `ecdsa`, `mldsa`, `x509`, `authenticode`, `secureboot`, `tpm`). Re-run `cyrius distlib` after a `[lib].modules` or VERSION change. |
| `dist/sigil.cyr` | 2026-07-30 | ✅ Fresh | Regenerated every release (last, after the VERSION bump — CI has a stale-dist gate). Header reads **`# Version: 3.12.2`**; carries the 3.7.8 NI `param_load` migration, the 3.7.15 `src/random.cyr` entropy boundary, the agnosys-drop internalized trust modules, the 3.9.x full concurrent-crypto banking, and the 3.10–3.12 `authenticode` / `efi_sigdb` / `blake2b` / `argon2` / `mul64` surfaces incl. the `authenticode_pe_sign` pad-in-hash security fix. |
| `benchmarks-rust-v-cyrius.md` | (closed) | 🔵 Evergreen | Frozen cross-implementation perf baseline; not rebuilt per release. |

---

## Tier 2 — Architecture (`docs/architecture/`)

| File | Last touched | Status | Notes |
|---|---|---|---|
| `README.md` | 2026-12-22 | ✅ Fresh | 3.15.3: the candidate for the fixup cap is gone, the thread-safety one is about `vec` and `hashmap` only. 3.14.11 indexed `007`. Index + conventions. 3.13.11: the 005 entry marked LIFTED. |
| `001-var-array-static-semantics.md` | 2026-12-07 | 📦 Historical | Marked historical at 3.14.0: the quirk ended at cyrius 6.3.15 and the banking it describes was retired (ADR 0010). |
| `002-native-asm-multiply.md` | 2026-12-22 | ✅ Fresh | 3.15.3: the aarch64 fallback is branch-free since 3.13.8, and why `_nmul64_hi` returns a scalar. 3.14.10: the Win64 register discipline (`_nmul64` carries its outputs in r8 / r9 on PE). The `src/mul64.cyr` `asm{}` contract and the four big-integer engines that consume it; the third `asm{}` site in `src/` after `sha_ni.cyr` / `aes_ni.cyr` and the first with no runtime feature detection. |
| `003-global-arrays-are-eight-bytes-per-element.md` | 2026-12-22 | ✅ Fresh | 3.15.3: "Remaining exposure" is closed, at 3.14.0. A banked global `var X[N]` costs 8N bytes. (Row added 3.13.8; the note existed but this ledger and the README index did not list it.) |
| `004-secret-ec-scalars-run-on-ec-ct.md` | 2026-12-10 | ✅ Fresh | The verify modules borrow the engine's field operations, on public data (both curves' point arithmetic since 3.14.4). |
| `005-secret-var-epilogue-spills-registers.md` | 2026-10-08 | ✅ Fresh | New at 3.13.8; **LIFTED at 3.13.11** (cyrius 6.6.15 clears the defer walker's save area; `tests/tcyr/secret_epilogue.tcyr` proves it under the 6.7.5 pin). The defect's record is kept; an "After the lift" section says what happened to its three rules — the plain-wrapper burns and vector-register clears stay, and the zeroisation tests now spill registers explicitly (`tests/regdump.cyr`). CLAUDE.md quirk #10. |
| `006-curve25519-and-rsa-secrets-are-branch-free.md` | 2027-01-01 | ✅ Fresh | 3.16.5: the optimized build's table, and what a stack scan shows. New at 3.14.1: which Curve25519, RSA and PEM code may see a secret, and how constant time is checked. 3.15.2: the census from the public functions of every algorithm, and what it still leaves out. 3.15.1: the census over RSA signing from the public functions down and what is outside it, the RSA trace by blocks with a fifth pair, and what each still misses. |
| `007-constants-shared-by-bundles-are-enum-members.md` | 2026-12-21 | ✅ Fresh | New at 3.14.11: why a constant in a module that two bundles carry is an enum member, what that costs, and the gate. |
| `overview.md` | 2026-12-22 | ✅ Fresh | 3.15.3: every statement checked; the map lists the modules of `src/lib.cyr` in its order (15 were missing). |

---

## Tier 3 — ADRs (`docs/adr/`)

| File | Last touched | Status | Notes |
|---|---|---|---|
| `README.md` | 2026-06-29 | ✅ Fresh | ADR index + conventions (per agnosticos template). |
| `template.md` | 2026-05-22 | ✅ Fresh | Verbatim shape from `sit/docs/adr/template.md`. |
| `0001-retain-batch-mutex-until-caller-scratch.md` | 2026-06-03 | ✅ Fresh / 🔵 Evergreen-ish | Mutex-drop deferral rationale. Superseded by its own outcome — the `_sigil_batch_mutex` was dropped at **3.6.0** via per-worker banks (extended to ChaCha20/X25519 at 3.8.0, then to every concurrent path at 3.9.6/3.9.7). |
| `0002-mldsa-cmdline-gate.md` | 2026-06-16 | ✅ Fresh | Captures the `-D SIGIL_PQC` gate rationale (cyrius preprocessor 1 MB cap). **Resolved**: cyrius 6.0.87 raised the cap; PQC went default-on at 3.7.6 and `-D SIGIL_PQC` is now a back-compat no-op. |
| `0003-bump-alloc-drift-acceptable-until-3-6.md` | 2026-05-27 | 🔵 Resolved | The batched-closure target it tracked is **done**: the audit floor was cleared at 3.7.3 (4 LOWs resolved via the `_into` API, 4 reclassified as correct init-once). Confirm the ADR body carries a Resolved/Superseded marker. |
| `0004-per-lane-zeroization-for-banked-crypto-arrays.md` | 2026-12-07 | 🔵 Superseded | Superseded by 0010 at 3.14.0 (no banked arrays remain). |
| `0005-keep-karatsuba-u256-mul-full.md` | 2026-06-16 | ✅ Fresh | Keeps the 3.7.17 Karatsuba `u256_mul_full` with schoolbook retained as oracle. Still accurate at 3.12.2 — `mul64.cyr` replaces the *limb* multiply underneath Karatsuba, not the Karatsuba decomposition itself. |
| `0006-park-ec-scalarmul-10ms-target.md` | 2026-12-10 | 🔵 Closed | Target met: 9.7 ms at 3.12.2, 2.4 ms at 3.14.1; closed by the maintainer at 3.14.2. |
| `0007-auto-banking-for-concurrent-tls.md` | 2026-12-07 | 🔵 Superseded | Superseded by 0010 at 3.14.0 (the lanes are retired). |
| `0008-native-asm-multiply-and-public-modexp.md` | 2026-07-30 | ✅ Fresh | New this cycle (written by the operator). Accepted 2026-07-30: why a hand-written `MUL r/m64` earns its keep on the hottest path, and why a deliberately non-constant-time `bn_mont_modexp_pub` is safe when reachability from a secret exponent is proven. **Link check**: its context block points at `../development/issues/archive/2026-07-30-rsa-verify-uses-secret-exponent-ladder.md` — a **dangling link until that issue is moved into `archive/`** (see Tier 6). |
| `0009-constant-time-ec-engine-for-secret-scalars.md` | 2026-10-02 | ✅ Fresh | New at 3.13.8. Accepted: a separate constant-time engine for secret EC scalars (ECDH + ECDSA signing) rather than a constant-time verify path; complete RCB formulas, fixed-window masked lookup, generic Montgomery; FIPS 186-5 A.2.1 keygen. |
| `0010-retire-the-crypto-lanes.md` | 2026-12-07 | ✅ Fresh | New at 3.14.0. Accepted: every crypto working buffer per call; `cbank()`, the pool and its scopes removed. Supersedes 0004 / 0007. |
| `0011-own-the-u256-helpers-drop-bayan.md` | 2026-12-21 | ✅ Fresh | New at 3.14.0. Accepted: `src/u256.cyr`, local base64, `ima_status_to_json` hand-written until 3.15.0 (update note added); no bundle requires bayan. |

---

## Tier 4 — Audits (`docs/audit/`)

Per-cycle audit reports; per-audit timestamped (don't refresh
in place — supersede with a new audit doc when the affected
finding closes).

| File | Last touched | Status |
|---|---|---|
| `2026-04-13-audit.md` | 2026-04-13 | 🔵 Dated artifact |
| `2026-05-01-audit.md` | 2026-05-01 | 🔵 Dated artifact |
| `2026-05-21-audit.md` | 2026-05-21 | 🔵 Dated artifact (3.2.1 closeout) |
| `2026-05-22-audit.md` | 2026-05-22 | 🔵 Dated artifact (3.2.2 closeout — predates 3.4.x numbering convention) |
| `2026-05-23-audit.md` | 2026-05-23 | 🔵 Dated artifact (3.2.3 closeout) |
| `2026-05-24-audit.md` | 2026-05-24 | 🔵 Dated artifact (3.2.4 closeout) |
| `2026-05-25-audit.md` | 2026-05-25 | 🔵 Dated artifact (3.2.5 closeout) |
| `2026-05-26-audit.md` | 2026-05-26 | 🔵 Dated artifact (3.2.6 closeout + TEE arc close) |
| `2026-05-22-3.4.0-audit.md` | 2026-05-22 | 🔵 Dated artifact (3.4.0 closeout) |
| `2026-05-22-3.4.1-audit.md` | 2026-05-22 | 🔵 Dated artifact (3.4.1 closeout) |
| `2026-05-22-3.4.2-audit.md` | 2026-05-22 | 🔵 Dated artifact (3.4.2 closeout — packaging-fix release; INFO-only) |
| `2026-05-23-3.4.3-audit.md` | 2026-05-23 | 🔵 Dated artifact (3.4.3 — `secret var` aes_gcm sweep) |
| `2026-05-27-3.5-arc-audit.md` | 2026-05-27 | 🔵 Dated artifact (**3.5 arc, 3.5.0–3.5.4**) — consolidates the four per-bite audits; the per-bite `3.5.0/.1/.2/.3-audit.md` files were merged here and removed. |
| `2026-05-28-3.5.7-aes128-gcm-audit.md` | 2026-05-28 | 🔵 Dated artifact (3.5.7 — AES-128-GCM) |
| `2026-05-28-3.5.8-privkey-parsers-audit.md` | 2026-05-28 | 🔵 Dated artifact (3.5.8 — private-key parsers) |
| `2026-05-28-3.5.9-ecdsa-sign-audit.md` | 2026-05-28 | 🔵 Dated artifact (3.5.9 — ECDSA RFC 6979 signing) |
| `2026-06-03-3.6.0-parallel-verify-audit.md` | 2026-06-03 | 🔵 Dated artifact (3.6.0 — parallel batch verify / per-worker banks) |
| `2026-06-03-3.6.1-tls12-prf-audit.md` | 2026-06-03 | 🔵 Dated artifact (3.6.1 — TLS 1.2 PRF) |
| `2026-06-03-3.6.2-rsa-verify-audit.md` | 2026-06-03 | 🔵 Dated artifact (3.6.2 — RSA verify) |
| `2026-06-03-3.6.3-rsa-keys-sign-audit.md` | 2026-06-03 | 🔵 Dated artifact (3.6.3 — RSA keys + sign) |
| `2026-06-03-3.6.4-rsa-hardening-audit.md` | 2026-06-03 | 🔵 Dated artifact (3.6.4 — RSA hardening) |
| `2026-06-04-3.5.6-hmac-hkdf-sha384-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.5.6 retro — HMAC/HKDF-SHA384) |
| `2026-06-04-3.6.5-pss-x509-rsa-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.6.5 — PSS + X.509 RSA) |
| `2026-06-04-3.6.6-montgomery-pem-rsak-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.6.6 — Montgomery + PEM RSA keys) |
| `2026-06-04-3.6.7-p384-chainlink-aes128-seal-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.6.7 — P-384 chain-link + AES-128 seal) |
| `2026-06-04-3.6.8-closeout-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.6.8 — 3.6 closeout) |
| `2026-06-04-3.7.0-p256-solinas-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.7.0 — P-256 Solinas) |
| `2026-06-04-3.7.1-p384-solinas-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.7.1 — P-384 Solinas) |
| `2026-06-04-3.7.2-gcm-arbitrary-iv-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.7.2 — GCM arbitrary IV) |
| `2026-06-04-3.7.3-into-api-audit.md` | 2026-06-04 | 🔵 Dated artifact (3.7.3 — `_into` API; audit floor cleared) |
| `2026-06-07-3.7.5-offdiag-ecdsa-audit.md` | 2026-06-07 | 🔵 Dated artifact (3.7.5 — off-diagonal ECDSA) |
| `2026-06-15-3.7.15-windows-entropy-audit.md` | 2026-06-15 | 🔵 Dated artifact (3.7.15 — Windows-entropy single boundary) |
| `2026-06-16-3.7.16-ec-inversion-mixedadd-audit.md` | 2026-06-16 | 🔵 Dated artifact (3.7.16 — EC inversion addition-chains + affine comb mixed-add) |
| `2026-06-16-3.7.17-karatsuba-multiply-audit.md` | 2026-06-16 | 🔵 Dated artifact (3.7.17 — Karatsuba `u256_mul_full`) |
| `2026-06-16-3.8.0-chacha-x25519-banking-audit.md` | 2026-06-16 | 🔵 Dated artifact (3.8.0 — ChaCha20 + X25519 per-worker banking) |
| `2026-06-29-3.9.6-concurrent-tls-handshake-banking-audit.md` | 2026-06-29 | 🔵 Dated artifact (3.9.6 — concurrent-TLS-handshake crash fix; `cbank()` auto-lane banking, banks 8→64) |
| `2026-06-29-3.9.7-ecdsa-bignum-banking-audit.md` | 2026-06-29 | 🔵 Dated artifact (3.9.7 — ECDSA/bignum/PRF thread-safety banking; F1 MEDIUM DER-wrapper race + F2 LOW RSA-sign residue, both fixed in-cycle) |
| `2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md` | 2026-07-30 | 🔵 Dated artifact (3.12.2 — `mul64.cyr` asm multiply, `bn_mont_modexp_pub` reachability proof, Authenticode verify + P-256 signer, plus the 6.4.65→6.5.3 / sakshi 2.4.3→2.4.7 / bayan 1.1.0→1.3.0 bumps. **1 HIGH fixed** — `authenticode_pe_sign` signed a byte range no verifier checks — **4 hardenings applied, 1 LOW fixed, 2 INFO, no CRITICAL**) |
| `2026-10-02-3.13.8-ct-ecdh-ecdsa-sign-audit.md` | 2026-10-02 | 🔵 Dated artifact (3.13.8 — constant-time ECDH; **HIGH** ECDSA-signing timing side channel found by the premise check and fixed; **MEDIUM** signing-nonce residue in dead stack and xmm1 found by the review of the first draft and fixed — §F4 was rewritten from "no finding"; branch counts of the compiled engine on x86_64 and aarch64) |
| `2026-10-03-3.13.9-pin-bump-windows-rooted-paths-audit.md` | 2026-10-03 | 🔵 Dated artifact (3.13.9 — everything after the 3.13.8 tag: **MEDIUM** §F8, the trust cores' rooted POSIX paths on Windows, found at the pin bump to cyrius 6.6.14 and fixed; the 3.13.8 branch counts of the compiled engine re-checked on cycc 6.6.14 (§R1, unchanged) and the suite and timing smoke checks re-run on every host. F8 was first written into the 3.13.8 audit after its tag, and moved here) |
| `2026-10-08-3.13.11-w2-pin-privkey-residue-audit.md` | 2026-10-08 | 🔵 Dated artifact (3.13.11 — the cyrius W2 pin to 6.7.5: F1 MEDIUM the decoded private key left in the heap, F2–F4 LOW, R1 the zeroisation tests' register spill; all fixed. Not a full pass.) |
| `2026-10-11-3.13.12-hash-file-read-buffer-audit.md` | 2026-10-11 | 🔵 Dated artifact (3.13.12 — the pin to 6.7.9; F1 LOW, `hash_file_into`'s banked read buffer made static by the compiler, which warned on every build that included sigil; fixed. Not a full pass.) |
| `2026-10-19-3.13.13-subprocess-redirect-audit.md` | 2026-10-19 | 🔵 Dated artifact (3.13.13 — F1 LOW, the four subprocess verbs closed the std fd their child redirect had just made when the caller started with a std fd closed; fixed. Not a full pass.) |
| `2027-01-01-3.16.5-audit.md` | 2027-01-01 | 🔵 Dated artifact (3.16.5 — the optimized build of cyrius 6.8.8 under the census, a trace and the stack; no code in `src/` changed. No finding in sigil. Not a full pass.) |
| `2026-12-30-3.16.4-audit.md` | 2026-12-30 | 🔵 Dated artifact (3.16.4 — the pin of cyrius 6.8.7 under the census, the stack and the stdlib; `src/` did not change. No finding. Not a full pass.) |
| `2026-12-29-3.16.3-audit.md` | 2026-12-29 | 🔵 Dated artifact (3.16.3 — the pin of cyrius 6.8.6 under the census and the stdlib; `src/` did not change. No finding. Not a full pass.) |
| `2026-12-25-3.16.2-audit.md` | 2026-12-25 | 🔵 Dated artifact (3.16.2 — the waits and the key versions where the clock cannot be read, every clock read in `src/`, the pin under the census. Three LOW, fixed; one INFO, `kv_is_valid_at` at time 0, left to the maintainer. Not a full pass.) |
| `2026-12-23-3.16.1-audit.md` | 2026-12-23 | 🔵 Dated artifact (3.16.1 — the eleven places without code for a third architecture, the stack wipes measured on riscv64, the pin under the census. Three LOW, all riscv64, fixed. Not a full pass.) |
| `2026-12-22-3.16.0-audit.md` | 2026-12-22 | 🔵 Dated artifact (3.16.0 — every changed line, by five reviewers who had not written it; parser and matcher against separate models; links between 11,296 certificates; planted faults; cyrius, the consumers and four other machines. 11 findings, 10 repaired, one accept kept.) |
| `2026-12-22-3.15.3-audit.md` | 2026-12-22 | 🔵 Dated artifact (3.15.3 — two parser answers changed, attacked against 11,296 real and 2.8 million altered certificates; security re-scan of `src/`, unused code, stale text, benchmarks, cyrius and the consumers. One old LOW crash fixed.) |
| `2026-12-22-3.15.2-audit.md` | 2026-12-22 | 🔵 Dated artifact (3.15.2 — every branch and divide a secret can reach, about 270 more functions read; two LOW timing leaks found and fixed; 89 planted faults against the census. Not a full pass.) |
| `2026-12-22-3.15.1-audit.md` | 2026-12-22 | 🔵 Dated artifact (3.15.1 — one new length check and three removals in `src/`, sixteen planted leaks against the two constant-time gates, and the whole suite on four real machines. Not a full pass.) |
| `2026-12-21-3.15.0-audit.md` | 2026-12-22 | 🔵 Dated artifact (3.15.0 — every place timing depends on a secret, behind SECURITY.md's exceptions: four new, all LOW, two fixed and two listed; the two stricter parsers, the derived JSON writers and the removals. Not a full pass.) |

> **Table complete through 3.12.2** — all **38** dated audit artifacts under
> `docs/audit/` are itemised above. **Gap, tracked not buried: there is no
> per-cycle audit doc for 3.10.0, 3.10.1, 3.11.0, 3.11.1, 3.12.0 or 3.12.1.**
> CLAUDE.md § Security Hardening calls for a dedicated audit pass before *any*
> version release, so those six releases — which include the whole
> `authenticode.cyr` / `efi_sigdb.cyr` / `blake2b.cyr` / `argon2.cyr` surface,
> all of it parsing untrusted input — shipped without a filed audit artifact.
> The 2026-07-30 audit is the first since 2026-06-29 and covers only the
> 3.12.2 deltas plus the modules it reaches. (As before, there are no separate
> 3.9.0–3.9.5 audit docs; those bites were housekeeping/bundling/CVE-trust-chain
> work covered by CHANGELOG.)

**Audit floor** (as of 2026-07-30; the current one is in [`state.md`](development/state.md)): **EMPTY as of the 2026-07-30 3.12.2 audit.** The seven (then eight,
+3.6.5 RSA SPKI block) bump-allocator LOWs ADR 0003 batched are
resolved (4 via the `_into` caller-scratch API) or reclassified as
correct init-once singletons (4); the 3.9.6 banking audit left
three findings to 3.9.7, which closed them; the 3.12.2 audit resolved F1 (HIGH — signer pad-in-hash,
in *shipped* code, found by spec review not by a test) and F2 (LOW —
`authenticode_pe_hash`'s 144-byte per-call leak on a non-thread-safe allocator),
applied F3's four PE-header validation hardenings, and recorded F4/F5 as INFO
(the asm multiply *improves* the CT posture; `bn_mont_modexp_pub` is
non-constant-time by design with reachability proven). Zero findings of
any severity outstanding — but see the 3.10–3.12.1 audit-doc gap above: the
floor was not independently re-verified across those releases.

Naming convention note: multi-cycle days disambiguate via
`YYYY-MM-DD-<version>-audit.md`; the bare `YYYY-MM-DD-audit.md` form is
reserved for the first cycle of a day.

---

## Tier 5 — Development (`docs/development/`)

| File | Last touched | Status | Notes |
|---|---|---|---|
| `roadmap.md` | 2027-01-01 | ✅ Fresh | 3.16.5 closed, the next two numbered 3.16.6 and 3.16.7. 3.16.4 closed, the next two numbered 3.16.5 and 3.16.6. 3.16.3 closed, the next two numbered 3.16.4 and 3.16.5, the riscv64 entry done. 3.16.2 closed, the next two numbered 3.16.3 and 3.16.4, the riscv64 entry ready. 3.16.1 closed, the next two numbered 3.16.2 and 3.16.3, a riscv64 entry under cyrius. 3.16.0 closed; cyrius's entry names what its next fold has to change. 3.15.3: 3.16.x sized against the code and split in three, with the maintainer's decisions for 3.16.0; the consumers' entries checked again. 3.15.1 closed 3.15.x. **Rewritten after 3.14.11**: open work only, grouped by version (3.16.x to 3.20.x now, on demand, 4.0), then cyrius, consumers and accepted residuals; closed cycles live in the CHANGELOG. |
| `state.md` | 2027-01-01 | ✅ Fresh | Live state snapshot — bumped every release; `scripts/state-sync.sh --write --count` for the counted fields, prose by hand (3.14.1). |
| `3.0-handoff-2026-04-22.md` | 2026-04-22 | 📦 Archive | Frozen by design — closed-cycle handoff doc. |
| `3.0-scope.md` | (closed) | 📦 Archive | Frozen by design — closed-cycle scope doc. |
| `3.2-scope.md` | (closed) | 📦 Archive | Frozen by design — closed-cycle scope doc. |
| `3.2-tee-arc.md` | (closed 2026-05-26) | 📦 Archive | Frozen by design — closed-arc plan doc; arc summary moved to roadmap.md "Closed cycles" header at 3.2.6 close. |

---

## Tier 6 — Issues (`docs/development/issues/`)

Open issues are tracked artifacts (filed by consumers or
internal observation). Archived when resolved.

### Open issues

**0 open at 3.14.11**, which archived the last three: `2026-09-23-ima-policy-loaded-needs-ima-host.md`
and libro's `2026-12-21-libro-two-bundles-no-longer-compile-together.md` and
`2026-12-21-libro-cms-refuses-ecdsa-with-sha512.md`, each with a Resolution section. 3.14.0 archived five: kybernet's sigil-mldsa-pulls-bayan (ADR 0011), agnosai's
lane-pool burst (ADR 0010) and RSA-over-4096, anukulana's SHA-512 throughput, and soorat's
byte-buffers-as-i64-slots — each with a Resolution section. The paragraph below is the 3.12.2
inventory, kept as written: the 16 files there as of 3.12.2. The two issues open through 3.12.1 were both resolved and
archived this cycle: the **authenticode-pe-signing** issue (gnoboot/agnova
sovereign UEFI Secure Boot — P1+P2 @3.10.0, P3 @3.11.1 via `efi_sigdb.cyr`,
P4 @3.12.2; its one remaining non-sigil item, the OVMF firmware-interop run, was
**moved to the roadmap so it survives archival**) and the agnosai
**rsa-verify-uses-secret-exponent-ladder** report (resolved by
`bn_mont_modexp_pub` + `mul64.cyr`, decision recorded in ADR 0008, which links
the issue at its `archive/` path). Earlier: the **err-io-enum-collision** and
**concurrent-tls-handshake global-scratch-race** issues were archived in the
3.9.x cycle, and the Windows-entropy issue at 3.8.0 after wine/ProcessPrng
runtime verification.

### Archived issues

16 files under `docs/development/issues/archive/`:

| File | Resolution | Status |
|---|---|---|
| `archive/2026-04-22-cyrius-fixup-cap-raises.md` | Resolved upstream | 📦 Archive |
| `archive/2026-04-25-sha-ni-compress-design.md` | Resolved at 2.9.x SHA-NI landing | 📦 Archive |
| `archive/2026-05-10-cyrius-510-asm-stack-frame-drift-breaks-ni-paths.md` | Resolved at 3.7.8 (NI `param_load` migration) | 📦 Archive |
| `archive/2026-05-10-ed25519-verify-aarch64-accepts-wrong-pk.md` | Resolved at 3.0.x cycle | 📦 Archive |
| `archive/2026-05-10-kavach-sgx-sev-tdx-attestation-modules.md` | Closed by 3.2.x TEE arc + 3.4 verify_full | 📦 Archive |
| `archive/2026-05-11-tlsh-distance-segfault-phylax.md` | Consumer-filed (phylax); resolved/closed | 📦 Archive |
| `archive/2026-05-28-cyrius-tls-arc-full-audit.md` | Resolved at the 3.6 cyrius-native-TLS arc | 📦 Archive |
| `archive/2026-05-28-cyrius-tls-native-needs-hkdf-sha384.md` | Resolved at 3.5.6 (HMAC/HKDF-SHA384) | 📦 Archive |
| `archive/2026-06-06-x509-off-diagonal-ecdsa-verify.md` | Resolved at 3.7.5 (off-diagonal ECDSA) | 📦 Archive |
| `archive/2026-06-09-cyrius-6120-rebreaks-ni-paths-sigill.md` | Resolved at 3.7.8 (bundle opt-in stdlib includes) | 📦 Archive |
| `archive/2026-06-12-attestation-cert-pointer-arrays-undersized.md` | Resolved at 3.7.13 (byte-vs-slot fix) | 📦 Archive |
| `archive/2026-06-15-sigil-windows-entropy-not-via-getrandom.md` | Resolved at 3.7.15, archived at 3.8.0 (wine/ProcessPrng verified) | 📦 Archive |
| `archive/2026-06-23-err-io-enum-collision-namespace.md` | Resolved + archived at 3.9.x (err/io enum namespace collision) | 📦 Archive |
| `archive/2026-06-28-concurrent-tls-handshake-global-scratch-race.md` | Resolved at 3.9.6/3.9.7 (`cbank()` auto-lane banking + full concurrent-crypto banking) | 📦 Archive |
| `archive/2026-07-03-authenticode-pe-signing.md` | P1+P2 @3.10.0, P3 @3.11.1 (`efi_sigdb.cyr`), P4 @3.12.2 (`authenticode_pe_verify` + P-256 signer); archived this cycle, residual firmware-interop gate moved to the roadmap | 📦 Archive |
| `archive/2026-11-01-sigil-mldsa-pulls-bayans-unicode-tables.md` | Consumer-filed (kybernet); resolved at 3.14.0 (`src/u256.cyr`, no bundle requires bayan; ADR 0011) | 📦 Archive |
| `archive/2026-11-05-agnosai-lane-pool-refuses-the-overflow-of-a-burst.md` | Consumer-filed (agnosai); resolved at 3.14.0 (the lanes retired; ADR 0010) | 📦 Archive |
| `archive/2026-11-05-agnosai-rsa-over-4096-bits-cannot-verify.md` | Consumer-filed (agnosai); resolved at 3.14.0 (RSA-8192 verify; longer moduli refused at load) | 📦 Archive |
| `archive/2026-11-09-anukulana-sha512-throughput-bounds-big-file-signing.md` | Consumer-filed (anukulana); resolved at 3.14.0 (SHA-512 compression rewrite, digests unchanged) | 📦 Archive |
| `archive/2026-12-03-byte-buffers-declared-as-i64-slots.md` | Consumer-filed (soorat); resolved at 3.14.0 (`u8[N]` declarations; the Poly1305 lane array removed) | 📦 Archive |
| `archive/2026-09-23-ima-policy-loaded-needs-ima-host.md` | L23 of the 3.13.0 list; resolved at 3.14.11 from the kernel's source (`policy_loaded` is 1 only when the kernel shows a load) | 📦 Archive |
| `archive/2026-12-21-libro-two-bundles-no-longer-compile-together.md` | Consumer-filed (libro); resolved at 3.14.11 (shared constants are enum members; architecture note 007, a CI gate over every pair) | 📦 Archive |
| `archive/2026-12-21-libro-cms-refuses-ecdsa-with-sha512.md` | Consumer-filed (libro); resolved at 3.14.11 (ecdsa-with-SHA512 on P-256 / P-384, CMS and chains) | 📦 Archive |
| `archive/2026-07-30-rsa-verify-uses-secret-exponent-ladder.md` | Consumer-filed (agnosai); resolved at 3.12.2 (`bn_mont_modexp_pub` + `mul64.cyr`), archived same day; see ADR 0008 | 📦 Archive |

---

## Tier 7 — Reference / Citations (`docs/sources.md`)

| File | Last touched | Status | Notes |
|---|---|---|---|
| `sources.md` | 2026-12-22 | ✅ Fresh | 3.16.0: the RSASSA-PSS and X.509 entries. 3.15.3: RFC 4055 §5, RFC 5754 §3.2 and RFC 5280 §4.2.1.6; what is checked on a root; a test path that did not exist. 3.15.0: SP 800-131A, the TDX key type, which functions the RSA signer runs on. 3.14.11: ecdsa-with-SHA512 in the X.509 entry. RFC / FIPS / NIST / SEC1 / Intel / AMD / Microsoft / UEFI citation index, refreshed this cycle. This row's own note was the stale one and is corrected: RFC 6979 **does** have an entry (`### ECDSA P-256 / P-384 deterministic signing — src/ecdsa_sign.cyr`, `:296`), the ML-DSA heading reads "default-on since 3.7.6; `-D SIGIL_PQC` is a back-compat no-op" (`:308`), the P-384 "planned for v3.6" parenthetical and the X.509 "RSA chain-link verify is not wired in yet (backlog)" claim are both gone, and the RNG section cites the `random_bytes` per-target boundary — getrandom / getentropy / ProcessPrng — rather than raw `/dev/urandom` (`:402`). Added this cycle: the RSA section split for verify-vs-sign with the `mul64.cyr` limb source called out (`:130`–`:186`, `:162`), `### Authenticode PE signing + verification` (`:394`, Microsoft Authenticode v1.0 + RFC 5652 CMS) and `### UEFI Secure Boot enrollment artifacts — src/efi_sigdb.cyr` (`:447`, UEFI §32.4.1 `EFI_SIGNATURE_LIST` / `EFI_VARIABLE_AUTHENTICATION_2`). |

---

## What's deliberately NOT here

These doc-types from the agnosticos first-party-documentation
catalog have not been earned yet — sigil's surface or release
cadence doesn't justify them:

- `docs/guides/` — task-oriented how-tos. Sigil's surface is
  internal-AGNOS today; downstream consumers integrate via
  AGNOS-specific entry points (`daimon`, `kavach`, `ark`, …),
  not via direct sigil-API how-tos. Earn this when a non-AGNOS
  consumer surfaces.
- `docs/examples/` — runnable example programs. `programs/smoke.cyr`
  serves the build-probe role; standalone usage examples
  earn this directory when a non-AGNOS consumer surfaces.
- `docs/development/sprint-history.md` — sigil has been on a
  per-release CHANGELOG cadence rather than a sprint-tagged
  dev log. The CHANGELOG plus per-cycle audit docs cover the
  same surface.
- `docs/development/process-notes.md` — CLAUDE.md serves this
  role today. Earn a separate doc when the day-to-day
  workflow accretes detail that doesn't fit the CLAUDE.md
  template's "Process" section.
- `docs/development/threat-model.md` / `docs/security/` —
  SECURITY.md has the threat-model paragraphs inline today.
  Earn a dedicated `docs/security/` subtree when a future
  cycle has a multi-doc threat-model write-up (e.g., a kavach
  integration threat model, a multi-tenant deployment threat
  model).
- `docs/development/migration-*.md` — sigil has been on a
  semver-disciplined release cadence with breaking changes
  documented in CHANGELOG. Earn when a major version cut
  requires its own migration narrative.
- `docs/development/performance.md` — `benches/history.csv`
  + benchmarks-rust-v-cyrius.md cover the perf surface.
  Earn a dedicated doc when the prose narrative gets long
  enough to outgrow the CHANGELOG entry.
- `docs/standards/` — every external standard sigil implements
  is cited inline in the affected module's header + indexed
  in `sources.md`. The standards themselves are external
  artifacts; sigil's not authoring any standards docs.
- `docs/compliance/` — N/A. No regulatory framework binds
  sigil today. CNSA 2.0 informs sigil's PQC inclusion but
  doesn't certify against sigil.
- `docs/faq.md` — no recurring questions yet (only-consumer
  loop is AGNOS; questions surface in the consumer repos'
  issues, not as sigil questions).
- `docs/index.md` / `docs/README.md` — **threshold crossed, decision
  outstanding.** The rule written here was "earn an index when the tree
  grows past ~60 files"; the tree now stands at **82 markdown files, 75
  of them under `docs/`** (38 of those are dated audit artifacts). README
  + the CLAUDE.md Docs pointer block still cover the landing surface, so
  this is flagged for the maintainer rather than actioned — either an index gets
  written or the threshold gets restated.
- `docs/articles/` — N/A. Sigil is a library, not a
  narrative-owning project.

When any of these are needed, the appropriate cycle's
documentation step (per CLAUDE.md § Work Loop step 8) is the
right place to add them — not a one-off doc-tree expansion.

---

## Programmatic gates (future)

The cyrius doc-health ledger maintains programmatic gates
(`_doc_size_currency_gate`, `_cap_drift_gate`, etc.) that
flag stale numeric claims. Sigil doesn't have these yet; the
3.4.1 sweep and this 3.12.2 sweep both flushed the version-number
drift manually — which is the second time the same drift class
has been caught by hand.

**Shipped (DONE)**: the **buried-deferral gate** is now enforced
natively by `cyrlint` (every AGNOS repo) — any untracked deferral
must cross-reference a CHANGELOG / issue / roadmap entry or carry
`#skip-lint` (the 2 `\uXXXX` false positives in `src/policy.cyr`
are suppressed). It was never a sigil-local script; superseded the
manual 3.7.7 buried-deferral sweep.

Candidates for future programmatic gates:

- **Assertion-count drift gate**: `state.md`'s "Total assertions:
  **1661**" cross-checked against `for t in tests/tcyr/*.tcyr;
  do cyrius test "$t"; done`. **No correction term** — as of 3.12.0 the
  3 `*_verify_full.tcyr` summaries survive a pipe/redirect, so the
  scripted grep-sum already covers all 64 files and adding their 44
  back would double-count (that correction applied pre-3.12.0 only).
  A gate should pin that fact so the caveat doesn't get re-introduced.
- **`.tcyr` file-count drift gate**: `state.md` + README carry the
  raw `ls tests/tcyr/*.tcyr | wc -l` count (**64** as of 3.12.2; the
  four added since 3.9.7 are `authenticode`, `efi_sigdb`, `blake2b`,
  `argon2`). A gate would pin the counting basis (`ls`-count, not a
  hand-maintained tally) and stop the tree-vs-doc drift from recurring
  each release.
- **Module-list drift gate**: `cyrius.cyml [lib].modules`
  cross-checked against `ls src/*.cyr` (this sweep caught
  `pem.cyr` missing from the dist bundle — a programmatic
  gate would have flagged it earlier). Currently clean: 65 modules
  vs 66 `src/*.cyr`, the difference being the `src/lib.cyr` umbrella.
- **Dist-version drift gate**: every `dist/*.cyr`'s `# Version:` header
  cross-checked against `VERSION`. CI has a stale-dist gate on the
  bundle content; a header check across all **14** bundles would catch a
  partial regen (one profile re-folded, the rest left behind) that a
  content diff on `dist/sigil.cyr` alone would miss.
- **Audit-cadence gate**: every released version has a matching
  `docs/audit/` artifact. Would have flagged the 3.10.0 → 3.12.1
  gap (six releases, no audit doc) as it opened rather than six
  releases later.
- **README test-count drift gate**: README's test-count claim
  cross-checked against `state.md`.

When a sweep catches the same drift class twice, file the gate
in `programs/check.cyr` (or wherever sigil's pre-release
verification lives).
