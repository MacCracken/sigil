# Sigil Roadmap

Forward-looking work only. For shipped items and per-version detail see
[CHANGELOG.md](../../CHANGELOG.md) and [state.md](state.md) ("Recently
shipped").

## Outstanding work

**3.13.11 — the cyrius W2 stdlib wave (pin 6.7.5) — shipped the planned scope; the rest of what
that survey found is placed here for later** (the cyrius roadmap's *W2* table, 2026-10-08; nothing
below gates the 6.7.6 refold). Each item is the maintainer's to place:

- [ ] **SHA compression-frame residue under HMAC / HKDF** — item (b) of "Dead-stack and register
      residue" below; (a) and (c) closed at 3.13.11.
- [ ] **An "every test compiles for agnos" CI gate** — see "Open — the maintainer's call" just
      below; since 3.13.11 only `lazy_init_race` / `cbank_main_lane` stand in its way.
- [ ] **Real-hardware rows for 3.13.11's new tests.** `secret_epilogue`, `sha_oneshot_wipe` and the
      new `privkey` / `pem` groups ran on x86_64 and under qemu-aarch64 only; run them on the pi,
      ecb, ach and cass with the three cass checks of "After the 6.6.6 pin" below.
- [ ] **IMA `policy_loaded`** — the open LOW below; needs a host with IMA enabled.
- [ ] **sakshi's static data in sigil's own builds (found at 3.13.12).** 3.13.12 took the bundle
      under the compiler's 131,072 B `large static data` advisory (105,520 B), but the smoke build
      and seven of the 88 tests still print it (174,880 B for the smoke build): `lib/sakshi.cyr`
      brings 69,216 B (two 4096-element ring buffers), `[deps].stdlib` prepends it to every
      `cyrius build` / `cyrius test` here, and 83 tests include it themselves, while no `src/`
      file uses it (only `x509_offdiag.tcyr` calls it). Consumers of `dist/sigil.cyr` never get it.
      Options: drop it from `[deps].stdlib` and the tests that do not use it, or leave it.
- [ ] **Cyrius-side, tracked here:** `cyrfmt` refuses `dist/sigil.cyr` for size (cyrius
      `programs/cyrfmt.cyr` `_MAX_FILE`; proposed as a cyrius 6.7.6 stretch item), and `#derive(Serialize)`
      cstring fields (the hand-rolled serializer item below).
- [ ] **Public names that collide with other repos' public names.** `is_syscall_err`,
      `result_print_err` and `wrap_syscall` (`src/sys_error.cyr`) are also defined by agnodrm's
      `src/error.cyr`, and `_hex_nibble` (`src/hex.cyr`) by agnostik's `src/types.cyr`; a program
      linking both gets two bodies for one name. Renaming sigil's is a public API change (a minor,
      with consumer notes); found by the W2 survey, not yet triaged.
- [ ] **`_pem_init` does not check its three init-once allocations** (`src/pem.cyr`, the base64
      table and the two marker buffers; 256 + 27 + 25 bytes). A refusal there stores through
      address 0 on the first PEM call — the same fail-closed crash class 3.13.11 removed from the
      per-call scratch. Found in passing at 3.13.11.
- [ ] **`sha512()` wipes its context with a byte-wise `memset`** (208 bytes, ~300 ns per call on
      the dev host); `sha256()` / `sha384()` use `_sigil_wipe64` since 3.13.11 (+24 / +35 ns).
      A one-line performance change, to be measured before it is claimed.
- [ ] **3.14.0** (below) also takes, by the W2 plan: `const` tables, `bool` predicates (both
      raise the toolchain floor to cyrius 6.7.x, so they wait for the minor), and a constant-time
      review that checks whether RSA *signing* (`rsa_pkcs1v15_sign_*` / `rsa_pss_sign_*`,
      `src/rsa.cyr`) reaches the data-dependent carry branches in `src/bignum.cyr` with secret
      operands — `bn_add_assign`'s `c1` / `c2` and `_bn_mont_mul`'s `c1` / `c2` / `c3`, `d0`,
      `e1` / `e2`, `f`. Unverified.
- [ ] **The maintainer's-call lists** below ("Named at 3.13.6", "Named at 3.13.8", the
      gated / parked backlog) are unchanged by 3.13.11 through 3.13.13.

**The cyrius 6.6.13 follow-ups and the pin and `/tmp` items the 3.13.8 review named shipped in
3.13.9** (pin 6.6.14; the fork-per-trial threading tests restored on macOS; tests and fuzz harnesses
in a private per-run directory) — see CHANGELOG `[3.13.9]`. The `lib/math.cyr` re-vendor that the 6.6.13
follow-up asked for did not apply: sigil never vendored `math` (not in `[deps].stdlib`, included
nowhere). Its premise that x86 macOS, Windows and agnos run threads inline was half wrong — Windows
threads are real, though cyrius 6.6.14's `lib/thread_win.cyr` sets `THREADS_CONCURRENT = 0` —
so `tests/threads.cyr` measures instead of trusting that 0 (`lazy_init_race`, and `mldsa_kat`,
whose barrier group had hung on Intel macOS). The review of that pass also shipped in 3.13.9: the
scratch helper's bare file syscalls (which broke eleven tests' agnos build) replaced with
`lib/io.cyr`'s `x*` set and a CI scan for the class, `secureboot_tools` on PE, the
fixed-`/tmp` scan's exemptions pinned to single lines, and the planted Windows run of
`rooted_paths` checked in as `scripts/cass-rooted-paths.sh`.

**Open — the maintainer's call, named here so it is not buried (found by the 3.13.9 review
pass):** two tests still do not compile for agnos — `lazy_init_race` / `cbank_main_lane` (their
fork-per-trial reaper calls a three-argument `sys_waitpid` with `WNOHANG`, which agnos lacks;
since 3.13.6). `errno_peer`, the third through 3.13.10, compiles since 3.13.11 moved it off the
raw `SYS_FCNTL` pair onto the stdlib's `fd_set_nonblocking` (checked with `cyrius build --agnos`
over every `.tcyr` under the 6.7.5 pin: these two fail, the other 85 compile; 3.13.13's
`subprocess_closed_std_fds` compiles too, its rows replaced there by the verbs' refusal). No CI step compiles the
tests for agnos — the 3.13.9 scan greps the file-syscall class only — so an agnos ABI slip
outside that class stays invisible until someone builds for agnos. Options: guard the two
reapers with a named agnos SKIP (agnos runs thread bodies inline, so `lazy_init_race` already
skips there at run time) and add an "every test compiles for agnos" CI step; or leave agnos
test builds ungated.

**One scheduled cycle — [3.14.0, retire `cbank()`](#planned--3140--retire-cbank)
— plus parked / gated / verification-only items.** The 3.6 TLS arc,
the 3.7 perf cycle, and the 3.8 / 3.9 thread-safety + decomposition cycles have
all shipped — see "Closed cycles" below + [CHANGELOG](../../CHANGELOG.md).
**As of 3.9.7 every reachable concurrent crypto path is race-free**
([ADR 0007](../adr/0007-auto-banking-for-concurrent-tls.md)) — the
concurrent-TLS-handshake crash (3.9.6) and the full thread-safety banking (3.9.7)
are done; see the **3.9** closed-cycle entry below. **3.12.3–3.12.9 then went
further and took the whole asymmetric stack off banking altogether**, after two
authentication bypasses traced to shared lanes; 3.14.0 finishes that for the
symmetric/EC scratch.

### Planned — 3.14.0 — retire `cbank()`

**Status: scheduled, not started. Assigned the 3.14.0 minor; date TBD.**
**Re-slotted from 3.13.0 by the maintainer on 2026-09-23.** 3.13.0 became the
toolchain-6.6.6 + `defer`-repair + raw-syscall + security-fix release instead;
this cycle moved one minor later, scope and method unchanged.

3.12.9 localised the whole **asymmetric** stack — RSA sign + verify, PSS, and the
bignum engine — so no signature path uses a lane any more. This cycle finishes
the job on the **symmetric and EC** scratch and then deletes the mechanism.

**Scope: 188 `cbank()` sites across 28 files** (as scheduled; `trust`'s one site,
`hash_file_into`, was localised at 3.13.12).

| Group | Modules |
|---|---|
| Hashing | `sha256`, `sha512`, `sha384`, `sha_ni`, `blake2b` |
| MAC / KDF | `hmac`, `hmac_sha384`, `hkdf`, `hkdf_sha384`, `tls12_prf`, `argon2` |
| AEAD | `aes_gcm`, `chacha20`, `poly1305` (3.13.14: one-shot + `_into` stack-local; the handle-less trio holds a pool lane per stream), `chacha20poly1305` (lane-free since 3.13.14) |
| EC | `ecdsa_p256`, `ecdsa_p384`, `ecdsa_sign`, `ed25519`, `x25519`, `bigint_ext` |
| Consumers | `authenticode`, `verify` (`trust` done at 3.13.12) |
| Mechanism | `crypto_scratch` (deleted last) |

**Why it is worth a minor bump**

- **Removes the lane pool's ceiling from the library outright.** Until 3.13.14 that
  was 63 LIFETIME crypto threads (`_crypto_next_bank` had no decrement, so a lane was
  held for a thread's life and wrapped onto a live thread's); 3.13.14 made lanes a
  pool taken only while used, so the ceiling is now 64 lane-scoped operations at once
  (the 65th is refused). With no lanes there is no ceiling and no refusal.
- **Retires `crypto_banks_exhausted()` / `crypto_banks_claimed()`** (added 3.12.9
  as the detection half) — with no lanes there is nothing to exhaust. Removing a
  public API is why this is a **minor**, not a patch.
- **Reclaims most of the remaining 785,408 B of static data.** Every banked
  global costs **8×** its declared size — see
  [note 003](../architecture/003-global-arrays-are-eight-bytes-per-element.md).
  RSA + bignum alone gave back 9.53 MiB.
- **Deletes a whole class of defect.** Both authentication bypasses in the 3.12.x
  line (v1.5 at 3.12.3, PSS at 3.12.6) and the near-miss on the Bellcore guard at
  3.12.9 were the same shape: two operands of one decision sharing a lane. No
  lanes, no shape.

**Method — do not shortcut this**

- **Bites per module, never a sweep.** Each bite: localise → run that module's
  `.tcyr` → add or extend a pinned-lane race detector → **mutation-prove it**
  (re-bank one buffer, confirm the test goes red) → move on. This is the pattern
  3.12.9 used on the sign path and it is the only reason the Bellcore hazard was
  caught rather than assumed absent.
- **Check the 122,880 B per-fn cumulative stack budget on every bite.** If the
  compiler warns `array local over the per-fn frame budget gets STATIC storage`
  (cyrius 6.6.5+; it was `note: oversized array local kept in shared global`), that
  buffer did *not* localise — that note is the only reliable signal (quirk #1).
  The EC modules are the risk here: `ecdsa_p256` alone has ~100 buffers.
- **Preserve zeroization semantics.** Per-lane wipes become per-call wipes on
  every return path, at declared buffer width. Watch for scrub functions left
  pointing at deleted globals — 3.12.5 shipped exactly that with
  `_bn_modrem`/`_bn_modn1` and it went unnoticed for four releases.
- **Re-measure the signers' stack burns** (`_ECS_BURN_P256` / `_ECS_BURN_P384` in
  `src/ecdsa_sign.cyr`, 128 / 160 KB at 3.13.8). The signing call tree reaches
  ~82 / ~115 KB only because the HMAC_DRBG, HMAC and SHA scratch is banked 64
  ways; once it is not, shrink the burns to the new depth plus margin.
  `ecdsa_sign.tcyr` "zeroisation" fails if the tree outgrows them, so the check
  is mechanical (architecture note 004).
- **`crypto_scratch.cyr` goes last**, once nothing references it.

**Prerequisite:** CLAUDE.md's closeout pass runs before any minor bump and ships
as the **last 3.13.x patch** — full suite, benchmark baseline vs
`benches/history.csv`, dead-code audit, stale-comment sweep, security re-scan,
downstream check, docs sync, clean build. **Ran at 3.13.2** — see CHANGELOG `[3.13.2]`.

**Exposure (corrected at 3.13.14).** This paragraph said a lane collision in
symmetric/EC scratch "yields a corrupted digest or a failed handshake — fail-closed
noise, not a forged accept". It did not hold: the streaming Poly1305 state was a
module-global lane, and on a shared lane ChaCha20-Poly1305 accepted forged records
with an all-zero tag, and ECDSA verify rejected every genuine signature (cyrius's
CYRIUS-2026-0040). 3.13.14 fixed it at the cause: the AEAD's Poly1305 state moved onto
its own frame, and lanes became a pool (`src/crypto_scratch.cyr`) taken only while a
thread uses one, so no two live threads share a lane. The module-global lane state
left — the ECDSA P-256 / P-384 verify scratch and the handle-less Poly1305 trio — runs
in lane scopes that refuse when the pool is empty. A banked FUNCTION-SCOPE array is per
call since cyrius 6.3.15 (CLAUDE.md quirk #1) and needs no lane. The rest of this cycle
is correctness, footprint and API-surface work.

**Verification follow-up**

- [ ] **Windows entropy (3.7.15) — `cass` acceptance + cyrius `tls_native`
      re-fold.** sigil-side is **DONE and runtime-verified**: cross-compiled to
      Windows PE (`cyrius build --win`) and run under wine (ProcessPrng) —
      `random.tcyr`, `ed25519.tcyr`, and `programs/win_entropy_probe.cyr` (the
      consumer `dist` + opt-in-libs shape) all exit 0 with fresh, unique entropy +
      a working ed25519 keygen; the same probe is green on Linux. Residual is **NOT
      sigil source work**: a real-Windows (`cass`) confirmation run, and the
      cyrius-owned `tls_native` client-nonce half (re-fold `lib/sigil.cyr` +
      re-verify the native-TLS handshake). Archived issue:
      [`…windows-entropy…`](issues/archive/2026-06-15-sigil-windows-entropy-not-via-getrandom.md).

**Decomposition follow-up (post-3.8.1)** — the (P2) trust-API-in-`dist` item
**shipped at 3.9.0** (105 trust fns now bundled; see the 3.9 closed-cycle entry).

- [ ] **Retire the interim `src/sysinfo.cyr` (uname)** when the sysinfo value-add
      lands in cyrius's syscall layer (decomposition decision 1) — switch
      `secureboot_core` to cyrius's portable uname. Part of the `agnosys → agnodrm`
      decomposition (plan: `agnosys/docs/development/2026-06-18-agnosys-to-agnodrm-decomposition-plan.md`).

**Named at 3.13.6 — awaiting the maintainer's call** (CLAUDE.md: nothing deferred without
sign-off). 3.13.6 fixed the three sigil-side defects behind cyrius's 2026-09-30 TLS issues;
these were left out of it, and each is the maintainer's decision:

- [ ] **ECDSA P-521.** The one root in a stock trust store that sigil still refuses at
      parse: e-Szigno TLS Root CA 2023 (Microsec, secp521r1 / ecdsa-with-SHA512). 3.13.6
      made the seven RSA roots that failed alongside it install (four sha512WithRSA, three
      self-signed sha1WithRSA); this one needs a curve sigil does not have — a feature
      (field arithmetic, point ops, verify, SPKI parse, tests), not a repair. Planned on the
      cyrius side for 6.6.13: a count of the roots a bundle load skipped, so this one is
      at least visible.
- [ ] **Residual, x86 kernels without FSGSBASE (before Linux 5.9).** There the thread
      pointer cannot be read, so `crypto_tls_main_init` falls back to tid == pid and the
      main thread still installs a fresh thread-local block even if the program had
      installed one itself — replacing it, as every release before 3.13.6 did. Fixable only
      with a thread-pointer read that needs no FSGSBASE (`arch_prctl(ARCH_GET_FS)`, i.e. a
      second raw-syscall exception, or a stdlib wrapper for it).
- [ ] **Residual, `fork()` during a first-use build.** A process that forks while another
      thread holds a lazy-init claim (state 1) gives its child a table that will never be
      published: a child that then uses that table spins forever. Inherent to the
      claim/publish shape (the five 3.13.1 inits had it already; 3.13.6 extends the shape to
      all of them). Exposure: a multi-threaded process that forks during its very first
      crypto calls and runs sigil in the child without exec.

**Named at 3.13.8 — awaiting the maintainer's call** (performance only; nothing
is broken without them). 3.13.8 added ECDH on P-256 / P-384 and moved ECDSA
signing onto the constant-time engine `src/ec_ct.cyr`; these two levers were
measured but not taken:

- [ ] **A constant-time fixed-base comb for k·G / d·G.** Keygen and signing run the
      engine's variable-base window with P = G, rebuilding the 15-entry table and
      doubling 252 / 380 times per call. A precomputed comb over G with the same
      full-table masked lookup would need no doublings: roughly 4x faster keygen
      and signing (P-256 keygen ~2.6 → ~0.6 ms on the x86_64 dev host), for
      ~98 KB (P-256) + ~221 KB (P-384) of tables built on first use. A TLS ECDHE
      handshake pays one keygen and one shared secret, so the handshake gain is
      ~40% of its EC cost.
- [ ] **An aarch64 `UMULH` for `_nmul64_hi`.** On aarch64 the high half of every
      64×64 product is the branch-free 32-bit-halves software form (four
      multiplies plus adds). The engine runs ~1.8x slower on ecb (Apple M5 Pro)
      than on the x86_64 dev host; the pi pays more. A one-instruction `asm{}`
      leaf (the `src/mul64.cyr` pattern) would remove most of that, if cyrius's
      aarch64 `asm{}` supports the needed parameter loads.

**Named at 3.13.8 by the review of the first draft — awaiting the maintainer's call:**

- [ ] **Dead-stack and register residue outside the secret-scalar entry points.** 3.13.8 makes
      `ecdsa_p*_sign` and `ecdh_*` leave nothing behind; elsewhere:
      (a) ~~every other `secret var` function (Ed25519, X25519, HKDF, key parsers) has its return
      registers spilled below its frame by the cyrius defer walker~~ — **closed at 3.13.11**:
      cyrius 6.6.15 clears the save area, `tests/tcyr/secret_epilogue.tcyr` proves it under the
      6.7.5 pin, and quirk #10 is lifted (architecture note 005);
      (b) **open — the one item left here:** HMAC / HKDF called outside the signers wipe their
      context and inner hash, but the SHA compression frames below them (the software message
      schedule `W`, the working variables, a finalize temporary such as its last state word) are
      not wiped per call. The choice is a per-call wipe in the compression functions (a cost on
      every hash) or burns at the HKDF / TLS PRF entry points — the maintainer's call;
      (c) ~~`hmac_sha256` with a key longer than 64 bytes (`hmac_sha384`: 128) leaves the hashed
      key's SHA state in the one-shot `sha256()` / `sha384()` dead frame~~ — **closed at
      3.13.11**: both one-shots wipe their context as `sha512()` does
      (`tests/tcyr/sha_oneshot_wipe.tcyr`).

**Backlog — gated / parked** (open, but not actionable until the gate lifts)

- [ ] **EC scalar-mult ≤ 10 ms — DECISION NEEDED: the target is now met.**
      **Changed at 3.12.2 and awaiting the maintainer's call.** ADR 0006 closed this
      2026-06-16 as "not reachable with current approaches", naming a hand-written
      asm multiply as an exotic lever *"gated on the upstream cyrius `asm`-block
      global-symbol pseudo"*. **That gate turned out not to exist** for a leaf
      function — `param_load` + raw opcode bytes is enough, and a plain `MUL r/m64`
      needs neither MULX nor ADX. 3.12.2 shipped it (`src/mul64.cyr`) and
      `ecdsa_p256_verify` measures **9.732 ms**, against 10.539 ms on the same host
      at the same pin — **below the 10 ms target**.
      **ADR 0006 was deliberately NOT closed by that**: the crossing is narrow
      (~7 %) and single-host, and the disposition was the maintainer's decision, so it
      should not be inherited from a performance side-effect. Open question is
      therefore: *declare the target met, re-measure on a second host first, or
      set a new one?* See [ADR 0008](../adr/0008-native-asm-multiply-and-public-modexp.md).
      Remaining unexplored levers if a new target is set: a full `asm{}` CIOS inner
      loop, a batched-affine GLV endomorphism, or a redesigned doubling.

- [ ] **Switch hand-rolled JSON serializers to `#derive(Serialize)`** once
      cyrius's `#derive(Serialize)` supports cstring-pointer fields.
      `certpin_info_to_json` (`src/certpin_core.cyr`) and `dmverity_status_to_json`
      (`src/dmverity.cyr`) are hand-rolled *only* because the derive macro cannot yet
      emit cstring-pointer fields; drop the hand-rolled paths and re-`#derive` the
      types when the toolchain gains it. (Until 3.13.2 this item named only the first.)
      Gated on cyrius. Re-check on each toolchain bump.

- [x] ~~**Retire the per-thread bank-indexing workaround** if cyrius gains a
      native thread-local *array* qualifier (`threadlocal var X[N]`).~~
      **SUPERSEDED — no longer gated on anything.** This was parked because the
      3.6 bank scheme "exists only because `var X[N]` is a static function-scope
      global". **That premise is false as of cyrius 6.3.15**, which routed array
      locals to per-thread stack slots — a plain function-local array is already
      the thread-local array this item was waiting for, as 3.12.3–3.12.9 proved
      across the entire asymmetric stack. No `threadlocal` qualifier is needed.
      Folded into **[3.14.0](#planned--3140--retire-cbank)**, which retires
      `cbank()` and deletes `src/crypto_scratch.cyr` outright.

- [ ] **Scatter-store for the fixed-base comb** (cache-timing) — **parked;
      currently MOOT.** Would distribute the comb's affine entries (64 B since
      3.7.16, not the old 128) across cache lines so a same-host attacker can't
      recover the selected nibble. But `p256_scalarmul_base` only ever processes
      the **public** scalar `u1 = e·s⁻¹` (verify data); every secret scalar runs
      on the constant-time engine `src/ec_ct.cyr` since 3.13.8 and never
      touches the comb — so this protects an already-public value. (This line
      said until 3.13.8 that the signing nonce "stays on the CT ladder
      `pt_scalarmul`": that ladder was the public-scalar one, and the signer's
      own ladder ran on variable-time field arithmetic — CHANGELOG [3.13.8].)
      Becomes relevant only if a secret scalar ever reaches the comb AND the
      deployment goes multi-tenant. Kept parked, not dropped.

- [ ] **CLMUL-assisted GHASH** — **the gate is weaker than recorded; re-scope.**
      This was parked as "gated on the cyrius `asm`-block global-symbol pseudo"
      ([filed upstream](https://github.com/MacCracken/cyrius/blob/main/docs/development/issues/2026-05-21-asm-block-global-symbol-pseudo.md)).
      3.12.2's `src/mul64.cyr` showed a leaf `asm{}` block needs no such pseudo, so
      the question is now whether *GHASH specifically* needs global-symbol access
      (it may, for a precomputed H-table — unlike a leaf multiply, which needs
      none). Not yet investigated. This item was written when AES-GCM 1 KB sat at
      ~690 µs with a bit-by-bit GF(2^128) GHASH; 3.13.0's branch-free word-wide GHASH
      took it to ~66 µs (`v3.13.0-closeout`: 65.577 µs), so the win left for
      PCLMULQDQ/VPCLMULQDQ is much smaller than it was. Same byte-encoding pattern as
      the SHA-NI/AES-NI dispatchers.
      **Unlike the multiply, PCLMULQDQ IS an optional ISA extension**, so it needs
      the full CPUID probe + self-test + dispatch machinery that `mul64.cyr` was
      able to skip.

**Opened by 3.12.2** (named here so they are not buried in a CHANGELOG entry)

- [ ] **UEFI Secure Boot firmware-interop gate** — boot a sigil-signed EFI under
      OVMF with AGNOS-owned PK/KEK/db enrolled. The *only* remaining item from the
      now-archived
      [`authenticode-pe-signing`](issues/archive/2026-07-03-authenticode-pe-signing.md)
      issue (P1–P4 all shipped: 3.10.0, 3.11.1, 3.12.2). Needs key-enrollment
      tooling not present on the dev host; sigil-side work is complete and
      openssl-validated. **Moved here from the issue file so it survives archival.**
- [ ] **`benches/history.csv` has no 3.10 / 3.11 rows.** Those runs were never
      recorded, and fabricating them would corrupt the history, so the gap is left
      honest. 3.12.2 rows are present. Fill forward only.
- [ ] **One standing `cyrlint` line-length warning, deliberately exempted.**
      `src/mldsa_ntt.cyr:43` exceeds 120 characters — it is the 2048-char
      `_mldsa_zetas_hex` NTT twiddle-factor constant, and
      `.github/workflows/ci.yml` carves it out by name (the `src/aes_gcm.cyr`
      FIPS 197 S-box arm beside it was dropped at 3.13.11: cyrlint no longer
      warns on that file). The CI comment states the exit
      condition: drop the carve-out and add an inline allow **when cyrius
      cyrlint gains a per-line `# cyrlint: allow line-length` annotation**.
      Until then, splitting the literal would be strictly worse. Not a defect.
      *(3.12.2 cleared the other two: the three raw `sys_open` sites in
      `src/secureboot_core.cyr` now go through `io.cyr`'s namelen-bridged
      `xopen` / `file_exists`, and an untracked-deferral false positive in
      `src/crypto_scratch.cyr` — "not yet allocated" describing a sentinel —
      was reworded rather than `#skip-lint`-suppressed.)*
- [ ] **A full `asm{}` CIOS inner loop** for `_bn_mont_mul` — would remove the
      per-product call overhead and the `_bn_m64` memory round-trip that 3.12.2's
      leaf multiply still pays. Deliberately not scoped in 3.12.2: substantially
      larger audit surface on the most correctness-critical loop in the library,
      for a fraction of the remaining win. Only if a consumer needs it.

**Opened by 3.12.9** — the `cbank()` retirement is scheduled as its own cycle;
see **[Planned — 3.14.0](#planned--3140--retire-cbank)** above.

**Opened by 3.12.8** (named here so they are not buried in a CHANGELOG entry)

- [ ] **Catch-up audit for 3.12.3 → 3.12.7 — five releases filed no audit report.**
      CLAUDE.md § "Security Hardening (before release)" is unconditional, and the
      lapse spans **3.12.6, which fixed an RSA-PSS authentication bypass**.
      3.12.8's audit
      ([`2026-08-14-3.12.8-err-namespace-toolchain-audit.md`](../audit/2026-08-14-3.12.8-err-namespace-toolchain-audit.md))
      re-established the practice but **explicitly does not cover that range**.
      Whether to run a retroactive pass is not decided here.
- [x] ~~**`cyrius.lock` no longer self-refreshes — sigil has zero git deps.**~~
      **CLOSED at 3.13.2 — fixed upstream in cyrius 6.6.4; sigil now gates on it.**
      The complaint was that `cmd_deps_lock()` wrote the lock only when `cyrius deps`
      copied a git dep, so a stdlib-only project's lock drifted on every toolchain bump.
      cyrius 6.6.4 changed both halves: the lock carries a `cyrius <pin>` trailer and is
      re-written when the pin changes, and under an unchanged pin `cyrius deps` refuses a
      stdlib leaf whose snapshot hash disagrees with the lock (it compares against the
      pinned snapshot, not `lib/`). Checked on sigil's own manifest in a scratch copy: a
      pin change re-locked by itself (17 hashes moved); a one-digit edit to the lock made
      `cyrius deps` exit 1 naming both hashes, without re-locking; a one-byte edit to a
      `lib/` file failed `cyrius deps --verify`. CI's build job and `scripts/check.sh`
      now run `cyrius deps --verify`.
- [ ] **3.12.7's CHANGELOG assertion count (1,730) does not reproduce.**
      Measured at 3.12.8 two independent ways — `scripts/check.sh` and CLAUDE.md's
      canonical per-file `cyrius test` loop — both give **1,665 across 65 files**,
      and no test was removed. Recorded so the number is not silently carried
      forward; worth one pass to confirm nothing regressed at 3.12.3–3.12.7
      rather than being miscounted.

**Possible future surfaces** (consumer-demand-gated)

- [ ] **ML-KEM-768** (PQC KEM) — belongs in a sibling `kem.cyr` if an
      AGNOS consumer needs key agreement. (ML-DSA-65 PQC sign ships
      default-on since 3.7.6.)

**Towards v4.0** (decided, not scheduled)

- [ ] **Remove the heap-allocating trust constructors** — `verification_result_new`,
      `trusted_artifact_new`, `trust_check_new`. Decided at 3.2.0 (CHANGELOG `[3.2.0]`,
      "Deprecation note (4.0 target)"): they stay for backward compatibility, and 4.0 removes
      them in favour of in-place scratch-slot writes (the `_init`-into-slot pattern).
      `src/verify.cyr` points here from above `sv_verify_artifact`. This section had dropped
      out of the roadmap, which left that pointer dangling and the deferral untracked;
      restored at 3.13.2. No 4.0 is scheduled.

**Open audit findings — one LOW.** L23 from the 3.13.0 list: `ima_get_status`'s
`policy_loaded` may read backwards on kernels built without `CONFIG_IMA_WRITE_POLICY`. It
needs a host with IMA enabled before the logic changes — the dev host's kernel has
`CONFIG_IMA` unset. See
[`issues/2026-09-23-ima-policy-loaded-needs-ima-host.md`](issues/2026-09-23-ima-policy-loaded-needs-ima-host.md).
The rest of that list was fixed at 3.13.1. Earlier: 3.12.2's audit found 1 HIGH (the
`authenticode_pe_sign` pad-in-hash defect), 1 LOW and 4 hardenings — **all fixed
in the same release**, none carried forward. See
[`docs/audit/2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md`](../audit/2026-07-30-3.12.2-asm-multiply-authenticode-verify-audit.md).
The audit floor was **cleared at 3.7.3**
(4 genuine per-call-drift LOWs resolved via the `_into` caller-scratch
API; 4 reclassified as correct init-once singletons). See state.md
"Audit floor".

## Closed cycles

Per-version detail in [CHANGELOG.md](../../CHANGELOG.md); per-cycle
audits in [`docs/audit/`](../audit/).

- **3.12 — password hashing, then the perf + Authenticode-verify cycle.**
  3.12.0 BLAKE2b (RFC 7693) + Argon2id/i/d (RFC 9106), verified against the RFC
  9106 §5 vectors and OpenSSL 3.6's providers. 3.12.1 moved the crypto-bank
  thread-local slot onto cyrius's slot allocator. **3.12.2** landed the native
  `asm{}` 64×64→128 multiply (`src/mul64.cyr`, [ADR 0008](../adr/0008-native-asm-multiply-and-public-modexp.md),
  [note 002](../architecture/002-native-asm-multiply.md)), the public-exponent
  `bn_mont_modexp_pub`, Authenticode **verification** + the P-256 signer (closing
  P4), and a HIGH-severity fix to `authenticode_pe_sign`'s hash range. RSA verify
  2.78×, RSA sign 1.70×, Ed25519 verify 1.25×; `ecdsa_p256_verify` crossed below
  ADR 0006's parked 10 ms. Toolchain 6.4.65 → 6.5.3.
- **3.11 — UEFI Secure Boot enrollment.** `src/efi_sigdb.cyr`:
  `efi_signature_list_from_cert` (byte-identical to efitools'
  `cert-to-efi-sig-list`) + `efi_auth_from_esl` / `efi_time`, i.e. P3 of the
  Authenticode arc.
- **3.10 — native UEFI Authenticode PE signing.** `src/authenticode.cyr`: a DER
  encoder, PKCS#7 `SignedData`, `SpcIndirectDataContent`, the PE Authenticode
  hash, and the attribute-cert-table embed — the sovereign `sbsign`. P1 + P2 of
  the Authenticode arc.
- [`3.0-scope.md`](3.0-scope.md) — 3.0 cycle.
- [`3.2-scope.md`](3.2-scope.md) / [`3.2-tee-arc.md`](3.2-tee-arc.md) —
  3.2.0 + the 3.2.x TEE attestation sub-arc.
- **3.4** — TEE attestation completion (PEM decoder, SGX/TDX/SEV-SNP
  `*_verify_full`, x509 P-384 SPKI).
- **3.5** — modern AEAD + key agreement + the first cyrius-native-TLS
  crypto: Poly1305 / ChaCha20 / ChaCha20-Poly1305 / X25519,
  HMAC-/HKDF-SHA384, AES-128-GCM, EC + Ed25519 private-key parsers,
  ECDSA P-256/P-384 deterministic signing.
- **3.6 — cyrius-native-TLS arc (CLOSED at 3.6.8)** — parallel batch
  verify (mutex drop via per-thread crypto banks, 3.42×); TLS 1.2 PRF;
  the full RSA PKCS#1 v1.5 **and PSS** surface on a new general
  bignum/modexp engine (constant-time Montgomery ladder + base blinding
  + CRT + verify-after-sign); RSA + P-384 x509 chain-link verify;
  Montgomery-on-verify (3.43×); `pem_decode_privkey`→RSAK; AES-128 seal
  keys. Closed out at 3.6.8 (Closeout Pass + the overdue 3.5.6 audit doc
  + un-burying three hidden deferrals). Issue cross-walk:
  [`issues/archive/2026-05-28-cyrius-tls-arc-full-audit.md`](issues/archive/2026-05-28-cyrius-tls-arc-full-audit.md)
  (all five line items delivered).
- **3.7 — perf + x509 (CLOSED at 3.7.17)** — Solinas reduction for P-256
  (3.7.0, verify 147→26 ms, 5.65×) and P-384 (3.7.1, 339→55 ms, 6.21×);
  AES-GCM arbitrary-length IVs (3.7.2, SP 800-38D §7.1); the
  caller-scratch `_into` API + **audit-floor clear (8 → 0)** (3.7.3);
  x509 off-diagonal ECDSA **parse**-side fix (3.7.4, SSL.com Root ECC
  class) and the **verify**-side closer (3.7.5, all four hash×curve
  combos — P1 complete); toolchain pin 6.0.62 → 6.0.87 (3.7.5);
  **PQC-default** — ML-DSA-65 default-on, gate dropped now the 6.0.87 cap
  allows it (3.7.6); the **buried-deferral sweep** — genuine deferrals
  surfaced to the Backlog, stale comments marked shipped, false positives
  reduced to a `\uXXXX` allowlist (3.7.7); the **cyrius-6.1.20 bundle-
  consumer SIGILL fix** — README now documents the four required opt-in
  stdlib includes (the real root cause), plus the belt-and-suspenders NI
  `param_load` structural fix + pin 6.0.87 → 6.1.20, **and the EC
  scalar-mult speedup** — fixed-base comb for `u1·G` + windowed `u2·Q`
  (verify-only), `ecdsa_p256_verify` 24.7 → 11.6 ms (2.13×) /
  `ecdsa_p384_verify` 54.6 → 26.3 ms (2.08×) (3.7.8); the **attestation
  cert-pointer-array byte-vs-slot OOB fix** + pin → 6.2.1 + `json`/`bigint`→`bayan`
  (3.7.13); a toolchain/dependency refresh, pin → 6.2.11 (3.7.14); the
  **Windows-entropy single-boundary fix** — all keygen/nonce/blinding (6 sites,
  incl. AGNOS-only `tpm_random`) routed through `_sigil_random_fill` / stdlib
  `random_bytes`, fail-closed, pin → 6.2.12 (3.7.15); and the **EC-squeeze levers**
  — inversion addition-chains + affine-comb mixed-add (3.7.16) and the `u2·Q`-window
  batch-inversion mixed-add + **Karatsuba `u256_mul_full`** (3.7.17), taking
  `ecdsa_p256_verify` 12.50 → **~10.9 ms** (~13% cumulative). **≤ 10 ms not reached
  (~10.9 ms floor; closed 2026-06-16 as not-reachable-with-current-approaches —
  ADR 0006; exotic levers parked to Backlog).** The buried-deferral gate is done
  (cyrlint-native) and the full bench re-run was captured at the 3.8.0 close; the
  Windows `cass` acceptance + cyrius `tls_native` re-fold are the only residual
  (verification-only, tracked in Outstanding).
- **3.8 — housekeeping bookend to 3.7.x (CLOSED at 3.8.1).** ChaCha20 + X25519
  per-worker banking (race-validated; plain `var` + per-lane wipe, not
  `secret var`); a backlog-accuracy sweep (TDX/SGX in-quote PCK walk found
  already-shipped; `bn_modexp` kept as the modexp test-oracle; scatter-store
  re-scoped MOOT/parked); the Windows-entropy issue archived after wine/ProcessPrng
  runtime verification; **3.8.1 dropped the `agnosys` dependency** (trust
  primitives internalized as `*_core.cyr` + `sys_error`/`sys_util`). See
  CHANGELOG `[3.8.0]`/`[3.8.1]`.
- **3.9 — trust-API in `dist` + concurrent-crypto thread-safety (CLOSED at 3.9.7).**
  **3.9.0** promoted the full trust API into `dist/sigil.cyr` (105 trust fns —
  TPM/IMA/SecureBoot/cert-pin/dm-verity/LUKS). **3.9.6** fixed the
  concurrent-TLS-handshake crash: `cbank()` now **auto-assigns** a per-thread lane
  (no `crypto_bank_set` call), `SIGIL_CRYPTO_BANKS` 8→64, with HKDF/HMAC/
  `ed25519_sign`/one-shot-SHA-2/AES-GCM/ChaCha-Poly banked + the NI self-test
  CAS-guarded ([ADR 0007](../adr/0007-auto-banking-for-concurrent-tls.md)).
  **3.9.7** completed the banking across **every reachable concurrent crypto
  path**: streaming Poly1305 (last `fl_alloc` gone), full ECDSA P-256/P-384
  sign+verify (incl. RFC 6979 DRBG + the DER wrappers + `*_warm` prewarm),
  bignum/RSA/TLS-1.2-PRF, and closed a pre-existing RSA-sign secret-residue gap.
  Security finding: `secret var X[N]` arrays are shared statics that race (fixed a
  latent DER-wrapper race). Audits `2026-06-29-3.9.6-…` + `2026-06-29-3.9.7-…`.
  See CHANGELOG `[3.9.0]`/`[3.9.6]`/`[3.9.7]`.

**Cyrius pin:** see `cyrius.cyml` `[package].cyrius` (the single source of truth).

---

## After the 6.6.6 pin (moved at 3.13.0) — open verification

The pin moved **6.6.4 → 6.6.6 at 3.13.0**. Everything that could be done on the
Linux dev host was done and is in the CHANGELOG; what remains needs other hardware
or other repos, and stays open until it runs.

Why it matters on Windows: before 6.6.6 a PE build's `O_APPEND` did not append (it
wrote from offset 0) and `O_TRUNC` did not truncate. So on every PE build
`alog_save()` overwrote the audit journal from the top, and a trust-store save
that shrank kept the old tail. The pin is the fix; no sigil source change was
needed for it. (Separately, 3.13.0 replaced the numeric open flags — `1089`,
`577` — with per-target `O_*` names, which fixed the same two writers on
**macOS**, where those literals meant `O_WRONLY|O_ASYNC|O_TRUNC` and
`O_WRONLY|O_ASYNC|O_CREAT`.) sigil is in mabda's and yukti's closure, so their
Windows builds carry these bodies too.

- [ ] **On `cass` only:** write an audit log, `alog_save()`, add events, save
      again; the file must **grow** and keep the earlier lines. A Linux run
      cannot show this regression.
- [ ] **On `cass`:** save a trust store, then save a **smaller** one over it; no
      trailing fragment of the larger file may survive (`sv_save_trust_store`).
- [ ] **On `cass`:** read a signed manifest off a read-only volume via
      `file_read_all` / `file_read_whole`; 6.6.6 stops PE requesting write access
      for a read, so this should now succeed.
- [x] ~~**Re-vendor into mabda and yukti** so their Windows builds pick up the fixed
      bodies.~~ **Closed at 3.13.11:** neither repo vendors sigil any more (no
      `lib/sigil*.cyr` and no lock row, checked at mabda `59b8534` / yukti `33b901e`),
      and both pin cyrius ≥ 6.6.18, whose own `lib/sigil.cyr` fold carries the fixed
      bodies.
- [ ] **`dist/sigil.cyr` fails `cyrfmt --check` for a size reason, not a
      formatting one.** At ~1.1 MB it is over cyrfmt's `_MAX_FILE`
      (`programs/cyrfmt.cyr:38`, 1,052,672 B) and cyrfmt refuses to read it; the
      13 per-profile bundles pass. The fix is upstream (raise the cap or stream);
      do not reformat sigil to chase it. Nothing in sigil's CI runs cyrfmt on the
      monolith.

## Recorded by cyrius 6.6.17 (2026-10-05) — for the next cyrius pin move

**Adopted at 3.13.11 (pin 6.7.5):** CI's smoke build dropped its `-D SIGIL_SMOKE` (the manifest's
`[build] defines` gives it; the binary is byte-identical with and without the flag). The bench job's
`CYRIUS_DCE=1` prefix is left as it is. The original note follows.

⛔ **Nothing to do until cyrius 6.6.17 is tagged and out.** Docs-only note from the cyrius 6.6.17 lanes; each item
is this repo's to adopt when it pins ≥ 6.6.17. Nothing here gates a cyrius release.

- **`[build] defines` is read from 6.6.17** (cyrius m4) for every `cyrius build` in the project — a bare one
  and `cyrius build <other source> <out>` alike, so the fuzz loop now builds each harness with
  `-D SIGIL_SMOKE` from the manifest. The `-D SIGIL_SMOKE` on the CI lines becomes redundant (an explicit
  `-D` REPLACES the manifest list, so keeping it is harmless). A `CYRIUS_DCE=1 cyrius build …` CI prefix can
  become `[build] dce = true`.

## Recorded by cyrius 6.6.19 (2026-10-06) — for the next cyrius pin move

**Adopted at 3.13.11 (pin 6.7.5):** the `_crypto_needs_block` comment now describes the per-thread
blocks macOS workers have (registry on arm64, gs base on x86); the process-global fallback is the
main thread's slots, nothing can fault there, and the code is unchanged. The original note follows.

⛔ **Needs cyrius >= 6.6.19 — do not bump the pin until 6.6.19 is tagged and out.** Docs-only note from the cyrius
6.6.19 lanes; each item is this repo's to adopt when it pins ≥ 6.6.19. Nothing here gates a cyrius release.

- **The `_crypto_needs_block` comment is stale** (`lib/sigil.cyr` ~5283, "macOS keep it process-global"): since
  cyrius 6.6.19 (T1) BOTH macOS arches run real threads with per-thread TLS — x86 macOS through the gs base,
  arm64 through TPIDR_EL0 — and `THREADS_CONCURRENT` = `CHAN_BLOCKING` = 1 on both. Re-check whether the
  process-global fallback is still needed on macOS, and correct the comment either way.
