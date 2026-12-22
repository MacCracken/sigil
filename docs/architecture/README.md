# Architecture Notes

Non-obvious invariants and constraints about the code — things
a future reader can't derive from reading the source alone, but
that load-bearing decisions depend on.

This is the "constraints" half of the docs. The "decisions"
half lives in [`../adr/`](../adr/) — ADRs answer
*"why did we choose X over Y?"* whereas architecture notes
answer *"what's silently true about how the code is shaped?"*.

## Conventions

- **Filename**: `NNN-kebab-case-title.md`, zero-padded to three
  digits. **Never renumber.**
- One invariant per note.
- Lead with the **What it affects** line so a reader hitting
  the affected module from grep can decide in 5 seconds
  whether the note applies.

## Module map

The end-to-end module map + data flow narrative lives in
[`overview.md`](overview.md), not in a numbered note. Overview
is the discoverable landing page; numbered notes are
deep-dives on individual invariants.

## Index

- [`001-var-array-static-semantics.md`](001-var-array-static-semantics.md) —
  **written.** quirk #1 (`var X[N]` is a static global) + the banked
  crypto-scratch pattern (`cbank()`, per-lane secret `memset`) + the 3.9.7
  corollary that `secret var` *arrays* race too. **Historical since 3.14.0**:
  the quirk ended at cyrius 6.3.15 and the banking was retired
  (ADR 0010). Cross-links ADR 0004 / 0007 / 0010.

- [`002-native-asm-multiply.md`](002-native-asm-multiply.md) —
  **written.** The `asm{}` 64×64→128 multiply (`src/mul64.cyr`, 3.12.2)
  under every big-integer engine: why it has NO runtime dispatch (unlike
  SHA-NI / AES-NI), its register/clobber contract, why `_nmul64_hi`
  returns a scalar rather than writing through a pointer, and the
  toolchain dependency the test suite gates. Cross-links ADR 0008 and
  note 001.

- [`003-global-arrays-are-eight-bytes-per-element.md`](003-global-arrays-are-eight-bytes-per-element.md) —
  **written.** Every top-level `var g[N]` is N 8-byte slots — 8x its declared
  size when N meant bytes (the banked globals until 3.14.0; the AES-NI / SHA-NI
  self-test buffers and the Poly1305 stream state, declared `u8[N]` or removed
  at 3.14.0). (This index did not list it until 3.13.8.)

- [`004-secret-ec-scalars-run-on-ec-ct.md`](004-secret-ec-scalars-run-on-ec-ct.md) —
  **written (3.13.8).** The P-256 / P-384 verify modules are variable-time by
  construction; every secret EC scalar (ECDH, ECDSA signing,
  `pt_scalarmul_secret`) runs on the constant-time engine `src/ec_ct.cyr`, and
  how that is checked in the compiled code. Cross-links ADR 0009.

- [`005-secret-var-epilogue-spills-registers.md`](005-secret-var-epilogue-spills-registers.md) —
  **written (3.13.8); LIFTED at 3.13.11.** A `secret var` function's compiled
  epilogue saved the return registers (x86_64 rax / rdx / r8 / xmm0 / xmm1;
  aarch64 x0–x3 / q0 / q1) below its frame after its wipe and never cleared them
  (cyrius EDEFER_SAVE) — fixed in cyrius 6.6.15 and proven under sigil's pin by
  `tests/tcyr/secret_epilogue.tcyr`. The plain-wrapper burns and the vector
  register clears stay; the zeroisation tests now spill registers explicitly
  (`tests/regdump.cyr`).
- [`006-curve25519-and-rsa-secrets-are-branch-free.md`](006-curve25519-and-rsa-secrets-are-branch-free.md) —
  **written (3.14.1).** Which Curve25519, RSA and PEM functions may see a secret, which are
  variable-time and public-only, and how constant time is checked (the compiled-code census, not
  the test suite).

- [`007-constants-shared-by-bundles-are-enum-members.md`](007-constants-shared-by-bundles-are-enum-members.md) —
  **written (3.14.11).** cyrius refuses a second `const` of the same name, so a constant in a
  module that ships in more than one bundle is an enum member, or the two bundles do not compile
  together. `scripts/check-bundle-pairs.sh` builds every pair.

*The remaining cross-cutting constraints from CLAUDE.md "Known Cyrius Compiler
Quirks" become numbered notes the first time a reader hits one from grep
instead of from CLAUDE.md. Candidates for next extraction — they take the next
free number when written (the numbers they carried here were claimed by 003,
004 and 005 instead):*

- `preprocessor-output-cap` — quirk #8, the cap that
  motivated ADR 0002.
- `stdlib-thread-safety-floor` — quirk #7, the
  alloc/hashmap/vec thread-safety floor that motivates 3.5's
  caller-scratch architecture.
- `fixup-cap-and-init-block-sizes` — quirk #5, the
  16384-entry cap that explains the AES-GCM S-box decode-from-
  hex pattern.

When a reader hits one of these from a grep result without
CLAUDE.md context, promote it to a numbered note in this dir.
