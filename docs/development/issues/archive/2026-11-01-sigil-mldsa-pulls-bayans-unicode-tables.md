# `sigil-mldsa` pulls all of bayan, and 300 KB of Unicode tables, for `u256_*`

**Filed:** 2026-11-01 (by kybernet, from its 1.8.1 toolchain bump) · **Severity:** LOW ·
**Status:** resolved (3.14.0)

**Where:** `dist/sigil-mldsa.cyr`'s `# Requires` block (`include "lib/bayan.cyr"`) and
`dist/sigil-mldsa.deps`. The calls are in the Ed25519 field code it bundles (`fp_add`, `fp_sub`,
`fp_mul`, `u512_mod_p`, `_init_ed_p` and others), which use bayan's legacy `u256_*` names.

**What it costs.** bayan 1.9.0, folded from cyrius 6.7.13, added a markdown parser, and
`lib/bayan.cyr` now requires `lib/math.cyr` and seven `lib/unicode/` files. Three of those are data:
44 top-level string `var`s, about 300 KB. DCE removes functions, not global initializers, so the
tables stay in every binary that includes `lib/bayan.cyr`, whether or not anything reads them.

| Consumer | Measured | From |
|---|---|---|
| kybernet | 787,336 → 1,095,824 B, data segment 209 → 493 KB, with its source and deps unchanged | cyrius 6.7.9 → 6.7.18 |
| libro 2.11.1 | +283,624 B | its CHANGELOG, Binary |
| argonaut 1.16.3 | 448,448 → 761,960 B | its CHANGELOG |

**The fix has two parts.**

1. **Call `bayan_u256_*` instead of `u256_*`.** The compat names exist only in the monolith. Every
   `bayan_u256_*` name is in both the monolith and bayan's `bigint` profile. Only the 20 `u256_*`
   names need moving. In kybernet's link, 18 mldsa functions call them and they are live, so they
   cannot simply be dropped.
2. **Stop requiring `lib/bayan.cyr`.** ⚠ **The replacement is not a stdlib leaf.** libro's notes and
   kybernet's roadmap both said "require `bayan-bigint`", but cyrius 6.7.18 ships only
   `lib/bayan.cyr`. The profile is `dist/bayan-bigint.cyr` in the bayan repo: 15,009 B, requiring
   only `lib/alloc.cyr` and `lib/string.cyr`, 20 `bayan_u256_*` and no compat names. So this part is
   a decision: a git dep on bayan, asking cyrius to fold the profile as a leaf, or a local u256.

**Keep:** `dist/sigil-argon2.cyr` and `dist/sigil-mldsa.cyr` share 23 `crypto_scratch` functions, and
`dist/sigil-tpm.cyr` shares `_sigil_random_fill`. Every call binds to the last definition, so they
must stay byte-identical across the regeneration. kybernet, libro and argonaut all pin one sigil
tag, and cyrius dedups them onto the consumer's block.

**⚠ This is necessary, not sufficient, for kybernet.** `lib/bayan.cyr` also reaches it through
`dist/agnostik.cyr`'s `# Requires` and through kybernet's own `bayan` stdlib entry, which it needs
for JSON. Those are kybernet's and agnostik's to change, and kybernet's roadmap tracks them. A
consumer with no other route benefits straight away: libro's notes measure a minimal `[deps.libro]`
consumer at 653,520 B.

**A fix that would make this moot:** cyrius DCE dropping unread global initializers would help every
consumer at once. If that lands first, part 2 is not worth doing, and part 1 is still a cleanup.

**Done means:** `dist/sigil-mldsa.deps` no longer names `bayan`; a build of the thin set links no
`lib/unicode/` file; the suite and fuzz pass; and a new release is tagged. The release order after
that is libro, then argonaut, then kybernet.

## Resolution (3.14.0)

**Part 2 decided by the maintainer on 2026-12-07: a local u256 in sigil, under sigil-private names,
so every profile drops bayan** ([ADR 0011](../../../adr/0011-own-the-u256-helpers-drop-bayan.md)).
Part 1 is folded into it — sigil calls its own names, neither the compat nor the `bayan_` ones.

- `src/u256.cyr` (new): the eleven helpers sigil used, copied from bayan 1.11.1's `bigint` profile
  with behaviour unchanged, as `_sg_u256_*` — so a program that also includes bayan gets no second
  body for one name. It is in every profile that holds the Ed25519 / P-256 code.
- `_nmul64`'s non-x86 fallback stores `a * b` and the branch-free `_nmul64_hi_sw` (it called bayan's
  `_mul64`); certpin's base64 is local (an RFC 4648 encoder and a decoder with bayan 1.11.1's
  refusal rules); `ima_status` drops `#derive(Serialize)` for a hand-written `ima_status_to_json`
  with the same bytes — the derive also emits a decoder that calls bayan's JSON reader, which tied
  the monolith to bayan.
- No `dist/*.deps` names bayan, no Requires block includes `lib/bayan.cyr`, and `[deps].stdlib`
  dropped it (sigil's own builds no longer prepend it).

**Measured** (a manifest-free consumer, empty `main`, DCE on; 3.13.15's bundles vs 3.14.0's, cyrius
6.7.18): `dist/sigil-mldsa.cyr` **409,152 → 33,392 B**, static data 384,224 → 12,560 B, no
`lib/unicode/` file in the build; `dist/sigil.cyr` 589,168 → 119,640 B; the ed25519 / ecdsa /
x509 profiles ~406–411 KB → ~30–33 KB.

**Keep:** the `crypto_scratch` section shared by `dist/sigil-argon2.cyr`, `dist/sigil-mldsa.cyr`
(and the ed25519 / chacha profiles and the monolith), and the `random.cyr` section shared with
`dist/sigil-tpm.cyr`, are byte-identical across every bundle that carries them (checked after the
regeneration). The suite and the four fuzz harnesses pass; the tag is the maintainer's. The
release order after it — libro, then argonaut, then kybernet — is theirs; kybernet's other routes
to bayan (agnostik's Requires, its own JSON use) are kybernet's and agnostik's, as this issue says.
