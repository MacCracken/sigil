# 0011 — Own the u256 helpers; no sigil bundle requires bayan

**Status**: Accepted
**Date**: 2026-12-07

> The maintainer's decision for 3.14.0 (2026-12-07), on kybernet's 2026-11-01 issue: a local
> u256 under sigil-private names, so every profile drops bayan.

> **Update (2026-12-22, sigil 3.15.0).** `ima_status_to_json` is generated again, by
> `#derive(Serialize, writer)` (cyrius 6.7.23), which emits no decoder and so needs no bayan. The
> decision stands.

## Context

Since cyrius 6.1.25 carved the stdlib's bigint module into bayan, sigil's Ed25519 field code,
ECDSA P-256 and the signers called bayan's legacy `u256_*` compat names, so every sigil bundle
holding that code required all of `lib/bayan.cyr`. bayan 1.9.0 (cyrius 6.7.13) added a markdown
parser whose Unicode tables are ~300 KB of global initialisers, which DCE does not drop: kybernet
grew 787,336 → 1,095,824 B with its source unchanged, libro +283,624 B, argonaut 448,448 →
761,960 B. Sigil used eleven bayan helpers (`u256_add`, `_sub`, `_cmp`, `_eq`, `_copy`, `_clone`,
`_from`, `_from_hex`, `_is_zero`, `_limb`, `_shl1`), `_mul64` (the aarch64 fallback of
`_nmul64`) and two base64 calls in certpin. Separately, `#derive(Serialize)` also emits a decoder
that calls bayan's JSON reader, so the one derived type (`ima_status`) tied the monolith to bayan
too.

The issue named three ways out: a git dep on bayan for its `bigint` profile, asking cyrius to
fold that profile as a stdlib leaf, or a local u256.

## Decision

**Sigil owns them.** `src/u256.cyr` holds the eleven helpers, copied from bayan 1.11.1's `bigint`
profile with behaviour unchanged, as `_sg_u256_*`; `_nmul64`'s non-x86 path stores `a * b` and
`_nmul64_hi_sw` (branch-free); certpin has its own RFC 4648 encoder and a strict decoder with
bayan 1.11.1's refusal rules; `ima_status_to_json` is hand-written to the derive's exact bytes and
the derive is dropped. No bundle's Requires block names `lib/bayan.cyr`, and `[deps].stdlib` no
longer lists it.

## Consequences

- **Positive** — every sigil profile is free of bayan and its Unicode tables; zero git deps stay
  zero; sigil-private names mean a program that also includes bayan gets no second body for one
  name. The smoke build went 1,914,520 → 842,864 B (DCE: 661,144 → 191,600 B).
- **Negative** — sigil maintains ~170 lines bayan already maintains. A consumer that relied on
  getting bayan through sigil's Requires block must include it itself (CHANGELOG [3.14.0],
  Breaking). `ima_status_from_json` (generated, never called) is gone. `ima_status` joins the
  hand-rolled serializers (roadmap Backlog: back to `#derive(Serialize)` once the derive no longer
  needs bayan).
- **Neutral** — tests that used bayan as scaffolding carry test-local copies (`bignum.tcyr`'s
  `_mul64` oracle, a hex formatter).

## Alternatives considered

- **A git dep on bayan's `bigint` profile** — the first git dep since 3.12.7, for ~15 KB of code.
- **Ask cyrius to fold `bayan-bigint` as a stdlib leaf** — right for the ecosystem, but it does
  not ship with this release, and sigil would still depend on bayan's names.
- **Wait for cyrius DCE to drop unread global initialisers** — would help every consumer at once;
  not available, and the local u256 is a cleanup either way.
