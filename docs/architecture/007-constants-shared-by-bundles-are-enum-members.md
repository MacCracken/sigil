# 007 — A constant in a module that ships in two bundles is an enum member

**Status:** current (cyrius 6.8.0, 2026-12-21)
**What it affects:** every named constant in a `src/` module that more than one `dist/` bundle carries
**Found by:** libro, whose `-D LIBRO_TPM` build compiles `sigil-mldsa` and `sigil-tpm` together
([issue](../development/issues/archive/2026-12-21-libro-two-bundles-no-longer-compile-together.md))

## The rule

A bundle inlines its modules, so a program that includes two bundles gets a shared module's text twice. What cyrius does
with the second declaration depends on its kind:

| Declared twice, same value | cyrius |
|---|---|
| `fn` | compiles, with a warning; the last definition wins |
| `var` | compiles, silent |
| enum member | compiles, silent |
| **`const`** | **refused: `const 'X' is declared twice`** |

So one `const` in one shared module stops every pair of bundles that carry it. In a module that ships in two or more
bundles, write

```
enum CmsLimits {
    CMS_MAX_CERTS = 16;
}
```

and not `const CMS_MAX_CERTS = 16;`. A module only the full bundle carries (`tdx`, `sev_snp`, `verify`, `seal`, ...) may
keep `const`. It becomes an enum member when a second bundle takes the module.

`sh scripts/check-bundle-pairs.sh` builds and runs every pair of `dist/*.cyr`. CI runs it, and so does `scripts/check.sh`.

## What an enum member keeps, and what it does not

- **It cannot be raised.** Assigning to it or taking its address is refused, as for a `const`. That is what CI's
  size-limit scan (SWEEP-4) is for: a `var` limit let a consumer turn a bounded copy into an overflow.
- **It is an immediate at every use**, as a `const` is. Each member also gets one startup store into a slot that nothing
  reads: 173 members cost 3,112 bytes of code and 1,408 of `.bss` in the smoke program without dead-code elimination.
- **A name clash is quieter.** A consumer's own `var` of the same name with another value is an error beside a `const` and
  only a warning beside an enum member, and the last definition wins. A build of sigil should have no `redefined` warning.

## Why not an include guard

`#ifndef X / #define X` around each module's body would drop the second copy whole, and the duplicate-function warnings
with it. A program has 16 preprocessor flags in all, sigil has more shared modules than that, and the consumer needs some
of them. Guarding `src/log.cyr` alone, as the issue proposed, left 43 of the 105 pairs broken.

## What is still not possible

`dist/sigil.cyr` beside a **second copy of the full library**, such as the `lib/sigil.cyr` that cyrius ships: the modules
only the full bundle carries still declare `const`. One program needs one full bundle.

## See also

- [ADR 0012](../adr/0012-log-refusals-only-when-asked.md) — `src/log.cyr`, the module that took the most bundles down
- CHANGELOG `[3.14.11]`
