# Two sigil bundles no longer compile together: `const _SIGIL_LOG_MAX` is declared twice

**Filed:** 2026-12-21 (by libro, from its 2.11.4 release) · **Severity:** MEDIUM, a build break with no
workaround at one version · **Status:** ✅ **RESOLVED in 3.14.11** (see "Resolution" at the end; the text above it is the issue as filed)

**Affects:** sigil 3.14.9 and 3.14.10, any two of the bundles that inline `src/log.cyr`: `ed25519`, `mldsa`,
`x509`, `cms`, `authenticode`, `secureboot`, `tpm`, and `dist/sigil.cyr`. 3.13.15 is fine.

3.14.9 added `src/log.cyr`, and `cyrius distlib` inlines it into each of those bundles. A program that compiles
two of them declares `const _SIGIL_LOG_MAX = 220;` twice, which cyrius refuses. The duplicate functions only warn.

**Who meets it**
- **libro**: its `-D LIBRO_TPM` build compiles `sigil-mldsa` and `sigil-tpm`. Its CI failed on this at 3.14.9.
- **kybernet**: its manifest lists `sigil-mldsa` and `sigil-tpm` (and `sigil-argon2`, which has no `log.cyr`) at
  3.13.15. It will fail the same way when it moves. Read from its `cyrius.cyml`, not built.

## Reproduction

In an empty directory, with cyrius 6.7.24:

```toml
[package]
name = "sigil-two-bundles"
version = "0.0.1"
language = "cyrius"
cyrius = "6.7.24"

[build]
entry = "src/main.cyr"
output = "repro"

[deps]
stdlib = ["alloc", "freelist", "string", "syscalls"]

[deps.sigil]
git = "https://github.com/MacCracken/sigil.git"
tag = "3.14.9"
modules = ["dist/sigil-mldsa.cyr", "dist/sigil-tpm.cyr"]
```

`src/main.cyr` is `fn main(): i64 { return 0; }`, `var r = main();`, `sys_exit(r);`. Then `cyrius deps` and
`cyrius build src/main.cyr build/repro`:

```
error:lib/sigil-tpm.cyr:54:7: const '_SIGIL_LOG_MAX' is declared twice
warning:lib/sigil-tpm.cyr:63:1: duplicate fn 'sigil_observability_enable' (last definition wins; ...)
... 9 more duplicate functions of log.cyr, and `_sigil_random_fill`
FAILED (compiler exit 1)
```

With `tag = "3.13.15"` it builds, with the one `_sigil_random_fill` warning. 3.14.10 was not built; its bundles
hold the same unguarded const (`grep -c '^const _SIGIL_LOG_MAX' dist/*.cyr`).

## Suggested fix

A guard around the whole body of `src/log.cyr`:

```
#ifndef _SIGIL_LOG_INCLUDED
#define _SIGIL_LOG_INCLUDED
... the file ...
#endif
```

The marker `sha_ni.cyr` and `mul64.cyr` use is not enough: it guards the `include` line, and a bundle has the
body inline. Tested by hand on the two 3.14.9 bundles: guarded, `sigil-mldsa` + `sigil-tpm` build and
`sigil_observability_enable()` / `_is_enabled()` answer correctly; unguarded, the same program fails as above.
Whether `distlib` carries the guard through was not tested. The same guard on `src/random.cyr` would remove the
older `_sigil_random_fill` warning.

A gate that builds `sigil-mldsa` + `sigil-tpm` in one unit would have caught it.

## Until then

libro 2.11.4 pins `[deps.sigil]` at 3.14.9 and only its optional `[deps.sigil_tpm]` at 3.13.15. The one name the
two share is `_sigil_random_fill`, which differs by a log line. libro's TPM build therefore runs without
3.14.1's TPM repairs (TPM-1, TPM-2, TPM-3, TPM-6) until a fixed release can be pinned.

## Resolution (3.14.11)

Any two of the 15 bundles compile and run together again: 105 of 105 pairs, 55 of which failed at 3.14.10.

- **It was wider than `log.cyr`.** 3.14.1 made module limits `const`, and from then on every two bundles that shared one
  of those modules failed: 34 of 91 pairs at 3.14.1, 43 of 105 at 3.14.3, 55 at 3.14.9. `mldsa` + `tpm` broke only with
  `log.cyr`. With the guard proposed above, the other 43 would still fail.
- **A guard for every module is not possible.** cyrius allows a program 16 preprocessor flags in all.
- **So the shared constants are enum members now**, 172 of them in 20 modules. cyrius takes a second enum member of the
  same value, and refuses assignment to one as it does for a `const`
  ([architecture note 007](../../../architecture/007-constants-shared-by-bundles-are-enum-members.md)).
- **The gate asked for exists**: `scripts/check-bundle-pairs.sh`, in CI and in `scripts/check.sh`, builds and runs every
  pair. On 3.14.10's bundles it reports 50 of 105.

**What stays:** the duplicate-function warnings, `_sigil_random_fill`'s among them. Two copies of the same release define
the same functions, so either copy is right. A 3.14.11 bundle also builds beside a 3.14.10 one, but there the last
definition wins between two versions; pin both to one tag. Two copies of the *full* library still do not build together.
