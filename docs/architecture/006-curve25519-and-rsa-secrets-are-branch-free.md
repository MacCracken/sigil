# 006 — Curve25519 and RSA secrets run on branch-free arithmetic

**What it affects:** X25519, Ed25519 signing and key generation (`src/x25519.cyr`,
`src/ed25519.cyr`, the field in `src/bigint_ext.cyr`), RSA signing (`src/rsa.cyr` on
`src/bignum.cyr`), and private-key PEM decoding (`src/pem.cyr`). The P-256 / P-384 rule is
[note 004](004-secret-ec-scalars-run-on-ec-ct.md).

Landed 3.14.1 (audit 2026-12-10: EC384-1, EDX-1..3, BIGX-3, X25519-6, RSA-1/2/4/8, PRIVKEY-1).
Until then this code branched on its operands: `fp_add`'s conditional subtract, the Karatsuba
corrections, `sc_reduce`'s fold count, and — worst — `bn_mod` by the secret RSA prime, whose
branch trace is the prime.

## The invariant

| Secret | Runs on | Variable-time and public-only |
|---|---|---|
| X25519 scalar and shared secret; Ed25519 `a`, `r` | `fp_*`, `u512_mod_p`, `u256_mul_full`, `sc_reduce` (Barrett), `sc_muladd`, the comb with a full-table masked lookup | `_ge_scalarmult_vartime`, `_ge_scalarmult_base_vartime` (verify), `src/u256.cyr`'s helpers |
| RSA `d`, `p`, `q`, `dP`, `dQ`, `qInv`, the blinding factor | `bignum.cyr`'s constant-time Montgomery layer (`_bn_mont_mul`, `_bn_ct_modsub`, `_bn_ct_*`) | `bn_mod`, `bn_cmp`, `bn_modinv`, `bn_mont_modexp_pub` |
| The base64 text of a private key | `_pem_b64_decode_ct` | `_pem_b64_decode` / `_pem_b64_walk` (a 256-entry table: certificates only) |

Carries and borrows are the majority-of-MSB form, selections are masks. Public entry points run
their work in a worker and then overwrite the stack below them: `_c25519_burn_stack` (8 KB;
measured tree 3,056 B), `RSA_SIGN_BURN` (32 KB), `_mldsa_burn_stack` (16 KB),
`_sigil_stack_burn` for the AEADs (4 KB).

## How it is checked

- **In the compiled code, by a gate (3.14.2).** `scripts/ct-census.sh` builds the library for x86_64
  (Linux, Windows and agnos) and aarch64, disassembles it, and compares the conditional branches and
  divides of every function reachable from the roots in `scripts/ct-census.txt` with the reviewed
  counts there, where each non-zero one has its reason. Since 3.15.2 the roots are the public
  functions that take or make a secret, for every algorithm, but for those the table names as outside; before, they were the inner cores for
  all but RSA signing. It runs in CI and in `scripts/check.sh`, in under ten seconds.
  - It asks about what the table leaves out: a function that calls a covered one (but for `core`,
    which public data goes through too), draws random bytes or has a parameter named like a secret fails it until it has a row or a line that says why not.
  - A helper whose branches show its operand is safe with a public value only. The table names its
    callers (`only`) or the calls that are not followed (`leaf`), with their number.
  - `outside` functions handle a secret and are not counted: signing wrappers that hand the key on,
    and the LUKS and TPM code that passes it to a tool. Read their diff.
  - Codegen is not contract: a toolchain bump can change a count, and the answer is to look at the
    code, not to edit the row first.
  - **The optimized build has a table of its own (3.16.5).** `cyrius build --release` writes nearly every
    function a second time (cyrius 6.8.8, x86_64 Linux, Intel macOS, agnos), so the plain build's counts say
    nothing about it. It tests a loop before it and again at its end: 174 of the 398 functions have one
    branch more for each of their loops, and `scripts/ct-census-optimized.txt` names them. `sh
    scripts/ct-census.sh optimized` also fails when a function has more branches that close no loop than
    in the plain build: that is what a select by a mask would be, if an optimizer turned it into a branch.
- **RSA, by trace.** `scripts/ct-rsa-trace.sh`, in CI since 3.15.0 (the `rsa-trace` job), for the plain build
  and since 3.16.5 for the optimized one (the figures here are the plain build's of 3.15.0): under qemu
  two keys and messages execute the same sequence of 650,000 to 663,000 blocks, which are 21 to 22 M
  instructions, for PKCS#1 v1.5, for PSS and for a key without CRT values. A block is straight-line
  code up to the next branch, call or return. One key of each pair has private numbers a byte short:
  until 3.15.0 both had full-length ones, so the script could not see that signing ran the exponents
  at their stored length.
  - Two more pairs sign 256 times with each of two 128-bit keys, one with p < q and one with p > q,
    with CRT values and without (3.15.1; 3.15.0 signed 32 times, with CRT values only). A branch
    taken once a signature on a blinded value is a coin toss, and one signature a key often shows
    both keys the same side.
  - The inversion of the blinded product, `bn_modinv`, is left out: its input is uniformly random. The
    trace cannot see what it is given, so the source is checked for its one call, on `r` times a second
    factor drawn just before it.
  - What it does not see: data addresses (like the census, it passes a load or store whose address
    depends on a secret); more often than not, a branch that goes one way in all but one signature in
    a thousand; a branch on a single key bit that both keys of each pair share; the time a divide
    takes; and the length of a repeated string instruction (`rep movsb`) on newer qemu, of which sigil
    has none. The census covers the single key bit and the divides. Read the diff for the rest.
- **In the suite.** `c25519_ct.tcyr` and `bignum_ct.tcyr` check the arithmetic against the old
  code and oracles; `c25519_zeroise.tcyr`, `rsa_sign_hardening.tcyr`, `aead_dead_stack.tcyr`,
  `sha_kdf_residue.tcyr` and `mldsa_kat.tcyr` scan the dead stack. ⚠ A compiler that keeps a value out of
  memory makes such a scan pass without the burn, so each also finds a planted secret first, or asks for the
  burn itself (3.16.5, `tests/plant.cyr`). ⚠ A branch put back into the
  field code changes no result, so only the census finds it, and only in a function it covers.

## Things that are easy to get wrong

- **Equality tests pass on leaky code.** Do not read a green suite as evidence of constant time.
- **A microbenchmark on fixed operands flatters the branching form** (its predictor learns them):
  `bn_mont_mul_32limb` reads about 10% slower than 3.14.0, while RSA signing is 1.5x faster.
- **Operand-value-dependent instruction timing** other than a divide's (the Hertzbleed class) and
  single-trace power are not addressed, here or in `ec_ct.cyr`.
