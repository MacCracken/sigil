# After `alloc_reset()`, SHA-256 on SHA-NI returns a wrong digest, and BLAKE2b and the curves break — resolved

**Discovered:** 2026-12-10, by bayan, while tracing the same defect in cyrius's `getenv`.
**Severity:** High. Wrong digests and MACs come back with no error. It needs a program that calls `alloc_reset()` (or
`reset_via(default_alloc())`) after its first use of sigil.
**Affects:** sigil 3.14.4 (`6026f8f`) and 3.13.15, the copy in cyrius 6.7.18. 3.14.1 already repaired part of it (below).
**Status:** ✅ **RESOLVED in 3.14.5.** (See "Resolution" at the end; the text above it is the issue as filed.)

## Summary

Some one-time tables are built in memory from `alloc()` and kept for the life of the process. `alloc_reset()` zeroes that
memory and hands it out again. The table's "published" flag is a global, so it survives the reset: the table is never
rebuilt, and sigil computes with zeros, or with whatever the program has put there since.

3.14.1 made the software SHA-2, AES, ML-DSA and X.509 tables static so that a refused allocation could not hurt them
(HASHKDF-10). That repaired this defect for them too. These tables are still on the heap:

| Allocation | Built by |
|---|---|
| `src/sha_ni.cyr:197` | `_sha_ni_init` |
| `src/blake2b.cyr:69` | `blake2b_global_init` |
| `src/ed25519.cyr:352`, `:544`, `:562` | `_build_ed_B_table`, `_ed25519_build` |
| `src/ecdsa_p256.cyr:95`, `:1472` | `_p256_init`, `_build_p256_G_table` |
| `src/ecdsa_p384.cyr:346`, `:1301` | `_p384_init`, `_build_p384_G_table` |
| `src/ec_ct.cyr:762`, `:784` | `_ect256_init`, `_ect384_init` |
| `src/pem.cyr:115` | `_pem_init` |

## Reproduction

Build from a sigil checkout, on an x86_64 CPU with SHA-NI:

```cyrius
include "dist/sigil.cyr"

fn hx(p, n): i64 {
    var h = "0123456789abcdef"; var b[2]; var i = 0;
    while (i < n) { var c = load8(p + i); store8(&b, load8(h + (c >> 4))); store8(&b + 1, load8(h + (c & 15))); print(&b, 2); i = i + 1; }
    return 0;
}
var seed[32]; var sk[64]; var pk[32]; var sig[64]; var o[64];
fn show(): i64 {
    sha256("abc", 3, &o);                 print("sha256          ", 16); hx(&o, 16);
    hmac_sha256("key", 3, "abc", 3, &o);  print("\nhmac_sha256     ", 17); hx(&o, 16);
    blake2b("abc", 3, &o, 32);            print("\nblake2b         ", 17); hx(&o, 16);
    var rc = ed25519_keypair(&seed, &sk, &pk);
    print("\ned25519 pk      ", 17); hx(&pk, 16); print(" rc ", 4); fmt_int(rc);
    print("\ned25519_verify  ", 17); fmt_int(ed25519_verify(&pk, "msg", 3, &sig));
    print("\n\n", 2);
    return 0;
}
alloc_init();
memset(&seed, 7, 32);
ed25519_keypair(&seed, &sk, &pk); ed25519_sign(&sk, "msg", 3, &sig);
show();
alloc_reset();
show();
sys_exit(0);
```

```text
sha256          ba7816bf8f01cfea414140de5dae2223
hmac_sha256     9c196e32dc0175f86f4b1cb89289d661
blake2b         bddd813c634239723171ef3fee98579b
ed25519 pk      ea4a6c63e29c520abef5507b132ec5f9 rc 0
ed25519_verify  1

sha256          684c85823563f6aeea4cfd8d506aa324
hmac_sha256     3816bb5c939eea86003298290a715da1
blake2b         9abb451198b0fa066c31572c110e8fb1
ed25519 pk      00000000000000000000000000000000 rc 0
ed25519_verify  0
```

The first three lines of the first block agree with Python's `hashlib` and `hmac`. The second `sha256` is what SHA-256
gives with all 64 round constants at zero.

## Measured, one primitive per process, 3.14.4

"Zeroed" is straight after the reset. "Refilled" is after the program has taken 8 MB and filled it with `0x55`.

| Primitive | Zeroed | Refilled |
|---|---|---|
| `sha256`, with SHA-NI | wrong digest | another wrong digest |
| `sha256`, software path (SHA-NI switched off) | right | right |
| `sha384`, `sha512`, `aes_gcm_encrypt`, `x25519_base` | right | right |
| `blake2b` | wrong digest | another wrong digest |
| `ed25519_keypair` | wrong public key | wrong public key |
| `ed25519_sign` | -1, signature zeroed | -1, signature zeroed |
| `ecdsa_p256_sign`, `ecdsa_p384_sign` | -1, signature zeroed | **SIGSEGV** |
| `ed25519_verify`, `ecdsa_p256_verify`, `ecdsa_p384_verify` | 0 for a good signature | 0 for a good signature |
| `pem_count_cert_blocks`, `pem_decode_certs` | 0 and -1 for a good certificate | not run |

- **aarch64** (qemu, zeroed) gives the same results, except that `sha256` is right: it has no SHA-NI path.
- **3.13.15** fails for every primitive in the table that was run on it (PEM was not). `x25519_base`, `ed25519_keypair`
  and `ed25519_sign` did not return within 60 seconds.
- **Forgery:** none found, but this was a small check, not a proof. With the tables zeroed, `ed25519_verify` refused the
  all-zero signature, and the two ECDSA verifies refused all 16 pairs with r and s from 0 to 3. A verify over memory that
  someone else chose the contents of was not studied.

## Proposed fix

Give the remaining tables static storage, as 3.14.1 did with `_sha256_Kt`. They come to about 339 KB of `.bss`, nearly all of
it the three base-point tables (144, 128 and 64 KB). `_sha_ni_align16` has to stay, or the array has to be 16-aligned.
A refused allocation then has nothing left to refuse in these inits either.

A test that runs each primitive, calls `alloc_reset()`, and runs it again would hold this. No file in `src/` or `tests/`
mentions `alloc_reset` today. It should cover `sha256` on both paths, since only the SHA-NI one is wrong.

## Consumer-side workaround

Do not call `alloc_reset()` in a program that uses sigil. Put the work that needs resetting in an arena of its own
(`arena_new`, `arena_reset`), which leaves the default heap alone.

**Related:** cyrius `docs/development/issues/2026-12-10-getenv-reads-freed-memory-after-alloc-reset.md`, the same defect in
`lib/io.cyr`.

## Resolution (3.14.5)

Repaired in every place the issue lists, and in five it does not: the Ed25519 constants p, d, sqrt(-1), L and (p-5)/8 came
from `alloc()` through `_sg_u256_from_hex`. The reproduction above now prints the same block twice.

- **The small tables are static**, as proposed: SHA-NI, BLAKE2b, the Ed25519 constants, the P-256 and P-384 constants and
  engine contexts, and PEM. 3 KB in all, declared `u8[N]` (a bare top-level `var x[N]` would have been eight times that).
  `_sha_ni_align16` stays. Nothing in those inits can be refused any more.
- **The three curve tables are not static.** Each has a memory mapping of its own, from `fl_alloc`, which a reset never
  touches. The 339 KB the issue counts as `.bss` is also 339 KB of file, because cyrius stores static data in the
  binary: measured, a program that only hashes went from 176,288 to 523,408 B, and every build that includes sigil
  printed `large static data`, the warning 3.13.12 was cut to remove. With the mappings it is 179,296 B and no warning. The
  maintainer chose this on those numbers. A refused mapping does what a refused table did: Ed25519 fails closed, P-256
  and P-384 verify run slower.
- **On cx**, which has no mappings, the Ed25519 table is static and P-256 / P-384 verify run without theirs.

`tests/tcyr/alloc_reset.tcyr` holds it: every primitive in the issue's table, ECDH (also broken, not in the table) and
ML-DSA, after a reset left zeroed and after one refilled with `0x55`, SHA-256 on both paths. It fails on 3.14.4 and when any
one table is put back on the heap. The refill covers everything handed out before the reset, so it cannot miss a table
as the 1 MB one did.

**Still open, in cyrius:** `thread_local_init` keeps the main thread's thread-local block on the same heap, which the
handle-less Poly1305 stream reads (roadmap section 3).
