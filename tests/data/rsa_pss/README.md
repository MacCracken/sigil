# RSASSA-PSS fixtures

For `tests/tcyr/rsa_pss_salt.tcyr` (3.16.0), each file one value in hex. `gen.py` makes them: the `openssl` command line
makes the keys and signatures, Python's standard library the rest, and sigil has no part in it. A run makes new throwaway
keys, so new hex; the keys are not kept. `python3 tests/data/rsa_pss/gen.py --check` prints OpenSSL's verdict on the files in
the tree, with the salt length held to the digest's (`digest`) and taken from the signature (`auto`). OpenSSL 4.1.1:

| File | `digest` | `auto` | sigil 3.16.0 |
|---|---|---|---|
| `s<bits>_<hash>_<n>`, n the hash's length | OK | OK | verifies |
| `s2048_<hash>_<n>`, any other salt length (none, 20, one less, one more, the longest the key has room for) | refused | OK | refused; 3.15.3 and older verified the SHA-256 and SHA-384 ones |
| `f2048_<hash>_none`, `_salt_zero_led` (a right salt that starts 00 00 01) | OK | OK | verifies |
| `f2048_<hash>_ps_first`, `_ps_last`, `_separator`, `_trailer`, `_top_bit` (the one bit above the encoded message) | refused | refused | refused |
| `f2049_<hash>_none` | OK | OK | verifies |
| `f2049_<hash>_above`: the same with a 1 in the octet above the encoded message | refused | refused | refused; 3.15.3 and older verified the SHA-256 and SHA-384 ones |
| `f1024_sha512_short`: 127 zero bytes and 0xbc | refused | refused | refused |

`s1034_sha512_64` is the smallest modulus with room for a SHA-512 digest and its salt; 1,024 bits have none. In the
2,049-bit one the encoded message is a byte shorter than the modulus (`openssl genpkey` rounds that size down to 2,048, so
`gen.py` builds the key from two primes and checks its size).

| Certificate | `openssl verify` | sigil 3.16.0 |
|---|---|---|
| `cert_sha256`, `cert_sha384`, `cert_sha512` under `cert_root` | OK | verifies |
| `cert_<hash>_states_right_salts_20`: the AlgorithmIdentifier states the hash's length, the signature used 20 | certificate signature failure | refused |

| CMS message | `openssl cms -verify` | sigil 3.16.0 |
|---|---|---|
| `cms_sha256_32`, `cms_sha384_48`, `cms_sha512_64`, by the RSA key of `cert_signer` under `cert_root` | OK | verifies |
| `cms_<hash>_20`: salted with 20 bytes, and its AlgorithmIdentifier says so (20 is the DEFAULT, so left out) | OK | refused at parse, as before |

`real_nl_gsmime_root_2024` is the public root `Staat der Nederlanden - G4 Root Publ G-SMIME - 2024` from CCADB's published
list (SHA-256 `b80bf766...980b0a4e`), signed RSASSA-PSS with SHA-512; `openssl verify -check_ss_sig` accepts it.
