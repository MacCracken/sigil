# Certificate builder: pins and OpenSSL's verdict

`tests/certgen.cyr` (3.16.0) builds certificates, CMS messages and private key files inside a test. It signs with
sigil, so alone it could only show that sigil agrees with itself. This directory ties it to OpenSSL.

| File | What |
|---|---|
| `gen.sh` | makes the same certificates with OpenSSL and prints their SHA-256, the pins in `tests/tcyr/certgen.tcyr`; `gen.sh --check` compares the bytes and records OpenSSL's verdict on what the builder made |
| `rsa_b.hex` | a throwaway RSA-2048 key, PKCS#1 in hex: the one `tests/tcyr/rsa.tcyr` holds. `cg_rsa_key(1)`; `cg_rsa_key(0)` is `../authenticode/ac_key.hex` (PKCS#8) |

## How the pins were made

OpenSSL 4.1.1 (1 Dec 2026), `sh tests/data/certgen/gen.sh`, 2026-12-22. Two runs give the same bytes: the dates are
fixed with `-not_before` / `-not_after`, ECDSA signs with `-sigopt nonce-type:1` (RFC 6979 nonces, as sigil's signer),
and Ed25519 and PKCS#1 v1.5 are deterministic by themselves.

The keys are not in the tree. Each comes from a label, on both sides: SHA-512 of the label, then
`d = (first 40 or 56 bytes mod (n - 1)) + 1` for P-256 and P-384 (FIPS 186-5 A.2.1, what `ecdh_p256_keygen` does), or
the first 32 bytes as the Ed25519 seed. `gen.sh` computes that with python3's standard library and hands OpenSSL the
private number alone; the public key in each certificate is OpenSSL's own.

Twenty-one results have a pin, all equal byte for byte:

- a root, an intermediate and a leaf each for P-256, P-384, Ed25519 and RSA (`p256_*`, `p384_*`, `ed_*`, `rsa_*`).
  Between them: name constraints of four forms, two key purposes and one by number, DNS / wildcard / IP / URI names,
  path length 0, an empty subject with a critical subjectAltName, an RDN of two attributes, a GeneralizedTime, a
  20-octet serial number, PKCS#1 v1.5 with SHA-256, SHA-384 and SHA-512;
- `pss_nosalt`, RSASSA-PSS with a salt of no octets. OpenSSL draws any other salt at random, so this one is what holds
  the builder's PSS padding to OpenSSL's;
- `cms_attached`, SignedData with P-256, signed attributes and two certificates (`openssl cms -sign -nodetach
  -nosmimecap -no_signing_time -keyopt nonce-type:1`), and `cms_cades`, the same with a SigningCertificateV2 (`-cades`);
- the key files `p256.sec1`, `p256.pkcs8`, `p384.sec1`, `p384.pkcs8`, `ed.pkcs8`, `rsa_b.pkcs8`.

## OpenSSL's verdict on the builder's own output

`sh tests/data/certgen/gen.sh --check`, OpenSSL 4.1.1, 2026-12-22, at 2027-01-15 (`CG_NOW`):

| What | Command | Verdict |
|---|---|---|
| `p256`, `p384`, `ed`, `rsa` chains | `openssl verify -x509_strict -check_ss_sig` | OK |
| `pss` chain: RSASSA-PSS with SHA-256 and SHA-384, salts of the hash's length | `openssl verify -x509_strict -check_ss_sig` | OK |
| `cms_attached`, `cms_cades`, `cms_detached` (signer named by key identifier), `cms_noattr` (no signed attributes) | `openssl cms -verify` | successful, and the content comes out |
| `cms_p384`, `cms_ed` (Ed25519 with SHA-512), `cms_rsa` (SHA-512), `cms_pss` (SHA-256) | `openssl cms -verify` | successful, and the content comes out |
| the six key files | `openssl pkey -check` | valid |

Without `-check_ss_sig` OpenSSL does not check the root's signature on itself.

The malformed certificates in the test have no OpenSSL verdict: their rows say what sigil does with them.

## Changing them

A new pinned certificate goes into `gen.sh` and into the test with the same name, then `gen.sh` prints its pin. Nothing
here runs in CI: an older OpenSSL may lack the options that make the bytes repeatable. `gen.sh` needs `openssl`, `python3`, `xxd` and, for
`--check`, `cyrius`.
