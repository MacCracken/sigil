# Authenticode test fixtures

Throwaway keys and certificates for `tests/tcyr/authenticode.tcyr`. **None of
these has ever signed anything real**, and none should be. They are committed
so the fixtures in that test are reproducible rather than being opaque hex
blobs nobody can regenerate.

| File | What |
|---|---|
| `ac_key.hex` | DER PKCS#8 RSA-2048 private key (the "db" signer) |
| `ac_cert.hex` | its self-signed X.509 cert, `CN=Sigil Authenticode Test db` |
| `gen_signedattrs_fixture.py` | regenerates the `ATTRS_HEX` third-party-shape fixture |
| `gen_openssl_fixture.py` | regenerates the OpenSSL-signed `OSSL_NOATTR_HEX` / `OSSL_ATTR_HEX` fixtures in `authenticode_hardening.tcyr` |

The RSA pair was generated with:

```
openssl genrsa -out ac.key 2048
openssl req -new -x509 -key ac.key -sha256 -days 7300 \
  -subj "/CN=Sigil Authenticode Test db" \
  -addext basicConstraints=critical,CA:FALSE \
  -addext keyUsage=critical,digitalSignature -out ac.crt
openssl rsa  -in ac.key  -outform DER | xxd -p -c100000   # -> ac_key.hex
openssl x509 -in ac.crt  -outform DER | xxd -p -c100000   # -> ac_cert.hex
```

The tcyr also carries a P-256 pair, and a CA + leaf pair for chain-mode
verification, generated the same way (`openssl ecparam -name prime256v1
-genkey`, and `openssl x509 -req -CA ca.crt -CAkey ca.key` respectively). Those
live only as literals in the test — only the RSA pair is needed here, because
only the generated fixtures have external generators.

`authenticode_hardening.tcyr` (3.14.1) adds, as literals:

* an RSA-4096 pair (`CN=Sigil Authenticode Test db RSA-4096`), made like the
  RSA-2048 one with `openssl genpkey -algorithm RSA -pkeyopt
  rsa_keygen_bits:4096` — the signature-buffer overflow regression (AUTH-2);
* an RSA-2048 CA (`CN=Sigil Authenticode Test EKU CA`, `CA:TRUE`,
  `keyUsage=critical,keyCertSign,cRLSign`) and five leaves it issued over the
  existing leaf key (`openssl x509 -req -CA ekuca.crt -CAkey ekuca.key
  -extfile <ext>`), each `basicConstraints=critical,CA:FALSE` plus:
  `keyUsage=critical,keyEncipherment`; `keyUsage=critical,digitalSignature` with
  `extendedKeyUsage=serverAuth`, `=codeSigning`, `=anyExtendedKeyUsage`, and
  `=serverAuth,codeSigning` — the chain-mode signer-purpose checks (AUTH-4).
  The CA key was not kept: nothing needs to issue another leaf from it.

## What Authenticode signs

The signature covers the CONTENTS of `SpcIndirectDataContent` — its value
octets, without the SEQUENCE tag and length (PKCS#7 v1.5 section 9.3). EDK2's
`AuthenticodeVerify` skips those 2-4 header bytes before `Pkcs7Verify`, and
osslsigncode hashes the same bytes. Through sigil 3.14.0 both sigil and
`gen_signedattrs_fixture.py` hashed the whole TLV, so the fixture agreed with
sigil and with nobody else (AUTH-1). Both generators now hash the contents, and
both results check out under the same test EDK2 makes:

```
openssl smime -verify -binary -noverify -inform DER -in <p7.der> \
  -content <SpcIndirectDataContent without its header>
```

## Why `gen_signedattrs_fixture.py` exists

sigil's own signer never emits CMS `signedAttrs`, so signing-then-verifying
cannot exercise the branch of `authenticode_pe_verify` that handles
third-party binaries. The script builds one with an **independent**
implementation (its own DER writer + `openssl dgst -sha256 -sign`), computing
the Authenticode image hash straight from the specification. It needs Python's
standard library and the `openssl` command (through 3.15.3 it needed the Python
package `cryptography`). Run it from a directory holding `ac_key.hex` and
`ac_cert.hex`:

```
python3 gen_signedattrs_fixture.py     # writes attrs_signed.hex
```

then paste the result into the `ATTRS_HEX` literal in
`tests/tcyr/authenticode.tcyr`, updating the `hex_decode` length argument to
match.

PKCS#1 v1.5 signatures have no randomness, so a run gives the bytes the test
already holds. In this directory, after a run, this prints 1:

```
grep -c "ATTRS_HEX = \"$(cat attrs_signed.hex)\"" ../../tcyr/authenticode.tcyr
```

## Why `gen_openssl_fixture.py` exists

The signedAttrs fixture is independent of sigil, but it is still a signer this
repository wrote. `gen_openssl_fixture.py` asks `openssl cms -sign` to sign the
headerless content — once with `-noattr` (sigil's own SignerInfo shape) and
once with OpenSSL's default signedAttrs — and wraps the result into the
Authenticode container, changing only unsigned fields (SignedData version 3 ->
1, eContent OCTET STRING -> `[0]` SEQUENCE). It runs the `openssl smime`
check above on each before writing `ossl_noattr.hex` / `ossl_attr.hex`. Run it
from a directory holding `ac_key.hex` and `ac_cert.hex`; it calls openssl with
an explicit argv and works in a temporary directory.
