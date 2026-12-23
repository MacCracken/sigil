# X.509 interoperability fixtures

Certificates for `tests/tcyr/x509_interop.tcyr` (3.15.3), each one DER certificate in hex.

## Real ones

Public certificates, fetched 2026-12-22. None expires in a way the test notices: it passes a fixed time.

| File | Certificate | From | SHA-256 |
|---|---|---|---|
| `real_le_leaf` | `valid.x2.test-certs.letsencrypt.org`: empty subject, critical subjectAltName, valid 2026-12-22 to 2026-12-29 | Let's Encrypt's test server for that name | `85a95c36...34f30fa2` |
| `real_le_ye1` | Let's Encrypt YE1 | the same server | `a2372d06...a03cac07` |
| `real_le_root_ye` | ISRG Root YE, signed by ISRG Root X2 | the same server | `0fc0901c...6dc485f0` |
| `real_isrg_root_x2` | ISRG Root X2 | the system trust store | `69729b8e...3ccb1470` |
| `real_izenpe_tecnica` | Izenpe `CA Teknikoa - CA Tecnica`, valid to 2037-12-12: sha256WithRSAEncryption with no parameters | CCADB's published list | `337c6253...8154e959` |
| `real_izenpe_root` | `Izenpe.com` | the system trust store | `2530cc8e...c0d4531f` |

`openssl s_client` answers `Verify return code: 0 (ok)` for the first, and `openssl verify -partial_chain` accepts the
Izenpe CA under `Izenpe.com`.

## Made ones

`gen.py` makes the rest: Python's standard library writes the DER, the `openssl` command line makes the keys and
signatures, and sigil has no part in it. A run makes new throwaway keys, so new hex; the keys are not kept.
`python3 tests/data/x509_interop/gen.py --check` prints OpenSSL's verdict on the files in the tree. OpenSSL 4.1.1:

| File | OpenSSL | sigil |
|---|---|---|
| `san_crit_empty_dn`, `san_crit_cn`, `san_crit_forms` | OK | verifies |
| `san_crit_only_email`, `san_crit_only_uri`, `san_crit_only_ip4`, `san_crit_only_ip6` (each beside a Windows logon name) | OK | verifies |
| `san_crit_unread` (only otherName, x400Address, directoryName, ediPartyName, registeredID), `san_crit_no_address` (empty names, a 5-byte iPAddress) | OK | refused: a critical subjectAltName must hold a name that can be processed (RFC 5280 §4.2; Go does the same) |
| `san_plain_unread` (a logon name alone, not critical) | OK | verifies |
| `san_crit_empty_list`, `san_crit_trailing` | OK | refused: a critical subjectAltName must hold at least one name and nothing after the list |
| `san_crit_not_seq`, `san_crit_no_value`, `san_crit_bad_tag`, `san_crit_overrun` | refused | refused |
| `san_crit_set`, `san_crit_name_constructed`, `san_crit_name_form9`, `san_crit_name_class` (one fault each) | refused | refused |
| `san_crit_twice`, `san_crit_two_values`, `san_crit_then_null` | does not load | refused |
| `san_crit_and_unknown` | unhandled critical extension | refused |
| `san_plain_bad_tag` (not critical) | refused | verifies, as before 3.15.3; refused under a CA with nameConstraints |
| `nc_ca`, `nc_leaf_in` | OK | verifies |
| `nc_leaf_out` | permitted subtree violation | refused |
| `rsa_sha256_null`, `rsa_sha256_absent`, `rsa_sha384_absent`, `rsa_sha512_absent` | OK | verifies |
| `rsa_sha1_absent` | OK | parses, never verifies |
| `rsa_absent_inner`, `rsa_absent_outer`, `rsa_absent_outer_longform` (the two copies differ; in the last they are of one length) | signature failure | refused |
| `rsa_null_len1` (a NULL whose length says 1) | does not load | refused |
| `rsa_absent_badsig` | signature failure | refused |
| `rsa_octets` (an OCTET STRING parameter) | OK | refused |
| `ed25519_absent` | OK | verifies |
| `ed25519_null` (RFC 8410 §3: no parameters) | OK | refused |
