# `cms_verify` refuses ECDSA with SHA-512, which FreeTSA signs with

**Filed:** 2026-12-21 (by libro, from its 2.13.0 release) · **Severity:** LOW, it fails closed ·
**Status:** ✅ **RESOLVED in 3.14.11** (see "Resolution" at the end; the text above it is the issue as filed)

**Affects:** `cms_parse` and `x509_verify_chain`, sigil 3.14.3 to 3.14.10. The roadmap already lists it
(*CMS: ... ECDSA with SHA-512 ... if a consumer needs them*). This is a consumer that meets it.

libro 2.13.0 checks a TSA's signature on an RFC 3161 token with `cms_verify`. Tokens fetched from seven
public TSAs on 2026-12-21:

| TSA | Signature | `cms_verify` | `openssl ts -verify` |
|---|---|---|---|
| DigiCert, Sectigo, GlobalSign, Certum, Microsoft | RSA | verifies | OK |
| **FreeTSA** | **ecdsa-with-SHA512, P-384 key** | **`cms_parse` returns 0** | **OK** |
| Apple | RSA over SHA-1 | refused, by design | OK |

FreeTSA's certificate is `notBefore` 2026-02-15, a P-384 key under its RSA-4096 root. libro answers
`TSA_UNSUPPORTED` and says so in its docs, so nothing is wrong; the token just cannot be checked.

## Reproduction

```
openssl ts -query -digest ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad -sha256 -cert -out q.tsq
curl -s -H 'Content-Type: application/timestamp-query' --data-binary @q.tsq https://freetsa.org/tsr -o r.tsr
openssl ts -reply -in r.tsr -token_out -out r.tok     # the ContentInfo cms_parse takes
```

`cms_parse(r.tok)` is 0. In the suite, `cms.tcyr` pins the same refusal for a generated message
(`P_EC_SHA512_HEX`, "not supported (OpenSSL accepts)").

## Suggested fix

The parts are there: both `_ecdsa_p256_verify_digest` and `_ecdsa_p384_verify_digest` take a digest longer than
the curve and use its leftmost bits, and `sha512` is in the cms and x509 profiles. What is missing is the
algorithm's name (1.2.840.10045.4.3.4) in six places. This prototype, on 3.14.8, is the whole change:

```diff
diff --git a/src/cms.cyr b/src/cms.cyr
--- a/src/cms.cyr
+++ b/src/cms.cyr
@@ -227,6 +227,7 @@ fn _cms_sig_alg(der, end, pos, dig, out_next): i64 {
     if (algo == X509_SIG_RSA_SHA512) { want = 64; }
     if (algo == X509_SIG_ECDSA_SHA256) { want = 32; }
     if (algo == X509_SIG_ECDSA_SHA384) { want = 48; }
+    if (algo == X509_SIG_ECDSA_SHA512) { want = 64; }
     if (algo == X509_SIG_RSA_PSS_SHA256) { want = 32; }
     if (algo == X509_SIG_RSA_PSS_SHA384) { want = 48; }
     if (algo == X509_SIG_ED25519) { want = 64; }
@@ -718,6 +719,7 @@ fn _cms_signer_ok(m, content, clen, c, why): i64 {
     var is_ec = 0;
     if (algo == X509_SIG_ECDSA_SHA256) { is_ec = 1; }
     if (algo == X509_SIG_ECDSA_SHA384) { is_ec = 1; }
+    if (algo == X509_SIG_ECDSA_SHA512) { is_ec = 1; }
     if (is_ec == 1) {
         # Ecdsa-Sig-Value ::= SEQUENCE { r, s } to raw r || s at the key's width.
         var w = 0;
diff --git a/src/x509.cyr b/src/x509.cyr
--- a/src/x509.cyr
+++ b/src/x509.cyr
@@ -86,6 +86,7 @@ var DER_TAG_CONTEXT_3_EXP    = 0xA3;   # [3] EXPLICIT — extensions
 #   RSA_SHA256/384 — PKCS#1 v1.5 with SHA-256/384 (RSA issuer; 3.6.5).
 #     Real AMD ARK/ASK links are RSA-4096 + SHA-384.
 const X509_SIG_ECDSA_SHA256 = 1;
+const X509_SIG_ECDSA_SHA512 = 10;
 const X509_SIG_RSA_SHA256 = 2;
 const X509_SIG_RSA_SHA384 = 3;
 const X509_SIG_ECDSA_SHA384 = 4;   # P-384 chain-link issuers (3.6.7)
@@ -914,7 +915,9 @@ fn _xp_parse_sig_algid(buf, buf_len, pos, out_algo): i64 {
 
     var algo = 0;
     var rsa_null_required = 0;
-    if (_oid_eq(buf, oid_cp, oid_len, _oid_ecdsa_with_sha256, 8) == 1) {
+    if (_oid_eq(buf, oid_cp, oid_len, "\x2A\x86\x48\xCE\x3D\x04\x03\x04", 8) == 1) {
+        algo = X509_SIG_ECDSA_SHA512;
+    } elif (_oid_eq(buf, oid_cp, oid_len, _oid_ecdsa_with_sha256, 8) == 1) {
         algo = X509_SIG_ECDSA_SHA256;
     } else { if (_oid_eq(buf, oid_cp, oid_len, _oid_ecdsa_with_sha384, 8) == 1) {
             algo = X509_SIG_ECDSA_SHA384;
@@ -1579,6 +1582,7 @@ fn x509_parse_into(der, der_len, out_cert, arena): i64 {
     var ec_fw = 0;
     if (outer_algo == X509_SIG_ECDSA_SHA256) { ec_fw = 32; }
     if (outer_algo == X509_SIG_ECDSA_SHA384) { ec_fw = 32; }
+    if (outer_algo == X509_SIG_ECDSA_SHA512) { ec_fw = 32; }
 
     if (ec_fw > 0) {
         # ECDSA: the BIT STRING wraps a DER SEQUENCE of two INTEGERs. Unwrap
@@ -1745,7 +1749,7 @@ fn _x509_sig_ok(algo, msg, msg_len, sig_addr, sig_len, issuer_cert): i64 {
     # P-256 issuer signing a SHA-384 child). The signature r||s width is
     # the issuer curve's (P-256 → 64, P-384 → 96) — the same width that
     # x509_parse's 3.7.4 retry-widen discovers from the signature itself.
-    if ((algo == X509_SIG_ECDSA_SHA256) || (algo == X509_SIG_ECDSA_SHA384)) {
+    if ((algo == X509_SIG_ECDSA_SHA256) || (algo == X509_SIG_ECDSA_SHA384) || (algo == X509_SIG_ECDSA_SHA512)) {
         var icurve = x509_cert_curve(issuer_cert);
         var want_len = 0;
         if (icurve == X509_CURVE_P256) { want_len = 64; }
@@ -1754,10 +1758,11 @@ fn _x509_sig_ok(algo, msg, msg_len, sig_addr, sig_len, issuer_cert): i64 {
         if (sig_len != want_len) { return 0; }
 
         # Digest the message (a link's TBS) with the hash named by the signature algorithm.
-        var digest[48];
+        var digest[64];
         var dlen = 0;
         if (algo == X509_SIG_ECDSA_SHA256) { sha256(msg, msg_len, &digest); dlen = 32; }
         if (algo == X509_SIG_ECDSA_SHA384) { sha384(msg, msg_len, &digest); dlen = 48; }
+        if (algo == X509_SIG_ECDSA_SHA512) { sha512(msg, msg_len, &digest); dlen = 64; }
 
         # Dispatch the verify primitive by issuer curve, feeding the digest.
         var pk = x509_cert_pubkey(issuer_cert);
```

(The OID is a literal and the constant is out of order to keep the diff short. sigil's own form would add
`_oid_ecdsa_with_sha512` to `_x509_oids_init`.)

**Checked with it, x86_64, cyrius 6.7.24:**
- FreeTSA's token verifies to FreeTSA's root, and is refused under another root.
- Tokens OpenSSL signed with P-256 and with P-384 over SHA-512 verify, the P-384 one under a certificate itself
  signed ecdsa-with-SHA512. One bit of the signature changed is refused.
- The other six TSAs above answer as before.
- `cms_real_tokens` 48 / 0, `x509` 35 / 0, `x509_ecdsa_sig_der` 14 / 0, `x509_offdiag` 20 / 0, `x509_p384` 25 / 0,
  `x509_strict_der` 70 / 0. `cms` 125 / 2: the two are the `P_EC_SHA512_HEX` rows, which pin the refusal.

**Not checked:** the rest of the suite, the fuzz harnesses, aarch64, or a TLS consumer. `_x509_sig_ok` is shared,
so certificate chains with ecdsa-with-SHA512 links would verify everywhere, not only in CMS. If that is not
wanted, the `want = 64` line can stay in `cms.cyr` and the chain arm be refused.

`docs/development/roadmap.md` (the CMS item) and `cms.cyr`'s *Scope* comment name the current limit.

## Resolution (3.14.11)

Accepted, with the prototype's six changes in sigil's own form: `X509_SIG_ECDSA_SHA512` is 10 and the OID is in
`_x509_oids_init`'s store. The maintainer chose the wide scope: CMS signatures **and** certificate chain links, on P-256
and P-384. `_x509_sig_ok` serves both, so every caller of `x509_verify_chain` accepts such links too.

Rows: a FreeTSA token fetched on 2026-12-21 verifies to FreeTSA's root and to no other (`cms_real_tokens`); OpenSSL-made
messages on P-256 and P-384 keys (`cms`; `P_EC_SHA512_HEX`, which pinned the refusal, is `M_EC_SHA512_HEX` and accepted);
chains under a P-256 and a P-384 CA (`x509_offdiag`). Each has its altered copies refused. `fuzz_cms` gained two SHA-512
seeds. What the issue lists as not checked was run: the whole suite, the fuzz harnesses, and these tests on aarch64
hardware.
