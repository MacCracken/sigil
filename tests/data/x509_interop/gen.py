#!/usr/bin/env python3
"""Fixtures for tests/tcyr/x509_interop.tcyr (sigil 3.15.3). Python 3 standard library plus the
openssl command line; sigil has no part in making them.

    python3 tests/data/x509_interop/gen.py            # writes *.hex beside this file
    python3 tests/data/x509_interop/gen.py --check    # OpenSSL's verdict on the ones in the tree

A run makes new throwaway keys, so new hex; the keys live in a temporary directory and are not kept.
The real_*.hex files are not made here: README.md says where they come from.
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def ssl(*args, data=None, ok=True):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if ok and r.returncode != 0:
        raise SystemExit("openssl %s: %s" % (" ".join(args), r.stderr.decode()))
    return r


# --- a DER writer, only as large as a certificate needs ---
def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    if n < 0x80:
        head = bytes([n])
    else:
        ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(ln)]) + ln
    return bytes([tag]) + head + body


def oid(dotted):
    a = [int(x) for x in dotted.split(".")]
    out = bytearray([a[0] * 40 + a[1]])
    for v in a[2:]:
        s = [v & 0x7F]
        while v > 0x7F:
            v >>= 7
            s.append(0x80 | (v & 0x7F))
        out += bytes(reversed(s))
    return tlv(0x06, bytes(out))


def seq(*p): return tlv(0x30, *p)
def integer(v): return tlv(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))
def bits(b): return tlv(0x03, b"\0", b)
def octets(b): return tlv(0x04, b)


NULL = bytes([5, 0])
TRUE = bytes([1, 1, 0xFF])
ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"))
RSA = {h: "1.2.840.113549.1.1." + n for h, n in (("sha1", "5"), ("sha256", "11"), ("sha384", "12"), ("sha512", "13"))}


def name(cn):
    return seq() if cn is None else seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encode()))))


def ext(o, value, critical=False):
    return seq(oid(o), TRUE if critical else b"", octets(value))


def dns(s): return tlv(0x82, s.encode())
def san(value, critical=True): return ext("2.5.29.17", value, critical)


def san_then(after):
    """A critical subjectAltName for host.example with `after` following its value in the Extension."""
    return seq(oid("2.5.29.17"), TRUE, octets(seq(dns("host.example"))), after)


BC_CA = ext("2.5.29.19", seq(TRUE), True)
BC_LEAF = ext("2.5.29.19", seq(), True)
KU_CA = ext("2.5.29.15", bytes([3, 2, 1, 6]), True)
KU_LEAF = ext("2.5.29.15", bytes([3, 2, 7, 0x80]), True)


class Key:
    def __init__(self, d, label, *genpkey):
        self.path = os.path.join(d, label + ".pem")
        ssl("genpkey", *genpkey, "-out", self.path)
        self.spki = ssl("pkey", "-in", self.path, "-pubout", "-outform", "DER").stdout

    def sign(self, digest, data):
        if digest is None:      # Ed25519 hashes the message itself, and openssl wants it in a file
            with open(self.path + ".tbs", "wb") as f:
                f.write(data)
            return ssl("pkeyutl", "-sign", "-rawin", "-inkey", self.path, "-in", self.path + ".tbs").stdout
        return ssl("dgst", "-" + digest, "-sign", self.path, data=data).stdout


serial = 0


def cert(signer, issuer, subject, key, exts, digest="sha256", alg=ECDSA_SHA256, outer=None):
    """`alg` goes in the signed part; `outer`, when given, replaces the copy outside it."""
    global serial
    serial += 1
    when = seq(tlv(0x17, b"260101000000Z"), tlv(0x17, b"460101000000Z"))
    tbs = seq(tlv(0xA0, integer(2)), integer(serial), alg, name(issuer), when, name(subject), key.spki,
              tlv(0xA3, seq(*exts)))
    return seq(tbs, alg if outer is None else outer, bits(signer.sign(digest, tbs)))


def build(d):
    ec, sub, leaf = (Key(d, k, "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256") for k in ("ec", "sub", "leaf"))
    rsa = Key(d, "rsa", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
    out = {}

    # --- subjectAltName, critical ---
    good = seq(dns("host.example"))
    out["ec_root"] = cert(ec, "Interop EC Root", "Interop EC Root", ec, [BC_CA, KU_CA])

    def under_ec(subject, *exts):
        return cert(ec, "Interop EC Root", subject, leaf, [BC_LEAF, KU_LEAF, *exts])

    other = tlv(0xA0, oid("1.3.6.1.4.1.311.20.2.3"), tlv(0xA0, tlv(0x0C, b"u@x")))    # a Windows logon name
    out["san_crit_empty_dn"] = under_ec(None, san(good))
    out["san_crit_cn"] = under_ec("host.example", san(good))
    out["san_crit_forms"] = under_ec(None, san(seq(
        other, tlv(0x81, b"a@host.example"),
        dns("host.example"), tlv(0xA4, name("dir")), tlv(0x86, b"https://host.example/"),
        tlv(0x87, bytes([192, 0, 2, 1])), tlv(0x88, bytes([0x2A, 3, 4])))))
    # A critical one must hold a name somebody reads: e-mail, DNS, URI or IP address.
    for n, one in (("email", tlv(0x81, b"a@host.example")), ("uri", tlv(0x86, b"https://host.example/")),
                   ("ip4", tlv(0x87, bytes([192, 0, 2, 1]))), ("ip6", tlv(0x87, bytes([0x20, 1, 0xD, 0xB8] + [0] * 11 + [1])))):
        out["san_crit_only_" + n] = under_ec(None, san(seq(other, one)))
    out["san_crit_unread"] = under_ec(None, san(seq(
        other, tlv(0xA3, seq()), tlv(0xA4, name("dir")), tlv(0xA5, tlv(0xA1, tlv(0x0C, b"p"))), tlv(0x88, bytes([0x2A, 3, 4])))))
    out["san_crit_no_address"] = under_ec(None, san(seq(tlv(0x81), tlv(0x82), tlv(0x86), tlv(0x87, bytes([192, 0, 2, 1, 5])))))
    out["san_plain_unread"] = under_ec("x", san(seq(other), False))
    out["san_crit_empty_list"] = under_ec("x", san(seq()))
    out["san_crit_not_seq"] = under_ec("x", san(NULL))
    out["san_crit_no_value"] = under_ec("x", san(b""))
    out["san_crit_trailing"] = under_ec("x", san(good + NULL))
    out["san_crit_bad_tag"] = under_ec("x", san(seq(dns("host.example"), tlv(0x0C, b"x"))))
    # One fault each, which nothing else in the check would also catch.
    out["san_crit_set"] = under_ec("x", san(tlv(0x31, dns("host.example"))))
    for n, second in (("constructed", tlv(0xA2, b"host.example")), ("form9", tlv(0x89, b"x")), ("class", tlv(0x42, b"x"))):
        out["san_crit_name_" + n] = under_ec("x", san(seq(dns("host.example"), second)))
    out["san_crit_two_values"] = under_ec("x", san_then(octets(seq(dns("evil.example")))))
    out["san_crit_then_null"] = under_ec("x", san_then(NULL))
    out["san_crit_overrun"] = under_ec("x", san(seq(dns("host.example"), bytes([0x82, 9]) + b"x")))
    out["san_plain_bad_tag"] = under_ec("x", san(seq(tlv(0x0C, b"x")), False))
    out["san_crit_twice"] = under_ec("x", san(good), san(good))
    out["san_crit_and_unknown"] = under_ec("x", san(good), ext("1.3.6.1.4.1.99999.1", NULL, True))

    # nameConstraints still bind the names of a critical subjectAltName
    nc = ext("2.5.29.30", seq(tlv(0xA0, seq(dns("example")))), True)
    out["nc_ca"] = cert(ec, "Interop EC Root", "Interop NC CA", sub, [BC_CA, KU_CA, nc])
    for n, host in (("nc_leaf_in", "host.example"), ("nc_leaf_out", "host.test")):
        out[n] = cert(sub, "Interop NC CA", None, leaf, [BC_LEAF, KU_LEAF, san(seq(dns(host)))])

    # --- RSA PKCS#1 v1.5 signature algorithms with the parameters left out (RFC 4055 section 5) ---
    def rsa_alg(h, params): return seq(oid(RSA[h]), params)
    out["rsa_root"] = cert(rsa, "Interop RSA Root", "Interop RSA Root", rsa, [BC_CA, KU_CA], alg=rsa_alg("sha256", NULL))

    def under_rsa(h, inner, outer):
        return cert(rsa, "Interop RSA Root", "leaf", leaf, [BC_LEAF, KU_LEAF], h, rsa_alg(h, inner), rsa_alg(h, outer))

    for h in RSA:
        out["rsa_%s_absent" % h] = under_rsa(h, b"", b"")
    out["rsa_sha256_null"] = under_rsa("sha256", NULL, NULL)
    out["rsa_absent_inner"] = under_rsa("sha256", b"", NULL)
    out["rsa_absent_outer"] = under_rsa("sha256", NULL, b"")
    out["rsa_octets"] = under_rsa("sha256", octets(b""), octets(b""))
    out["rsa_null_len1"] = under_rsa("sha256", bytes([5, 1]), bytes([5, 1]))    # a NULL that says one byte follows
    # Both copies 15 bytes: a NULL inside; outside none, and the length spelt in three bytes.
    long_form = bytes([0x30, 0x82, 0, 11]) + oid(RSA["sha256"])
    out["rsa_absent_outer_longform"] = cert(rsa, "Interop RSA Root", "leaf", leaf, [BC_LEAF, KU_LEAF],
                                            alg=rsa_alg("sha256", NULL), outer=long_form)

    # --- Ed25519 must have no parameters (RFC 8410 section 3) ---
    ed = Key(d, "ed", "-algorithm", "ED25519")
    ed_alg = oid("1.3.101.112")
    out["ed25519_root"] = cert(ed, "Interop Ed25519 Root", "Interop Ed25519 Root", ed, [BC_CA, KU_CA], None, seq(ed_alg))
    for n, params in (("absent", b""), ("null", NULL)):
        out["ed25519_" + n] = cert(ed, "Interop Ed25519 Root", "leaf", leaf, [BC_LEAF, KU_LEAF], None, seq(ed_alg, params))
    bad = bytearray(out["rsa_sha256_absent"])
    bad[-1] ^= 1
    out["rsa_absent_badsig"] = bytes(bad)
    return out


# leaf: (untrusted CA or None, root)
CHAINS = {"nc_leaf_in": ("nc_ca", "ec_root"), "nc_leaf_out": ("nc_ca", "ec_root"), "nc_ca": (None, "ec_root")}


def verdicts(certs, d):
    def pem(n):
        p = os.path.join(d, n + ".crt")
        r = ssl("x509", "-inform", "DER", "-out", p, data=certs[n], ok=False)
        return p if r.returncode == 0 else None
    for n in sorted(certs):
        if n.endswith("_root") or n.startswith("real_"):
            continue
        mid, root = CHAINS.get(n, (None, {"rsa": "rsa_root", "ed2": "ed25519_root"}.get(n[:3], "ec_root")))
        p = pem(n)
        if p is None:
            print("%-22s does not load" % n)
            continue
        args = ["verify", "-CAfile", pem(root)] + (["-untrusted", pem(mid)] if mid else []) + [p]
        r = ssl(*args, ok=False)
        why = [l for l in (r.stdout + r.stderr).decode().splitlines() if l.startswith("error ")]
        print("%-22s %s" % (n, "OK" if r.returncode == 0 else (why[0] if why else "refused")))


with tempfile.TemporaryDirectory() as tmp:
    if "--check" in sys.argv[1:]:
        files = [f for f in os.listdir(HERE) if f.endswith(".hex")]
        verdicts({f[:-4]: bytes.fromhex(open(os.path.join(HERE, f)).read()) for f in files}, tmp)
    else:
        made = build(tmp)
        for n, der in made.items():
            with open(os.path.join(HERE, n + ".hex"), "w") as f:
                f.write(der.hex() + "\n")
        verdicts(made, tmp)
