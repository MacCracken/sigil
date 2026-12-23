#!/usr/bin/env python3
"""Fixtures for tests/tcyr/rsa_pss_salt.tcyr (sigil 3.16.0). Python 3 standard library plus the
openssl command line; sigil has no part in making them.

    python3 tests/data/rsa_pss/gen.py            # writes *.hex beside this file
    python3 tests/data/rsa_pss/gen.py --check    # OpenSSL's verdict on the signatures in the tree

n<bits>             a modulus (the exponent is 65537)
s<bits>_<hash>_<n>  a signature by that key over the 15 bytes "sigil pss salts", salted with n bytes
f<bits>_<hash>_<what> the same with the padding written out here, one part of it wrong
cert_*              certificates; cert_<hash>_states_right_salts_20 says one length and uses another
cms_<hash>_<n>      a CMS message over those 15 bytes by the RSA key of cert_signer, salted with n bytes
real_*              not made here: README.md says where it comes from

A run makes new throwaway keys, so new hex; the keys live in a temporary directory and are not kept.
"""
import hashlib, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MSG = b"sigil pss salts"
HASHES = {"sha256": 32, "sha384": 48, "sha512": 64}


def ssl(*args, data=None, ok=True):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if ok and r.returncode != 0:
        raise SystemExit("openssl %s: %s" % (" ".join(args), r.stderr.decode()))
    return r


def genkey(d, bits):
    p = os.path.join(d, "k%d.pem" % bits)
    if bits % 2 == 0:
        ssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % bits, "-out", p)
    else:
        odd_key(bits, p)                       # genpkey rounds an odd size down: 2049 gives 2048
    if int.from_bytes(modulus(p), "big").bit_length() != bits:
        raise SystemExit("the %d-bit key has another size" % bits)
    return p


def odd_key(bits, path):
    # "openssl prime" sets the top two bits, so primes of k + 1 and k bits always give 2k + 1.
    e = 65537
    k = bits // 2
    while True:
        a, b = (int(ssl("prime", "-generate", "-bits", str(n)).stdout.split()[0]) for n in (k + 1, k))
        if (a - 1) % e and (b - 1) % e:
            break
    x = pow(e, -1, (a - 1) * (b - 1))

    def num(v): return tlv(2, v.to_bytes(v.bit_length() // 8 + 1, "big"))
    der = seq(small(0), num(a * b), num(e), num(x), num(a), num(b), num(x % (a - 1)), num(x % (b - 1)), num(pow(b, -1, a)))
    ssl("pkey", "-inform", "DER", "-out", path, data=der)


def modulus(key):
    out = ssl("rsa", "-in", key, "-noout", "-modulus").stdout.decode().strip()
    n = int(out.split("=")[1], 16)
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def pss(key, h, salt):
    return ssl("dgst", "-" + h, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:%d" % salt,
               "-sign", key, data=MSG).stdout


# --- EMSA-PSS-ENCODE (RFC 8017 section 9.1.1), written out so that one part of it can be wrong ---
def mgf1(h, seed, n):
    out = b""
    c = 0
    while len(out) < n:
        out += hashlib.new(h, seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:n]


def encode(h, bits, fault, start=1):
    hl = HASHES[h]
    em_bits = bits - 1
    em_len = (em_bits + 7) // 8
    salt = bytes(range(start, start + hl))
    if fault == "salt_zero_led":                # a right salt whose first bytes look like more padding
        salt = bytes([0, 0, 1]) + salt[3:]
    hh = hashlib.new(h, bytes(8) + hashlib.new(h, MSG).digest() + salt).digest()
    ps = bytearray(em_len - 2 * hl - 2)
    sep = 1
    if fault == "ps_first":
        ps[0] = 0x40
    if fault == "ps_last":
        ps[-1] = 0x80
    if fault == "separator":
        sep = 2
    db = bytes(ps) + bytes([sep]) + salt
    masked = bytearray(a ^ b for a, b in zip(db, mgf1(h, hh, len(db))))
    masked[0] &= 0xFF >> (8 * em_len - em_bits)
    if fault == "top_bit":
        masked[0] |= 0x80
    em = bytes(masked) + hh + (b"\xbb" if fault == "trailer" else b"\xbc")
    if fault == "above":                       # a right encoding with a 1 in the octet above it
        return b"\1" + em
    return em.rjust((bits + 7) // 8, b"\0")


def below(h, bits, fault, n):
    """An encoded message smaller than the modulus, as the RSA operation needs; a set top bit can make it larger."""
    for start in range(1, 190):
        em = encode(h, bits, fault, start)
        if em < n:
            return em
    raise SystemExit("no salt fits")


def raw_sign(key, em):
    # The bare private-key operation; "-sign" takes nothing longer than a hash.
    return ssl("pkeyutl", "-decrypt", "-inkey", key, "-pkeyopt", "rsa_padding_mode:none", data=em).stdout


# --- certificates: a DER writer, only as large as they need ---
def tlv(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    ln = b"" if n < 0x80 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln) if ln else n]) + ln + body


def oid(h): return tlv(6, bytes.fromhex(h))
def seq(*p): return tlv(0x30, *p)
def small(v): return tlv(2, bytes([v]))


HASH_OID = {"sha256": "608648016503040201", "sha384": "608648016503040202", "sha512": "608648016503040203"}
NULL = bytes([5, 0])
TRUE = bytes([1, 1, 0xFF])


def pss_alg(h, salt):
    ha = seq(oid(HASH_OID[h]), NULL)
    return seq(oid("2a864886f70d01010a"),
               seq(tlv(0xA0, ha), tlv(0xA1, seq(oid("2a864886f70d010108"), ha)), tlv(0xA2, small(salt))))


def cert(key, serial, subject, spki, h, salt, ca):
    def name(cn): return seq(tlv(0x31, seq(oid("550403"), tlv(0x0C, cn))))
    when = seq(tlv(0x17, b"260101000000Z"), tlv(0x17, b"460101000000Z"))
    bc = seq(oid("551d13"), TRUE, tlv(4, seq(TRUE) if ca else seq()))
    alg = pss_alg(h, HASHES[h])
    tbs = seq(tlv(0xA0, small(2)), small(serial), alg, name(b"PSS Root"), when, name(subject), spki, tlv(0xA3, seq(bc)))
    sig = ssl("dgst", "-" + h, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:%d" % salt, "-sign", key, data=tbs)
    return seq(tbs, alg, tlv(3, b"\0", sig.stdout))


def certs(d, key):
    out = {}
    leaf = os.path.join(d, "leaf.pem")
    ssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", leaf)
    pub = {k: ssl("pkey", "-in", k, "-pubout", "-outform", "DER").stdout for k in (key, leaf)}
    out["cert_root"] = cert(key, 1, b"PSS Root", pub[key], "sha512", 64, True)
    for i, (h, hl) in enumerate(HASHES.items()):
        out["cert_%s" % h] = cert(key, 2 + i, b"leaf", pub[leaf], h, hl, False)
        out["cert_%s_states_right_salts_20" % h] = cert(key, 5 + i, b"leaf", pub[leaf], h, 20, False)

    own = os.path.join(d, "signer.pem")
    ssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", own)
    out["cert_signer"] = cert(key, 8, b"signer", ssl("pkey", "-in", own, "-pubout", "-outform", "DER").stdout, "sha512", 64, False)
    crt = os.path.join(d, "signer.crt")
    ssl("x509", "-inform", "DER", "-out", crt, data=out["cert_signer"])
    for h, hl in HASHES.items():
        for n in (hl, 20):
            out["cms_%s_%d" % (h, n)] = ssl("cms", "-sign", "-binary", "-nodetach", "-nosmimecap", "-md", h, "-signer", crt, "-inkey", own,
                                            "-keyopt", "rsa_padding_mode:pss", "-keyopt", "rsa_pss_saltlen:%d" % n, "-outform", "DER", data=MSG).stdout
    return out


FAULTS = ("none", "salt_zero_led", "ps_first", "ps_last", "separator", "trailer", "top_bit")


def build(d):
    out = {}
    for bits in (2048, 2049, 1034, 1024):
        key = genkey(d, bits)
        out["n%d" % bits] = modulus(key)
        for h, hl in HASHES.items():
            top = (bits - 1 + 7) // 8 - hl - 2          # the longest salt the key has room for
            lens = set() if bits == 1024 else {hl} if bits != 2048 else {0, 20, hl - 1, hl, hl + 1, top}
            for n in sorted(lens):
                if n <= top:
                    out["s%d_%s_%d" % (bits, h, n)] = pss(key, h, n)
        if bits == 2049:
            for h in HASHES:
                for f in ("none", "above"):
                    out["f%d_%s_%s" % (bits, h, f)] = raw_sign(key, below(h, bits, f, out["n%d" % bits]))
        if bits == 1024:                       # too short for a SHA-512 digest and its salt: only the last byte is right
            out["f1024_sha512_short"] = raw_sign(key, bytes(127) + b"\xbc")
        if bits == 2048:
            for h in HASHES:
                for f in FAULTS:
                    out["f%d_%s_%s" % (bits, h, f)] = raw_sign(key, below(h, bits, f, out["n%d" % bits]))
            out.update(certs(d, key))
    return out


def verdicts(made, d):
    for n in sorted(made):
        if n[0] in "nr" or n == "cert_root":
            continue
        if n.startswith("cms_"):
            crt = os.path.join(d, "root.crt")
            ssl("x509", "-inform", "DER", "-out", crt, data=made["cert_root"])
            r = ssl("cms", "-verify", "-binary", "-inform", "DER", "-CAfile", crt, "-purpose", "any", data=made[n], ok=False)
            print("%-40s %s" % (n, "OK" if r.returncode == 0 and r.stdout == MSG else "refused"))
            continue
        if n.startswith("cert_"):
            for f in ("cert_root", n):
                ssl("x509", "-inform", "DER", "-out", os.path.join(d, f + ".crt"), data=made[f])
            r = ssl("verify", "-CAfile", os.path.join(d, "cert_root.crt"), os.path.join(d, n + ".crt"), ok=False)
            why = [l for l in (r.stdout + r.stderr).decode().splitlines() if "error " in l]
            print("%-40s %s" % (n, "OK" if r.returncode == 0 else why[0]))
            continue
        bits, h = n[1:].split("_")[:2]
        # SubjectPublicKeyInfo from the modulus: e is 65537 throughout.
        pub = os.path.join(d, "p%s.der" % bits)
        asn = "asn1=SEQUENCE:s\n[s]\na=SEQUENCE:a\nk=BITWRAP,SEQUENCE:k\n[a]\no=OID:rsaEncryption\np=NULL\n[k]\nn=INTEGER:0x%s\ne=INTEGER:65537\n" % made["n" + bits].hex()
        cnf = os.path.join(d, "p.cnf")
        with open(cnf, "w") as f:
            f.write(asn)
        ssl("asn1parse", "-genconf", cnf, "-noout", "-out", pub)
        sig = os.path.join(d, "s")
        with open(sig, "wb") as f:
            f.write(made[n])
        res = []
        for salt in ("digest", "auto"):
            r = ssl("dgst", "-" + h, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:" + salt, "-keyform", "DER",
                    "-verify", pub, "-signature", sig, data=MSG, ok=False)
            res.append("%s %s" % (salt, "OK" if r.returncode == 0 else "refused"))
        print("%-28s %s" % (n, ", ".join(res)))


with tempfile.TemporaryDirectory() as tmp:
    if "--check" in sys.argv[1:]:
        files = [f for f in os.listdir(HERE) if f.endswith(".hex")]
        verdicts({f[:-4]: bytes.fromhex(open(os.path.join(HERE, f)).read()) for f in files}, tmp)
    else:
        made = build(tmp)
        for n, b in made.items():
            with open(os.path.join(HERE, n + ".hex"), "w") as f:
                f.write(b.hex() + "\n")
        verdicts(made, tmp)
