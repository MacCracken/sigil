#!/usr/bin/env python3
"""Regenerate the OpenSSL-signed Authenticode fixtures in tests/tcyr/authenticode_hardening.tcyr.

WHY THIS EXISTS
---------------
Through sigil 3.14.0 the signer and the verifier digested SpcIndirectDataContent
WITH its SEQUENCE tag and length (AUTH-1). Every other implementation digests
only its contents: PKCS#7 v1.5 section 9.3 hashes the content's value octets,
EDK2's AuthenticodeVerify strips the 2-4 byte header before Pkcs7Verify, and
osslsigncode hashes the same headerless bytes. sigil agreed with itself, and the
in-repo fixture generator made the same mistake, so no test could see it.

This script asks OpenSSL to do the signing -- not sigil and not a hand-rolled
signer -- over the headerless SpcIndirectDataContent, then wraps OpenSSL's
SignerInfo into the Authenticode container:

  * `noattr`: `openssl cms -sign -noattr`, so the signature covers SHA-256 of the
    content directly (the shape sigil's own signer emits);
  * `attr`:   the default signedAttrs (contentType, signingTime, messageDigest,
    smimeCapabilities), so the signature covers DER(SET OF Attribute) and the
    messageDigest attribute is SHA-256 of the content.

OpenSSL puts the content in an OCTET STRING under eContentType and stamps
SignedData version 3 (RFC 5652 5.1, non-id-data eContentType). Authenticode
carries SpcIndirectDataContent as [0] EXPLICIT SEQUENCE and uses version 1.
Neither field is covered by the signature, so the rewrap below changes only
unsigned bytes. Each result is checked with `openssl smime -verify -content
<headerless>` before it is written -- the same check EDK2 makes.

USAGE
-----
Run from a directory holding `ac_key.hex` / `ac_cert.hex` (see README.md):

    python3 gen_openssl_fixture.py      # writes ossl_noattr.hex, ossl_attr.hex

then paste each into the OSSL_NOATTR_HEX / OSSL_ATTR_HEX literal in
tests/tcyr/authenticode_hardening.tcyr, updating the length arguments.
Every openssl invocation uses an explicit argv (no shell).

These are THROWAWAY test keys. Never used to sign anything real.
"""

import hashlib, os, struct, subprocess, tempfile

# ---- minimal DER writer / reader (independent of sigil) ----
def L(n):
    if n < 128: return bytes([n])
    b = n.to_bytes((n.bit_length()+7)//8, 'big')
    return bytes([0x80|len(b)]) + b
def T(tag, content): return bytes([tag]) + L(len(content)) + content
def SEQ(*xs): return T(0x30, b''.join(xs))
def OID(dotted):
    p=[int(x) for x in dotted.split('.')]
    out=bytes([p[0]*40+p[1]])
    for v in p[2:]:
        if v==0: out+=b'\x00'; continue
        s=[]
        while v: s.append(v&0x7f); v>>=7
        s.reverse()
        out+=bytes([x|0x80 for x in s[:-1]]+[s[-1]])
    return T(0x06, out)
def OCT(b): return T(0x04, b)
def NULL(): return T(0x05, b'')
def CTX(n, content, constructed=True):
    return bytes([(0xA0 if constructed else 0x80)|n]) + L(len(content)) + content

def tlv(buf, pos):
    """(tag, content_start, end) of the TLV at pos; definite lengths only."""
    tag = buf[pos]; b1 = buf[pos+1]
    if b1 < 0x80:
        return tag, pos+2, pos+2+b1
    n = b1 & 0x7f
    ln = int.from_bytes(buf[pos+2:pos+2+n], 'big')
    return tag, pos+2+n, pos+2+n+ln
def children(buf, start, end):
    out = []; pos = start
    while pos < end:
        t, c, e = tlv(buf, pos)
        out.append((t, pos, c, e)); pos = e
    assert pos == end
    return out

OID_SIGNED_DATA   = '1.2.840.113549.1.7.2'
OID_SPC_INDIRECT  = '1.3.6.1.4.1.311.2.1.4'
OID_SPC_PE_IMAGE  = '1.3.6.1.4.1.311.2.1.15'
OID_SHA256        = '2.16.840.1.101.3.4.2.1'

# ---- the same synthetic PE the tcyr builds ----
pe = bytearray(bytes(range(256)))
pe[0x3c:0x40] = struct.pack('<I', 0x40)
pe[0x40:0x44] = b'PE\0\0'
pe[0x46:0x48] = struct.pack('<H', 0)       # NumberOfSections = 0
pe[0x54:0x56] = struct.pack('<H', 0x98)    # SizeOfOptionalHeader: up to the end of data dir 4
pe[0x58:0x5a] = struct.pack('<H', 0x20b)
pe[0xE8:0xF0] = b'\0'*8
checksum_off, secdir = 0x98, 0xE8
cert_start = (len(pe) + 7) & ~7
h = hashlib.sha256()
h.update(bytes(pe[:checksum_off]))
h.update(bytes(pe[checksum_off+4:secdir]))
h.update(bytes(pe[secdir+8:cert_start]))
pe_hash = h.digest()

obsolete = ''.join('\x00'+c for c in '<<<Obsolete>>>').encode('latin-1')
spc = SEQ(SEQ(OID(OID_SPC_PE_IMAGE), SEQ(CTX(2, CTX(0, obsolete, constructed=False)))),
          SEQ(SEQ(OID(OID_SHA256), NULL()), OCT(pe_hash)))
_, spc_c, spc_e = tlv(spc, 0)
spc_content = spc[spc_c:spc_e]          # what Authenticode signs: no tag, no length

def openssl(*argv):
    subprocess.run(['openssl', *argv], check=True, stdout=subprocess.DEVNULL)

def build(tmp, shape):
    content = os.path.join(tmp, 'content.bin')
    open(content, 'wb').write(spc_content)
    p7_path = os.path.join(tmp, shape + '.p7.der')
    argv = ['cms', '-sign', '-binary', '-nodetach', '-md', 'sha256',
            '-econtent_type', OID_SPC_INDIRECT,
            '-signer', os.path.join(tmp, 'cert.pem'), '-inkey', os.path.join(tmp, 'key.pem'),
            '-in', content, '-outform', 'DER', '-out', p7_path]
    if shape == 'noattr':
        argv.insert(3, '-noattr')
    openssl(*argv)
    p7 = open(p7_path, 'rb').read()

    # ContentInfo -> [0] -> SignedData children
    _, ci_c, ci_e = tlv(p7, 0)
    (_, _, _, _), (t0, _, x_c, x_e) = children(p7, ci_c, ci_e)
    assert t0 == 0xA0
    _, sd_c, sd_e = tlv(p7, x_c)
    kids = children(p7, sd_c, sd_e)
    tags = [k[0] for k in kids]
    assert tags == [0x02, 0x31, 0x30, 0xA0, 0x31], tags   # no crls
    raw = lambda k: p7[k[1]:k[3]]
    signed_data = SEQ(T(0x02, b'\x01'),                       # version 1 (unsigned field)
                      raw(kids[1]),                           # digestAlgorithms as OpenSSL wrote them
                      SEQ(OID(OID_SPC_INDIRECT), CTX(0, spc)),  # Authenticode's encapsulation
                      raw(kids[3]),                           # certificates
                      raw(kids[4]))                           # signerInfos, untouched
    out_p7 = SEQ(OID(OID_SIGNED_DATA), CTX(0, signed_data))
    rp = os.path.join(tmp, shape + '.rewrapped.der')
    open(rp, 'wb').write(out_p7)
    # The EDK2 check: the signature verifies over the HEADERLESS content.
    openssl('smime', '-verify', '-binary', '-noverify', '-inform', 'DER', '-in', rp,
            '-content', content, '-out', os.devnull)

    dwlen = 8 + len(out_p7)
    entry = (dwlen + 7) & ~7
    img = bytearray(pe[:cert_start])
    img += struct.pack('<IHH', dwlen, 0x0200, 0x0002) + out_p7 + b'\0'*(entry-dwlen)
    img[secdir:secdir+8] = struct.pack('<II', cert_start, entry)
    open('ossl_' + shape + '.hex', 'w').write(img.hex())
    print(shape, 'signed PE bytes:', len(img), ' p7:', len(out_p7))

with tempfile.TemporaryDirectory() as tmp:
    open(os.path.join(tmp, 'key.der'), 'wb').write(bytes.fromhex(open('ac_key.hex').read().strip()))
    open(os.path.join(tmp, 'cert.der'), 'wb').write(bytes.fromhex(open('ac_cert.hex').read().strip()))
    openssl('pkey', '-inform', 'DER', '-in', os.path.join(tmp, 'key.der'), '-out', os.path.join(tmp, 'key.pem'))
    openssl('x509', '-inform', 'DER', '-in', os.path.join(tmp, 'cert.der'), '-out', os.path.join(tmp, 'cert.pem'))
    build(tmp, 'noattr')
    build(tmp, 'attr')
