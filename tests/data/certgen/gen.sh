#!/bin/sh
# gen.sh — what tests/tcyr/certgen.tcyr pins, made by OpenSSL alone, and OpenSSL's verdict on what
# tests/certgen.cyr builds (3.16.0).
#
#   sh tests/data/certgen/gen.sh             prints "<name> <SHA-256>" for each certificate and the CMS
#                                            message: the pins in certgen.tcyr
#   sh tests/data/certgen/gen.sh --check     builds certgen.tcyr, compares what it built with OpenSSL's
#                                            byte for byte, and lets OpenSSL verify chains, message, keys
#
# OpenSSL 4.1.1 made the pins. An older one may lack -not_before, -not_after, "nonce-type:1" (RFC 6979
# nonces) or -no_signing_time, so this is run by hand, never in CI. python3 (standard library) does the
# one computation the shell cannot: from a label to a private key. Everything else about a key is
# OpenSSL's. All files go to a private directory, removed at the end; the keys are throwaway test keys.
set -eu
cd "$(dirname "$0")/../../.."
T=$(mktemp -d "${TMPDIR:-/tmp}/sigil-certgen.XXXXXX")
trap 'rm -rf "$T"' EXIT
mkdir "$T/ossl" "$T/built"
O=$T/ossl

# --- keys ---
# key <name> <P-256|P-384|ED25519> <label>: PKCS#8 without a public key, as cg_key derives it.
key() {
    python3 -I - "$2" "$3" "$T/k.der" <<'PY'
import hashlib, sys
kind, label, out = sys.argv[1:]
h = hashlib.sha512(label.encode()).digest()
N = {"P-256": (0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551, 32, 40, "3013" "06072a8648ce3d0201" "06082a8648ce3d030107"),
     "P-384": (0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973, 48, 56, "3010" "06072a8648ce3d0201" "06052b81040022")}
def tlv(t, b): return bytes([t, len(b)]) + b
if kind == "ED25519":
    alg, inner = bytes.fromhex("300506032b6570"), tlv(4, h[:32])
else:
    n, size, take, alg = N[kind]
    d = int.from_bytes(h[:take], "big") % (n - 1) + 1            # FIPS 186-5 A.2.1
    alg, inner = bytes.fromhex(alg), tlv(0x30, b"\x02\x01\x01" + tlv(4, d.to_bytes(size, "big")))
open(out, "wb").write(tlv(0x30, b"\x02\x01\x00" + alg + tlv(4, inner)))
PY
    openssl pkey -inform DER -in "$T/k.der" -out "$T/$1.key"
    pub "$1"
}
# rsa <name> <file of hex>
rsa() {
    xxd -r -p "$2" >"$T/k.der"
    openssl rsa -inform DER -in "$T/k.der" -out "$T/$1.key" 2>/dev/null
    pub "$1"
}
# The key's public half as SubjectPublicKeyInfo, and its identifier: the first 20 bytes of SHA-256 over
# the public key's octets (RFC 7093 method 1), which are the last 65 / 97 / 32 of an EC / Ed25519 one.
pub() {
    openssl pkey -in "$T/$1.key" -pubout -out "$T/$1.pub"
    case $1 in
        p256_*) n=65 ;; p384_*) n=97 ;; ed_*) n=32 ;; rsa_*) n=270 ;;
    esac
    openssl pkey -in "$T/$1.key" -pubout -outform DER | tail -c "$n" | openssl dgst -sha256 -r | cut -c1-40 >"$T/$1.kid"
}
for i in root inter leaf; do
    key "p256_$i" P-256 "certgen p256 $i"
    key "p384_$i" P-384 "certgen p384 $i"
    key "ed_$i" ED25519 "certgen ed25519 $i"
done
rsa rsa_a tests/data/authenticode/ac_key.hex
rsa rsa_b tests/data/certgen/rsa_b.hex

# --- certificates ---
# cert <name> <serial> <notAfter> <subject> <subject key> <issuer's certificate, or -> <issuer key>
#      <digest, or null> [-sigopt ...]; the extensions come on standard input, KID in them standing for
# the subject key's identifier.
cert() {
    name=$1 serial=$2 after=$3 subject=$4 sk=$5 ca=$6 ik=$7 digest=$8
    shift 8
    { echo "[x]"; sed "s/KID/$(cat "$T/$sk.kid")/"; } >"$T/x.cnf"
    set -- -set_serial "$serial" -not_before 20260101000000Z -not_after "$after" -subj "$subject" \
        -extfile "$T/x.cnf" -extensions x "$@"
    [ "$digest" = null ] || set -- "-$digest" "$@"
    if [ "$ca" = - ]; then set -- -key "$T/$ik.key" "$@"
    else set -- -force_pubkey "$T/$sk.pub" -CA "$O/$ca.pem" -CAkey "$T/$ik.key" "$@"; fi
    openssl x509 -new "$@" -out "$O/$name.pem"
    openssl x509 -in "$O/$name.pem" -outform DER -out "$O/$name.der"
}
D=20460101000000Z                               # certgen.cyr's own notAfter
E=20310101000000Z                               # the leaves'
KEYIDS='subjectKeyIdentifier=KID
authorityKeyIdentifier=keyid:always'
CA="basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
$KEYIDS"
CA0="basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
$KEYIDS"
LEAF="basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
$KEYIDS"
DN='/C=US/O=Certgen Tests/CN='
RFC6979='-sigopt nonce-type:1'

# P-256: name constraints of all four forms, and names that keep to them.
cert p256_root 1 $D "${DN}P-256 Root" p256_root - p256_root sha256 $RFC6979 <<EOF
$CA
EOF
cert p256_inter 0x1234567890 $D "${DN}P-256 Intermediate" p256_inter p256_root p256_root sha256 $RFC6979 <<EOF
$CA0
nameConstraints=critical,permitted;DNS:example.com,permitted;IP:10.0.0.0/255.0.0.0,permitted;email:example.com,permitted;dirName:d,excluded;DNS:bad.example.com
[d]
C=US
O=Certgen Tests
EOF
cert p256_leaf 128 $E "${DN}host.example.com" p256_leaf p256_inter p256_inter sha256 $RFC6979 <<EOF
$LEAF
extendedKeyUsage=serverAuth,clientAuth,1.3.6.1.4.1.311.10.3.6
subjectAltName=DNS:host.example.com,DNS:*.host.example.com,IP:10.1.2.3
EOF
# P-384: a GeneralizedTime, an RDN of two attributes, an empty subject with a critical subjectAltName.
cert p384_root 1 20551231235959Z '/C=US/O=Certgen Tests+OU=P-384/CN=Root' p384_root - p384_root sha384 $RFC6979 <<EOF
$CA
EOF
cert p384_inter 2 $D "${DN}P-384 Intermediate" p384_inter p384_root p384_root sha384 $RFC6979 <<EOF
$CA0
EOF
cert p384_leaf 3 $E / p384_leaf p384_inter p384_inter sha384 $RFC6979 <<EOF
$LEAF
subjectAltName=critical,DNS:p384.example.com,URI:https://p384.example.com/
EOF
# Ed25519: a serial number of 20 octets.
cert ed_root 1 $D "${DN}Ed25519 Root" ed_root - ed_root null <<EOF
$CA
EOF
cert ed_inter 0x7f000102030405060708090a0b0c0d0e0f101112 $D "${DN}Ed25519 Intermediate" ed_inter ed_root ed_root null <<EOF
$CA0
EOF
cert ed_leaf 3 $E "${DN}Ed25519 Leaf" ed_leaf ed_inter ed_inter null <<EOF
$LEAF
EOF
# RSA: PKCS#1 v1.5 with each hash, and PSS without a salt (OpenSSL's others are random).
cert rsa_root 1 $D "${DN}RSA Root" rsa_a - rsa_a sha256 <<EOF
$CA
EOF
cert rsa_inter 2 $D "${DN}RSA Intermediate" rsa_b rsa_root rsa_a sha384 <<EOF
$CA0
EOF
cert rsa_leaf 3 $E "${DN}RSA Leaf" rsa_a rsa_inter rsa_b sha512 <<EOF
$LEAF
EOF
cert pss_nosalt 4 $D "${DN}PSS without a salt" rsa_a - rsa_a sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:0 <<EOF
$CA
EOF

# --- a CMS message ---
printf 'certgen signed this' >"$T/content"
# cms <name> [option]: signed by the P-256 leaf, the intermediate beside it.
cms() {
    out=$1
    shift
    openssl cms -sign -binary -nodetach -noindef -nosmimecap -no_signing_time -md sha256 "$@" \
        -signer "$O/p256_leaf.pem" -inkey "$T/p256_leaf.key" -keyopt nonce-type:1 -certfile "$O/p256_inter.pem" \
        -in "$T/content" -outform DER -out "$O/$out.der"
}
cms cms_attached
cms cms_cades -cades

# --- key files (PKCS#8 from the SEC1 file, which has the public key; the ones above do not) ---
openssl ec -in "$T/p256_leaf.key" -outform DER -out "$O/p256.sec1.der" 2>/dev/null
openssl ec -in "$T/p384_leaf.key" -outform DER -out "$O/p384.sec1.der" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -inform DER -in "$O/p256.sec1.der" -outform DER -out "$O/p256.pkcs8.der"
openssl pkcs8 -topk8 -nocrypt -inform DER -in "$O/p384.sec1.der" -outform DER -out "$O/p384.pkcs8.der"
openssl pkcs8 -topk8 -nocrypt -in "$T/ed_leaf.key" -outform DER -out "$O/ed.pkcs8.der"
openssl pkcs8 -topk8 -nocrypt -in "$T/rsa_b.key" -outform DER -out "$O/rsa_b.pkcs8.der"

if [ "${1:-}" != --check ]; then
    for f in "$O"/*.der; do
        printf '%s %s\n' "$(basename "$f" .der)" "$(openssl dgst -sha256 -r "$f" | cut -c1-64)"
    done
    exit 0
fi

# --- check: what the builder made ---
B=$T/built bad=0
cyrius build tests/tcyr/certgen.tcyr "$T/certgen" >"$T/log" 2>&1 || { cat "$T/log"; exit 1; }
CERTGEN_PRINT=1 "$T/certgen" >"$T/out" || { echo "FAILS       certgen.tcyr"; bad=1; }
sed -n 's/^\([a-z0-9_.]*\) \(30[0-9a-f]*\)$/\1 \2/p' "$T/out" | while read -r name hex; do
    echo "$hex" | xxd -r -p >"$B/$name.der"
done
for f in "$O"/*.der; do
    n=$(basename "$f")
    if cmp -s "$f" "$B/$n"; then echo "same bytes  $n"; else echo "DIFFERENT   $n"; bad=1; fi
done
say() { if "$@" >"$T/log" 2>&1; then echo "OK          $what"; else echo "REFUSED     $what: $(tr '\n' ' ' <"$T/log")"; bad=1; fi; }
at=1800000000                                   # certgen.cyr's CG_NOW
# Without -check_ss_sig OpenSSL takes the root as given and never looks at its own signature.
for c in p256 p384 ed rsa pss; do
    for i in root inter leaf; do openssl x509 -inform DER -in "$B/${c}_$i.der" -out "$B/${c}_$i.pem"; done
    what="openssl verify -x509_strict -check_ss_sig ${c}_root, ${c}_inter, ${c}_leaf"
    say openssl verify -x509_strict -check_ss_sig -attime $at -CAfile "$B/${c}_root.pem" -untrusted "$B/${c}_inter.pem" "$B/${c}_leaf.pem"
done
for m in attached:p256 cades:p256 detached:p256 noattr:p256 p384:p384 ed:ed rsa:rsa pss:rsa; do
    what="openssl cms -verify cms_${m%:*}"
    set -- openssl cms -verify -binary -inform DER -in "$B/cms_${m%:*}.der" -CAfile "$B/${m#*:}_root.pem" -purpose any -attime $at -out "$T/got"
    [ "$m" = detached:p256 ] && set -- "$@" -content "$T/content"
    say "$@"
    cmp -s "$T/got" "$T/content" || { echo "OTHER CONTENT $what"; bad=1; }
done
for k in p256.sec1 p256.pkcs8 p384.sec1 p384.pkcs8 ed.pkcs8 rsa_b.pkcs8; do
    what="openssl pkey -check $k"
    say openssl pkey -check -noout -inform DER -in "$B/$k.der"
done
exit $bad
