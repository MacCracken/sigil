#!/bin/sh
# gen.sh — the nameConstraints test PKI, made by OpenSSL alone (P-256, ecdsa-with-SHA256). README.md says
# what each certificate is for.
#
#   sh tests/data/name_constraints/gen.sh <directory>     writes the 50 <name>.hex files there
#
# Each run makes new keys and new dates, so new hex, and a leaf verifies only under the issuer made in the
# same run. The certificates are valid for 7,300 days from the run, and the tests read them at 2027-01-15:
# files made later than that need a later NOW there. The keys go to a private directory, removed at the
# end. Needs openssl and xxd; run by hand, never in CI.
set -eu
[ $# -eq 1 ] && [ -d "$1" ] || { echo "usage: sh gen.sh <existing directory>" >&2; exit 2; }
OUT=$(cd "$1" && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/sigil-nc.XXXXXX")
trap 'rm -rf "$T"' EXIT
cd "$T"

# OpenSSL reports each request it signs on standard error: shown only when it fails.
ssl() { openssl "$@" 2>log || { cat log >&2; exit 1; }; }

# cert <name> <subject lines> <extension lines> <issuer, or self> <serial>
# The key identifiers are asked for by name: OpenSSL 3.6.5 added them to the files in the tree unasked,
# 4.1.1 does not. The second [v3] adds to the first, whatever section $3 ended in.
cert() {
    ssl ecparam -name prime256v1 -genkey -noout -out "$1.key"
    printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\n%s\n[v3]\n%s\n[v3]\nsubjectKeyIdentifier=hash\n' "$2" "$3" >"$1.cnf"
    if [ "$4" = self ]; then
        ssl req -new -x509 -key "$1.key" -out "$1.pem" -days 7300 -config "$1.cnf" -extensions v3 -set_serial "$5" -sha256
    else
        echo "authorityKeyIdentifier=keyid" >>"$1.cnf"
        ssl req -new -key "$1.key" -out "$1.csr" -config "$1.cnf"
        ssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -out "$1.pem" -days 7300 -extfile "$1.cnf" -extensions v3 -set_serial "$5" -sha256
    fi
    ssl x509 -in "$1.pem" -outform DER -out "$1.der"
    xxd -p -c100000 "$1.der" >"$OUT/$1.hex"
}
CA='basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign'
CA0='basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign'
EE='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth'
# ca and leaf <name> <subject lines> <one extension line, or nothing> <issuer> <serial>
ca() { cert "$1" "$2" "$CA0
$3" "$4" "$5"; }
leaf() { cert "$1" "$2" "$EE
$3" "$4" "$5"; }

# --- root, i_* and l_* (3.13.14) ---
cert root "CN=NC Test Root" "$CA" self 1
ca  i_dns   "CN=NC DNS Sub-CA"   "nameConstraints=permitted;DNS:allowed.test" root 10
ca  i_dnsc  "CN=NC DNS Sub-CA"   "nameConstraints=critical,permitted;DNS:allowed.test" root 11
ca  i_excl  "CN=NC Excl Sub-CA"  "nameConstraints=permitted;DNS:allowed.test,excluded;DNS:secret.allowed.test" root 12
ca  i_ip    "CN=NC IP Sub-CA"    "nameConstraints=critical,permitted;IP:10.0.0.0/255.0.0.0,excluded;IP:10.9.0.0/255.255.0.0" root 13
ca  i_dir   "C=US
O=Good Org
CN=NC Dir Sub-CA" "nameConstraints=critical,permitted;dirName:dir_sect
[dir_sect]
C=US
O=Good Org" root 14
ca  i_mail  "CN=NC Mail Sub-CA"  "nameConstraints=critical,permitted;email:allowed.test" root 15
leaf l_in      "CN=www.allowed.test"  "subjectAltName=DNS:www.allowed.test" i_dns 100
leaf l_out     "CN=victim.example"    "subjectAltName=DNS:victim.example" i_dns 101
leaf l_eq      "CN=allowed.test"      "subjectAltName=DNS:allowed.test" i_dns 102
leaf l_lbl     "CN=notallowed.test"   "subjectAltName=DNS:notallowed.test" i_dns 103
leaf l_mixed   "CN=www.allowed.test"  "subjectAltName=DNS:www.allowed.test,DNS:victim.example" i_dns 104
leaf l_cnout   "CN=victim.example"    "" i_dns 105
leaf l_cnin    "CN=www.allowed.test"  "" i_dns 106
leaf l_wild    "CN=wild"              "subjectAltName=DNS:*.allowed.test" i_dns 107
leaf l_case    "CN=case"              "subjectAltName=DNS:WWW.ALLOWED.TEST" i_dns 108
leaf l_ipdns   "CN=ipdns"             "subjectAltName=DNS:www.allowed.test,IP:192.0.2.1" i_dns 109
leaf l_cin     "CN=www.allowed.test"  "subjectAltName=DNS:www.allowed.test" i_dnsc 110
leaf l_cout    "CN=victim.example"    "subjectAltName=DNS:victim.example" i_dnsc 111
leaf l_xok     "CN=x"                 "subjectAltName=DNS:www.allowed.test" i_excl 120
leaf l_xbad    "CN=x"                 "subjectAltName=DNS:db.secret.allowed.test" i_excl 121
leaf l_xwild   "CN=x"                 "subjectAltName=DNS:*.allowed.test" i_excl 122
leaf l_ipin    "CN=ip"                "subjectAltName=IP:10.1.2.3" i_ip 130
leaf l_ipout   "CN=ip"                "subjectAltName=IP:192.168.1.1" i_ip 131
leaf l_ipexcl  "CN=ip"                "subjectAltName=IP:10.9.1.1" i_ip 132
leaf l_ip6     "CN=ip"                "subjectAltName=IP:::1" i_ip 133
leaf l_dirin   "C=US
O=Good Org
CN=www.good.test" "subjectAltName=DNS:www.good.test" i_dir 140
leaf l_dirout  "C=US
O=Evil Org
CN=www.good.test" "subjectAltName=DNS:www.good.test" i_dir 141
leaf l_mailno  "CN=nomail"            "subjectAltName=DNS:www.allowed.test" i_mail 150
leaf l_mailyes "CN=mail"              "subjectAltName=DNS:www.allowed.test,email:a@allowed.test" i_mail 151

# --- d_*: the trailing dot (3.13.14) ---
cert d_root "CN=NC Dot Test Root" "$CA" self 1
ca   d_ix    "CN=NC Dot Excl Sub-CA"     "nameConstraints=excluded;DNS:victim.example" d_root 20
ca   d_ixd   "CN=NC Dot Excl Sub-CA 2"   "nameConstraints=excluded;DNS:victim.example." d_root 21
ca   d_ip    "CN=NC Dot Perm Sub-CA"     "nameConstraints=permitted;DNS:allowed.test." d_root 22
leaf d_xdot   "CN=x"                "subjectAltName=DNS:victim.example." d_ix 200
leaf d_xnodot "CN=x"                "subjectAltName=DNS:victim.example" d_ix 201
leaf d_xsub   "CN=x"                "subjectAltName=DNS:www.victim.example." d_ix 202
leaf d_xother "CN=x"                "subjectAltName=DNS:other.example." d_ix 203
leaf d_xcn    "CN=victim.example."  "" d_ix 204
leaf d_xd     "CN=x"                "subjectAltName=DNS:victim.example" d_ixd 205
leaf d_pin    "CN=x"                "subjectAltName=DNS:www.allowed.test" d_ip 206
leaf d_pindot "CN=x"                "subjectAltName=DNS:www.allowed.test." d_ip 207
leaf d_pout   "CN=x"                "subjectAltName=DNS:victim.example." d_ip 208

# --- c_*: a CA's commonName (3.13.15); these CAs carry no path length ---
cert c_root   "CN=NC CN Root"     "$CA" self 1
cert c_int    "CN=NC CN Sub-CA"   "$CA
nameConstraints=permitted;DNS:allowed.test" c_root 2
cert c_sub    "CN=ca.other.test"  "$CA" c_int 3
cert c_subsan "CN=NC SAN Sub-CA"  "$CA
subjectAltName=DNS:victim.example" c_int 4
cert c_leaf   "CN=leaf"           "$EE
subjectAltName=DNS:www.allowed.test" c_sub 5
cert c_leafcn "CN=victim.example" "$EE" c_sub 6
cert c_caleaf "CN=victim.example" "$CA" c_int 7
