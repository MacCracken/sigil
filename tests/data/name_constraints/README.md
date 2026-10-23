# nameConstraints test fixtures

Throwaway P-256 certificates for `tests/tcyr/x509_name_constraints.tcyr` (3.13.14,
CYRIUS-2026-0042). **None of these keys has signed anything real**, and the private keys are
not kept: the hex files are the DER certificates only (`openssl x509 -outform DER | xxd -p
-c100000`). One root, six name-constrained intermediates, and leaves under them:

| Intermediate | nameConstraints |
|---|---|
| `i_dns` | permitted DNS:allowed.test (non-critical) |
| `i_dnsc` | the same, critical |
| `i_excl` | permitted DNS:allowed.test, excluded DNS:secret.allowed.test |
| `i_ip` | critical; permitted IP 10.0.0.0/8, excluded IP 10.9.0.0/16 |
| `i_dir` | critical; permitted dirName C=US, O=Good Org |
| `i_mail` | critical; permitted email:allowed.test |

OpenSSL 3.6.5 (`openssl verify -CAfile root.pem -untrusted <int>.pem <leaf>.pem`) agrees with
every verdict the test expects except two, where sigil is deliberately stricter:
`l_xwild` (DNS:*.allowed.test under an excluded secret.allowed.test — the wildcard names the
excluded host; OpenSSL accepts) and `l_mailyes` (an rfc822Name under an rfc822Name constraint,
a form sigil does not match, so it refuses; OpenSSL matches it and accepts).

Regenerate with this script (a fresh run gives new keys, so new hex):

```sh
#!/bin/sh
# Test PKI for sigil's tests/tcyr/x509_name_constraints.tcyr (P-256, ecdsa-with-SHA256).
set -eu
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }
# root
key root
cat > root.cnf <<X
[req]
distinguished_name=dn
prompt=no
[dn]
CN=NC Test Root
[v3]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
X
openssl req -new -x509 -key root.key -out root.pem -days 7300 -config root.cnf -extensions v3 -set_serial 1 -sha256
ca() { # name, cn, nc-line, issuer
  key "$1"
  cat > "$1.cnf" <<X
[req]
distinguished_name=dn
prompt=no
[dn]
$2
[v3]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
$3
X
  openssl req -new -key "$1.key" -out "$1.csr" -config "$1.cnf"
  openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -out "$1.pem" -days 7300 -extfile "$1.cnf" -extensions v3 -set_serial "$5" -sha256
}
leaf() { # name, dn, san-line, issuer, serial
  key "$1"
  cat > "$1.cnf" <<X
[req]
distinguished_name=dn
prompt=no
[dn]
$2
[v3]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
$3
X
  openssl req -new -key "$1.key" -out "$1.csr" -config "$1.cnf"
  openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -out "$1.pem" -days 7300 -extfile "$1.cnf" -extensions v3 -set_serial "$5" -sha256
}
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
for f in *.pem; do openssl x509 -in "$f" -outform DER -out "${f%.pem}.der"; done
```

## The trailing-dot set (`d_*`, 3.13.14)

A second throwaway P-256 PKI, generated the same way (its keys not kept either), for the
absolute form of a dNSName (`victim.example.`). sigil drops one trailing dot from the name and
from the constraint before matching (RFC 1034 §3.1: the two forms name the same host).

| Certificate | nameConstraints / subjectAltName | sigil | OpenSSL 3.6.5 |
|---|---|---|---|
| `d_ix` | excluded DNS:victim.example | — | — |
| `d_ixd` | excluded DNS:victim.example. | — | — |
| `d_ip` | permitted DNS:allowed.test. | — | — |
| `d_xdot` (under `d_ix`) | DNS:victim.example. | refused | **accepts** |
| `d_xnodot` (under `d_ix`) | DNS:victim.example | refused | refuses (48) |
| `d_xsub` (under `d_ix`) | DNS:www.victim.example. | refused | **accepts** |
| `d_xcn` (under `d_ix`) | no SAN, CN=victim.example. | refused | **accepts** |
| `d_xother` (under `d_ix`) | DNS:other.example. | verifies | accepts |
| `d_xd` (under `d_ixd`) | DNS:victim.example | refused | **accepts** |
| `d_pin` (under `d_ip`) | DNS:www.allowed.test | verifies | **refuses (47)** |
| `d_pindot` (under `d_ip`) | DNS:www.allowed.test. | verifies | accepts |
| `d_pout` (under `d_ip`) | DNS:victim.example. | refused | refuses (47) |

The generator, run in an empty directory (a fresh run gives new keys, so new hex):

```sh
#!/bin/sh
set -eu
# key(), ca() and leaf() exactly as in the script above.
key d_root
cat > d_root.cnf <<X
[req]
distinguished_name=dn
prompt=no
[dn]
CN=NC Dot Test Root
[v3]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
X
openssl req -new -x509 -key d_root.key -out d_root.pem -days 7300 -config d_root.cnf -extensions v3 -set_serial 1 -sha256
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
for f in *.pem; do openssl x509 -in "$f" -outform DER | xxd -p -c100000 > "${f%.pem}.hex"; done
```

## A CA's commonName (3.13.15)

`c_*`: a root, `c_int` (permitted DNS:allowed.test, non-critical) and below it `c_sub` — a CA
named `CN=ca.other.test`, a host-shaped name outside the constraint, no subjectAltName — issuing
`c_leaf` (www.allowed.test) and `c_leafcn` (no SAN, CN=victim.example); `c_subsan` a CA carrying
SAN DNS:victim.example; `c_caleaf` a CA-flagged certificate with no SAN and CN=victim.example
used as the leaf. OpenSSL 3.6.5 (`-attime 1800000000 -purpose any`): c_leaf through c_sub OK (a
CA's commonName is read at depth 0 only), c_leafcn 47, c_caleaf 47, c_subsan 47. Through 3.13.14
sigil read c_sub's commonName as a host name and refused c_leaf.

```sh
# 3.13.15: a CA's commonName under a dNSName constraint (P-256, ecdsa-with-SHA256).
set -eu
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"; }
cert() { # name, dn, ext-lines, issuer (or "self"), serial
  key "$1"
  printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\n%s\n[v3]\n%s\n' "$2" "$3" > "$1.cnf"
  if [ "$4" = self ]; then
    openssl req -new -x509 -key "$1.key" -out "$1.pem" -days 7300 -config "$1.cnf" -extensions v3 -set_serial "$5" -sha256
  else
    openssl req -new -key "$1.key" -out "$1.csr" -config "$1.cnf"
    openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -out "$1.pem" -days 7300 -extfile "$1.cnf" -extensions v3 -set_serial "$5" -sha256
  fi
}
CA='basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign'
EE='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth'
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
for f in c_root c_int c_sub c_subsan c_leaf c_leafcn c_caleaf; do openssl x509 -in "$f.pem" -outform DER | xxd -p -c100000 > "$f.hex"; done
```
