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
