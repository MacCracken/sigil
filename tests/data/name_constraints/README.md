# nameConstraints test fixtures

Throwaway P-256 certificates for `tests/tcyr/x509_name_constraints.tcyr` (3.13.14,
CYRIUS-2026-0042). **None of these keys has signed anything real**, and the private keys are
not kept: the hex files are the DER certificates only. `gen.sh` makes all 50.

## Making them

```sh
sh tests/data/name_constraints/gen.sh <directory>
```

`gen.sh` needs `openssl` and `xxd`, and writes the `.hex` files into a directory that exists. It
is run by hand, never in CI.

- A run makes new keys and dates, so new hex. A leaf verifies only under the issuer made in the
  same run: for a new case, add its line to `gen.sh`, run it, and copy the whole set the case is in
  (`root`, `i_*` and `l_*`, or `d_*`, or `c_*`).
- The certificates are valid from the moment of the run. The tests read them at 2027-01-15
  (`NOW`), so a set made after that needs a later `NOW`.
- `x509_pathlen_integer.tcyr` holds an edited copy of `i_dns` of its own; a new set does not change it.

Through 3.15.3 the generator was three scripts in this file. `gen.sh` runs the same commands, and
asks for the two key identifiers by name: the files here have them because OpenSSL 3.6.5 added them
unasked, and 4.1.1 does not. Run with 4.1.1 on 2026-12-22, it gives 50 certificates that differ from
the ones here only in keys, key identifiers, dates and signatures, and
`x509_name_constraints.tcyr` passes on them.

## The first set (`root`, `i_*`, `l_*`, 3.13.14)

One root, six name-constrained intermediates, and leaves under them:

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

## The trailing-dot set (`d_*`, 3.13.14)

A second PKI, for the absolute form of a dNSName (`victim.example.`). sigil drops one trailing dot
from the name and from the constraint before matching (RFC 1034 §3.1: the two forms name the same
host).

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

## A CA's commonName (3.13.15)

`c_*`: a root, `c_int` (permitted DNS:allowed.test, non-critical) and below it `c_sub` — a CA
named `CN=ca.other.test`, a host-shaped name outside the constraint, no subjectAltName — issuing
`c_leaf` (www.allowed.test) and `c_leafcn` (no SAN, CN=victim.example); `c_subsan` a CA carrying
SAN DNS:victim.example; `c_caleaf` a CA-flagged certificate with no SAN and CN=victim.example
used as the leaf. OpenSSL 3.6.5 (`-attime 1800000000 -purpose any`): c_leaf through c_sub OK (a
CA's commonName is read at depth 0 only), c_leafcn 47, c_caleaf 47, c_subsan 47. Through 3.13.14
sigil read c_sub's commonName as a host name and refused c_leaf.

## OpenSSL 4.1.1

The verdicts above are OpenSSL 3.6.5's. 4.1.1 (2026-12-22, same commands with `-attime 1800000000`)
gives the same ones but for `l_cnout`, `c_leafcn` and `c_caleaf`, which it accepts: a commonName is
no longer held to a dNSName constraint there. sigil refuses all three.
