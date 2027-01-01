# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.16.5] - 2027-01-01

The pin moves to cyrius 6.8.8, whose compiler can make an optimized build. No answer of sigil changes: in the bundles only the version
line and four comments are new. The plain build takes 7 % less time than 3.16.4 on its pin, and an optimized one a third less. The
constant-time checks and the tests that look for key material left on the stack run on both builds now. For cyrius 6.8.9.

### Changed

- Pin: cyrius **6.8.8** (6.8.7 before), with the same sakshi, 2.7.4. `cyrius.lock` has the same 45 files, 7 of them with new hashes.
- **A program can have sigil optimized** (cyrius 6.8.8; x86_64 Linux, Intel macOS, AGNOS). The switch is the program's own:
  `cyrius build --release`, or `release = true` under `[build]` in its manifest. Nothing in sigil has to be set. On aarch64, riscv64 and
  Windows cyrius takes the switch and makes the plain build.
- In the roadmap, "CMS and private keys" is 3.16.6 now and "Authenticode and the firmware boot" 3.16.7. Their items are the same, and
  none is started.

### Security

- **The optimized build keeps sigil's secrets out of branches and divides.** The compiler writes nearly every function a second time there,
  so the checks of the plain build say nothing about that code. All 398 functions that the constant-time census follows were
  compared with the plain build, branch by branch. 174 of them have more branches, 270 in all. Each is the test of a loop, which that
  build makes before the loop and again at its end. What it compares is what the plain build compares there: a position, a count or a
  length. No divide is new, and no select by a mask became a branch. The known exceptions in [SECURITY.md](SECURITY.md#known-timing-exceptions)
  are the same in both builds.
- **Clearing the stack works in the optimized build.** The six functions that clear it behind a call, and eight places that clear a buffer or a
  register, were taken out one at a time, and a test failed each time, in both builds.

### Faster

- User instructions and time of one call, one core of an AMD Ryzen AI 9 HX PRO 370, x86_64 Linux. The times are the best of twelve runs with the
  three builds in turns, on a machine that did other work too.

  | | 3.16.4, cyrius 6.8.7 | 3.16.5 | 3.16.5, optimized |
  |---|--:|--:|--:|
  | ECDSA P-256, sign | 20.2 M · 684 µs | 18.0 M · 624 µs | 11.9 M · 394 µs |
  | ECDSA P-256, verify | 17.6 M · 591 µs | 15.8 M · 535 µs | 10.6 M · 345 µs |
  | Ed25519, sign | 4.85 M · 184 µs | 4.45 M · 172 µs | 2.98 M · 128 µs |
  | Ed25519, verify | 7.44 M · 304 µs | 6.75 M · 282 µs | 5.32 M · 230 µs |
  | ML-DSA-65, sign | 17.6 M · 551 µs | 14.9 M · 503 µs | 7.60 M · 289 µs |
  | ML-DSA-65, verify | 9.32 M · 307 µs | 7.66 M · 277 µs | 4.00 M · 155 µs |
  | RSA-2048, sign | 212 M · 7.02 ms | 186 M · 6.35 ms | 133 M · 4.35 ms |
  | RSA-2048, verify | 4.72 M · 163 µs | 4.12 M · 144 µs | 2.98 M · 94 µs |
  | A chain of four real certificates | 127 M · 4.40 ms | 113 M · 3.99 ms | 77.5 M · 2.49 ms |
  | ChaCha20-Poly1305, 1 KB | 130 k · 5.7 µs | 123 k · 5.6 µs | 111 k · 4.0 µs |
  | AES-256-GCM, 1 KB, with AES-NI | 49 k · 2.8 µs | 45 k · 2.7 µs | 27 k · 2.2 µs |
  | SHA-256, 4 KB, with SHA-NI | 16.9 k · 2.3 µs | 16.6 k · 2.3 µs | 15.8 k · 2.2 µs |

  Over all 60 benchmarks the plain build takes 7 % less time than 3.16.4 (geometric mean) and the optimized one 33 % less. Without the four
  `sv_verify_batch` rows, which ran on all cores and vary more, it is 7 % and 34 %. One row is slower in the plain build,
  `rsa2048_verify_schoolbook` by 11 %: it times `bn_modexp`, which nothing in sigil calls. All rows are in `benches/history.csv`, and
  this table is in [benches/README.md](benches/README.md#the-optimized-build) too. aarch64 and riscv64 were not timed.
- The benchmark program has 178,760 bytes, and 129,608 as an optimized build. It had 182,856 with 3.16.4 on its pin.

### Tests

- **CI runs the whole suite and the fuzz harnesses in the optimized build too.** First the switch has to change the bytes of a program, so a
  compiler that does not know it cannot pass by testing the plain build twice.
- **The constant-time census has a second table.** `sh scripts/ct-census.sh optimized` holds the library built with the switch to
  `scripts/ct-census.txt` and, for the 174 functions, to `scripts/ct-census-optimized.txt`, where each row names its loops. It also fails
  when a function has more branches that close no loop than in the plain build. `sh scripts/ct-rsa-trace.sh optimized` traces RSA signing
  there. CI runs both scripts for both builds.
- **A test that finds no key material on the stack shows first that it would.** ECDSA signing without its clearing step leaves nothing that
  `ecdsa_sign.tcyr` could find, and ChaCha20-Poly1305 nothing for `aead_dead_stack.tcyr`, with cyrius 6.8.7 already. What a call leaves
  there rests on the compiler. So those rows stayed green with a clearing step that did nothing. `ecdsa_sign`, `ecdh`, `c25519_zeroise` and
  `aead_dead_stack` look for the cleared stack itself now, and those and two more find a key that is planted for them.
- `fd_hygiene.tcyr` holds that a `defer` runs when its function returns a Result. cyrius 6.6.0 to 6.6.6 skipped it, which is why sigil has no
  `defer`. The code stays as it is, and a comment in `luks.cyr` that waited for the repair says so.

### Checked

[The audit](docs/audit/2027-01-01-3.16.5-audit.md) has the details.

- **The whole suite passes** in both builds on x86_64 Linux, and plain under qemu on aarch64 and riscv64. It did not run on other machines or
  systems at this version: 3.16.2, whose code this is, did. The optimized code for Intel macOS and AGNOS was compiled and not run.
- **Constant time:** 22 operations with a secret, from Ed25519 signing to Argon2i, ran the same instructions for six different secrets each, in
  both builds. The 23rd, ML-DSA key generation, does not, as SECURITY.md says.

## [3.16.4] - 2026-12-30

The pin moves to cyrius 6.8.7. sigil's own code is 3.16.2's, as in 3.16.3: each of the 15 bundles differs from 3.16.3's in its version line
only, and no answer changes. What cyrius 6.8.7 makes of it takes about a third less time, and the constant-time parts have fewer divides. Two
tests no longer rest on where a compiler keeps a value, so they hold with the optimizer that cyrius 6.8.8 plans too. For cyrius 6.8.8.

### Changed

- Pin: cyrius **6.8.7** (6.8.6 before), with sakshi 2.7.4 from its library. `cyrius.lock` has the same 45 files.
- **The functions that handle a secret have fewer divides.** cyrius 6.8.7 turns a division by a constant into shifts, and on x86_64 into a multiply
  where the constant is no power of two. The constant-time census has fewer divides in 23 functions on x86_64 (Linux, Windows, agnos) and in 22
  on aarch64: among them the key schedules of AES, the scalar loops of Ed25519 and of the elliptic curves, and RSA signing. No divide and no
  branch is new. Each one that went divided a public number: a position in a loop, a bit's number, a length, a block count or two constants. So
  this closes no leak. The divides on data made from a password in Argon2d and Argon2id are still there, as [SECURITY.md](SECURITY.md) says.
- In the roadmap, "CMS and private keys" is 3.16.5 now and "Authenticode and the firmware boot" 3.16.6. Their items are the same, and
  none is started.

### Faster

- **sigil takes 36 % less time than with cyrius 6.8.6**, over its 60 benchmarks (geometric mean). The compiler alone did this. Where the processor's own
  SHA instructions do the work there is little left to gain. One core of an AMD Ryzen AI 9 HX PRO 370, x86_64 Linux, the best of six runs in alternation.
  The four `sv_verify_batch` rows ran on all cores and vary more; without them it is 36 % too.

  | | cyrius 6.8.6 | cyrius 6.8.7 | |
  |---|--:|--:|--:|
  | ECDSA P-256, sign / verify | 1.24 / 1.07 ms | 0.68 / 0.59 ms | -45 % |
  | Ed25519, sign / verify | 283 / 469 µs | 182 / 302 µs | -36 % |
  | ML-DSA-65, sign / verify | 902 / 509 µs | 549 / 304 µs | -39 / -40 % |
  | RSA-2048, sign / verify | 12.8 ms / 289 µs | 7.1 ms / 163 µs | -45 / -43 % |
  | A chain of four real certificates | 8.06 ms | 4.40 ms | -45 % |
  | ChaCha20-Poly1305, 1 KB | 8.9 µs | 5.6 µs | -36 % |
  | AES-256-GCM, 1 KB, with AES-NI | 3.5 µs | 2.8 µs | -20 % |
  | SHA-256, 4 KB, with SHA-NI | 2.3 µs | 2.3 µs | -3 % |

  All 60 are in `benches/history.csv`. aarch64 and riscv64 were not timed. The code gets smaller too: the benchmark program has 182,856 bytes,
  211,528 before.

### Tests

- `mldsa_kat.tcyr` checks that signing leaves nothing of its secret mask on the stack, and first that it would see it. That control looked for
  what one function leaves when nobody clears the stack behind it. A compiler that keeps those values in registers leaves nothing, and the
  test fails though nothing is wrong. Two controls stand there now: signing without its last step, the clearing, must leave words behind,
  and a mask value left on purpose must be found. The rows about signing and key generation are as strict as they were.
- `ghash_clmul.tcyr` counts the words of a secret that an AES-GCM encryption leaves on the stack. Built with a trial version of cyrius 6.8.8's
  optimizer it also counted one that the test's own code had left there. It clears those first now. An encryption that does not wipe the key's
  hash value or the last sum still turns it red.

### Checked

[The audit](docs/audit/2026-12-30-3.16.4-audit.md) has the details.

- **The whole suite passes** on x86_64 Linux, and under qemu on aarch64 and riscv64. It did not run on other machines or systems at this
  version: 3.16.2, whose code this is, did.
- **Constant time:** the census matches on x86_64 Linux, Windows, agnos and aarch64, and RSA signing runs the same instructions for its five
  pairs of keys.

## [3.16.3] - 2026-12-29

The pin moves to cyrius 6.8.6. sigil's own code is 3.16.2's: each of the 15 bundles differs from it in its version line only, and no
answer changes. CI runs the whole suite for 64-bit RISC-V (riscv64) too now. For cyrius 6.8.7.

### Changed

- Pin: cyrius **6.8.6** (6.8.3 before), with the same sakshi, 2.7.3. `cyrius.lock` has 45 files, one of them new. Since cyrius 6.8.6
  every program is built without the code it does not use, so a program that takes a part of sigil gets smaller unless it asked for that before; `CYRIUS_DCE=0`
  keeps all of it.
- The LICENSE file's notice says version 3 of the GPL only, as `cyrius.cyml` and the README do. It said "or any later version".
- In the roadmap, "CMS and private keys" is 3.16.4 now and "Authenticode and the firmware boot" 3.16.5. Their items are the same, and
  none is started.

### Tests

- **CI runs all 167 test files for riscv64**, under qemu. cyrius ships its compiler for that processor since 6.8.2, which this waited for.
  `secret_epilogue.tcyr` had no code for riscv64, the only file that failed there; it has now. ⚠ An emulator says nothing about timing, and the
  constant-time census has no part for riscv64: do not take this job as a statement about either.
  The files are in four jobs side by side, and a test may take 30 minutes: under Ubuntu's qemu 10.2.1 two tests with eight threads need longer
  than the 300 s that `cyrius test` allows by default. They are slow there, not stuck: on an Orange Pi RV2 they end in 82 and 115 s.
- The constant-time census matches the code that cyrius 6.8.6 makes. A read `s[i]` of a slice compares the index with the length where
  it stands since cyrius 6.8.5, not in a function of its own, so five functions of the private-key parsers have two or four branches more. Each
  is on a position in the file and a length, as before, and none on a byte of a key.
- `secret_epilogue.tcyr` returns its marker by name in the three functions that left it to chance. It still fails with cyrius
  6.6.14, whose fault it is there to find.

### Checked

[The audit](docs/audit/2026-12-29-3.16.3-audit.md) has the details.

- **The whole suite passes** on x86_64 Linux, and under qemu on aarch64 and riscv64. It did not run on other machines or systems at this
  version: 3.16.2, whose code this is, did.
- **Constant time:** the census matches on x86_64 Linux, Windows, agnos and aarch64, and RSA signing runs the same instructions for its five
  pairs of keys. No benchmark was run: no algorithm changed in sigil.

## [3.16.2] - 2026-12-25

Repairs for a program that cannot read the clock. A Linux host can refuse a program `clock_gettime` (a seccomp filter that does not list
it). The stdlib's clock reads answer 0 there since cyrius 6.8.3; before, they answered what the stack held. A tool that hangs is now
stopped at its time limit there too, and no key is made from an unknown time. These are bugs, not vulnerabilities: the filter is the
host's own. The pin moves to cyrius 6.8.3. For cyrius 6.8.4.

### Fixed

- **A tool that does not end is stopped where the clock cannot be read.** sigil runs veritysetup, cryptsetup, losetup, modinfo and the
  tpm2 tools with a time limit. Both loops behind it, the one that reads a tool's output and the one that waits for its end, went on
  until the clock passed the limit, so a tool that hung or said nothing held its caller for ever. The pauses between two looks
  are the clock there now. This covers `agnosys_run_checked_timeout`, `agnosys_run_capture_timeout`, `agnosys_run_checked_stdin` and
  everything that uses them. Where the clock can be read nothing changes.
  - One limit covers the output and the end of the tool, there too.
  - The limit is less exact there: the time between two pauses is not counted, and a pause that a signal cuts short counts whole.
- ⚠ **`key_version_new` answers 0, no key, when the clock cannot be read.** It made a key valid since 1970. That includes agnos while
  its clock chip does not answer. It could answer 0 before, without memory, so a caller has to look at the answer: the `kv_*` functions
  read and write through it. A program that sets the time itself with `kv_set_valid_from` gets no key to set it on, and has to wait
  for the clock.
- **`keyring_rotate_key` refuses with the keyring as it was** when the clock cannot be read, and answers 0. It retired the good key for one
  valid since 1970.
- **`keyring_add_key(kr, 0)` adds nothing and answers `kr`.** It read through address 0 and ended the program, and so did
  `keyring_add_key(kr, key_version_new(..))` when no key was made. The answer does not say which it was: test the key before you add it
  if you have to know.

### Changed

- Pin: cyrius **6.8.3** (6.8.1 before), with sakshi 2.7.3 from its library. `cyrius.lock` has 44 files, one of them new.
- The constant-time census knows the two functions in the stdlib's SHAKE that are new in cyrius 6.8.3. They wipe its state and the stack its
  calls used, and refuse a negative length. Their four branches are on lengths, which are constants in sigil, and in the wipes.
- In the roadmap, "CMS and private keys" is 3.16.3 now and "Authenticode and the firmware boot" 3.16.4. Their items are the same, and
  none is started.

### Tests

- New `clock_refused.tcyr`. Seven of its nine assertions refuse the clock to a child process and look at what it does; with 3.16.1's source six
  of them fail. The other two are `keyring_add_key(kr, 0)`, which run on every system and end 3.16.1 in SIGSEGV. Only Linux has such
  filters, and qemu-user has none: there the seven are reported as not run.

### Checked

[The audit](docs/audit/2026-12-25-3.16.2-audit.md) has the details.

- **Other machines:** the whole suite passes on aarch64 Linux, arm64 and x86_64 macOS and Windows. The rows with a refused clock ran on
  x86_64, aarch64 and riscv64 Linux, and fail there with 3.16.1's source.
- **riscv64:** 166 of the 167 test files pass on an Orange Pi RV2, with the compiler that cyrius 6.8.3 ships. `secret_epilogue.tcyr` has no code
  for riscv64 yet (roadmap).
- **Every repair is held by a row:** six faults, planted one at a time, each turn the row red that names it.
- **Constant time:** the census matches on x86_64 Linux, Windows, agnos and aarch64, and RSA signing runs the same instructions for its five
  pairs of keys. No benchmark was run: no algorithm changed in sigil.
- ⚠ CI builds nothing for riscv64 yet, and nobody has counted the branches of the code compiled for it.

## [3.16.1] - 2026-12-23

The parts of sigil written for one processor are complete for a third one, 64-bit RISC-V (riscv64). It had lost three memory
barriers without a word. The pin moves to cyrius 6.8.1. No public function changes, and on x86_64, aarch64, Windows, macOS and agnos
every bundle compiles to the same bytes as 3.16.0's (cyrius's own bytecode gains three calls that do nothing there). For cyrius
6.8.2, which is planned to ship the riscv64 compiler in its archive.

### Fixed

- **A thread on riscv64 could have read a table that another thread was still building.** The first call of SHA-512, Ed25519 or an
  elliptic-curve function builds a table and marks it ready. Later calls look at the mark and then use the table, and a barrier keeps
  the processor from reading the table first. That barrier was compiled for aarch64 alone. riscv64 may reorder those reads too, so a
  wrong hash or a refused good signature was possible. Three places had it: `_sigil_once_acquired`, which stands in front of
  most of sigil's tables, `sha512_global_init` and `ed25519_init`. The barrier is there now on every architecture but x86_64, which never
  reorders two reads. This was read in the code and never seen: the one riscv64 machine here runs in order. No released cyrius
  compiles sigil for riscv64: sakshi 2.7.2 does not build there.
- **On riscv64 sigil finds out whether a thread already has its thread-local block.** It could not read the thread pointer there, so
  the first use of a Poly1305 stream without a handle on the main thread replaced a block that the program had installed itself, and
  with it the values in it.
  - ⚠ This is right only in a program that starts with that register at 0. Linux leaves it on riscv64 as the calling process had it, and
    cyrius clears it from 6.8.2 on. A riscv64 program from a compiler without that can crash on its first such stream, and did on the
    board. qemu starts a program with 0 and shows nothing.

### Changed

- Pin: cyrius **6.8.1** (6.8.0 before), with sakshi 2.7.2 from its library. `cyrius.lock` has 43 files, one of them new.
- The seven functions that hold x86_64's SHA, AES and carry-less multiply instructions say what runs on another processor: the
  software versions, as before. Comments only.
- The constant-time census takes one more branch in the stdlib's `ct_eq_bytes`, which answers 0 for a negative length since cyrius
  6.8.1. It is on the length, and every length sigil passes is public.
- Four comments say that agnos runs threads at the same time, which it does since cyrius 6.8.1 on agnos 1.58.0 and later.
- In the roadmap, "CMS and private keys" is 3.16.2 now and "Authenticode and the firmware boot" 3.16.3. Their items are the same, and
  none is started.

### Tests

- New `acquire_fence.tcyr` counts the barriers: none on x86_64 and one on each of the three paths everywhere else. CI also runs it as
  bytecode on cyrius's own virtual machine, which is neither x86_64 nor aarch64. There and on riscv64 its three rows fail with 3.16.0.
- `cbank_main_lane.tcyr` skipped two of its three groups wherever the thread pointer could not be read. Only x86 may skip them now, on a
  kernel that does not let a program read it. With 3.16.0's source both fail on riscv64.
- `tests/regdump.cyr` writes the processor's registers to the stack, so that the tests for leftover key material see them. It wrote
  nothing on riscv64, and those tests passed without looking at a register. It has riscv64's fourteen now, an unknown architecture does
  not compile, and the new `regdump.tcyr` checks it.
- `c25519_zeroise`, `ecdh`, `ecdsa_sign` and `mldsa_kat` counted two of the stack wipe's own variables on riscv64 as something the call had
  left behind. A large stack frame is rounded up to 4 KB there, so they lie lower. The tests allow for that on riscv64 alone.
- `runtime_log_trust.tcyr` declared one pair of names twice in the same function, which cyrius 6.8.2 refuses.

### Checked

[The audit](docs/audit/2026-12-23-3.16.1-audit.md) has the details.

- **Every program is the same:** one that takes the address of each function of a bundle, for each of the 15 bundles, on x86_64 and aarch64
  Linux, Windows, both macOS and agnos: 90 of 90 are byte for byte what 3.16.0's bundle gives, with cyrius 6.8.1. So no benchmark was run.
- **riscv64:** 165 of the 166 test files pass, on an Orange Pi RV2 and under qemu, and the nine fuzz harnesses under qemu. That is with
  sakshi 2.7.3 (2.7.2 does not compile there) and a compiler that clears the thread pointer at the start. `secret_epilogue.tcyr` has
  no code for riscv64 yet (roadmap).
- **The stack wipes on riscv64:** each covers what its calls write. RSA signing has less room there, 24.7 KB of the 32 KB wiped (18 KB on
  x86_64), because riscv64 rounds a large stack frame up to 4 KB.
- **Other machines:** the changed tests pass on aarch64 Linux, arm64 and x86_64 macOS and Windows.
- ⚠ CI builds nothing for riscv64 yet, and nobody has counted the branches of the code compiled for it. Do not take the
  constant-time census, which reads x86_64 and aarch64 code, as a statement about riscv64.

## [3.16.0] - 2026-12-22

X.509 is stricter about malformed certificates and wider for four kinds of good ones. A time of 0 no longer turns the date check
off. **Breaking** in three places, each with its migration below. The pin stays cyrius 6.8.0. A cyrius program gets this when
cyrius next folds sigil; the copy in 6.8.0 is 3.14.10.

### Breaking

- **A time of 0 is refused** [X509-TIME-1]. `x509_verify_chain`, `cms_verify`, the Authenticode verifiers and the SGX, TDX and
  SEV-SNP ones skipped every validity date when `now_unix` was 0, which is also what a failed clock can read. They now refuse 0 and
  every other time below 1, and with sigil's log on they say that no time was given. To skip the dates on purpose, pass the new
  `X509_TIME_UNCHECKED`; no clock can return its value.

  ```
  x509_verify_chain(leaf, inters, n, root, 0)                      # before: dates not checked. Now: refused
  x509_verify_chain(leaf, inters, n, root, X509_TIME_UNCHECKED)    # the same as 0 was
  ```

  ⚠ cyrius's TLS passes 0 for a program that called `tls_native_set_time_unchecked`, so that mode refuses every certificate once
  cyrius folds this version, unless it changes in the same commit. An issue is filed there, with a one-line remedy. No consumer
  looked at uses the mode, and none passes 0 itself.

  Certificate pins follow the same rule: `certpin_verify_pin` and `sigil_cert_pin_status` took 0 for "do not check the expiry", and
  now answer `CERTPIN_EXPIRED` for pins that have an expiry, at 0 and at any negative time. So `sigil_cert_pin_check` no longer
  accepts an expired pin when the clock cannot be read. Pins without an expiry are not affected.
- **RSASSA-PSS signatures must use a salt as long as the hash.** `rsa_pss_verify_sha256` and `rsa_pss_verify_sha384` accepted any
  salt length. A certificate or CMS message states its length, sigil insists that it is the hash's, and now the signature must
  really have it. TLS 1.3 (RFC 8446 §4.2.3) and the CA/B Baseline Requirements ask for this length, and sigil's own signers use it.
  A caller with signatures of another salt length has to have them made again: with OpenSSL, `-sigopt rsa_pss_saltlen:digest`.
- **Unused functions and constants are gone.** Nothing in sigil, cyrius or any consumer looked at used them:

  | Removed | Use instead |
  |---|---|
  | `der_skip` | `der_walk` |
  | `pcr_measurement_new`, `pcr_expected`, `pcr_actual`, `pcr_set_actual`, `attestation_result_new`, `attest_measurements` | `tpm_verify_measured_boot`, which never used them |
  | `certpin_check_pin_expiry`, `certpin_entry_set_backups` | nothing |
  | `dmverity_is_name_char`, `luks_is_name_char` | `agnosys_is_name_char`, which both only called |
  | `sha512_ch`, `sha512_maj`, `sha512_bsig0`, `sha512_bsig1`, `sha512_ssig0`, `sha512_ssig1` | `sha512` and its streaming calls |
  | `sigil_err_module_not_loaded` | nothing |
  | `BN_MAX_LIMBS`, `TLS12_PRF_SEED_MAX`, `TDX_AK_SIZE`, `TDX_ECDSA_SIG_SIZE` | `TDX_AK_SIZE_P256` and `TDX_ECDSA_SIG_SIZE_P256` for the last two |

  Eight private helpers went too, three of them into the tests.

### Security

Certificates and signatures that sigil accepted and now refuses. None of 10,663 real certificates is affected.

- **Any extension given twice.** RFC 5280 §4.2 forbids it. sigil refused it only for the extensions it reads. A
  certificate may hold at most 64 extensions with object identifiers of at most 64 bytes, which bounds the comparison. The most
  seen in a real one are 12 extensions and 10 bytes.
- **Bytes that nobody reads in an extension:** after its value, a second extension list, an empty list, or an extension whose
  object identifier is empty.
- **A public key with something extra in it.** The SubjectPublicKeyInfo must be exactly one algorithm with its right parameters and
  one key, with nothing after either, and an RSA modulus and exponent must not be negative. Zero bytes in front of them are still
  taken, as OpenSSL takes them. `rsa_pubkey_from_der` keeps its answers.
- **Bytes after the version number**, which OpenSSL cannot read either.
- **An RSASSA-PSS signature with a 1 above the encoded message.** With a modulus of 8k + 1 bits (2,049, say) one byte lies above it,
  and sigil did not look at that byte (RFC 8017 §8.1.2, step 2c). Only the holder of the private key can make such a signature, so
  this let no one forge one.

### Added

- **Certificates and CMS messages signed with RSASSA-PSS and SHA-512 verify**, and `rsa_pss_verify_sha512` with them. The Dutch
  government's 2024 e-mail root is signed so.
- **`x509_cert_eku_purposes`** says which purposes a certificate's extendedKeyUsage names, one bit each: `X509_EKU_SERVER_AUTH`,
  `CLIENT_AUTH`, `CODE_SIGNING`, `EMAIL`, `TIME_STAMPING`, `ANY`, `OTHER` for any other, and `PRESENT`. `x509_cert_eku` keeps its
  answers. The Authenticode verifier reads these bits in place of a parser of its own. One answer changes: a signer whose list
  has more than 65 purposes, code signing among them, is accepted.

### Changed

- **Larger nameConstraints are checked, not refused** [X509-NC-1]. `X509_NC_CHECK_MAX` goes from 2^16 to 2^19 (names times weighted
  subtrees). Three real chains needed more than 2^16; the heaviest known weighs 275,831.
- **All constraint checks of one chain, or of one CMS message, now share a limit** of 2^20, `X509_NC_TOTAL_MAX`. Without it a small
  hostile CMS message could make sigil repeat the largest check once for each path it tries. The check of a CA and the certificate
  right below it was done twice and is done once. A commonName read as a host name counts by its length, so one of a megabyte
  uses up the limit after eight checks.
- **Under a permitted directoryName, a UTF8String and a PrintableString with the same bytes are equal**, as in Mozilla's verifier.
  Everything else about names stays byte for byte, and a CA that excludes a directoryName still refuses every named certificate
  below it; a test covers that now.

### Tests

- **`tests/certgen.cyr` builds and signs certificates, CMS messages and key files inside a test**, with fixed keys, so that a test
  can make the malformed ones it needs. 21 of its results are pinned to the SHA-256 of what OpenSSL 4.1.1 writes for the same
  input.
- **`tests/teegen.cyr` does the same for attestation evidence**: SGX quotes (version 3), TDX quotes (4 and 5), SEV-SNP reports, and
  Intel's and AMD's certificate chains. A test names a field to change it, before signing or after. Built with their fields, the
  three real TDX quotes and the real AMD report in the tree come out byte for byte. The tests whose keys were lost (`sgx`, `tdx`,
  `sev_snp`, their `verify_full` ones, `tdx_v5`, `x509_p384`, `tee_verify_concurrent`, `runtime_log`) and `fuzz_tee` build their
  evidence now, and catch every planted fault their old versions caught. `scripts/{sgx,snp,tdx}-verify-full-fixture.out` are gone.
- New: `certgen`, `teegen`, `x509_exact`, `rsa_pss_salt` (on signatures and certificates made by OpenSSL) and `cms_path_budget`.
  `x509_nc_budget` is rebuilt on certgen.
- The three tests that compare timings (`c25519_ct`, `ecdsa_sign_timing`, `ecdh`) no longer fail at random on a busy machine: 1 run
  in 180 on one with 36 of them at once on 24 threads, where 41 of 144 failed before. A leak planted in the scalar multiplication
  still fails them.
- `gen_signedattrs_fixture.py` needs only OpenSSL now, and `tests/data/name_constraints/gen.sh` writes that directory's 50
  certificates.

### Checked

[The audit](docs/audit/2026-12-22-3.16.0-audit.md) has the details.

- **Review:** five reviewers who had not written the change, and a second one against each. What they found is repaired, but for the
  signer with more than 65 purposes above, which stays. One was serious enough to name: 3.16.0's own changes had made
  `x509_verify_chain` skip nameConstraints when it was given a negative number of intermediates.
- **Certificates:** 11,296 real and test certificates and 4.6 million altered ones, against a separate model of the rules; every one of
  32,777 links between them with 3.15.3 and with this version. The Dutch root is the only real link whose verdict changes.
- **Consumers:** 20 repositories built with each give the same test results with 3.15.3 and with this version. Of cyrius's 108 test files
  that use sigil, two fail on the time of 0 (67 rows).
- **Other machines:** the whole suite ran on aarch64 Linux, arm64 and x86_64 macOS and Windows, without a failure.
- **Speed**, against 3.15.3: parsing a real certificate takes 4.2 µs instead of 3.7, and one with 64 extensions 45 instead of 5.9; a real
  chain of four verifies in the same 7.9 ms, and one with 256 subtrees and 120 names in 4.0 ms instead of 6.1. The 55 other
  benchmarks are unchanged. All 120 numbers are in `benches/history.csv`.

## [3.15.3] - 2026-12-22

Two kinds of certificate that real CAs issue and sigil refused now parse, and the closeout of 3.15.x. No certificate that 3.15.2
accepts is refused, no public function changes, and the pin stays cyrius 6.8.0. A cyrius program gets this when cyrius next folds
sigil; the copy in 6.8.0 is 3.14.10.

### Fixed

- **A critical subjectAltName no longer refuses a certificate.** RFC 5280 §4.2.1.6 requires it to be critical when the subject is
  empty, and Let's Encrypt's short-lived certificates (160 hours) have no subject. sigil counted it as an unknown critical extension,
  so a cyrius HTTPS client could not connect to a server that has one. With this version in cyrius 6.8.0's library, its client
  connects to both of Let's Encrypt's test servers for such certificates, over TLS 1.2 and 1.3.
  - A critical one must be well formed: one list, nothing after it, every name's tag and length valid.
  - It must also hold at least one non-empty e-mail address, DNS name or URI, or an IPv4 or IPv6 address. RFC 5280 §4.2 says to
    refuse critical data that cannot be processed, and neither sigil nor cyrius reads the other forms. Go draws the same line;
    OpenSSL accepts any form.
  - An issuer's nameConstraints bind its names as before. Whether one of them is the host a program wanted is still the program's
    check, and `cms_verify` does not look at the signer's names.
  - One that is not critical is treated as before.
- **RSA signature algorithms without parameters are accepted.** sha256, sha384 and sha512WithRSAEncryption may come with a NULL or
  with nothing, and RFC 4055 §5 says a verifier MUST take both. sigil insisted on the NULL. That refused 14 of 10,472 published CA
  certificates, among them five Izenpe CAs valid to 2037.
  - The certificate's two copies must still be the same bytes, so no certificate gains a second encoding.
  - It holds for a CMS SignerInfo too, as RFC 5754 §3.2 requires: such a message was refused at parse and verifies now.
  - SHA-1 without parameters is parsed as SHA-1 with them is, and never verified. Ed25519 still takes none (RFC 8410 §3).
- **`alog_load` no longer crashes when memory runs out** (LOW). It wrote an event through address 0 when the allocation for it was
  refused. It skips that line now. Found by the closeout's security scan; older than 3.15.

⚠ A program that skips certificates it cannot parse can take a different path now. `cms_verify` uses the first certificate that
matches the signer, and cyrius's TLS client follows the first intermediate that signs the leaf. If that one was skipped until now,
and is expired or leads to an untrusted root, the message or chain is refused. The same certificate with a NULL, or with a
subjectAltName that is not critical, was already refused in that place, and OpenSSL refuses the CMS messages too. None of the
published CA certificates is such a case.

### Added

- `tests/tcyr/x509_interop.tcyr`, on certificates from Let's Encrypt and Izenpe and on 44 made by `tests/data/x509_interop/gen.py`
  with Python's standard library and OpenSSL. OpenSSL's verdict on each is in the README beside them. `fuzz_x509` starts from four
  of them too.
- `tests/tcyr/unreached_api.tcyr` runs 38 public functions that nothing in the repository had executed, among them
  `luks_generate_key`, `luks_zeroize_key`, `authenticode_pkcs7_sign_p256` and accessors of SEV-SNP reports and TDX quotes. No
  fault was found in them.

### Closeout of 3.15.x

[The audit](docs/audit/2026-12-22-3.15.3-audit.md) has the details.

- **Consumers:** the 16 that compile sigil in give the same test results with 3.15.2 and with this version, but for a few timing and
  thread rows in bote that fail now and then with any version. The 92 of cyrius's own tests that use sigil pass with both.
- **Other machines:** the whole suite ran on aarch64 Linux, arm64 and x86_64 macOS and Windows. Three timing rows failed beside other
  tests and passed alone.
- **Speed**, against 3.14.11 on the same machine and compiler, the best of six runs each: none of 55 benchmarks is more than 1.4%
  slower, which is noise. Hex-encoding 32 bytes takes 26% less time, the schoolbook RSA-2048 verify 18% less and a batch of 64
  verifications 9.5% less. All 110 numbers are in `benches/history.csv`.
- **Unused code:** 19 functions have no caller in sigil or in any consumer looked at. They stay in this release and are removed in
  3.16.0, by decision of the maintainer; [the roadmap](docs/development/roadmap.md) names them.
- **Documentation:** SECURITY.md said nothing was carried forward from earlier audits, and now points to the accepted residuals and
  timing exceptions. It also lists ECDH and CMS. `overview.md` names every module. README and SECURITY.md say which
  signed images the Authenticode verifier refuses. More than 30 comments in `src/` and the tests that were wrong or described
  earlier versions are corrected.
- **[The roadmap](docs/development/roadmap.md)** has 3.16.x sized against the code, with the maintainer's decisions for 3.16.0.

## [3.15.2] - 2026-12-22

The constant-time check now starts at the public functions that take a secret for every algorithm, not only for RSA signing.
Reading the roughly 270 functions that added turned up two small timing leaks, both fixed. The pin stays cyrius 6.8.0. No
signature, hash or key comes out differently, and no public function changes.

### Security

- **ML-DSA-65 signing no longer shows the hints of a rejected candidate** (LOW). Signing repeats until a candidate passes. About
  one signature in 250 rejects one because it needs too many hints, and `mldsa_make_hint` branched on each coefficient, so timing
  could show which coefficients of that unpublished candidate needed a hint, and in which direction. It is branch-free now.
  SECURITY.md already listed that timing shows why and where a candidate was rejected; this went further than that text.
- **Argon2d and Argon2id with one lane no longer divide by the lane count** (LOW). The lane to read from is a number made from the
  password modulo that count, computed even when there is one lane and nothing to choose. On many processors a divide takes longer
  for a larger number, so its time showed more than which block is read. With two or more lanes the divide stays, and SECURITY.md
  names it, with the one that finds the block within a lane.
- 1,500 signatures and 12 hashes are byte for byte those of 3.15.1, and neither got slower: 1.57 ms a signature and 308 ms a hash
  (64 MiB, two passes) before and after, the best of six runs each.

### Changed

- **`scripts/ct-census.sh` covers every algorithm from the public functions down**
  ([audit](docs/audit/2026-12-22-3.15.2-audit.md)): 397 functions on x86_64 and 398 on aarch64, where 3.15.1 had 129 and 131. A
  branch on a secret in AES key expansion, HMAC, HKDF, the ECDSA nonce, Ed25519 signing, ChaCha20-Poly1305, Argon2 or private-key
  parsing passed until now, unless it was in one of the inner cores.
  - It also asks what is missing. A function that is not in the table and calls one that handles a secret (but for the shared
    helpers that public data goes through too), draws random bytes, or has a parameter named like a secret is an error until the
    table names it, with a reason.
  - It counts the calls that the table exempts, and names who may call a helper that is safe with a public value only. In 3.15.1 a
    second such call, with the key, went unnoticed.
  - Functions that only hand a key on (the Authenticode and EFI signing wrappers, the LUKS and TPM code that passes it to a tool)
    are named but not counted, and code compiled only for macOS is not looked at.
  - It looks at the Windows and agnos builds too, and counts floating-point divides.
- **SECURITY.md says what sigil treats as public**: the byte lengths of an RSA modulus and its two primes, whether an operation
  succeeded, and where malformed hex, base64 or DER stops being valid. It behaved so before. Divides are in scope.

## [3.15.1] - 2026-12-22

The rest of 3.15.x. Three more unused public functions are gone, Argon2 has an entry that checks the caller's buffer, and the test
suite ran on real aarch64 Linux, macOS and Windows machines. The pin stays cyrius 6.8.0. No signature, hash or parser answers
differently.

### Breaking

- **Removed, with no caller in sigil, cyrius or the 19 consumers looked at:**
  - `agnosys_json_emit_cstr_or_null(sb, c)`. Its only callers, the three status writers, are derived since 3.15.0. Instead: the
    stdlib's `str_builder_add_json_cstr(sb, c)`, which writes the same bytes.
  - `agnosys_cstr_starts_with(str, prefix)`. Instead: `strlen(str) >= n && memeq(str, prefix, n) == 1` with
    `n = strlen(prefix)`, or the stdlib's `str_starts_with` for two `Str`s.
  - `der_set(dvs)`. Instead: `var s = der_seq(dvs); if (s != 0) { store8(dv_ptr(s), 0x31); }`.

### Added

- **`argon2id_into_n(mem, mem_len, ...)`** is `argon2id_into` with the length of the caller's arena. It answers
  `SIGIL_ERR_INVALID_INPUT` and writes nothing when that is less than `argon2_mem_bytes(m_cost, parallelism)`. `argon2id_into`
  cannot see how long the arena is and would write past its end; `m_cost * 1024`, the obvious size to compute by hand, is about
  5.5 KB too few. Existing callers need no change.

### Changed

- **`scripts/ct-rsa-trace.sh` takes 13 to 15 seconds instead of about 97** on a 24-core machine (48 if the shell's locale was C). It
  logs each block of straight-line code instead of each instruction, which is the same comparison with far fewer lines. In CI the
  3.15.0 job took seven minutes, not the one to two that entry says.
  - It also sees more. Each small key signs 256 times instead of 32, and a fifth pair does the same without CRT values, where each
    key signed only once. A branch taken in one signature in a hundred no longer gets past it on either path.
- **`scripts/ct-census.sh` covers RSA signing from the four public functions down** (30 roots; 129 functions on x86_64, 131 on
  aarch64), but for the inverse of a blinded value, the call that fetches random bytes and the hashing of the message. A branch on
  a single key bit, or a divide of a key, passed both checks before.
  - The entry functions of the other algorithms are still outside it, among them AES key expansion, HMAC, the ECDSA nonce and the
    Ed25519 worker. They always were; the table says so now.
- Twenty leaks were planted, the signer of 3.14.11 among them. The trace or the census refuses each.
- `dist/sigil-secureboot.cyr` no longer needs the stdlib's `str`.
- CI has four new checks and a stricter one, each shown to fail on its fault:
  - A function that claims a one-time init allocates only through `_sigil_table_alloc`, since `alloc_reset()` takes other memory
    back. On 3.14.4's source it names ten of the places 3.14.5 repaired. It does not see a helper that allocates, as
    `ed25519_init`'s did.
  - `privkey.cyr` decodes PEM with the constant-time decoder only.
  - `secureboot_core.cyr` builds with just the modules its header names (`tests/secureboot_alone.cyr`).
  - The `.deps` file beside each profile, which lists the stdlib modules it needs, is compared with a fresh one. Only the bundle was.
  - No test uses the stdlib's `test_scratch()`, which writes to the current directory. `audit_log.tcyr` did.
- The headers of `secureboot_core`, `tpm_core`, `ima_core`, `dmverity` and `luks` name every module they need. A program built from
  those lists did not compile.

### Tests

- **The whole suite ran natively**, on a Raspberry Pi 4 (aarch64 Linux), an Apple M5 Pro (arm64 macOS), an Intel Mac (x86_64
  macOS) and a Windows PC, where only qemu, wine and single tests had been used for most of it since 3.13.9. It found no fault in
  sigil, and four in the tests:
  - `x509_guard_page` assumed pages of 4 KB. arm64 macOS has 16 KB pages, so the test uses 64 KB now. Windows has no `mprotect` in
    the stdlib: the test still checks its answers there, but a read past the end of a certificate shows only on Linux and macOS.
  - `verify_hardening` wrote a Windows path into JSON without doubling the backslashes, and then crashed on the record it did not
    get back.
  - `errno_peer` waited for ever on Windows, where the stdlib has no `pipe()`: it read the console instead. That part is skipped
    there now.
  - A time limit in `cms` was too tight for a Windows machine with no idle CPU: 120 ms against 100. It is 400 ms now; without the
    step limit it guards, the search takes about 600 ms on the fastest of these machines.
- Rows that compare times can still fail when tests run side by side. On the Windows PC one in `ecdsa_sign_timing` did, and passed
  twelve times out of twelve alone, with equal times for both keys.
- On Windows itself, for the first time: a second `alog_save` appends, a smaller trust store saved over a larger one leaves nothing
  of the old one, `file_read_whole` and the trust store read from a read-only volume, and the entropy probe passes. The first two
  have rows on every target now.
- `rooted_paths.tcyr` notices when any of the 17 Windows guards is dropped, but for `ima_read_measurements`, whose code is not
  compiled there. It missed nine: a second refusal, often with the same kind of error, stood behind them.
- Two rows that check that `tpm_seal` leaves no plaintext on Windows looked for a file name sigil has not used since 3.14.1. They
  check now that the directory is still empty.

### Not changed

- **Authenticode chain mode keeps refusing a signer whose certificate is a CA, the anchor included** [AUTH-4], by the maintainer's
  decision. Direct mode (`authenticode_pe_verify`) accepts a certificate that is itself the anchor.

## [3.15.0] - 2026-12-22

Certificates with short RSA keys and TDX quotes with a P-384 attestation key are refused, some unused public functions are gone,
timing measured through shared caches is now in SECURITY.md's scope, with the known exceptions listed, and two timing leaks are
fixed (hex conversion, RSA signing). The pin stays cyrius 6.8.0. **A program that calls `certpin_info_to_json`,
`dmverity_status_to_json` or `ima_status_to_json` needs cyrius 6.7.23 or later**: an older compiler skips the derive line and
refuses the build. Only `dist/sigil.cyr` holds them. The 14 profiles and everything else need 6.7.21, as since 3.14.7.

### Breaking

- **An RSA key in a certificate needs a modulus of at least 2,048 bits** [X509-RSAKEY-1]. It was 128 bytes, which let 1,017 bits
  through. The size is counted in bits, so 2,041 to 2,047 bits, also 256 bytes, are refused too. A shorter key makes
  `x509_parse` return 0, like a malformed certificate, so it reaches everything that reads one: `x509_verify_chain`,
  `cms_verify`, `cms_verify_signer`, `authenticode_pe_verify*`, the SGX, TDX and SEV-SNP `*_verify_full`, and cyrius's TLS once
  it carries this release.
  - No message names the size. With sigil's log on (`sigil_observability_enable`), an old RSA-1024 root that stops working shows
    as "the root certificate does not parse" (SGX, TDX, SEV-SNP), "no valid certificate path to the root" (CMS) or "the signer's
    certificate is not trusted" (Authenticode chain mode), and a signer's own short key as "no usable certificate for the signer".
  - Not affected: raw keys given to `rsa_*` (`rsa_pubkey_from_der` still loads a 1,024-bit one), certificate pins, and signing,
    which reads only the certificate's issuer and serial number.
  - Migration: re-issue the certificate with RSA-2048 or longer, or ECDSA. `X509_RSA_MIN_N_BYTES` is replaced by
    `X509_RSA_MIN_N_BITS` (2048).
- **`tdx_quote_parse` refuses attestation key type 3 (P-384)** [TEE-1], as Intel's own verifier does: its allowed list holds
  type 2 (P-256) only, and no real type-3 quote has been seen. Type-2 quotes, v4 and v5, parse and verify as before.
  - Removed: `TDX_ATT_KEY_TYPE_ECDSA_P384`, `TDX_AK_SIZE_P384`, `TDX_ECDSA_SIG_SIZE_P384`. `tdx_quote_ak_size` and
    `tdx_quote_ecdsa_sig_size` stay and return 64.
- **Removed, with no caller in sigil or in the 19 consumers looked at:**
  - `mldsa_power2round` and `mldsa_decompose` [MLDSA-9], which returned half their answer in globals, so two threads could read
    each other's. Use `mldsa_high_bits(a)` and `mldsa_low_bits(a)`; for power2round,
    `a1 = (a + 4095) >> 13` and `a0 = a - (a1 << 13)`.
  - `der_ctx` and `der_int_bytes` (`authenticode.cyr`), two DER helpers.
  - `agnosys_read_fd_to_str`. From the stdlib, `file_read_whole_max(path, max, &len)` reads a file of up to `max` bytes and
    `exec_capture_status(args, buf, buflen, &status)` a command's output into your buffer, with its exit status.
  - `agnosys_uname`, with `src/sysinfo.cyr`. Use `sys_uname(buf)` from the stdlib's `lib/sys.cyr`, which answers a negative
    errno instead of an Err. The bundles include that module, so `UTS_SIZE`, the `UTS_*` offsets and `uname_release` are there
    as before.

### Security

- **SECURITY.md puts cache timing in scope.** Until now it said that an attacker on the same machine was out of scope. It
  also lists where timing still depends on something secret, from a reading of every module that handles a secret: AES in software
  [AEAD-6], ML-DSA signing [MLDSA-2] and key generation, Argon2's data-dependent modes, and the lengths of the integers in a
  private key while it is read. ML-DSA key generation and the last were not known before.
- **Hex conversion no longer branches on the digits.** `hex_encode`, `hex_decode`, `hex_decode_into`, `hex_is_valid` and
  `u384_from_hex` showed by their timing whether each digit was a letter or a number, about one bit a digit. sigil gives them
  public data only, but bote decodes an HMAC key with `hex_decode`, argonaut decodes an Argon2 tag and daimon encodes a bearer
  token. The file hashes (`hash_file`, `hash_file_into`, `hash_fd_into`, `hash_file_with`) had their own copy of the encoder and use
  this one now. Same answers for every input. Encoding 32 bytes takes 41 ns instead of 54. Decoding got slower: 107 ns instead of 81
  for 64 digits.
- **RSA signing no longer shows whether `dP`, `dQ`, `qInv` or `d` is short.** Signing ran each exponent at its stored length, so for
  about one key in 110 it was 0.3% faster, which showed that the top byte of `dP` or `dQ` is zero. Each is used at a fixed width
  now. A signature costs the same (12.45 ms against 12.43 for RSA-2048), and the key struct is unchanged. A key whose `dP` or `dQ`
  is longer than its prime, which RFC 8017 does not allow, still signs if its `d` is right, on the slower path without the CRT.
- **The stack wipe after an RSA signature has no gap.** It ran in two frames of 16 KB, and a few words between them were never
  written. It is one frame of 32 KB now. No part of a key was found there in 3.14.11; with the larger frames of the fix above, 64 bits
  of `q` would have stayed there on Windows.
- A key struct filled in by hand with a prime length near 2^63 no longer crashes signing. `rsa_privkey_from_der` never stores one.

### Changed

- **`certpin_info_to_json`, `dmverity_status_to_json` and `ima_status_to_json` are written by `#derive(Serialize, writer)`**
  instead of by hand. Same names, arguments and bytes: 589,466 documents compared, every byte value and 60,000 random strings
  among them. They differ only when memory is refused, for the better: the hand-written writers allocated for each string, and put
  `null` where a name belonged or ended the process. The same document also leaves less behind on the heap: 608 bytes instead of
  1,072 for a certificate record, with a builder of its own.
  - Three functions are new: `certpin_info_to_json_a`, `dmverity_status_to_json_a` and `ima_status_to_json_a` take an allocator
    first and return -1 when the builder cannot grow, where the others end the process. After a -1 discard the builder: what is
    in it can be valid JSON with a wrong number.
  - A consumer of `dist/sigil.cyr` whose `lib/str.cyr` is older than cyrius 6.7.21's gets a warning about
    `str_builder_add_json_cstr_a` until it runs `cyrius deps`, even if it writes no JSON.
- `src/lib.cyr` and the full bundle hold 69 modules instead of 70.
- CI lints `src/mldsa_ntt.cyr` like any other file: its one long line, a table, carries `#skip-lint`. A file the linter cannot
  read fails that step now; it used to pass.
- **The [roadmap](docs/development/roadmap.md) is grouped by version**, 3.15.x to 3.20.x, then on demand and 4.0. Each of its 64
  items was checked against the source, cyrius 6.8.0 and the consumers' repositories; 48 stayed open, and this release closes some
  of those too. The 16 removed, and what closed them:
  - cyrius 6.7.19: one work budget for the TLS path builder's search, `thread_local_init`'s block off the bump heap,
    `thread_local_alloc` as an atomic claim, and `thread_join` freeing a thread's block (3,000 threads, no growth on 6.8.0).
  - cyrius 6.7.22: a clock that reads 0 fails a TLS handshake, distrusted certificates are matched by what was signed, Keccak
    is 1.86x faster, and its TLS handshake tests run on Windows.
  - cyrius, seen on 6.8.0: `#derive(Serialize, writer)` with C-string fields, `sys_uname` on Linux, macOS and agnos, zeroed
    static data left out of the binary, cyrfmt on `dist/sigil.cyr`, and `#skip-lint` for a long line. sigil's own half of the
    first two and the last is in this release.
  - Here: sakshi is used by `src/log.cyr` since 3.14.9, and the Windows rooted-path run was green at 3.14.11.
  - Consumers: cyrius 6.8.0 carries 3.14.10 and dropped its lane test; libro checks its timestamp tokens with `cms_verify` and
    matches them to the hash.

### Tests

- `tests/tcyr/hex.tcyr` is new: every byte encoded and every pair of characters decoded, against a plain reference, and input that
  ends at an unreadable page.
- `rsa_sign_hardening.tcyr` signs with keys whose private numbers are a byte short, on both paths, checks that the stack wipe leaves
  no word unwritten, and looks for key bytes in big-endian order too.
- `scripts/ct-census.sh` covers hex conversion and the RSA path without CRT values (25 roots). `scripts/ct-rsa-trace.sh` compares keys
  with short private numbers, whose leak it could not see before, and runs in CI (the `rsa-trace` job, one to two minutes). No other
  check notices if signing goes back to an exponent's stored length. It also signs 32 times with each of two small keys, since one
  signature a key often misses a branch on a blinded value; checks in the source that `bn_modinv` still gets only a blinded value; and
  exits 2, not 1, when nothing could be compared.
- `tests/tcyr/trust_json.tcyr` is new: the exact JSON of the three writers, and what they do when memory is refused.
- Code that was right but that no test held, found by breaking it on purpose:
  - SGX and TDX: every byte of the QE report's `report_data` counts, and the QE authentication data is hashed at its own length.
    A comparison of only the first byte passed every test before.
  - ML-DSA signing rejects a candidate with more than 55 hints. Without that check 6 of 1,000 signatures do not verify.
  - ML-DSA rounding, for every value of a coefficient, through the functions signing calls.

### Not changed

- **Authenticode chain mode refuses a signer whose certificate is a CA, the anchor included, as it has since 3.14.1** [AUTH-4]. The
  roadmap said it accepted one, which was wrong. There are tests for it now; there were none.
- The policy setters keep storing an unknown value, on which verification fails closed [EDX-4]. `ge_scalarmult` stays, as
  the reference the fast code is tested against.

## [3.14.11] - 2026-12-21

Three open issues repaired, two of them libro's. Any two sigil bundles compile together again, ECDSA with SHA-512 is
accepted, and the IMA status no longer reports a policy it cannot know about. The pin moves 6.7.24 -> 6.8.0. **Three answers
change**: signatures and certificates made with ecdsa-with-SHA512 now verify, `policy_loaded` can be 0 where it was 1, and
`ima_get_status` is an Err for a caller who may not read the measurement count.

### Breaking

- **`ima_get_status` answers Err when it cannot open the kernel's measurement count.** The kernel gives that file to root
  only, so on a host running IMA every other user was told Ok with a count of 0. Now they get Err with the errno (13,
  EACCES). A caller that is not root and needs only whether IMA runs, or its policy, asks `sigil_ima_available()` or
  `sigil_ima_policy_loaded()`; one that needs the count runs as root. A host without IMA still answers Ok, inactive.
  - The `sigil_ima_*` functions have no error to give, so `sigil_ima_measurement_count()` stays 0 where the count cannot be
    read. `sigil_ima_snapshot()` used to turn any Err into "IMA is not active"; it now keeps what every user can see, that
    IMA runs and what the policy file shows.

### Fixed

- **Two sigil bundles in one program did not compile** (libro's issue
  [2026-12-21](docs/development/issues/archive/2026-12-21-libro-two-bundles-no-longer-compile-together.md)). A bundle
  carries its modules' text, so two bundles that share one declare its names twice, and cyrius refuses a second `const`.
  libro met it at 3.14.9, on `_SIGIL_LOG_MAX` (`sigil-mldsa` + `sigil-tpm`). It began at 3.14.1, which made module limits
  `const`: 34 of 91 pairs of bundles failed there, 43 of 105 at 3.14.3 and 55 at 3.14.9. All 105 build and run now. The
  172 constants in the 20 modules that more than one bundle carries are enum members, which cyrius accepts twice when the
  value is the same. Names, values and the ban on assigning to one are as before
  ([architecture note 007](docs/architecture/007-constants-shared-by-bundles-are-enum-members.md)).
  - An include guard, the issue's suggestion, does not scale: a program has 16 preprocessor flags in all, and guarding
    `src/log.cyr` alone leaves 43 pairs broken.
  - Two things a `const` did are lost. A consumer's own `var` with the name of one of these constants and another value
    was an error and is now a warning. And each member gets one startup store into a slot nothing reads: `programs/smoke.cyr`
    without dead-code elimination grows from 836,664 to 840,760 bytes. No function's code changed with the conversion.
  - `dist/sigil.cyr` beside a second copy of the full library, such as the `lib/sigil.cyr` cyrius ships, still does not
    compile, and duplicate functions still warn.
- **`ima_get_status`'s `policy_loaded` was backwards on Debian and Ubuntu kernels, and always 1 on others** (issue
  [2026-09-23](docs/development/issues/archive/2026-09-23-ima-policy-loaded-needs-ima-host.md), L23 of the 3.13.0 list). It
  was "the kernel's policy file exists". A kernel with neither `CONFIG_IMA_WRITE_POLICY` nor `CONFIG_IMA_READ_POLICY`
  removes that file once a custom policy is loaded, so the answer was 1 before a load and 0 after it. It is now 1 only when
  the kernel shows a load: the file is gone, or its owner can no longer write it (only `READ_POLICY`; openSUSE). Otherwise
  it is 0, **which means "not known to be loaded", not "none"**: with `WRITE_POLICY` (Fedora) a load leaves no trace.
  `sigil_ima_policy_loaded()` and the JSON follow. On a host running IMA without a custom policy, 3.14.10 answers 1 and
  this release 0. The answer after a load follows the kernel's source; no policy was loaded on a running kernel to see it.

### Added

- **ECDSA with SHA-512** (1.2.840.10045.4.3.4, RFC 5758 §3.2) on P-256 and P-384 keys (libro's issue
  [2026-12-21](docs/development/issues/archive/2026-12-21-libro-cms-refuses-ecdsa-with-sha512.md)). `cms_parse` and
  `cms_verify` take it, and so does every certificate chain `x509_verify_chain` walks: `X509_SIG_ECDSA_SHA512` (10). Both
  curves use the digest's leftmost bits, as FIPS 186-4 §6.4 says. FreeTSA signs its timestamp tokens this way, and a real
  one now verifies to FreeTSA's root and to no other. Code that switches on `x509_cert_sig_algo` has a tenth value to
  handle.
- **`scripts/check-bundle-pairs.sh`** builds and runs every pair of `dist/*.cyr`, in CI's lint job and in
  `scripts/check.sh`. It reports 50 of 105 on 3.14.10's bundles, and 99 of 105 with one enum member put back to `const`.

### Changed

- The pin is cyrius 6.8.0 and `lib/` is re-vendored from it. `cyrius.lock` has 42 rows: `lib/fatal.cyr` is new, and
  alloc, atomic, freelist, hashmap, io, result, str, syscalls_windows, tagged and vec changed. sakshi stays 2.7.1.
- Speed, 3.14.10 on 6.7.24 against this release on 6.8.0, each pair on one core of the same host, best of two or three:
  every row of the main suite above 100 ns is within 3%, and what moves by more than 1% moves with 3.14.10's source too, so
  it is the compiler (`ed25519_verify` 713 -> 722 us, `hkdf_extract` 0.642 -> 0.625 us). P-256 verify (1.05 ms), P-384
  verify (4.13 ms) and RSA-2048 sign and verify are level within 1%. `rsa2048_verify_schoolbook`, a reference no code path
  uses, went 6.75 -> 7.54 ms; with either change alone it is faster than before (6.2 ms), so it is where the code lands.

### Consumers

- **libro** can pin `[deps.sigil]` and `[deps.sigil_tpm]` to this tag together, which gives its TPM build 3.14.1's repairs,
  and FreeTSA's tokens stop answering `TSA_UNSUPPORTED`. **kybernet** (`mldsa` + `tpm` + `argon2`) can leave 3.13.15.

### Verification

- 155 `.tcyr` files, 7449 assertions, 0 failed; 9 fuzz harnesses, 77 rows; on x86_64 Linux. `cms`,
  `cms_real_tokens`, `x509_offdiag`, `ima_status` and `poison_arena_header` were also run on aarch64 hardware and
  under wine.
- Red first: on 3.14.10's source `cms` and `cms_real_tokens` fail and `x509_offdiag` does not compile. 16 of 16 mutations
  of the SHA-512 and IMA lines are caught.
- On a host running IMA (Ubuntu 7.0.0-1024-raspi, aarch64), `ima_get_status` answers Err(13) to a user and Ok with the real
  count, 1, to root; `sigil_ima_available()` is 1 for both.
- Beside 3.14.10's bundles, or cyrius 6.8.0's own `lib/sigil.cyr`, in either order, the new bundles compile in 476 of 480
  combinations; the other four are the full library twice.
- Constant time: the census matches its reviewed counts on x86_64 (97 functions) and aarch64 (99), and
  `scripts/ct-rsa-trace.sh` finds RSA signing's instruction stream identical across keys, PKCS#1 v1.5 and PSS.
- `scripts/cass-rooted-paths.sh` is green on Windows, unplanted 22 / 0 and planted 26 / 0; with
  `ima_get_status`'s Windows guard removed the planted run fails. All 169 tests, fuzz harnesses and
  benchmarks build for agnos.

## [3.14.10] - 2026-12-20

One fix, found by cyrius 6.8.0's float-register lane: on Windows, sigil's asm blocks handed their caller back changed
registers that Win64 makes the callee keep. The System V build (Linux, macOS, agnos) is byte-identical to 3.14.9's; no
answer, no signature and no bundle requirement changes. The pin moves 6.7.22 -> 6.7.24.

### Fixed

- **On PE, a caller's xmm6, xmm7, rdi and rsi came back changed from sigil's asm** (cyrius issue
  2026-12-20-fold-sigil-sha-ni-block-writes-win64-nonvolatile-registers). Win64 is not System V: a callee returns
  xmm6-xmm15, rbx, rbp, rdi, rsi and r12-r15 unchanged, and every block was written for System V, where rdi, rsi and
  every xmm are the callee's to use. So a C or Windows caller (a callback, a host program) of a cyrius function that
  reached one of them got its own registers back changed:
  - the SHA-NI compress (`_sha_ni_compress_one`: sha256, hmac_sha256, hkdf, every SHA-256 on a SHA-NI CPU) and the
    PCLMULQDQ GHASH multiply (`_ghash_clmul_absorb`: AES-GCM) wrote xmm6, xmm7, rdi and rsi;
  - the AES-NI block encrypts (`aes256_encrypt_block_ni`, `aes128_encrypt_block_ni`) and `_nmul64` (the 64 x 64
    multiply under Ed25519, the u256 helpers and the EC engine) wrote rdi and rsi;
  - the three CPUID probes (`_sha_ni_cpuid_max_basic`, `_sha_ni_cpuid_probe`, `_aes_ni_cpuid_probe`) wrote rdi.

  Under `#ifdef CYRIUS_TARGET_WIN` each block now pushes the general registers it writes and keeps all 128 bits of xmm6
  and xmm7 in 32 bytes below them, and puts them back last: after the blocks' scrubs, so they hold the caller's values,
  never a digest or H. `_nmul64` carries its two output pointers in r8 / r9 there instead, volatile on both ABIs, so
  the hot path gains no stack traffic. The other two blocks write none of these (`_nmul64_hi`: rax, rcx, rdx; the
  rdfsbase read, Linux only: rax) and are unchanged.
- Rows: `tests/tcyr/win64_nonvolatile.tcyr` (new, 30 on PE). Between two asm calls that mark a caller's xmm6-xmm15,
  rbx, rsi, rdi and r12-r15 and read them back, each block runs alone, and so do `sha256`, `hmac_sha256` and
  `aes_gcm_encrypt`; a control row runs the same sequence round a plain function. With 3.14.9's blocks 11 rows are red,
  under wine on an AMD CPU and on Windows (a Celeron J4125), both with SHA-NI, AES-NI and PCLMULQDQ: the SHA-NI and
  GHASH paths lose xmm6, xmm7, rsi and rdi, the AES blocks and `_nmul64` rsi and rdi, the CPUID probes rdi. Every
  value is checked against its published vector on every target; a register row whose block cannot run on the CPU is
  a named skip.

### Changed

- The pin is cyrius 6.7.24 (`cyrius.lock` re-locked, 41 rows; six stdlib files changed).
- `programs/smoke.cyr` built with `CYRIUS_DCE=0` is byte-identical before and after the fix for x86_64 and aarch64
  Linux, and so is a program on `dist/sigil.cyr` for x86_64 and arm64 macOS; only the PE build gains the saves.
  Architecture note 002 states the Win64 register discipline.

## [3.14.9] - 2026-12-19

Sigil can say why it refused something (cyrius issue 2026-10-12-sigil-has-no-runtime-logging). Off by default: a program
that calls nothing new prints exactly what it printed before. ⚠ `lib/sakshi.cyr` becomes a required leaf of
`dist/sigil.cyr` and of seven profiles. The pin moves 6.7.21 -> 6.7.22.

### Added

- **A runtime log** (`src/log.cyr`, [ADR 0012](docs/adr/0012-log-refusals-only-when-asked.md)):
  `sigil_observability_enable()`, `sigil_observability_disable()`, `sigil_observability_is_enabled()`. While it is on,
  every refusal is one sakshi event with its reason, logged by the outermost public function and never by a primitive.
  WARN is a refusal, ERROR a failure of the machine.
  - **WARN**: `x509_verify_chain` (14 reasons), `cms_verify` and `cms_verify_signer` (each `CMS_VERR_*`; when no path
    verified, why the last one tried did not), every `authenticode_pe_verify*` (each `AC_VERR_*`),
    `sgx_quote_verify_with_pck`, `tdx_quote_verify_with_pck`, `snp_report_verify` and their `_verify_full(_into)` forms,
    `sv_verify_artifact`, `sv_verify_fd`, `sv_verify_agent`, `sv_verify_package` and their `_into` forms,
    `sv_verify_batch` (each refused artifact, on the calling thread, in input order), `sv_verify_boot_chain` (each
    component that is not verified), `keyring_validate_chain`, `sv_load_trust_store`, `rl_load(_ex)` and `crl_load(_ex)`
    (a refused file, or how many records were skipped), `certpin_verify_pin` (expired, mismatch), `iv_verify_file` and
    `iv_verify_all`, `tpm_read_pcr*` and `tpm_verify_measured_boot`, `ima_verify_file_integrity`,
    `secureboot_verify_module`, `dmverity_verify*`, `luks_format`, `luks_open`, and a tool any `agnosys_run_*` helper
    ran that exited non-zero. `sv_load_trust_store` also refuses by name a file that holds text but no record, which
    still loads as 0 artifacts. An artifact a permissive or audit-only policy let through is a WARN that says so.
  - **ERROR**: no random bytes, no memory, a tool that could not be started, was killed or ran out of time. Only
    `argv[0]` of a tool is named. A caller's arena with no room for a certificate in the sgx, tdx and snp `_into`
    verifies is one of these, "out of memory", not a certificate that does not parse.
  - Not logged, being ordinary answers: a host with no pin, a file with no baseline or no `security.ima`, an inactive
    dm-verity volume, `dmverity_supported` and the Secure Boot state probe on a host without the tool. A tool that
    `dmverity_status` or that probe asks, and that does not start, is killed or does not finish, is an ERROR; the
    answer (inactive, not supported) is as before.
  - No event holds key material, a nonce, a shared secret, plaintext, a MAC or a tag; the AEADs, hashes, MACs, KDFs,
    curves, signers, key parsers and sealing code never call the log. A TPM unseal or random draw whose tool failed
    wipes its buffer before the event, since an event runs the program's own hook.
- Rows: `tests/tcyr/runtime_log.tcyr` (548) and `tests/tcyr/runtime_log_trust.tcyr` (533) run the same refusals with
  the log never enabled (stderr byte-empty), enabled (one event each, its level and whole text) and disabled again
  (none), with the same answers each time; search every event for the keys, nonces, tags and secrets used; hand the
  three quote verifiers every arena size up to the first that is enough; and read `src/` to hold that no other file
  calls the log and no forked child does.

### Changed

- The pin is cyrius 6.7.22 (`cyrius.lock` re-locked, 41 rows).
- ⚠ **`lib/sakshi.cyr` is a required leaf** of `dist/sigil.cyr` and of the ed25519, mldsa, x509, cms, authenticode,
  secureboot and tpm profiles. Every bundle's Requires block includes it, so a consumer adds nothing; its global names
  (22 of them unprefixed: `ERR_OK`, `ERR_UNKNOWN`, `ERR_INVALID`, `ERR_NOT_FOUND`, `ERR_PERMISSION`, `ERR_TIMEOUT`,
  `ERR_OVERFLOW`, `ERR_BUSY`, nine `ERR_CAT_*`, `ErrCat`, `ErrCode`, `LogLevel`, `OutputTarget`, `SpanAction`) come into
  scope. argon2, sha, hmac, hkdf, aes, chacha and ecdsa are unchanged.
- No answer changes, and no signature of a public function. (`x509_parse_into`'s body is now an internal function
  that tells a refused allocation from a malformed certificate; both are still its 0.)
- `snp_report_verify_full_into`'s comment still said x509.cyr does not verify AMD's RSASSA-PSS chains; it has since
  3.14.1 (`tests/tcyr/x509_rsa_pss.tcyr`).
- `cyrius.cyml` and `ci.yml` counted 68 bundle modules since 3.14.0: 3.14.3's `cms.cyr` made it 69, `log.cyr` makes 70.

### Performance

Counted in user-space instructions or bytes, not time (the host was shared, load average about 45); x86_64, cyrius 6.7.22,
3.14.8's sources at the same pin against these.

- **Run time with the log off**: a verifying P-256 `x509_verify_chain` 30,726,163 -> 30,726,220 instructions (+57); one
  refused at its first check 113 -> 192. With the log on and stderr at `/dev/null`, that refusal is 4,493.
- **Size**, a program whose manifest names no stdlib module and that includes one bundle and calls nothing: the full
  bundle 773,024 -> 819,096 B (+46,072, of which `lib/sakshi.cyr` is about 25,000); ed25519 +25,008, authenticode
  +26,208, mldsa +29,104, tpm +29,432, x509 +29,784, cms +30,104, secureboot +33,656; sha and ecdsa +0. With
  `CYRIUS_DCE=1` all of them +0 but secureboot (+4,096, one page); a program that calls `x509_verify_chain` once
  137,680 -> 150,728 B (+13,048).
- **Compile**, the same full-bundle program: 2,436.6 M -> 2,585.0 M instructions (+6.1%).

## [3.14.8] - 2026-12-18

One fix, found by cyrius 6.7.22's alloc lane by reading: in a build with the allocator's poison mode on
(`CYRIUS_POISON`, what `cyrius fuzz --poison` sets), a verify's arena header was 8 bytes shorter than the one the
allocator writes. A normal build never touches those bytes and answers as before. Pin unchanged (6.7.21), no bundle has
a new stdlib requirement, and the public API is unchanged.

### Fixed

- **A poison build's Authenticode verify died with SIGSEGV on x86_64, and on aarch64 its CMS verifies refused valid
  signatures.** Every verify keeps its arena on its own stack (3.14.1) and `_ac_arena_on` writes the arena header there
  by hand. Since cyrius 6.7.19 a poison build's header is 72 bytes, not 64: the word at +64 holds the generation of the
  arena's owner list. On an arena's first request `lib/poison.cyr` (`_poison_owner_drop_stale`, from
  `_poison_arena_take`) reads that word, and if it is not the current generation (0 until `alloc_reset()` or
  `poison_forget_all()` counts one) clears the owner list at +56 and stores the generation at +64. `arena_reset` and
  `arena_free` make the same check. All three callers still declared 64 bytes, so the word was whatever lay behind the
  array, which as cyrius 6.7.21 lays these frames out differs by architecture:
  - `_ac_pe_verify_core` (every `authenticode_pe_verify*`): on x86_64 the `out_reason` pointer. The allocator replaced
    it with the generation, and the verify crashed storing its reason through address 0. On aarch64 it is frame padding:
    no effect.
  - `_cms_verify_signer_in` and `_cms_verify_in` (`cms_verify_signer`, `cms_verify`): on aarch64 the content's length.
    The allocator replaced it with the generation, so the digest covered no content and a valid message was refused
    with `CMS_VERR_CONTENT`. On x86_64 it is frame padding: no effect.

  Had a live variable there changed between two requests, the owner list would have been dropped: the blocks served
  before it would not have been quarantined at the reset.
- The header's size is now one constant, `_AC_ARENA_HDR_BYTES` (72), which all three callers declare, and `_ac_arena_on`
  sets +64 to 0. Any value is right there, whatever the current generation is, because the owner list is empty: the first
  request either finds the generations equal or clears an empty list, and records the current one before it links a
  block. 0 is used because `_poison_gen` does not exist in a normal build. cyrius has no public name for the header's
  size and no call that builds a header in caller storage; this is the only hand-written one in `src/`.
- Rows: `tests/tcyr/poison_arena_header.tcyr` (new, 30, built with `CYRIUS_POISON`). The size each caller declares, read
  from `src/`, is the size lib's own `arena_new` allocates; an arena's life, across a generation change, writes nothing
  past the header; and an Authenticode verify, `cms_verify` and `cms_verify_signer` answer right with their reasons, in
  the first generation and a later one. On the 3.14.7 source the three size rows and two guard rows fail; then on x86_64
  the Authenticode verify crashes, and on aarch64 the eight CMS rows fail.

### Changed

- `tests/tcyr/authenticode_sign_cap.tcyr` declares its own header with the constant; its rows are unchanged.
- Tests: 6299 assertions / 0 failures across 151 files (6269 across 150 at 3.14.7); fuzz 77 / 0.

## [3.14.7] - 2026-12-14

One fix found by cyrius 6.7.21's argv lane: the FSGSBASE probe reads the kernel's auxiliary vector through the stdlib.
⚠ The pin moves 6.7.18 -> 6.7.21 and is load-bearing: the reader, `auxv_get`, is new in cyrius 6.7.21's
`lib/syscalls.cyr` (every bundle already requires `lib/syscalls.cyr`; no Requires block changes). No answer changes
where 3.14.6 could read `/proc/self/auxv`; the public API is unchanged.

### Fixed

- **`_sigil_fsgsbase` reads AT_HWCAP2 without `/proc`.** The probe that decides whether the calling thread's
  thread-local block may be read with `rdfsbase` (HWCAP2_FSGSBASE, bit 1 of AT_HWCAP2) opened `/proc/self/auxv`
  itself. In a chroot or container without `/proc`, in a process with no free descriptor, and in a non-dumpable
  process (whose `/proc/self/auxv` is root-owned 0400) the open failed and the probe answered "no", so x86 Linux took
  the main-thread test's slow path on a CPU that has FSGSBASE — speed, never correctness, but a wrong answer. It now
  asks cyrius's `auxv_get(26)`, which reads the vector from the process's initial stack (cyrius 6.7.21,
  `docs/development/issues/2026-12-14-auxv-read-only-from-proc-self-auxv.md`; `/proc/self/auxv` only where no landing
  ran, a `shared;` / `object;` image loaded by a foreign host); a vector that cannot be read is still "no". Rows:
  `tests/tcyr/fsgsbase_probe.tcyr` (new): the probe is AT_HWCAP2's bit 1 as `/proc/self/auxv` states it (1 on an x86
  host with FSGSBASE, 0 on aarch64), and a non-dumpable process probing afresh answers the same — red with the 3.14.6
  probe (it read 0).

### Changed

- The pin is cyrius 6.7.21 (`cyrius.lock` re-locked, 41 rows); sakshi arrives with its snapshot at 2.7.1 (2.5.10 at
  6.7.18). CI's security scan drops the one exemption its bare-`sys_open` rule carried (`crypto_scratch.cyr`'s
  `/proc/self/auxv` read is gone), so the rule has none.
- `scripts/ct-census.txt`: the pin brings cyrius 6.7.19's chunked `memset` / `memcpy`, so their rows count the
  alignment, chunk and tail branches (memset 1 -> 10 on both architectures; memcpy 1 -> 12 on x86_64, 13 on aarch64)
  and aarch64's misaligned-pair copy `_mem_fwd_mis` (7) is listed. Every new branch tests a length or an address,
  never a byte stored or copied; the census matches again on both architectures (97 / 99 functions).
- Tests: 6269 assertions / 0 failures across 150 files (6265 across 149 at 3.14.6); fuzz 77 / 0.

### Performance

**The pin bump** (interleaved A/B, five rounds, the order alternated, on one core, the minimum of each benchmark's
five averages: 3.14.7 at 6.7.21 against 3.14.6 as tagged at its 6.7.18 pin, same host and session; rows
`v3.14.7-pin-6.7.21-min-of-5` / `v3.14.7-baseline-pin-6.7.18-min-of-5` in `benches/history.csv`): no row is slower;
all 51 are faster, from 3.4% (`sha256_64kb_ni` 45.63 -> 44.06 us) to 65% (`aes256_encrypt_block` 20 -> 7 ns) — e.g.
`ecdsa_p256_verify` 2.374 -> 2.153 ms, `ecdsa_p384_verify` 5.74 -> 5.16 ms, `ed25519_verify` 1.002 -> 0.867 ms,
`rsa2048_sign_sha256_crt` 27.25 -> 24.17 ms, `sha256_64kb_sw` 1.086 -> 0.732 ms — with the two builds' per-round
ranges apart on every row but `sha256_4kb` and `sha256_64kb_ni` (-5.7% and -3.4% at the minimum). The probe this
release changes runs once per process.

## [3.14.6] - 2026-12-12

Two hardening fixes found by cyrius 6.7.19's lanes, and comments brought to cyrius 6.7.19. No answer changes on a CPU
that answers CPUID leaf 7, or for an I/O request under 1 GiB; pin unchanged (6.7.18); no bundle has a new stdlib
requirement; the public API is unchanged.

### Fixed

- **`sha_ni_available` reads CPUID leaf 7 only where the CPU answers it.** It read leaf 7 with no max-leaf check. Where
  CPUID.0:EAX < 7 (a BIOS "Limit CPUID Maxval", a VM's `level` cap), leaf 7 returns the highest basic leaf's EBX, and a
  set bit 29 there sent a CPU without SHA-NI into the `sha256rnds2` self-test — a SIGILL. On real hardware with the
  maximum leaf capped to 1, leaf 1's EBX bit 29 is bit 5 of the initial APIC ID, so a thread on APIC ID 32 or above
  read "SHA present". `_sha_ni_cpuid_max_basic` reads CPUID.0:EAX first and leaf 7 is probed only at 7 or above; the
  decision is the pure `_sha_ni_cpuid_says_sha(maxleaf, ebx)`. cyrius
  `docs/development/issues/2026-12-11-sigil-sha-ni-leaf7-no-max-leaf-check.md`. Rows: `tests/tcyr/sha256_paths.tcyr`
  +6 (the rule over raw CPUID words: max leaf 7 and 0x1B with and without bit 29, max leaf 6, 1 and 0), red with the
  max-leaf check removed; 32 / 32.
- **The agnosys I/O loops ask for at most 1 GiB per call.** `agnosys_run_capture_timeout`, `agnosys_read_fd_to_str` and
  `agnosys_write_all` handed the whole remainder to one `read` / `write`. macOS refuses a count over INT_MAX (EINVAL),
  and Windows' ReadFile / WriteFile take a 32-bit count, so a 2^32 request wrapped to 0: the loop moved nothing. Each
  request is now `_ag_rw_chunk(n)`, at most 1 GiB, as cyrius's `lib/io.cyr` does since 6.7.19 (`_io_rw_chunk`).
  `_rj_read_file` (policy.cyr) needed no change: it is capped at `RJ_MAX_FILE_BYTES` (64 MiB). cyrius
  `docs/development/issues/2026-12-11-fold-io-loops-pass-one-request-over-int-max.md`. Rows:
  `tests/tcyr/capture_bounded.tcyr` +6 (0, 4096, exactly 1 GiB, 1 GiB + 1, INT_MAX + 1, 2^32), red with the cap
  removed; 42 / 42.

### Changed

- Comments only: `crypto_scratch.cyr`, `ec_ct.cyr` and `mldsa_sample.cyr` said cyrius's `memset` stores one byte per
  iteration (it moves 8-byte chunks since cyrius 6.7.19); `crypto_scratch.cyr` said `thread_local_alloc` is an
  unlocked read-then-bump and its block dies at `alloc_reset()` (a CAS and a private mapping since 6.7.19). The
  wipe helpers stay: their stores are never dead code to the caller.

## [3.14.5] - 2026-12-10

sigil keeps working after `alloc_reset()`. One defect, found by bayan and repaired everywhere it occurred. No answer
changes for a program that never resets the heap; pin unchanged (6.7.18); no bundle has a new stdlib requirement.

### Security

- **After `alloc_reset()`, sigil computed with tables that were no longer its own** (HIGH; 3.14.4 and
  earlier; [bayan's issue](docs/development/issues/archive/2026-12-10-bayan-tables-on-the-bump-heap-do-not-survive-alloc-reset.md)).
  Tables built once and kept for the life of the process came from `alloc()`. `alloc_reset()` zeroes that memory and hands
  it out again; the table's "built" flag is a global and survived, so the table was never rebuilt. From the first use
  after a reset:
  - SHA-256 on a CPU with SHA-NI, HMAC-SHA-256, BLAKE2b (and Argon2 on it) returned wrong bytes, with no error;
  - `ed25519_keypair` returned 0 with a wrong public key, all zero straight after the reset;
  - the Ed25519, P-256 and P-384 verifies refused good signatures, ECDSA signing and ECDH returned -1 (or crashed, once
    the program had reused the memory), and the PEM decoder refused good certificates.

  SHA-256 in software, SHA-384 / 512, AES-GCM, ML-DSA and X.509 parsing stayed right, because 3.14.1 had made their tables
  static, and so did X25519, which has none.
  - *Who is affected:* programs that call `alloc_reset()`, or `reset_via(default_alloc())`, after their first use of
    sigil. *Until you upgrade:* reset an arena of your own (`arena_new`, `arena_reset`) instead.
  - The twelve allocations the issue lists are repaired, and five more that a helper function hid: the Ed25519 constants
    p, d, sqrt(-1), L and (p-5)/8.
  - **The small tables (3 KB in all) are static.** The three curve tables (Ed25519 128 KB, P-256 64 KB, P-384 144 KB) have
    a memory mapping each, from `fl_alloc`, which a reset does not touch. They are not static, as the issue proposed,
    because cyrius stores static data in the binary: every program that includes sigil would have grown by about
    343 KB, one that only hashes included, and printed the compiler's `large static data` warning.

### Changed

- **Fewer refusals under memory pressure, except Ed25519.** With `alloc()` refusing, BLAKE2b, Argon2, the PEM decoder, ECDSA
  signing, ECDH and the curve arithmetic used to report failure on first use. They need no allocation now and succeed.
  Return contracts are unchanged otherwise. `pem_decode_certs` still returns -1 when the pool it allocates is refused.
- **The curve tables need a mapping of their own on first use.** They used to fit in memory the heap had already mapped. If
  the system refuses the mapping, Ed25519 fails closed for the life of the process, and P-256 and P-384 verify run slower
  with the same answers; both are what a refused table did before. So a program that has used up its memory limit, or that
  blocks `mmap` after start-up, should call `ed25519_init()` before that point.
- On agnos a mapping is at least 2 MB and counts against the process's memory limit, so each curve table a program uses needs
  2 MB of headroom there.
- On cx, which has no mappings to give, the Ed25519 table is static (128 KB in that binary only) and P-256 / P-384 verify run
  without theirs.
- `CLAUDE.md` and `CONTRIBUTING.md` said "`alloc()` for init-once tables". They now say the opposite: anything kept for the
  life of the process stays off the bump heap.
- `_sigil_lazy_scratch`, kept for consumers since 3.14.0 with no caller in sigil, hands out `fl_alloc` memory: it had the
  same defect.

### Performance

- No row of the benchmark suite is slower than 3.14.4 beyond noise: all are within 2.2% either way, and the largest rise
  (+1.9%, ChaCha20) is in code this release does not touch (best of five rounds, the order alternated, on one core;
  `benches/history.csv`).
- The first Ed25519 call in a process costs about 0.1 ms more (2.70 to 2.79 ms), for the new mapping's pages.
- Size, x86_64, dead code removed: the smoke binary 244,120 to 243,032 B; a program that only hashes, 55,096 to 55,368 B on
  `dist/sigil-sha.cyr` and 176,288 to 179,296 B on the full bundle. Static data of the full bundle: 34,912 to 37,920 B.

### Tests

- `alloc_reset.tcyr`: every primitive against known answers on first use, after a reset that left the memory zeroed, and
  after one whose memory the program took back and filled with 0x55, and at the end that fill is intact. SHA-256, HMAC and
  AES-GCM run on the hardware and the software path. 42 of its rows fail on 3.14.4. Each table put back on the heap alone
  (nineteen mutations) turns it red.
- The tests that pinned a refused table now pin the opposite, with the heap refusing from the first byte:
  `pem_init_alloc`, `ed25519_alloc_fail_early`, `hash_alloc_failclosed`, `alloc_refusal`. `ed25519_alloc_fail` still refuses
  the curve table, and checks P-256 and P-384 without theirs.
- `hash_alloc_failclosed` damages the SHA-NI table and checks that the self-test turns SHA-NI off, which the refused table
  used to exercise.
- The suite passes on aarch64 under qemu as well. On cx, Ed25519 and P-256 were run by hand, before and after a reset.
- `scripts/check.sh` builds through `cyrius build`, as CI does. It piped each file straight into the compiler, which does not
  read the project's library list, so 55 of its files failed to compile there and nowhere else (in 3.14.4 too). The
  `CC` override went with the pipe.

### Not in this release

- ⚠ **Do not use the handle-less Poly1305 stream (`poly1305_init`, `_update`, `_finalize`) on the main thread after
  `alloc_reset()`.** It finds its state through that thread's thread-local block, which cyrius's `thread_local_init`
  keeps on the same heap. After a reset it writes a pointer into the program's own memory with no error, and if it finds a
  non-zero word there it writes key-derived state to that address. 3.14.4 does the same. The AEADs are not affected, and
  `poly1305_init_into` avoids it. It is cyrius's to repair ([roadmap](docs/development/roadmap.md) section 3).

## [3.14.4] - 2026-12-10

P-384 signature checks take less than half the time. No answer changes; pin unchanged (6.7.18).

### Performance

- **`ecdsa_p384_verify` 13.39 → 6.01 ms (2.23×)** (x86_64, best of three rounds against 3.14.3 on one core, the order
  alternated; two earlier comparisons gave 2.26× and 2.18×; `benches/history.csv`). It covers every P-384
  signature sigil checks: X.509 chains, TLS CertificateVerify, SEV-SNP reports, CMS.
  - The point arithmetic runs in Montgomery form on the engine's field operations, through the formulas P-256's
    verify got at 3.14.1. `u2·Q` uses signed digits over a table of eight points, and `r` is checked without
    making the result affine, so one inversion is left (`s^-1 mod n`).
  - The first verify in a process, which builds the comb table, went from 62 to 44 ms. The table is 144 KB
    (was 216 KB).
  - The first verify needs 27 KB of stack while it builds that table (was 7 KB); every later one needs 5 KB.
  - P-256's code is unchanged. The other 50 rows of the benchmark suite run code this release does not touch; between
    the three comparisons they moved together by up to about 5% in both directions, which is the host.

### Changed

- `p384_scalarmul_base` and `p384_scalarmul_var` return the same point with a different Z (both are Jacobian).
  `p384_scalarmul_var` can now return -1, with the point at infinity, when the engine's one-time allocation is
  refused.

### Tests

- `p384_verify_fast.tcyr` holds the new path to the old one, which stays in the file as the reference: all 1,440
  comb entries, the point addition's special cases, the digits, and both scalar multiplications.
  - 113 outside vectors, each agreed by a separate Python implementation, OpenSSL 4.1.1 and 3.14.3. They reach
    what random signing never does: an x between n and p, the two values of `r` that a check without an
    inversion could wrongly accept, and keys off the curve that only the curve check stops. They run again
    without the comb table, and from eight threads at once.
  - Beyond the suite, 3,000 random signatures, half of them damaged: OpenSSL, 3.14.3 and this version agree on
    every one.

## [3.14.3] - 2026-12-10

Two things consumers asked for: CMS signature verification (libro's timestamps) and TDX quote v5. No existing
behaviour changes; pin unchanged (6.7.18).

### Added

- **CMS / PKCS#7 SignedData verification** (`src/cms.cyr`, RFC 5652). `cms_parse` reads a message;
  `cms_verify` checks the signer, the certificate path to the caller's root, the dates and the purpose;
  `cms_verify_signer` checks it against a certificate the caller already trusts. Accessors
  `cms_content_ptr` / `_len`, `cms_content_type_ptr` / `_len`, `cms_ess_kind`.
  - Digests SHA-256 / 384 / 512; RSA PKCS#1 v1.5 and PSS, ECDSA P-256 / P-384, Ed25519. SHA-1 is refused. One
    signer per message; content embedded or detached; certificates in the message or from the caller, in
    any order.
  - `CMS_PURPOSE_TIMESTAMPING` holds an RFC 3161 token to its rules: content type TSTInfo, a
    signing-certificate attribute, a certificate that is critically for timeStamping alone.
  - ⚠ It says who signed the bytes, not what they mean: a caller checks the token's TSTInfo (the hash, the
    nonce) itself. Revocation is not checked. A token with only the older SigningCertificate attribute
    (Sectigo's) verifies, but that attribute holds a SHA-1 hash sigil does not compare; `cms_ess_kind`
    tells.
  - Tokens from ten public timestamp authorities were tried: nine verify and Apple's, which is
    SHA-1, is refused. Four of the nine are in the suite.
  - Stricter than `openssl cms -verify` on 24 of the test messages, among them signed attributes passed off as
    plain content (the CMS signedAttributes attack) and a message re-encoded with trailing bytes.
  - Measured: 7.4 ms to verify a token with three RSA-4096 signatures, and 54 KB of stack. Nothing is allocated. The
    path search is bounded: a message with fifteen CAs that issued each other is refused in 3 ms.
- **TDX quote v5** (`src/tdx.cyr`). `tdx_quote_parse` and every verify entry point take v5 quotes with a TDX 1.0, TDX
  1.5 or extended 1.5 body. New accessors: `tdx_quote_body_type`, `tdx_quote_tee_tcb_svn2_ptr`,
  `tdx_quote_mrservicetd_ptr` and ten for the extended body; each answers 0 when the body lacks the field.
  - Two real quotes verify to Intel's root, one per new body. A TDX 1.5 TD has two TCB levels, at launch and now:
    a policy should grade both.
- **`dist/sigil-cms.cyr`**, the fifteenth bundle: a consumer of it alone builds to 261 KB.
- `cms.tcyr`, `cms_real_tokens.tcyr`, `tdx_v5.tcyr` and `fuzz/fuzz_cms.fcyr`; v5 seeds in `fuzz_tee`.

### Changed

- x509's signature check is a function of its own, `_x509_sig_ok`, shared by certificate links and CMS signers.
  `_ac_arena_on` moved from `authenticode.cyr` to `x509.cyr`. Neither changes an answer.
- The DCE smoke binary is 244,120 B (242,528 at 3.14.2).
- No row of the benchmark suite moved by more than 3% against 3.14.2 (best of three interleaved rounds,
  `benches/history.csv`).

### Consumers

- **libro** can verify a token's signature. Beside `dist/sigil-mldsa.cyr` it adds source modules, not the bundle (two
  sigil bundles do not combine): `sha384`, `bignum`, `ecdsa_p384`, `ec_ct`, `ecdsa_p256`, `x509`, `rsa`,
  `cms`, in that order; about 200 KB.
- **kavach** gets v5 through the entry points it already calls.

## [3.14.2] - 2026-12-10

The small security items the 3.14.1 audit left open, and three gates so they stay closed. Pin unchanged
(6.7.18); no new stdlib requirement for any bundle.

### Breaking

- **`sv_add_key_pin` can refuse** [SWEEP-5]. It returns 0 and installs nothing for a pin that could never match:
  a prefix that is not absolute, has a `..` segment, is 4,096 bytes or more or is null, or a null pin. Such a
  pin used to be accepted and cover nothing, so the paths it was meant to protect accepted any signer.
  *Migration:* check the return. `""` still pins every path.
- **TEE quotes: the quoting enclave's identity is stricter and checked everywhere** [TEE-1].
  `sgx_` / `tdx_quote_verify_with_pck` now require Intel's quoting enclave themselves (a caller had to
  ask), and its identity includes MISCSELECT 0 and Intel's masked ATTRIBUTES, so a debug quoting enclave is
  refused by every entry point. *Migration:* synthetic fixtures need ATTRIBUTES flags `0x11` or `0x15`.
- `TrustPolicy` is 80 bytes (was 72). Nothing changes for a caller that uses `trust_policy_new`.

### Security

- **A debug quoting enclave passed as Intel's** [TEE-1]. Its memory, attestation key included, is readable
  by the host. The expected values are Intel's published QE and TD-QE identities (Intel PCS v4, read
  2026-12-10): MISCSELECT 0, ATTRIBUTES `0x11` under mask `FBFFFFFFFFFFFFFF`. The QE's TCB level (ISVSVN)
  stays the caller's to judge.
- **AES-GCM left H or the GHASH accumulator in dead stack** on hosts without PCLMULQDQ (every aarch64
  host): 2-3 words a call, 6 with a non-96-bit IV. H forges tags for the key. The stack those calls used is
  now overwritten; hosts with PCLMULQDQ leave nothing and pay nothing.
- **Issuer signatures can be required** [VT-8]: see `policy_set_require_issuer_chain` below. Without it a key
  in the keyring verifies artifacts whatever its `issuer_sig` says, as before.

### Added

- `policy_set_require_issuer_chain` / `policy_require_issuer_chain`, off by default. When on, the key version that
  verified an artifact must have an issuance chain that verifies up to a Root, by `keyring_validate_chain`'s
  rules. A failure reports an `issuer_chain` check, drops the artifact to Unverified and fails Strict
  whatever `min_trust` is. Every verify entry point, the boot chain and the compliance report follow it.
  Each link costs one Ed25519 verify per artifact (about 1 ms).
- **A constant-time gate.** `scripts/ct-census.sh` disassembles the x86_64 and aarch64 builds and compares the
  branches and divides of the 97 functions secrets reach with the reviewed counts in
  `scripts/ct-census.txt`. In CI and `scripts/check.sh`. `scripts/ct-rsa-trace.sh` compares two RSA keys'
  instruction traces under qemu, by hand ([note 006](docs/architecture/006-curve25519-and-rsa-secrets-are-branch-free.md)).
- **`fuzz/fuzz_privkey.fcyr`**: 340,000 mutants of EC / Ed25519 DER keys and PEM files. No defect found.
- **`scripts/check-agnos-build.sh`**, in CI: every test, fuzz harness and benchmark builds for agnos. Two
  tests did not (`lazy_init_race`, `cbank_main_lane`); they share `tests/reap.cyr` now.
- `verify_pins_and_chain.tcyr`, and new groups in `aead_dead_stack`, `sgx_verify_full` and
  `tdx_verify_full`.

### Performance

AES-GCM on a host without PCLMULQDQ costs about 0.45 µs more a call for the wipe: 64 B 7.0 to 7.5 µs, 1 KB 68.6 to
69.0 µs (software GHASH forced on the x86_64 development host). With PCLMULQDQ it is unchanged (1 KB 7.9 µs),
and no other row of the suite moved by more than 3% against 3.14.1 (best of three interleaved rounds,
`benches/history.csv`). The DCE smoke binary is 242,528 B (238,336 at 3.14.1).

### Consumers

Eleven consumers' test suites and 61 of cyrius's TLS and crypto tests give the same results on this bundle as
on 3.14.1's. kavach's real Intel SGX and TDX quotes verify; its synthetic fixtures still need the update
3.14.1 asked for, now with the ATTRIBUTES above.

### Closed

- ADR 0006, P-256 verify in 10 ms or less: met (2.4 ms at 3.14.1). The catch-up audit for 3.12.3-3.12.7: the
  3.14.1 audit read every module. 3.12.7's assertion count stays recorded as not reproduced.

## [3.14.1] - 2026-12-10

A whole-tree audit (P(-1)) and its repairs. 157 findings (7 HIGH, 32 MEDIUM, 81 LOW, 37 INFO), each
re-checked by a second reader; every repair reviewed by a third. All but a handful are fixed here; the
rest are listed under "Not in this release" and on the [roadmap](docs/development/roadmap.md). Per-finding
record: [`docs/audit/2026-12-10-3.14.1-deep-audit.md`](docs/audit/2026-12-10-3.14.1-deep-audit.md). Finding
IDs are in brackets below. Pin unchanged (6.7.18); no new stdlib requirement for any bundle.

⛔ **This patch changes behaviour.** Read "Breaking" before upgrading.

### Breaking

- **Authenticode signatures are not interchangeable with ≤ 3.14.0** [AUTH-1]. sigil hashed the whole
  SpcIndirectDataContent TLV; PKCS#7 v1.5 §9.3, EDK2, osslsigncode and Windows hash its contents, so
  EDK2 firmware refused every sigil-signed image. *Migration:* re-sign every image signed by ≤ 3.14.0;
  do not mix 3.14.0 and 3.14.1 signers and verifiers.
- **TEE quotes** [TEE-1, TEE-2, SWEEP-2]. `sgx_` / `tdx_quote_verify_full(_into)` refuse a quoting
  enclave that is not Intel's. `tdx_quote_parse` reads Intel's real v4 layout (type-6 certification
  data) and refuses the one sigil used to expect. `snp_report_verify_full` refuses a VCEK without AMD's
  extensions, a VLEK chain, and a masked CHIP_ID. *Migration:* delete any code that rewrites a TDX
  quote for sigil; regenerate synthetic fixtures with Intel's identities.
- **Policies fail closed** [EDX-4, VT-1, VT-7, VT-9, VT-10]. An unknown `min_trust` or enforcement value,
  a `required_sig_alg` of Hybrid / ML-DSA-65 or a `hash_alg` of SHA-512 (artifact signatures are Ed25519
  over SHA-256 only) now fails every artifact (an unknown enforcement acts as Strict); key-pin and
  allowed-type violations fail Strict whatever `min_trust` is; an uncheckable signature demotes to
  Unverified even with `allow_unsigned = 1`. New `policy_is_enforceable(p)` tells you in advance.
- **Revocation** [VT-2, VT-8]. Revoking a key also revokes the keys it issued. `rl_add` takes a content
  hash of 64, 96 or 128 hex digits only (any case) and refuses anything else.
- **X.509** [X509-KU-1, X509-DUPEXT-1, X509-IDENT-1, X509-RSAKEY-1, X509-NC-1, EC256-2]. Refused: a chain
  whose CA has a keyUsage without keyCertSign, a CA-flagged leaf, a repeated extension, a non-canonical
  DER encoding outside the signed part, an RSA key with e = 1, an even e or under 1,024 bits, and
  nameConstraints past the work limit (`X509_NC_CHECK_MAX`, 2^16; stricter than OpenSSL's 2^20). A CA
  with hundreds of permitted domains or directoryNames can meet that limit; see "Not in this release".
- **Private keys** [SWEEP-3, EC384-3]. DER private keys with trailing bytes (a file's newline, say) are
  refused; pass the exact length. ECDSA signing refuses d = 0 and d ≥ n.
- **OS integrity** [OSI-1, OSI-5, OSI-8, OSI-10, OSI-12, POLSYS-1, POLSYS-5, TPM-1]. `luks_format` returns the backing
  file's path, not a loop device. `ima_read_measurements` needs the kernel's SHA-256-bank binary list.
  `ima_action_str` / `ima_target_str` return 0 for an unknown code. `secureboot_verify_module` reads the
  module file (an Err for a bare module name or a compressed module) and is documented as a report, not
  a verification. Output that does not fit a capture buffer is an Err. `tpm_seal` writes into a new
  `sigil-seal-<id>/` directory per seal.
- **Return values.** `x25519` returns -1 for a small-order peer (the zero output is still written).
  `pt_scalarmul_secret` / `pt384_scalarmul_secret` return -1 for a point off the curve. AES-GCM encrypt
  returns `SIGIL_ERR_INVALID_INPUT`, not -1, on invalid input. `hmac_*` return -1 for a negative length.
  Constructors and `hex_encode` return 0 when memory is refused (they used to crash).
  `iv_tampered_files` returns 0 before the first run. `ipolicy_add` returns 0 when it added nothing.

### Security

**Constant time** ([note 006](docs/architecture/006-curve25519-and-rsa-secrets-are-branch-free.md))

- **HIGH — X25519 and Ed25519 signing / key generation branched on secrets** [EC384-1, EDX-1, BIGX-3,
  EDX-2]. The field's conditional subtracts, the Karatsuba corrections and the scalar reduction are now
  branch-free. Verify keeps two variable-time multiplies, on public input only.
- **HIGH — RSA signing leaked the key through branches** [RSA-1, RSA-2, RSA-4]. R² mod p came from a
  bit-serial division whose branch trace *is* the prime. Signing now runs on a constant-time Montgomery
  layer; under qemu, two keys execute an identical 54.9 M-instruction sequence.
- **MEDIUM — private-key PEM bodies were decoded through a table indexed by secret characters**
  [PRIVKEY-1]. They use a table-free decoder now.

Checked in the compiled code of this release, x86_64 and aarch64: no conditional branch in any of the
field functions, and only public loop bounds in the rest.

**Authentication and policy**

- **HIGH — SGX / TDX `verify_full` accepted a report from any enclave Intel's PCE had certified** [TEE-1],
  so a host could vouch for its own attestation key. New `sgx_` / `tdx_quote_qe_*` accessors.
- **HIGH — nameConstraints checking had no work limit** [X509-NC-1]: a 57 KB certificate message cost
  ~6 s of CPU per check on a TLS server, before authentication. Checks are weighted and capped, run after
  the signature, and cost at most ~9 ms each on the development host. ⚠ See "Not in this release".
- The fail-open policy, revocation and key-rotation cases listed under Breaking; a key rotation with
  overlap 0 no longer revives an expired key [VT-3]; a key pin can no longer be escaped by another
  spelling of the path [SWEEP-5].
- AES-GCM decrypt no longer writes unauthenticated plaintext to the output before the tag verifies
  [AEAD-2]; both AEADs enforce their length limits [AEAD-5].
- Secure Boot is not reported as enforcing when shim's validation is off [OSI-3]; IMA and module
  signature reports no longer trust forgeable text [OSI-4, OSI-5]; a PCR that could not be read is an
  error, not an all-zero match [TPM-3].
- Authenticode: concurrent verifies shared one arena [AUTH-3], RSA-3072/4096 signatures overflowed a
  stack buffer [AUTH-2], chain mode checks keyUsage and extendedKeyUsage [AUTH-4].

**Memory safety and robustness**

- Overflows from negative or oversized lengths in the TLS 1.2 PRF, Argon2, the SHA-2 updates and
  `tpm_pcr_selection` [HASHKDF-2, HASHKDF-3, HASHKDF-4, TPM-2]; limits that sized stack buffers are
  `const`, so no consumer can raise them [SWEEP-4, AEAD-9].
- A refused allocation is an error everywhere, never a store through address 0 [SWEEP-11, VT-12, EC256-6,
  EDX-7, PEM-INIT-1, HASHKDF-10, TPM-6, MLDSA-10]. The AES, SHA-2, ML-DSA and X.509 constant tables are static, so
  they have nothing to refuse. An integrity violation whose record cannot be allocated is still reported.
- A FIFO or device at a hashed or loaded path no longer hangs the verifier [VT-6, POLSYS-4, SWEEP-9].
- The LUKS key goes to cryptsetup on stdin and never touches a file [OSI-1]; spawned tools inherit no
  descriptors and cannot read a name as an option [OSI-7, OSI-11].
- Dead-stack residue: X25519, Ed25519, RSA, ML-DSA, ChaCha20-Poly1305, AES and HKDF leave no key
  material behind [EDX-3, X25519-6, RSA-8, MLDSA-3, AEAD-1, AEAD-3, AEAD-4, HASHKDF-1, HASHKDF-6].

### Added

- `sv_verify_fd(sv, fd, path, type)` and `hash_fd_into`: verify the file you will then execute, not
  whatever the path names by then [VT-6].
- **RSASSA-PSS certificate signatures**, so a genuine AMD KDS chain and Milan report verify [SWEEP-1].
- A `SigilVerifier` can be shared between threads [VT-5]: `sv_audit_count`, `sv_audit_save`,
  `sv_audit_clear`. `verify_result_free`, `sv_verify_batch_free`, `sv_verify_agent_into`,
  `sv_verify_package_into` [VT-13].
- `x509_cert_tbs(_len)`; `snp_report_matches_vcek`; `authenticode_pe_sign_ex`,
  `authenticode_pe_sign_p256_ex`, `efi_auth_from_esl_ex`; `kv_retired_after`; `rl_load_ex`, `crl_load_ex`
  and their `_from_jsonl_ex` forms; `ima_parse_binary_measurements_sha256`; `dmverity_*_timeout`;
  `agnosys_run_checked_stdin`, `agnosys_shred_unlink`.
- 46 test files and 3 fuzz harnesses, with production vectors (a real TDX quote, an AMD Milan report and its
  chain; Apache-2.0 test data, attributed in the files).
- CI: the lazy-init scan covers every shape [SWEEP-13], mutable size limits fail it [SWEEP-4], and
  `scripts/check-profile-order.sh` holds the bundle profiles to `[lib]` order [SWEEP-14].

### Changed

- **`const` and `bool`** (the W2 plan). 262 module constants are `const`, which no program can reassign,
  and 81 private and public predicates return `bool`, which reads as 0 / 1 everywhere. Names that
  another repo redefines, and the functions cyrius's own library calls, are unchanged. Needs cyrius ≥ 6.7.x.
- `dmverity_open` passes veritysetup its operands in the right order; it had never worked [OSI-2].
  Whole-device work gets a 30-minute bound instead of 10 s [OSI-6]. TPM sealing follows clevis's flow
  [TPM-1] — ⚠ checked against stand-in tools only, not on a TPM.
- `rl_save` / `crl_save` replace the file atomically [POLSYS-2]; loaders and integrity runs no longer
  grow the heap [POLSYS-7, POLSYS-13, OSI-14].

### Performance

Best of three interleaved rounds against 3.14.0, same pin and host (`benches/history.csv`):

| Operation | 3.14.0 | 3.14.1 | |
|---|---|---|---|
| AES-256-GCM encrypt, 1 KB (PCLMULQDQ) | 66.3 µs | 7.33 µs | 9.0× |
| ChaCha20-Poly1305 encrypt, 1 KB | 58.1 µs | 36.3 µs | 1.6× |
| SHA-256, 64 KB, SHA-NI / software | 184 µs / 5.03 ms | 43.6 µs / 1.09 ms | 4.2× / 4.6× |
| Ed25519 verify / sign | 4.63 / 1.54 ms | 0.98 / 0.68 ms | 4.7× / 2.3× |
| X25519 (base) | 2.07 ms | 0.71 ms | 2.9× |
| ECDSA verify, P-256 / P-384 | 8.03 / 24.4 ms | 2.43 / 13.3 ms | 3.3× / 1.8× |
| RSA-2048 verify / sign | 1.20 / 41.8 ms | 0.62 / 27.6 ms | 1.9× / 1.5× |
| ML-DSA-65 keygen / sign / verify | 2.20 / 3.35 / 2.08 ms | 1.87 / 3.01 / 1.83 ms | 1.2× / 1.1× / 1.1× |

One row is slower: `bn_mont_mul_32limb`, 20.7 → 23.0 µs. It multiplies the same operands every time, which the old
branching code's predictor learned; the constant-time form does the work always. The RSA rows above
are the ones that matter. The DCE smoke binary grew
191,600 → 238,336 B.

### Fixed

- RSA keys with q > p failed one signature in five [RSA-5], and RSA-2112 / RSA-3000 keys every one [RSA-7].
- `ima_verify_file_integrity` returned "not intact" for every correctly hashed file [OSI-8].
- Documentation and comments that described retired behaviour [AEAD-13, EC256-7, EC384-6, EDX-8,
  HASHKDF-11, MLDSA-11, VT-15, X509-DOCS-1, DOCS-1, DOC-12, SWEEP-15, TEE-4].

### Not in this release

Each is on the roadmap with its options; none is hidden in the code.

- **nameConstraints cost in cyrius's path builder** [X509-NC-1 residual]. It repeats the check for every
  candidate CA and for certificates already on the path. One check is capped at ~9 ms; the total for a
  handshake is not bounded here and has not been measured. It needs one budget for the whole search, in cyrius.
- **The limit refuses some real certificates.** No currently valid, publicly trusted chain was found over
  it: the heaviest live public TLS CA in CCADB leaves room for 520 names. Expired chains from Dell, the
  Bavarian state and Deutsche Post DHL would have been refused, and a private CA of that shape would be today.
- **A clock that reads 0 skips certificate validity** [X509-TIME-1]: a contract shared with cyrius.
- ML-DSA's single-coefficient helpers still use module globals [MLDSA-9]; faster Keccak is upstream
  [MLDSA-8].
- Accepted residuals, unchanged: [MLDSA-2, MLDSA-5, EC384-4, SWEEP-7, AEAD-6].

### Consumers

Twelve consumers' test suites and 61 of cyrius's TLS and crypto tests give the same results on this
bundle as on 3.14.0's. **kavach needs a test update when it picks this up:** its real Intel quotes verify,
now without its layout workaround, but 27 assertions use a synthetic quoting enclave or pin sigil's old
parser bug. abaco's and bote's tests read private init flags that are gone.

## [3.14.0] - 2026-12-07

A minor: the crypto lanes are retired (`cbank()` and its pool are gone — every working buffer is
per call), sigil owns its u256 helpers so no bundle requires bayan, and five of the six open
issues are closed. Toolchain pin **6.7.9 → 6.7.18**; `[deps].stdlib` no longer lists bayan
(sakshi 2.5.10 arrives with the snapshot); `cyrius.lock` re-locked (40 rows, no bayan / math /
unicode). The IMA `policy_loaded` issue stays open: it needs a host with IMA enabled.

⛔ **For the refold:** cyrius's `tests/tcyr/crossos/tls_crypto_lanes_reclaimed.tcyr` calls `cbank()`,
`crypto_banks_exhausted()` and `crypto_banks_claimed()`, all removed here; its invariant (lanes
reclaimed, nothing refused) now holds by construction, so the row needs rewriting or retiring in
the same cyrius change as the refold. `lib/tls.cyr`'s `crypto_tls_main_init()` call still links.

### Breaking

- **Removed:** `cbank()`, `crypto_lane_enter()`, `crypto_lane_leave()`,
  `crypto_banks_exhausted()`, `crypto_banks_claimed()` and the `SIGIL_CRYPTO_BANKS` variable.
  *Migration:* delete the calls. Nothing replaces them because nothing needs them: no crypto path
  holds a lane, so there is nothing to scope, exhaust or count. `crypto_tls_main_init()` stays
  (cyrius's `lib/tls.cyr` calls it) and so does `crypto_bank_set()` (a no-op since 3.13.14).
- **No sigil bundle requires `lib/bayan.cyr`.** A consumer that called bayan itself (JSON, TOML,
  base64, the legacy `u256_*` names) and got it only through sigil's Requires block must include it.
  Sigil's own 256-bit helpers are private `_sg_u256_*` names; its public `u256_load_be` /
  `u256_store_be` / `u256_load_le` / `u256_store_le` / `u256_mul_full` are unchanged.
- `ima_status_from_json` / `ima_status_from_json_str` are gone (generated by `#derive(Serialize)`,
  called by nothing); `ima_status_to_json` is hand-written and writes the derive's exact bytes.
- `rsa_pubkey_from_der` refuses (-1) a modulus over 1,024 bytes (RSA-8192), whatever `n_max` the
  caller passes — such a key used to parse and then fail every verify.

### Changed

- **The crypto lanes are retired** (the roadmap's 3.14.0 cycle, [ADR 0010](docs/adr/0010-retire-the-crypto-lanes.md)).
  From 3.6 sigil carved its working buffers 64 ways per thread through `cbank()`, on the premise
  that a function-scope `var X[N]` is a shared static — false since cyrius 6.3.15. Now:
  - every function-scope banked array is a plain array of its real size (SHA-2, SHA-NI, BLAKE2b,
    Argon2, HMAC, HKDF, the TLS 1.2 PRF, AES-GCM, ChaCha20, X25519, Ed25519, the Ed25519 field
    code, the ECDSA signers' HMAC_DRBG, the DER wrappers, Authenticode's digest contexts): frames
    are 64× smaller (the SHA-512 schedule 40,960 → 640 B, the X25519 ladder 36,864 → 576 B);
  - the module-global lane state — ~150 ECDSA P-256 / P-384 verify buffers that were allocated
    `N × 64` on first use and sliced by lane — are stack arrays in the functions that use them;
    `pt_is_on_curve`, `pt_to_affine`, `ecdsa_p256_verify`, `_ecdsa_p256_verify_digest` and their
    P-384 twins lost their lane-scope wrappers, and eleven init functions that only allocated
    lane scratch are gone;
  - the handle-less `poly1305_init` / `_update` / `_finalize` stream keeps each thread's state in
    a 168-byte `fl_alloc` block found through sigil's thread-local slot, freed at finalize
    (`_p1305_state[10752]` and `_p1305_owner` are gone); `poly1305_init` returns -1 only when the
    allocation fails;
  - `src/crypto_scratch.cyr` keeps the thread-local slot (and the main thread's block install),
    the `_sigil_once_*` lazy-init helpers, `_sigil_lazy_scratch` and `_sigil_wipe64`.
  Every secret buffer is still wiped before return, at its declared width. No array local in
  `src/` exceeds the per-fn frame budget (no static-storage warning in any build).
- **The ECDSA signers burn 32 KB of dead stack, not 128 / 160 KB.** The signing call tree,
  measured by painting the stack and finding the deepest word written: **5,504 B (P-256) and
  5,568 B (P-384)** with and without SHA-NI, against 82,496 / 115,328 B with the banked SHA /
  HMAC / DRBG scratch (3.13.15 at pin 6.7.18, measured the same way). `ecdsa_sign.tcyr`'s 192 KB
  dead-stack scan stays the guard.
- **Sigil owns its u256 helpers** ([ADR 0011](docs/adr/0011-own-the-u256-helpers-drop-bayan.md)).
  New `src/u256.cyr`: the eleven helpers sigil took from bayan's compat names, copied from bayan
  1.11.1's `bigint` profile with behaviour unchanged, as `_sg_u256_*` (in every profile that holds
  the Ed25519 / P-256 code; [lib] and src/lib.cyr now list 68 modules). `_nmul64`'s non-x86 path
  stores `a * b` and the branch-free `_nmul64_hi_sw` (it called bayan's `_mul64`). certpin has its
  own RFC 4648 encoder and a strict decoder with bayan 1.11.1's refusal rules.
- **Pin 6.7.9 → 6.7.18.** No source change was needed for the move; the 3.13.15 suite passed
  unchanged under 6.7.18 before any other work (3490 / 0).

### Fixed

- **A burst of more than 64 concurrent ECDSA verifies refused the overflow** (agnosai,
  2026-11-05): 3.13.14's lane pool returned 0 — read as "invalid signature" — to every lane-scoped
  call past the 64th. With no pool there is nothing to refuse. `tests/tcyr/concurrent_burst.tcyr`
  (new) is the repro: 100 threads released together, each verifying a genuine P-256 (DER) and
  P-384 signature, then 100 handle-less Poly1305 streams open at once — on 3.13.15 **64 / 100**
  accepted per curve and **36 streams refused**; now 100 / 100 / 100. (The maintainer had chosen a
  bounded wait as the fix; retiring the pool in the same release made it moot.)
- **RSA keys over 4096 bits parsed but could not verify** (agnosai, 2026-11-05). The verify path
  takes RSA-8192: `RSA_VERIFY_MAX_N` = 1,024 bytes in `_rsa_recover_em`, the v1.5 and PSS buffers
  sized for it, and the public-exponent bignum path (`bn_mont_modexp_pub`, `_bn_mont_mul`,
  `bn_mod`) sized for 128 limbs (`BN_MAX_LIMBS` 64 → 128); loops run over the key's own limbs, so
  ≤ 4096-bit keys cost what they did. Signing stays at RSA-4096. `tests/tcyr/rsa_8192.tcyr` (new):
  an OpenSSL RSA-8192 key's v1.5 SHA-256 / SHA-384 and PSS SHA-256 signatures verify, tampering is
  refused, an 8,200-bit key is refused at load — 5 of its 12 rows fail on 3.13.15. X.509 still
  parses RSA keys only up to 4096 bits (`x509_parse_into` passes `n_max` 512), as before.
- **`sha512` ran at ~16 MB/s** (anukulana, 2026-11-09), so Ed25519 over a large file took seconds
  per 100 MB. The compression is rewritten with digests unchanged: the sigma / Ch / Maj functions
  inline (it made ~1,200 calls per block), eight rounds unrolled per loop trip, the block read a
  word at a time and byte-swapped, whole input blocks compressed in place (each was copied into the
  context first), the schedule wiped with `_sigil_wipe64` (it was a byte-wise memset), and the
  one-shot's context wiped the same way. Measured A/B against 3.13.15 on one pin (6.7.18, this
  x86_64 host, which ran at load average 10–30 from other work throughout, so figures are best
  of several runs): SHA-512 over 16 MiB **16 → 68 MB/s**; `sha512_4kb` (bench min) **517.7 →
  146.7 µs**; over a 16 MiB message `ed25519_sign` **5,709 → 1,147 ms** and `ed25519_verify`
  **2,737 → 680 ms**. `sha512.tcyr` 3 → 25 rows: the FIPS 180-4 two-block and one-million-'a'
  vectors, every padding boundary, unaligned input, every two-way split of 300 bytes and every
  chunk size 1..131.
- **Six byte buffers were declared as i64 slots** (soorat, 2026-12-03): a top-level `var g[N]` is N
  8-byte slots. The AES-NI / SHA-NI self-test buffers are `u8[N]` (2,432 + 1,152 B reserved →
  304 + 144); `_p1305_state` (86,016 B for 10,752) is gone with the lanes, as are `_p1305_owner`
  and the pool's `_crypto_lane_busy`. A consumer including `dist/sigil-chacha.cyr` alone: static
  data **95,784 → 8,496 B**.
- **kybernet's `sigil-mldsa` pulled all of bayan and ~300 KB of Unicode tables** (2026-11-01). No
  bundle requires bayan (above). A manifest-free consumer whose `main` is empty, DCE on, built
  against 3.13.15's bundles and 3.14.0's: `dist/sigil-mldsa.cyr` **409,152 → 33,392 B** (static
  data 384,224 → 12,560 B; no `lib/unicode/` file linked); `dist/sigil-ed25519.cyr` 405,832 →
  29,912 B; `dist/sigil-ecdsa.cyr` 409,056 → 30,840 B; `dist/sigil-x509.cyr` 410,736 → 32,528 B;
  `dist/sigil.cyr` **589,168 → 119,640 B** (static data 490,512 → 29,176 B). The `crypto_scratch`
  section shared by the argon2 / mldsa / ed25519 / chacha bundles and the `random.cyr` section
  shared with the tpm bundle are byte-identical across them. sigil's smoke build: 1,914,520 →
  842,864 B (DCE: 661,144 → 191,600 B).

### Tests

- **Every retired module has a race detector, and each was mutation-proven**: one of its buffers
  put back in a shared module global, the detector run, red every time, the module restored.
  `tests/tcyr/lane_free_concurrent.tcyr` (new) covers what the others did not — BLAKE2b, Argon2id,
  HMAC-SHA256 / -SHA384 with long keys, the SHA-2 one-shots, the TLS 1.2 PRF and Ed25519 from 12
  threads, plus a hot phase (200 iterations a thread) for the buffers that live only microseconds:
  HKDF-SHA256 / -SHA384, both PRFs, AES-256-GCM and the RFC 6979 nonce derivation (with one or two
  dozen calls a thread those shared buffers went unnoticed). Red under mutation: sha256 (one-shot
  context), sha512 (schedule), sha384 (finalize scratch), sha_ni (block scratch), blake2b, argon2,
  hmac, hmac_sha384, hkdf, hkdf_sha384, tls12_prf, aes_gcm (CTR keystream; round keys), ed25519,
  bigint_ext (field product) — `lane_free_concurrent`; chacha20, x25519 — `banking_concurrent`;
  ecdsa_p256, ecdsa_p384 (field product) — `concurrent_burst`; ecdsa_sign (DRBG V) —
  `lane_free_concurrent`; the handle-less Poly1305 stream (one shared state: 9 of 40,000 tags
  wrong) — `chacha20poly1305_lane_race`. `cbank_main_lane.tcyr` now makes the slot's first use a
  Poly1305 stream (verify no longer touches thread-local storage) and is red (SIGSEGV) under the
  pre-3.13.6 "whichever thread is first" install. Authenticode is single-threaded by contract.
- The lane-pinned tests (`chacha20poly1305_lane_race`, `rsa_lane_race`, `banking_concurrent`,
  `concurrent_tls_handshake`) run their threads plainly; `crypto_lane_exhaustion.tcyr` (the pool's
  refusal) is replaced by `concurrent_burst.tcyr`. `sha_oneshot_wipe.tcyr` makes its call one frame
  deeper, below padding, so the scan's own locals cannot overwrite a 144-byte context (its
  anti-vacuous rows went red without it). `bigint.tcyr` tests `src/u256.cyr` (it tested bayan's
  library); `bignum.tcyr` carries bayan's `_mul64` as a test-local oracle; 100 test / fuzz / bench
  files no longer include `lib/bayan.cyr`. `agnosys.tcyr` gains the RFC 4648 §10 vectors and every
  refusal of certpin's decoder; `ima_policy_rules.tcyr` pins `ima_status_to_json`'s bytes.

### Performance

A/B against 3.13.15 at pin 6.7.18, interleaved on one host that ran at load average 10–30
throughout, so rows that differ by less than the run-to-run spread are reported as unchanged:
SHA-512 and everything over it are faster (above); the remaining `sigil.bcyr`, `ecdsa_p256.bcyr`,
`ecdsa_p384.bcyr` and `rsa.bcyr` rows are within noise. Two that looked slower in both bench rounds
were re-measured with tight interleaved loops and are not: `sha256` over 1 KiB best 7.7 µs old /
7.0 µs new; 2048-bit `bn_mont_modexp_pub` best 2.66 ms old / 2.62 ms new.

### API

- **Added:** `RSA_VERIFY_MAX_N` (1,024).
- **Removed:** see Breaking.

## [3.13.15] - 2026-10-23

A nameConstraints follow-up to 3.13.14 (CYRIUS-2026-0042), met by the review of cyrius 6.7.18's
refold: a CA's commonName was read as a host name, so a sub-CA named like a host outside its
issuer's dNSName constraint refused every valid chain through it. Toolchain pin unchanged
(**6.7.9**). The cyrius 6.7.18 fold wave refolds this release as `lib/sigil.cyr`.

### Fixed

- **A CA's commonName is no longer read as a dNSName.** 3.13.14 read every certificate's
  commonName as a host name when it carried no dNSName, so under a CA permitting
  `DNS:allowed.test` a sub-CA named `CN=ca.other.test` (no subjectAltName) failed
  `_x509_verify_link` and `x509_verify_chain`, and every certificate it issued with it, where
  OpenSSL 3.6.5 verifies the chain (it reads the commonName at depth 0 only). The commonName is
  now read for the path's end-entity only: `x509_name_constraints_check(ca, cert)` checks `cert`
  as the leaf (unchanged), the new **`x509_name_constraints_check_ca(ca, sub)`** checks a CA below
  `ca` (every name but its commonName); `_x509_verify_link` checks a CA child as a CA and any other
  child as the leaf, and `x509_verify_chain` checks its intermediates as CAs and its leaf as the
  leaf — a CA-flagged leaf's commonName is still read. Row: `tests/tcyr/x509_name_constraints.tcyr`
  group "a CA's commonName names the CA, not a host" (12; the `c_*` fixtures, their generator and
  OpenSSL's verdicts in `tests/data/name_constraints/README.md`): 4 RED with 3.13.14's reading.

### API

- **Added** `x509_name_constraints_check_ca(ca, sub)`. Nothing removed.

## [3.13.14] - 2026-10-23

The sigil findings of cyrius's 2026-10-22 full security audit (cyrius 6.7.18,
`docs/audit/2026-10-22-security-audit.md` there): **CYRIUS-2026-0040** (ChaCha20-Poly1305 accepted
forged records on a shared crypto lane), **CYRIUS-2026-0042** (X.509 nameConstraints never read),
Finding 20 (a one-byte over-read on an empty TBSCertificate), and the user's 6.7.18 decision D1 for
sigil's network-fed parsers (they read through fn-local slices). Two more over-read / decode
defects met on the way are fixed too, and the release's review round fixed three more before the
tag: the ECDSA half of CYRIUS-2026-0040 at its cause (crypto lanes are now a pool that no two live
threads share), a trailing-dot dNSName escaping an excluded subtree, and D1's last reader (the RSA
SPKI). Toolchain pin unchanged (**6.7.9**). The cyrius 6.7.18 fold
wave refolds this release as `lib/sigil.cyr`.

⛔ **For the refold:** cyrius's native TLS verifier (`_tn_verify_chain`) walks its own path. This
release makes a CRITICAL nameConstraints parse (3.13.13 refused the whole certificate), and
`_x509_verify_link` now enforces the DIRECT issuer's constraints, but a CA's constraints bind
every certificate below it: the verifier must also call `x509_name_constraints_check(ca, cert)`
for each CA it selects (and the anchor) against every certificate under it, in the same cyrius
change as the refold.

### Security

- **CYRIUS-2026-0040 — ChaCha20-Poly1305 accepted a forged record (an all-zero tag) when two
  threads shared a crypto lane (P2 in cyrius's ledger).** `_cp_tag` streamed the tag through
  `poly1305_init` / `_update` / `_finalize`, whose state was one process-global array indexed by
  `cbank()` lane, and finalize ends by zeroing the lane. Lanes are never released, so the 64th
  lifetime crypto thread (or any `crypto_bank_set` pin) shares one, and a sibling's finalize
  zeroed r and s under an in-flight tag: the tag came out as 16 zero bytes and
  `chacha20poly1305_decrypt` released the attacker's chosen ciphertext flip as plaintext (cyrius's
  audit: 14,991 of 300,000 forged records accepted). Now:
  - **`poly1305_init_into(st, key)` / `poly1305_update_into(st, p, n)` /
    `poly1305_finalize_into(st, out)`** run on a caller-owned `POLY1305_STATE_SIZE` (168) byte
    state; `_cp_tag` keeps it on its own frame, wiped by finalize.
  - The handle-less **`poly1305_init` / `_update` / `_finalize` trio is kept** and holds a lane
    from init to finalize (the pool below); `poly1305_init` returns -1, holding nothing, when no
    lane is free; `poly1305_update` / `poly1305_finalize` from a thread with no open stream touch
    nothing and return -1 (finalize zeroes `out`). A per-lane owner (a process-unique id in the
    thread's own thread-local slot) still guards the state on the tests' deliberately shared lane.
  - `poly1305_mac` / `poly1305_verify`, the one-time key, the expected tag and the keystream block
    are plain per-call stack locals (a function-scope array is per call since cyrius 6.3.15; the
    lane multiplier on them bought nothing).
  - **The cause: lanes never came back.** `cbank()` drew a thread's lane from `(n % 63) + 1`, a
    counter never decremented, so the 64th crypto-touching thread got the 1st one's lane whether
    or not the 62 between them were alive. ECDSA P-256 / P-384 verify keeps its working state in
    lane-indexed module globals, and on a shared lane it rejected every genuine signature
    (cyrius's audit: 20,023 / 20,023; a denial of service, no forgery). Lanes are now a **pool**
    (`src/crypto_scratch.cyr`) taken by CAS only while a thread uses one, so no two live threads
    ever hold the same lane:
    - **`crypto_lane_enter()` / `crypto_lane_leave()`** (new) open and close a nesting lane scope;
      `crypto_lane_enter` returns -1, holding nothing, when every lane is held.
    - The entry points that reach module-global lane state run in a scope and **refuse** when no
      lane is free: `ecdsa_p256_verify` / `_ecdsa_p256_verify_digest` and `ecdsa_p384_verify` /
      `_ecdsa_p384_verify_digest` (0; the `_der` forms go through them), `pt_is_on_curve` /
      `pt_p384_is_on_curve` (0), `pt_to_affine` / `pt384_to_affine` (0, read as infinity, so
      `pt_scalarmul_secret` gives the point at infinity), and the handle-less Poly1305 stream (-1).
    - A direct call into the variable-time EC field / point arithmetic outside any scope takes a
      lane for the rest of its thread's life; with none free it ends the process (exit 70, a
      message on stderr) rather than share, since such a call has no way to return a refusal.
      Wrap such calls in `crypto_lane_enter` / `_leave`.
    - `cbank()` takes nothing: it indexes FUNCTION-SCOPE arrays, per-call stack storage since
      cyrius 6.3.15, so it answers the lane the thread holds, or 0. **`crypto_bank_set` is now a
      no-op** kept for its callers (the batch verifier no longer pins); **`crypto_banks_exhausted()`**
      reports that a lane request was refused (through 3.13.13: that the counter had wrapped and
      lanes aliased) and **`crypto_banks_claimed()`** the lanes held now. `crypto_tls_main_init`
      still installs the main thread's thread-local block, but no longer gives main lane 0 for life.
    - The comment that called lane aliasing "fail-closed noise rather than a forged acceptance" went
      with the aliasing. 3.14.0 still retires the lanes (their footprint, and the 64-operation pool).
- **CYRIUS-2026-0042 — X.509 nameConstraints were never read, so a name-constrained intermediate
  could vouch for any host (P2).** A CRITICAL nameConstraints (2.5.29.30) refused the certificate
  as an unrecognised critical extension; a NON-critical one — a shape the CA/B Baseline
  Requirements long allowed on technically constrained sub-CAs — was dropped, and
  `x509_verify_chain` accepted a leaf for `victim.example` under a CA constrained to
  `DNS:allowed.test` (OpenSSL: error 47, permitted subtree violation). Now (RFC 5280 §4.2.1.10 /
  §6.1.4):
  - the extension is validated whole at parse (the two lists in order, each non-empty, no
    minimum / maximum, an iPAddress base of address + mask, a directoryName base of one Name) and
    its span recorded; a second nameConstraints or subjectAltName is refused (RFC 5280 §4.2);
  - **dNSName** subtrees (label-boundary, ASCII case-insensitive, a leading `.` for subdomains
    only, an excluded subtree counted against every host a wildcard SAN names) and **iPAddress**
    subtrees (address / mask, one family) are enforced, permitted and excluded; **directoryName**
    permitted subtrees by RDN prefix, byte for byte; every other constrained form (rfc822Name,
    URI, otherName, x400Address, ediPartyName, registeredID) and an excluded directoryName refuse
    a subordinate that carries such a name (RFC 5280 §6.1: process the constraint or reject). The
    commonName is read as a host name when the certificate has no SAN dNSName; an emailAddress
    attribute counts as an rfc822Name;
  - `x509_verify_chain` applies every CA's constraints, the anchor's included, to every
    certificate below it (a self-issued intermediate exempt, RFC 5280 §6.1.3(b));
    `_x509_verify_link` refuses a child outside its direct issuer's constraints;
  - **a trailing dot names the same host** (RFC 1034 §3.1): one trailing `.` is dropped from the
    name and from the constraint before matching, so `victim.example.` (SAN or host-shaped CN) and
    `www.victim.example.` no longer escape an excluded `victim.example`, an excluded
    `victim.example.` refuses `victim.example`, and a permitted `allowed.test.` admits
    `www.allowed.test`;
  - **exported** for cyrius's verifier and any other path builder:
    `x509_name_constraints_check(ca, cert)`, `x509_cert_has_name_constraints(c)`,
    `x509_nc_subtree_count(c)`, `x509_nc_subtree(c, i, out)` and the `X509_GN_*` forms.

  Three kinds of verdict are deliberately stricter than OpenSSL 3.6.5: `DNS:*.allowed.test` under
  an excluded `secret.allowed.test` (the wildcard names the excluded host) and an rfc822Name under
  an rfc822Name constraint (not matched, so not trusted) are refused, and the trailing-dot forms
  above do not escape (OpenSSL lets them through, and refuses `www.allowed.test` under a permitted
  `allowed.test.`).

### Fixed

- **`x509_parse_into` read one byte past the buffer on an empty TBSCertificate (cyrius audit
  Finding 20, LOW).** `30 02 30 00` passed both SEQUENCE walks and the version-tag read took
  `der[der_len]`; it is refused before the read.
- **`certpin_compute_spki_pin` read one byte past the DER of an empty Certificate SEQUENCE
  (`30 00`)** — Finding 20's shape in certpin's own walk; refused ("TBSCertificate missing").
- **A basicConstraints pathLen of eight `0xFF` bytes decoded to -1, the "no pathLen, unlimited"
  sentinel** (and `0xFF`, DER for -1, to 255). pathLen must be a non-negative INTEGER of 1 to 7
  bytes, or the certificate is refused.

### Changed

- **D1 — the X.509 / DER parsers read through fn-local slices** (`var s: [u8] = 0;
  slice_set(&s, buf, len); s[i]`, checked in every build; an index past the bound aborts with
  `slice bounds violation`, exit 134, instead of reading on): `der_walk` / `_der_len` /
  `_oid_eq`, `x509_parse_into` and its algorithm / SPKI / extension parsers, the validity-time
  parser, `_ecdsa_der_int_w`, the new nameConstraints / subjectAltName readers, certpin's
  `_cp_der_tlv` / `_cp_der_skip`, and `rsa_pubkey_from_der` (every RSA SPKI `x509_parse_into`
  reads) with `_rsa_int_magnitude`. Multi-byte big-endian fields (DER lengths, pathLen) go through
  one checked helper (`_x509_be_uint`; certpin `_cp_be_uint`). **Every inner walk is bounded by
  its parent's end**: through 3.13.13 a child TLV could run past its parent's length (the first
  fuzz run found one in the SPKI; `rsa_pubkey_from_der` accepted an RSAPublicKey running past its
  BIT STRING); such a certificate or key is refused.
- **`X509Cert` grows 272 → 304 bytes** (the nameConstraints and subjectAltName spans at
  +272 .. +296). `X509_CERT_SIZE` names it; allocate certs with `x509_cert_alloc` /
  `x509_cert_alloc_into`, as every in-tree caller and cyrius's `lib/` already do.
- **`dist/` regenerated — all fourteen bundles.**

### Tests

- New `chacha20poly1305_lane_race.tcyr` (CYRIUS-2026-0040): two threads pinned to lane 1 — forged
  zero-tag records never accepted, genuine records always decrypted, encryptions byte-identical
  to the serial reference, the handle-less streaming API giving each thread its one-shot tag, the
  `_into` API and its wipe. On 3.13.13: 108 of 20,000 forged records accepted (each with the
  chosen flip), 39,737 of 40,000 streamed tags wrong. Mutation-proven both ways (the tag back on a
  shared lane; the trio's lane lock removed).
- New `x509_name_constraints.tcyr` (CYRIUS-2026-0042): 68 assertions over a fixture PKI in
  `tests/data/name_constraints/` (a root, six constrained intermediates, 23 leaves, and a second
  trailing-dot PKI: a root, three sub-CAs, nine leaves; the README there has the generators and
  OpenSSL's verdict on each chain). On 3.13.13 four out-of-subtree leaves verified and every
  critical-constraint intermediate failed to parse; on the first 3.13.14 cut six trailing-dot
  verdicts were wrong.
- New `x509_guard_page.tcyr` (Finding 20): the empty TBS and four truncated TBS shapes flush
  against a `PROT_NONE` page — SIGSEGV on 3.13.13.
- New `x509_pathlen_integer.tcyr`: pathLen 0 / 127 parse; `ff`, `ff`×8 and `01 00`×7 are refused
  (all three parsed on the parent).
- `agnosys.tcyr`: certpin on a `30 00` and a `30 02 30 00` PEM is Err (the parent aborted on the
  first).
- `rsa.tcyr`: a PKCS#1 key whose SEQUENCE ends before e, an SPKI whose RSAPublicKey runs past its
  BIT STRING, and an SPKI whose BIT STRING lies past the SPKI SEQUENCE are refused (all three
  parsed on the first 3.13.14 cut).
- New fuzz harness **`fuzz/fuzz_x509.fcyr`** (D1): 200,000 mutants of the fixtures, the
  Finding-20 shapes and RSA public keys, each in a buffer sized exactly to it, through every
  parser above (`rsa_pubkey_from_der` included); green plain and under `cyrius fuzz --poison`.
  With the Finding-20 guard removed it aborts on the empty TBS (the parent read past the buffer
  and exited 0).
- New `ecdsa_lane_alias.tcyr` (CYRIUS-2026-0040, the ECDSA half): the audit's probe shape — a
  thread verifying a forged signature, 62 crypto threads retired, then a thread verifying a
  genuine one — 1,000 P-256 and 200 P-384 genuine verifies all succeed, no forgery is accepted.
  On the first 3.13.14 cut: 0 / 1,000 and 0 / 200 (the second thread shared the first's lane).
  The audit's own probe (`v_ecdsa_alias`, 20,000 forged verifies beside a genuine-verify loop):
  0 / 20,000 forged accepted, 0 / 19,999 genuine rejected (it rejected 20,023 / 20,023 before).
- New `crypto_lane_exhaustion.tcyr` (CYRIUS-2026-0040): all 64 lanes held by open Poly1305 streams
  (main + 63 workers); a 65th thread's `poly1305_init` is refused (-1) and its ECDSA verify of a
  genuine signature refused (0); the lanes go back to the pool; a direct EC field call with no
  lane free ends the process with 70 (in a forked child). On the first 3.13.14 cut: 6 failures —
  the 65th thread was handed worker 1's lane and parked on its stream.
- `cbank_main_lane.tcyr`, `concurrent_tls_handshake.tcyr` and `banking_concurrent.tcyr` assert
  the pool (no lane held after a verify; retired threads hold none; the old wrap group replaced);
  `rsa_lane_race.tcyr` and `chacha20poly1305_lane_race.tcyr` pin their shared lane with the
  `_crypto_lane_alias` test hook (a pin can no longer share a lane).

## [3.13.13] - 2026-10-19

A subprocess redirect never closes the std fd it just made: `agnosys_run_capture` /
`agnosys_run_capture_timeout` and `agnosys_run_checked` / `agnosys_run_checked_timeout` (cyrius
issue `2026-10-18-sigil-agnosys-run-capture-and-run-checked-close-their-own-redirect.md`; the
cyrius 6.7.16 fold wave refolds this release as `lib/sigil.cyr`). Toolchain pin unchanged
(**6.7.9**). **Public API unchanged:** no signature or contract changed, and the functions
cyrius's own `lib/` calls from the fold are untouched. Audit:
[`docs/audit/2026-10-19-3.13.13-subprocess-redirect-audit.md`](docs/audit/2026-10-19-3.13.13-subprocess-redirect-audit.md).

### Fixed

- **A caller started with a std fd closed got an Err, or a child with that fd closed, from both
  subprocess verbs (LOW — a fold defect: the caller's own fd state drives it, no boundary is
  crossed).** Each child redirect ran `sys_dup2(fd, N); sys_close(fd)` with no same-fd guard, and a
  process started with a std fd closed hands that number to its next pipe or open: fds 0 + 1
  closed make the capture pipe (0, 1), so the write end IS 1; fd 1 (or 2) closed opens the child's
  `/dev/null` AT 1 (or 2). `dup2(fd, fd)` is a no-op, so the close then closed the redirect it had
  just made. Measured with the filed repros (x86_64 Linux, exit codes, 100 = Err; the controls
  give 3 / 5 / 0):
  - capturing `/bin/echo hi` with fds 0 + 1 closed: Err (echo's stdout closed, it exits 1) → 3;
  - capturing a `sh -c` probe of the child's fd 2 with fd 2 (or fds 1 + 2) closed: `"closed\n"`
    (7) → `"open\n"` (5), and with fds 0 + 1 closed Err → 5;
  - a checked run of a `sh -c` that needs the child's fds 1 and 2, with fd 1, fd 2 or both closed:
    Err → Ok.

  Now no close when the source fd already IS the target (the capture's pipe end → 1 and
  `/dev/null` → 2; the guard cyrius 6.7.15's `lib/process.cyr` `_proc_redirect` added), and,
  beyond it, no `dup2` either — `dup2(fd, fd)` changes nothing, and under this pin aarch64 Linux's `sys_dup2(fd, fd)` is
  `dup3(fd, fd, 0)`, which answers -EINVAL (cyrius 6.7.15 LF-1). The checked run feeds one
  `/dev/null` to two targets: it is `dup2`ed onto each it is not, and closed only when it is
  neither 1 nor 2. agnos and Windows refuse both verbs before any fork, unchanged.
- **`dist/` regenerated — all fourteen bundles.** `src/sys_util.cyr` is in `dist/sigil.cyr`,
  `dist/sigil-secureboot.cyr` and `dist/sigil-tpm.cyr`; those three change by the fix, the other
  eleven by their `# Version:` header only. Every sidecar is unchanged.

### Tests

Suite **3357 / 0 across 89 files** (3307 across 88 at 3.13.12; `scripts/state-sync.sh --write
--count`); fuzz 25 / 0.

- New `subprocess_closed_std_fds.tcyr`: each row runs in a forked copy of the test that closes the
  named std fds first and answers through its exit code. All eight masks of closed fds × the four
  verbs — a capture of `echo hi` (3 bytes), a capture of a probe of the child's fd 2 (`"open\n"`)
  and a checked run of a probe that needs the child's fds 1 and 2 (Ok), through both the plain
  verb and its `_timeout` twin — plus two anti-vacuous rows (the probes do report a closed fd 9):
  50 / 50. With `src/sys_util.cyr` at 3.13.12, **18 of the 50 rows are RED** — the filed table's
  cells, and the same shapes under the masks it did not list. The same 50 / 50 and 18 RED on ecb
  (macOS arm64) and ach (macOS x86_64), where the probes name the shell's fds `/dev/fd/N` (built
  by cycc 6.7.15 against the 6.7.9 stdlib — on ecb by its own, for ach cross-built on Linux —
  since neither Mac has a 6.7.9 slot); 50 / 50 on pi
  (aarch64, built by this pin's `cyrius build --aarch64`) and under qemu-aarch64. The Windows
  build reports the refusal (2 / 2 under wine) and the agnos build compiles.

### Docs

- `state.md`, `doc-health.md` and the roadmap refreshed; the new audit.

## [3.13.12] - 2026-10-11

Toolchain pin **6.7.5 → 6.7.9**, and `hash_file_into`'s read buffer made a per-call stack local, so
a program that includes sigil compiles with no warning (cyrius issue
`2026-10-11-sigil-static-read-buffer-warns-on-every-build.md`; cyrius 6.7.10 refolds this release
as `lib/sigil.cyr`). **Public API unchanged:** no signature or contract changed, and the functions
cyrius's own `lib/` calls from the fold are untouched. Audit:
[`docs/audit/2026-10-11-3.13.12-hash-file-read-buffer-audit.md`](docs/audit/2026-10-11-3.13.12-hash-file-read-buffer-audit.md).

### Changed

- **Toolchain pin 6.7.5 → 6.7.9** (`cyrius.cyml [package].cyrius`); `cyrius.lock` re-locked by
  `cyrius deps` (41 rows, 27 hashes changed; sakshi 2.5.8, bayan 1.5.13 arrive with the snapshot).
  The move surfaced no new error or warning: the whole suite prints the same warning set under
  6.7.5 and 6.7.9.
- **`dist/` regenerated — all fourteen bundles.** Only `dist/sigil.cyr` carries `src/trust.cyr`, and
  it is the only bundle that changes beyond its `# Version:` header; every sidecar is unchanged
  (`dist/sigil.deps` 19 leaves).

### Fixed

- **`hash_file_into`'s read buffer and digest are per-call stack locals (LOW — build hygiene).**
  Since 3.6 both were banked across `cbank()` lanes: `var buf[262144]` (4096 × 64 lanes) and
  `var digest[2048]`. The read buffer is over cyrius's per-fn frame budget (15,360 slots, 122,880 B),
  so the compiler gave it STATIC storage — correct only because of the banking — and said so on
  every build that parsed the function, called or not, so on every program that included sigil
  (every cyrius `lib/tls.cyr` program): `array local over the per-fn frame budget gets STATIC
  storage` and `large static data (367664 bytes)`. Now `var buf[4096]` and `var digest[32]`, inside
  the budget and so per call and per thread, as the function's own comment had long said the read
  buffer was; the function takes no lane. Under cycc 6.7.9, `include "dist/sigil.cyr"` alone and
  cyrius's `include "lib/tls.cyr"` with this bundle as `lib/sigil.cyr` compile with **no warning
  (2 each before)**; the bundle's static data falls **367,664 → 105,520 B**, under the compiler's 131,072 B
  advisory (`lib/tls.cyr`: 111,232 B), and 256 KB leaves every consumer's `.bss`. No other function
  in `src/`, `tests/`, `fuzz/`, `programs/` or `tests/bcyr/` has an array local the compiler makes
  static. `sv_verify_batch` (its only concurrent caller) at 1 / 4 / 16 / 64 artifacts, interleaved
  A/B against 3.13.11 at the same pin: within run-to-run noise (rows in `benches/history.csv`,
  `v3.13.12-pin-6.7.9`, `v3.13.12-baseline-3.13.11-pin-6.7.9`).
- **`scripts/state-sync.sh` reads sakshi's version again.** It looked for the header line
  `# Bundled distribution of sakshi vX`, which sakshi 2.5.7 (cyrius 6.6.19) replaced with the
  distlib form `# Version: X`, so `state.md`'s sakshi field was neither written nor checked, and
  said 2.5.6 through 3.13.11. It takes either form now.

### Tests

Suite **3307 / 0 across 88 files** (3303 across 87 at 3.13.11; `scripts/state-sync.sh --write
--count`); fuzz 25 / 0.

- New `hash_file_concurrent.tcyr`: eight threads hash eight files of distinct content, 1 to 9 reads
  long, sixteen times each through `hash_file_into`, every digest checked against SHA-256 of the
  same bytes in memory. Red with a shared read buffer (built with `CYRIUS_STACK_ARRAYS=0`, which
  makes every array local static: ~1000 of 1024 digests wrong); `batch_parallel.tcyr`'s files are
  each one read long, which leaves a shared buffer a much narrower window. Passes on aarch64 under
  qemu, as do `batch_parallel.tcyr` and `trust_hardening.tcyr`.

### Docs

- Roadmap and `state.md`: the 3.14.0 `cbank()` retirement's `trust` consumer is done (its one
  site was `hash_file_into`). `state.md` and `doc-health.md` refreshed.
- **Left for the maintainer:** some of sigil's own builds still print the `large static data`
  advisory (the smoke build and `sigil_raw_include.tcyr` at 174,880 B; seven of the 88 tests in
  all): `lib/sakshi.cyr` brings 69,216 B of static data (two 4096-element ring buffers), and it
  reaches every build in this tree — the manifest's `[deps].stdlib` prepends it to each
  `cyrius build` / `cyrius test`, and 83 of the 88 tests include it themselves. No `src/` file
  uses sakshi (only `x509_offdiag.tcyr` calls it), and it is not in `dist/sigil.deps`, so no
  consumer of the bundle gets it.

## [3.13.11] - 2026-10-08

Toolchain pin **6.6.18 → 6.7.5** for the cyrius W2 stdlib wave (cyrius 6.7.6 refolds this release
as `lib/sigil.cyr`), with the two issues filed since 3.13.9 fixed — `pem_decode_privkey` left the
decoded private key in the heap, and the PEM scratch allocations were never checked — and the
follow-ups the 6.7.5 pin allows. **Public API unchanged:** no signature changed, and the functions
cyrius's own `lib/` calls from the fold keep their names and contracts. Audit:
[`docs/audit/2026-10-08-3.13.11-w2-pin-privkey-residue-audit.md`](docs/audit/2026-10-08-3.13.11-w2-pin-privkey-residue-audit.md).

### Changed

- **Toolchain pin 6.6.18 → 6.7.5** (`cyrius.cyml [package].cyrius`); `cyrius.lock` re-locked by
  `cyrius deps` (41 rows). The move surfaced no new error or warning.
- **`dist/` regenerated — all fourteen bundles** (the `# Version:` header, the ledger rewrite and
  this release's source). Five profile sidecars shrink, because the bayan fold in cyrius 6.6.19+
  carries its own requires block: `authenticode` drops `str` `io` `result` `fmt`; `ecdsa`,
  `ed25519` and `x509` drop `vec` `str` `io` `result` `fmt`; `mldsa` drops `str` `io` `result`
  `fmt` (and the bundles' `# Requires` blocks the same includes). `dist/sigil.deps` is unchanged
  (19 leaves).
- **CI.** The smoke build takes `SIGIL_SMOKE` from `[build] defines` (no `-D`; the binary is
  byte-identical either way); the `src/aes_gcm.cyr` line-length exemption is gone (cyrlint has no
  warning for it under 6.7.5), leaving `src/mldsa_ntt.cyr:43` the only one; the security scan
  fails on any raw `syscall(` in `src/`, `tests/`, `fuzz/`, `programs/` or `benches/`.

### Fixed

- **`pem_decode_privkey` wipes the decoded private key (MEDIUM on sigil's scale — key
  zeroization).** Its `alloc(pem_len)` scratch IS the key in DER form (EC scalar, Ed25519 seed,
  every RSA component), and no return path wiped it; the bump allocator never frees, so each call
  left a plaintext copy in the heap for the life of the process (cyrius's native TLS server: one
  per distinct key). One exit now zeroes `pem_len` bytes after every decode — success, the PKCS#8
  RSA sentinel, each failure, a failed or partial base64 decode included (the dispatch moved into
  the private `_privkey_from_der_kind`). **Behaviour note:** a PKCS#1 key (`BEGIN RSA PRIVATE
  KEY`) with `key_max < RSAK_SIZE` now gets the `0 - SIG_PRIVKEY_RSA` sentinel before anything is
  allocated or decoded — so also when its body is not valid base64 (that used to be -1); the retry
  with an RSAK-sized buffer reports the malformed body.
- **The PEM scratch allocations are checked (LOW).** `pem_decode_privkey` and `pem_decode_certs`
  return -1 on a refused `alloc(pem_len)`, and `pem_decode_certs_into` refuses a null `der_pool`;
  all three used to decode through address 0 (SIGSEGV).
- **The capture drain checks its `O_NONBLOCK` (LOW).** `agnosys_run_capture_timeout` set its pipe
  non-blocking with a raw `syscall(SYS_FCNTL, …)` pair and ignored both results, so a refused
  `F_SETFL` left the "bounded" drain able to block in `read(2)` past its deadline. It uses the
  stdlib's `fd_set_nonblocking` now; a refusal kills and reaps the child's tree and returns Err.
  CLAUDE.md's one tracked exception to "no raw syscalls" is retired.
- **`sha256()` / `sha384()` zero their context (LOW),** as `sha512()` has since 3.13.1: its final
  state is the digest and its block buffer the message tail, and HMAC hashes an over-long key
  through these one-shots. Cost, interleaved A/B on the dev host (best of 15, 64-byte input):
  `sha256` SHA-NI **545 → 569 ns**, `sha384` **6966 → 7001 ns** (a byte-wise `memset` there cost
  +210 ns, so the wipe is `_sigil_wipe64`). Full suite, same session, 3.13.10 at pin 6.6.18 vs
  this release at 6.7.5: `sha256_64b_ni` **548 → 568 ns (+3.6%)**; every other row within ±1.5%
  except `ct_eq_32b` 61 → 65 ns (a stdlib `lib/ct.cyr` routine sigil does not change; 4 ns at the
  timer floor). Rows in `benches/history.csv` (`v3.13.11-pin-6.7.5`,
  `v3.13.11-baseline-3.13.10-pin-6.6.18`).

### Tests

Suite **3303 / 0 across 87 files** (3248 across 85 at 3.13.10; `scripts/state-sync.sh --write
--count`); fuzz 25 / 0. Every changed or new test also passes on aarch64 under qemu.

- `privkey.tcyr` +2 groups: the DER scratch scanned after SEC1 P-256, PKCS#8 P-384 / Ed25519,
  PKCS#1 RSA at both buffer sizes and a late-failing body; and a refused scratch allocation. Red
  against 3.13.10's source (119 / 180 / 47 / 1177 / 44 bytes of DER left, an allocation on the
  sentinel path, SIGSEGV on the capped allocator).
- `pem.tcyr` +1 group: a refused pool allocation and a null pool (SIGSEGV before).
- New `sha_oneshot_wipe.tcyr`: a 64 KB dead-stack scan for the state run and the message after each
  one-shot, SHA-NI and forced-software paths, with the 3.13.10 one-shots as anti-vacuous controls
  and `sha512()` as the green control (8 of 20 red before).
- New `secret_epilogue.tcyr` — the proof CLAUDE.md quirk #10 asked for before it could be lifted:
  a `secret var` function's epilogue leaves no return register in dead stack. Red under cyrius
  6.6.14 (7 markers in the secret row, 7 in the plain-`defer` row), green under 6.7.5 on x86_64 and
  aarch64 (qemu), with an anti-vacuous one-frame-down control and a no-walker control.
- New `tests/regdump.cyr`: the zeroisation groups of `ecdsa_sign.tcyr` / `ecdh.tcyr` used a
  `secret var` call as their register spill, which cyrius ≥ 6.6.15 no longer performs — so they had
  stopped seeing registers (with the SHA-NI register clear deleted, `ecdsa_sign.tcyr` still passed
  90 / 0). They now store xmm0–xmm15 and the scratch GPRs (aarch64 q0–q7, x1–x16) into the dead
  stack they scan explicitly; with the same mutant the signing group finds 12 words of k.
- `errno_peer.tcyr` uses `fd_set_nonblocking`, and so compiles for agnos: 85 of the 87 `.tcyr`
  files do now (`cyrius build --agnos`); `lazy_init_race` / `cbank_main_lane` remain.

### Docs

- **CLAUDE.md quirk #10 lifted** (cyrius 6.6.15 clears the defer walker's save area); architecture
  note 005 records the lift and what changed for its three rules.
- `tests/threads.cyr`'s header and `_crypto_needs_block`'s reasoning describe the threads cyrius
  6.6.16 / 6.6.19 run (Windows and both macOS arches answer `THREADS_CONCURRENT` 1; macOS workers
  have their own thread-local blocks). Code unchanged. Both 2026-10-05 issues archived.
- **cyrius's `CVE-NN` citations rewritten** to the cyrius ledger's 2026-10-08 renumbering
  (`docs/audit/2026-10-08-security-ledger.md` there): CVE-17 → CYRIUS-2026-0002, CVE-54 / 57 / 65
  → CYRIUS-2026-0012 / 0014 / 0020; the withdrawn CVE-19, CVE-20/21, CVE-31 and CVE-51 take their
  bug labels. Real-world `CVE-YYYY-NNNN` citations are unchanged.
- Roadmap: the W2 items left for later (SHA frame residue, the agnos test-compile gate, hardware
  rows for this release's tests, public names that collide with agnodrm / agnostik, `_pem_init`'s
  allocations, `sha512()`'s byte wipe, and 3.14.0's `const` / `bool` / constant-time review); the
  mabda / yukti re-vendor row closed (neither vendors sigil now); the cyrius 6.6.17 / 6.6.19 notes
  marked adopted. `state.md` and `doc-health.md` refreshed.

## [3.13.10] - 2026-10-06

Toolchain pin **6.6.14 → 6.6.18** and `dist/` regenerated by the cyrius 6.6.18 `distlib`, for the
cyrius 6.6.18 sibling regeneration wave. No `src/` change: the library is the same code, and only
the bundles' headers and sidecars differ.

### Changed

- **Toolchain pin 6.6.14 → 6.6.18** (`cyrius.cyml [package].cyrius`); `cyrius.lock` refreshed by
  `cyrius deps`.
- **`dist/` regenerated — all fourteen bundles and their sidecars.** The 6.6.18 `distlib` writes
  "option-2" sidecars: `dist/<pkg>.deps` lists exactly the stdlib leaves its compile-verify fixpoint
  proves the bundle needs, and nothing else. Base sidecar `dist/sigil.deps`, **26 → 19 leaves**:
  - before: `syscalls sys string fmt alloc vec tagged io process slice assert freelist str hashmap
    fs random result fnptr bayan sakshi chrono ct keccak thread thread_local bench`
  - after: `syscalls sys string fmt alloc vec tagged io process slice chrono ct bayan freelist
    random thread_local keccak hashmap thread`
  - dropped: **`assert`, `bench`, `fnptr`, `fs`, `result`, `sakshi`, `str`** — none is reached by
    the bundle. A consumer that uses one of them in its own code and was getting it only through
    sigil's sidecar now lists it in its own `[deps].stdlib`.
  - the thirteen profile sidecars no longer list a leaf another leaf already includes (`alloc`,
    `syscalls`, and `io` / `str` in the hash, MAC and AEAD profiles), and `ecdsa`, `ed25519`,
    `x509`, `authenticode` and `mldsa` now name the `fmt` / `result` (and `vec`) their bundles
    reach.
- **Every bundle now opens with a compile-verified `# Requires` include block** — the leaves of its
  sidecar — so `include "dist/sigil.cyr"` (or a `dist/sigil-<profile>.cyr`) alone compiles. Through
  3.13.9 a consumer that raw-included the bundle had to include the opt-in modules itself (`ct`,
  `keccak`, `thread`, `thread_local`, `random`; README "Usage"); those includes are now optional
  and harmless.

### Tests

- New `tests/tcyr/sigil_raw_include.tcyr`: includes only `dist/sigil.cyr` and `lib/assert.cyr` and
  checks `sha256_hex("abc")` against FIPS 180-4. Against the 3.13.9 bundle it does not compile
  (`ct_select`, `shake256`, `thread_create`, `_keccak_f1600` … undefined); against this one it
  passes. CI's `.tcyr` loop runs it with the rest.

### Docs

- README "Usage" and the opt-in module list say the five includes are optional from 3.13.10;
  `docs/development/state.md` and `docs/doc-health.md` refreshed.

## [3.13.9] - 2026-10-03

⛔ **Tag this release before cyrius 6.6.15 is tagged** — cyrius 6.6.15 folds it as
`lib/sigil.cyr`: 3.13.8's constant-time ECDH and ECDSA signing, with this release's toolchain pin
and Windows fix. The toolchain pin moves **6.6.9 → 6.6.14** (the maintainer's call, 2026-10-02:
under 6.6.9, cyrius's Intel-Mac clock stale-register bug made 3.13.8's `ecdh.tcyr` timing group fail on Intel macOS), and with
it **one security fix** — on Windows the trust cores probed rooted POSIX paths, which are
drive-relative there — plus tests and fuzz harnesses moved off fixed names in the shared `/tmp`,
the arm64-macOS fork-per-trial threading tests restored, and the test fixes that make every
`.tcyr` exit 0 on the pi, ecb, ach and cass. The cryptography is unchanged: the constant-time
engine compiles to the same instructions under 6.6.14. All of this landed after the 3.13.8 tag
(`bbaecc4`) and was first written up under 3.13.8; a released version is never re-cut, so it is
3.13.9. Audit: [`docs/audit/2026-10-03-3.13.9-pin-bump-windows-rooted-paths-audit.md`](docs/audit/2026-10-03-3.13.9-pin-bump-windows-rooted-paths-audit.md).

### Security

- **MEDIUM — on Windows, the TPM / Secure Boot / IMA / dm-verity / LUKS helpers probed rooted
  POSIX paths, which are drive-relative there.** "/dev/tpmrm0" opens `C:\dev\tpmrm0` on Windows,
  and any authenticated user may create folders at the root of the system drive — the class of
  cyrius CYRIUS-2026-0012 / CYRIUS-2026-0014 / CYRIUS-2026-0020. Measured on cass with each probed path planted at the root of a
  scratch drive: `tpm_detect` / `tpm_available` reported a TPM; `_sb_tool_path` resolved a planted
  `C:\usr\bin\mokutil`; `ima_get_status` reported IMA active with the planted measurement count,
  `ima_read_measurements` returned the planted log as the measurement list and `ima_write_policy`
  wrote the policy into the planted file; `dmverity_supported` said yes; and
  `luks_write_keyfile` staged the LUKS key in a planted `C:\tmp` that the other user owns (a
  source comment called LUKS "unreachable in practice" on Windows — the function is public), while
  `luks_close` answered Ok "nothing to close". Spawning a planted tool was already impossible: the
  subprocess helpers refuse on Windows. A planted `C:\sys\firmware\efi` did **not** reach
  `secureboot_detect_state`, only because its `file_exists` gate opens the path as a file and that
  fails on a directory there. In sigil's source since the trust cores were internalized at 3.8.1
  (the same code came from agnosys before), through 3.13.8. **Fix:** new
  `agnosys_rooted_paths_untrusted()` (`src/sys_util.cyr`, 1 on Windows); every such probe asks it
  first and fails closed — `tpm_detect` 0; `tpm_read_pcr` / `tpm_extend_pcr` / `tpm_seal` (before
  the plaintext is staged) / `tpm_unseal` / `tpm_get_random` Err; `_sb_tool_in` 0;
  `secureboot_detect_state` Ok(SB_NOT_SUPPORTED); `secureboot_list_efi_variables` and the
  module-signing sign-file fallback Err; `ima_get_status` inactive; `ima_read_measurements` /
  `ima_write_policy` Err; `dmverity_supported` 0; `luks_keyfile_path` / `luks_close` Err. Nothing
  changes off Windows. Test: `tests/tcyr/rooted_paths.tcyr` (Tests). Audit §F8.

### Added

- `agnosys_rooted_paths_untrusted()` (`src/sys_util.cyr`): 1 on Windows, where a rooted POSIX
  path is drive-relative, else 0 — the gate every trust-core probe of a fixed rooted path asks
  first (Security above).
- `scripts/cass-rooted-paths.sh` — the planted Windows run of `rooted_paths.tcyr` (Tests).
- `tests/scratch.cyr` (a private per-run directory for the tests and fuzz harnesses) and
  `tests/threads.cyr` (`test_threads_concurrent()`, a measured "do threads run beside main?"
  probe) — both under Tests.

### Changed

- **Toolchain pin 6.6.9 → 6.6.14** (`cyrius.cyml [package].cyrius`; the latest cyrius release,
  whose store slot equals its tag). `cyrius deps` re-vendored `lib/` from that snapshot (40 files,
  each byte-identical to `~/.cyrius/versions/6.6.14/lib`) and re-locked `cyrius.lock`
  (`deps --verify`: 40 verified). sakshi 2.5.5 → 2.5.6 and bayan 1.5.7 → 1.5.11 arrive with it.
  6.6.10 fixed cyrius's Intel-Mac clock stale-register bug (Intel macOS `clock_now_ns` wrote through a stale `rdx`), which made
  `ecdh.tcyr`'s timing group fail on ach, and 6.6.13 (I6) made a thread created in a `fork()`
  child work on arm64 macOS. Nothing the newer toolchain checks fires: every test, bench, fuzz
  harness and program emits the same diagnostics as under 6.6.9 (only the large-static-data byte
  counts move with the larger stdlib), `cyrius lint` is clean, and no Str → `cstring` or
  `#deprecated` warning appears. `lib/math.cyr` (whose `f64_le` / `f64_ge` / `f64_trunc` 6.6.13
  reserved) is not in sigil's `[deps].stdlib` and nothing includes it, so it needed no re-vendor.
  The constant-time contract was re-checked on the new codegen (audit §R1): every `_ect_*` /
  `_ecdh_*` / `_ecs_sign_*` function and both signer wrappers have the same conditional-branch
  counts under 6.6.14 as under 6.6.9 on x86_64 and aarch64, and the engine's core functions
  (`_ect_mul`, `_ect_padd`, `_ect_pdbl`, `_ect_lookup`, `_ect_smul`, `_ect_pow`, `_ect_add`,
  `_ect_sub`, `_ect_reduce_be`, `_nmul64_hi_sw`, `_ecdh_shared`, `_ecs_sign_core`) compile to the
  same instructions, addresses aside.
- **`[lib.secureboot]` carries `src/sys_util.cyr`.** `secureboot_core` calls
  `agnosys_capture_n` (and now `agnosys_rooted_paths_untrusted`), which live there; the profile did
  not list it, so `dist/sigil-secureboot.cyr` was never self-contained and its `.deps` sidecar named
  the stdlib `sigil` fold to supply the symbol — a consumer of the profile pulled in the whole of
  `lib/sigil.cyr`, and a build of the 3.13.7 profile with its sidecar leaves reports 117
  `duplicate fn` warnings. The sidecar now lists 11 leaves (was 19, `sigil` among them) and the same
  consumer builds clean. `dist/sigil-tpm.deps` gains `sys` (what `cyrius distlib` 6.6.14 computes).
- `src/luks.cyr`: the comment that called LUKS "unreachable in practice" on Windows is corrected
  (the Security entry above).

### Performance

**The pin bump** (interleaved A/B, five runs each, medians: 3.13.9 at 6.6.14 against 3.13.8 as
tagged at its 6.6.9 pin, same host; rows `v3.13.9-pin-6.6.14` / `v3.13.9-baseline-pin-6.6.9` in
`benches/history.csv`): every SHA / HMAC / HKDF / AES / ChaCha20 / Ed25519 / X25519 row within
±0.8%; ML-DSA 1.5–2.9% faster (`mldsa65_verify` 2.163 → 2.102 ms, `mldsa_invntt` 14.0 → 13.6 µs,
the 6.6.14 runs all below the 6.6.9 ones); signing and ECDH +0.4 to +1.7% at the median with the
two builds' per-run ranges overlapping (`ecdsa_p256_sign` 2.965–2.994 vs 2.919–3.019 ms) — the
engine compiles to the same instructions under both toolchains (Changed). Absolute values on this
host ran ~8% above the `v3.13.8-ct-ecdh` rows the day before, for both builds alike.

### Tests

- **Tests and fuzz harnesses write only inside a private per-run directory.** New
  `tests/scratch.cyr`: `scratch_init(tag)` makes `<base>/sigil-<tag>-<16 random hex>` with one
  `mkdir` (0700) that fails if the name exists — `<base>` is `$TMPDIR`, else `$TEMP` / `$TMP`,
  else `/tmp`; `scratch_path` / `scratch_dir` name things inside it; `scratch_cleanup` removes the
  tree (symlinks unlinked, never followed). `agnosys`, `audit_log`, `capture_bounded`,
  `fd_hygiene`, `policy_hardening`, `secureboot_tools`, `security`, `sigil`, `trust_hardening`,
  `verify`, `verify_hardening` and `fuzz/fuzz_integrity.fcyr` wrote fixed names in the shared
  `/tmp` (63 `"/tmp…"` literals — predictable, so a planted symlink redirected the write; TMPDIR
  ignored; files left behind; red on Windows, which has no `/tmp`) — the twelve files 3.13.8
  named in the roadmap after moving `check.sh` and `batch_parallel` off it; each now creates its
  fixtures there and asserts the directory is gone before it exits (+1 each). The two literals left are
  `fd_hygiene`'s count of the library's own `/tmp/.agnos-luks-*` keyfiles (`src/luks.cyr`'s
  staging directory is what it tests); its `sh -c` scripts now single-quote the recorded paths.
  `errno_peer` and `subprocess_tree`, which wrote fixed or pid-named files in the cwd, moved in
  too (+2 each: the directory is made, and removed). The helper creates and removes with
  `lib/io.cyr`'s `xmkdir` / `xunlink` / `xrmdir` and confirms removal with `is_dir` — its first
  cut, found by the review, called the bare `sys_mkdir` / `sys_unlink` / `sys_rmdir`, which on
  agnos take `(path, pathlen)`, so all eleven tests and `fuzz_integrity` stopped compiling for
  agnos (`'sys_unlink' expects 2 arguments, got 1`; every one built at 3.13.8, `bbaecc4`), and
  its removal check used `sys_access`, a stub that always answers -1 on agnos. CI's security scan
  fails on a `"/tmp/..."` literal in `tests/*.cyr`, `tests/tcyr`, `tests/bcyr` or `fuzz` — red on
  the previous tree. Comment lines are skipped and each exemption pins ONE line (the `$TMPDIR`
  fallbacks in `tests/scratch.cyr` and `batch_parallel`, `fd_hygiene`'s two reads of the LUKS
  staging dir, `rooted_paths`' `\tmp` plant): the first cut exempted `fd_hygiene` and
  `rooted_paths` whole, so a new fixed name there would have passed. A `"/tmp/evil"` planted in
  either file, or in `tests/scratch.cyr`, turns it red.
- **CI's security scan fails on a bare file `sys_*` call.** CLAUDE.md's "No raw syscalls" rule
  says file operations go through `lib/io.cyr`'s `x*` set because agnos's `sys_open` /
  `sys_mkdir` / `sys_unlink` / `sys_rmdir` / `sys_stat` / `sys_rename` / `sys_readlink` take
  `(path, pathlen)`, and nothing enforced it — which is how the scratch helper's bare calls
  shipped in the first cut. The scan greps `src/`, `tests/`, `fuzz/` and `programs/` outside
  comments; its one exemption pins `crypto_scratch`'s `/proc/self/auxv` read, which sits inside
  `#ifdef CYRIUS_TARGET_LINUX`. Red on the first cut (`tests/scratch.cyr`, `rooted_paths`,
  `secureboot_tools`), green now, red again with a bare `sys_unlink` planted in `verify.tcyr`.
  After the fix every `.tcyr` and fuzz harness that compiled for agnos at 3.13.8 (`bbaecc4`)
  compiles again, and `rooted_paths` and `secureboot_tools` now do too; three still
  do not, as before (`errno_peer`: the tracked `SYS_FCNTL` exception; `lazy_init_race` and
  `cbank_main_lane`: a three-argument `waitpid` with `WNOHANG`, which agnos lacks, since 3.13.6).
- **CI's fuzz job reports a crashing harness.** It ran `timeout 30 … || true` and then read
  `rc=$?` — true's 0 — so every harness printed OK whatever it did (the shape `check.sh`'s own
  loop was fixed for at 3.13.7). It now captures `rc=0; … || rc=$?`; 0 and 124 still pass. All
  three harnesses exit 0 inside the budget.
- New `tests/tcyr/rooted_paths.tcyr`: `agnosys_rooted_paths_untrusted()` on every target; on
  Windows 22 rows that each helper fails closed, 26 with `SIGIL_PLANT_ROOT=1` (plants every probed
  path at the current drive's root, asserts the plants exist, removes them — for a scratch drive,
  e.g. `subst`). With every guard off: cass 3 / 22 red unplanted, 11 / 26 planted; wine 4 / 22.
  The unplanted run only notices a regression in the helper itself — a dropped per-site guard has
  nothing at the drive root to find — so the planted pass is now a checked-in driver,
  **`scripts/cass-rooted-paths.sh`** (found by the review: no gate or script ran it): it builds
  the test for PE with the pinned toolchain, runs it on cass from a per-run directory under
  `C:\cyrius-tests`, then from a free `subst` drive over that directory with
  `SIGIL_PLANT_ROOT=1` (unmapped in a `finally`), checks the planted run ran its plant rows and
  left nothing behind, and removes the directory. cass: 22 / 0 and 26 / 0; with `tpm_detect`'s
  guard alone removed, 22 / 0 and **24 / 2** (`tpm_detect`, `tpm_available`), exit 1. CLAUDE.md
  and state.md make it mandatory whenever `tpm_core`, `ima_core`, `secureboot_core`, `dmverity`
  or `luks` changes.
- **`ecdh.tcyr`'s timing group passes on Intel macOS.** 3.13.8 made both timing tests assert
  that every timed call succeeded, which under the 6.6.9 pin's Intel-Mac clock stale-register bug (cyrius) failed two `ecdh.tcyr`
  assertions on ach; with the pin at 6.6.14 `ecdh` is 460/0 there, with flat medians.
- **`lazy_init_race.tcyr` and `cbank_main_lane.tcyr` fork per trial on macOS again.** 3.13.6 ran
  their cold trial in-process off Linux because a thread created in a `fork()` child died of
  SIGSEGV on arm64 macOS; cyrius 6.6.13 (I6) fixed that, and with the pin ≥ 6.6.13 Linux and macOS
  fork a fresh process per trial / group (Windows, with no fork, runs one cold trial in-process).
  The same two files built with 6.6.9 on ecb: 6 of 6 trials crashed. And the skip gate now says the
  truth: it read `THREADS_CONCURRENT == 0` with a comment that x86 macOS, Windows and agnos "run a
  thread body inline". **On Windows that is false** — `thread_create` is `CreateThread` and the
  threads run beside main (cass: a body waiting for a store main makes after `thread_create`
  returns sees it; create returns in 0 ms), yet the 6.6.14 stdlib sets `THREADS_CONCURRENT = 0` in
  `lib/thread_win.cyr` (drafted for the cyrius integrator). The new `tests/threads.cyr`
  (`test_threads_concurrent()`) measures a 0 instead of trusting it (the probe touches no sigil
  state), so Windows runs `lazy_init_race`'s 8-thread cold trial — green on cass, and red there
  with `_sigil_once_claim` mutated to a check-then-set — and x86 macOS, which does run bodies
  inline (ach: create returns after the body's full 2 s), skips.
- **`mldsa_kat.tcyr` no longer hangs where thread bodies run inline.** Its zetas-race group
  releases two workers from a spin barrier and had no concurrency gate: on x86 macOS the first
  worker ran inline at `thread_create` and spun for ever, so the file was killed at the 900 s limit
  on ach (3.13.7 and 3.13.8; 0.5 s on Linux). That group now skips where
  `test_threads_concurrent()` is 0; the six-worker keygen / sign / verify group has no barrier and
  runs everywhere (ach 40/0).
- `agnosys`, `capture_bounded`, `fd_hygiene` and `verify_hardening` now say the truth off Linux:
  macOS has no `/bin/true` / `/bin/false` (so "a zero exit is Ok" failed on ecb and ach and the
  `/bin/false` rows passed because the binary was missing) — they take `/usr/bin/<tool>` where it
  exists; on Windows the rows that need a child process (refused there by design), a directory
  opened as a file, a read error on a write-only handle, POSIX mode bits (`_sv_store_file_safe`
  documents it skips Windows) or LUKS / `tpm_seal` staging (refused there since this release)
  assert the refusal or print a SKIP; and Intel macOS extends a file to the end of a write whose
  source is unmapped although `write(2)` returns EFAULT (a 10-byte file is 74 bytes after
  `write(fd, 1, 64)` = -14), so `fd_hygiene` checks the good write's bytes and the length per
  kernel. `secureboot_tools` records its cwd from `$PWD` where there is no `/proc/self/cwd`,
  and reads `/proc/self/cwd` with `xreadlink`: the bare `sys_readlink` it used is undefined on
  PE (so it was the one test of the twelve above that never ran on cass) and takes four
  arguments on agnos. On Windows `sys_chdir` is a stub (-1), so the move-into-the-planted-dir
  rows SKIP by name, and the resolver row asserts this release's contract there — no tool
  resolves, the trusted tool dirs being drive-relative (cass 23 / 0; it did not compile before).
- `ed25519.tcyr` fails cleanly when its RFC 8032 TEST 1024 fixture (`tests/data/`, read by
  relative path) is missing: it signed through a null message and died of SIGSEGV, losing every
  later group. The fixture-dependent rows now run only when it loaded.
- `cyrius fmt` on the five test files it flagged (whitespace only); every src / test / bench /
  fuzz / program file passes `cyrius fmt --check`.
- Suite **3247/0 across 84 files** on x86_64 at the final code, pinned 6.6.14
  (`state-sync.sh --write --count`, and a per-file exit-code loop: 84 of 84 exit 0); fuzz 25/0;
  `check.sh` 93 passed, 0 failed. It was 3243 before the review pass's +4 (`errno_peer`,
  `subprocess_tree`), and 3229/0 across 83 files at 3.13.8 under 6.6.9.

### Verification

- **Cross-host, toolchain 6.6.14, at the final code.** Every `.tcyr` (all 84, the two that include
  `dist/sigil.cyr` too) cross-built locally with 6.6.14's compilers for the target —
  `cycc_aarch64` (pi), `CYRIUS_MACHO_ARM=1 cycc_aarch64` (ecb, each binary ad-hoc signed there),
  `CYRIUS_MACHO=1 cycc` (ach), `CYRIUS_TARGET_WIN=1 cycc` (cass; `errno_peer` does not compile
  for PE — `SYS_FCNTL`, the tracked exception) — and run on the host with `tests/data/` beside it
  and a 900 s limit:

  | Host | files exit 0 |
  |---|---|
  | pi (Raspberry Pi 4, aarch64 Linux) | **84 / 84** |
  | ecb (Apple M5 Pro, arm64 macOS) | **84 / 84** |
  | ach (Intel, x86_64 macOS) | **84 / 84** |
  | cass (Windows, PE) | **83 / 83** |

  3.13.8 at 6.6.9 was pi 83 / 83, ecb 80 / 83, ach 74 / 83, cass 72 / 81 (CHANGELOG `[3.13.8]`
  Verification). `ecdh` 460/0 (its timing group included: flat medians, ach P-256 3.86 ms for
  every d), `ecdsa_sign` 90/0, `ecdsa_sign_timing` 142/0, `ecdsa_p256` / `ecdsa_p384` /
  `ecdsa_concurrent` green on all four. Getting there took the test fixes above; the first 6.6.14
  pass (before them) left `agnosys`, `fd_hygiene` and `mldsa_kat` (hung at the barrier, killed at
  900 s) red on ach, `agnosys`, `capture_bounded`, `fd_hygiene` and `verify_hardening` red on
  cass, and nothing else on any host but `ed25519`, which reads `tests/data/` by relative path that
  pass did not ship. `rooted_paths` on cass with the plants: 26/0.
  **The review pass** changed 14 test binaries — the eleven first users of `tests/scratch.cyr`,
  `rooted_paths`, `errno_peer` and `subprocess_tree` — plus `fuzz_integrity`; those were rebuilt and
  re-run on all four hosts, every one exit 0 (cass: `secureboot_tools` 23 / 0, compiling for PE
  for the first time, which is the 83rd file; `errno_peer` stays PE-less). Every other `.tcyr`
  binary is byte-identical to the previous pass's on each of the five targets (70 per target,
  by `cmp`), so the table holds at the final code. `scripts/cass-rooted-paths.sh`:
  unplanted 22 / 0, planted 26 / 0. **A correction to 3.13.8's Verification:** the concurrency
  tests passing on every host show that the 128 / 160 KB burns fit worker-thread stacks on Linux,
  ecb and cass, whose threads are real — not on ach, which runs thread bodies inline on the main
  stack.
- **Constant-time evidence, repeated on a 6.6.14 build:** the same conditional-branch counts as
  3.13.8's 6.6.9 table for every `_ect_*` / `_ecdh_*` / `_ecs_sign_*` function and both signer
  wrappers on both architectures, and the engine's core functions compile to the same
  instructions (audit §R1).
- **The bundle.** A bundle-only consumer (the 26 `sigil.deps` leaves + `dist/sigil.cyr`, running
  RFC 5903 ECDH, fresh CSPRNG key pairs agreeing both ways on both curves, an RFC 6979 signature,
  the RFC 5869 A.1 HKDF-extract PRK, and `agnosys_rooted_paths_untrusted()` per target with
  `tpm_available()` 0 on Windows) builds with 6.6.14 for x86_64 Linux, aarch64 Linux, agnos, PE,
  x86_64 Mach-O and arm64 Mach-O with 0 undefined, and prints `BUNDLE OK` on x86_64, the pi, ecb,
  ach and cass.
- `dist/` regenerated under 6.6.14 after the version bump: all 14 bundles, each profile on its
  own, after `cyrius fmt`; a second pass is byte-identical. Against 3.13.8's bundles, `sigil.cyr`
  and `sigil-tpm.cyr` carry the rooted-path guards and `sigil-secureboot.cyr` / `.deps` the
  profile change; every bundle's `# Version:` header moves; `dist/sigil-tpm.deps` gains `sys`.
- `cyrius doc --check dist/sigil.cyr`: 880 documented, 0 undocumented (3.13.8's 879 +
  `agnosys_rooted_paths_untrusted`); `sigil-ecdsa` 133 / 0, `sigil-x509` 203 / 0,
  `sigil-authenticode` 230 / 0, `sigil-tpm` 61 / 0, `sigil-secureboot` 104 / 0, `sigil-hmac`
  42 / 0, `sigil-hkdf` 48 / 0, `sigil-sha` 40 / 0, `sigil-aes` 29 / 0, `sigil-mldsa` 167 / 0,
  `sigil-ed25519` 52 / 0, `sigil-argon2` 27 / 0, `sigil-chacha` 20 / 0.
- `state-sync.sh --check` clean; every src / test / bench / fuzz / program file passes
  `cyrius fmt --check` and `cyrius lint` (src, programs) under 6.6.14.
- The faithful CI run (`cyrius-tools/sibci.sh`: a clean `git archive` of the commit, a throwaway
  `CYRIUS_HOME` holding a copy of the 6.6.14 slot and an empty dep cache, every `ci.yml` step under
  GitHub's shell semantics): **17 ok, 0 failed, 0 skipped** — build + smoke, `deps --verify` (40),
  the `.tcyr` suite (84 passed, 0 failed), lint, `state-sync --check`, the bundle doc gate (880 / 0)
  and the thirteen profile drift checks, the benchmark job, fuzz (3 / 0) and the security scan
  (with its new fixed-`/tmp` check). Again after the review pass, at 90e3668: **17 / 0 / 0**, with
  the fuzz job's real exit statuses and the security scan's bare-`sys_*` and single-line-exemption
  `/tmp` checks — both runs on the post-tag tree while it still read 3.13.8.

## [3.13.8] - 2026-10-02

⛔ **Tag this release before cyrius 6.6.15 is tagged** — cyrius 6.6.15 folds it as
`lib/sigil.cyr` and builds native TLS 1.2 ECDHE on secp256r1 / secp384r1 on the new ECDH API.
Constant-time ECDH on P-256 and P-384 (new, additive), and **two security fixes**: ECDSA signing
ran its secret nonce and private key through variable-time arithmetic (it now runs on the same
constant-time engine), and — found by the review of this release's first draft — every signature
left its nonce k in dead stack and in a vector register. Signatures are byte-identical (RFC 6979
KATs). The toolchain pin stays **6.6.9** pending the maintainer's call (roadmap: under it,
`ecdh.tcyr`'s two timing-success assertions fail on Intel macOS because of cyrius's Intel-Mac clock stale-register bug). Audit: [`docs/audit/2026-10-02-3.13.8-ct-ecdh-ecdsa-sign-audit.md`](docs/audit/2026-10-02-3.13.8-ct-ecdh-ecdsa-sign-audit.md).
Decision record: [ADR 0009](docs/adr/0009-constant-time-ec-engine-for-secret-scalars.md);
invariant: [architecture note 004](docs/architecture/004-secret-ec-scalars-run-on-ec-ct.md).

### Security

- **HIGH — ECDSA P-256 / P-384 signing leaked timing that depends on the secret nonce and the
  private key.** `ecdsa_p256_sign` / `ecdsa_p384_sign` (and every caller: the `*_sign_der`
  wrappers, the Authenticode ECDSA signer, cyrius's native-TLS CertificateVerify) computed
  R = k·G on the Montgomery ladder of `ecdsa_p256.cyr` / `ecdsa_p384.cyr`, whose field
  arithmetic is the verify path's: conditional final subtracts in `fp_p256_add` / `fp_p256_sub`
  and the Solinas reduction, carry fix-ups written as `if` in `u256_mul_full` (Karatsuba
  corrections included), `u384_add` / `u384_sub` / `u384_mul_full`, early-exit `u*_cmp`, and on
  aarch64 two value-dependent branches per 64×64 product in `_nmul64_hi_sw`. k·G's affine
  conversion inverted a secret-derived Z on the same arithmetic, and k^-1 mod n and r·d mod n
  ran on `fn_p256_inv` / `fn_p256_mul` (a bit-serial long-division reduction with a conditional
  subtract per bit). The 3.13.0 fixed-length k_hat and the 3.13.1 blinded ladder input removed
  the coarse leaks (bitlen(k), the Z = 1 operand), not these; the 3.7.0 and 3.7.17 audits had
  recorded the field arithmetic as a known INFO residual. Measured on the 3.13.7 entry point: a
  fixed-vs-random-scalar Welch t-test separates k = 1 from random k at **|t| = 6.3 with 400
  samples** (dudect's threshold is 4.5); the 3.13.8 engine measures **|t| = 0.7 at 1200**.
  Nonce-dependent timing is the Minerva / TPM-Fail / LadderLeak class: a few biased bits per
  signature over many timed signatures recover the private key by lattice reduction. Present
  since signing shipped (3.5.9). **Fix:** every secret operation — k·G, its affine conversion,
  k^-1, r·d, e + r·d — runs on the new constant-time engine (below); the RFC 6979 candidate test
  (1 <= k <= n-1) is computed without a branch and only its verdict is branched on.
- **MEDIUM — after a signature, the nonce k was left in dead stack and in a vector register.**
  After `ecdsa_p256_sign` returned, all eight 32-bit words of k lay ~42.7 KB below the caller and
  words 0–3 again at 212–224 bytes; with k and the published (r, s), d = r^-1(s·k − e), so any
  read of dead memory (an uninitialised-memory disclosure, a core dump, swap) recovers the key
  from one signature. Pre-existing — 3.13.7 leaves the same class (17 / 30 words of k and d,
  P-256 / P-384, under the new test) — but this release's first draft claimed it covered. Causes:
  `hmac_sha256` / `hmac_sha384` never wiped their SHA context or inner hash, and the context's
  final state IS the MAC (in the RFC 6979 HMAC_DRBG, k; in HKDF, a derived key);
  `sha384_finalize` kept the SHA-512 output in its scratch; the SHA-NI compress left the state in
  xmm1 / xmm2 / xmm7, its scratch and edx; the signers burned 8 KB of a call tree that reaches
  ~82 KB (P-256) / ~115 KB (P-384) because the DRBG / HMAC / SHA scratch is banked 64 ways; and
  the burn ran before the signer's own `secret var` epilogue, which saves rax / rdx / r8 / xmm0 /
  xmm1 below its frame after its wipe and never clears them (a cyrius codegen defect, drafted for
  the cyrius integrator; [architecture note 005](docs/architecture/005-secret-var-epilogue-spills-registers.md)).
  **Fix:** both HMACs wipe their context and inner hash and `sha384_finalize` its scratch; the
  SHA-NI block clears xmm0–xmm7, its scratch and edx, the AES-NI blocks xmm0; each signer is a
  plain wrapper that burns 128 KB / 160 KB after a callee holding the `secret var` block has
  returned. Audit §F4.

### Added

- **`src/ec_ct.cyr` — a constant-time P-256 / P-384 engine for secret scalars.** Generic over
  the limb count, so one implementation serves both fields and both scalar fields:
  Montgomery arithmetic (CIOS multiply; add / subtract / final subtract computed both ways and
  selected by mask; carries and borrows as bit arithmetic on the operands' top bits, never a
  comparison), homogeneous projective points with the complete Renes–Costello–Batina formulas
  for a = -3 (no operand-dependent special case anywhere), a fixed 4-bit window over every
  window of the scalar with a full-table masked lookup, and Fermat inversion with the public
  exponents p - 2 / n - 2. Every conditional branch the compiler emits for it (x86_64 and
  aarch64, checked by disassembly with `CYRIUS_SYMS`) is a loop bound, a public exponent bit
  or a public verdict. Per-call stack state only (no `cbank()`); public entry points clear the
  dead stack their callees used.
- **ECDH on P-256 and P-384 — `src/ecdh.cyr`.** All byte strings big-endian (SEC 1 §2.3); each
  returns 0, or -1 with every output zeroed:
  - `ecdh_p256_keygen(rnd, rnd_len, priv_out, pub_out)` — rnd: at least `ECDH_P256_RAND_LEN`
    (40) bytes from a CSPRNG, of which exactly the first 40 are used; priv_out (32 B) =
    d = (c mod (n - 1)) + 1 (FIPS 186-5 A.2.1: len(n) + 64 bits, bias < 2^-64, no rejection
    loop); pub_out (65 B) = 0x04 ‖ X ‖ Y of d·G. -1 when rnd_len < 40. rnd is read in full
    before either output is written, so priv_out / pub_out may alias it.
  - `ecdh_p256_shared(priv, peer_pub, peer_pub_len, secret_out)` — secret_out (32 B) = x(d·Q),
    the TLS premaster (RFC 8422 §5.10, SP 800-56A Z). -1 unless peer_pub is exactly 65 bytes,
    starts 0x04, has X, Y < p and lies on the curve (SP 800-56A §5.6.2.3.3 full validation;
    compressed / hybrid / infinity encodings refused), unless priv is in [1, n - 1], or if d·Q
    is the identity. Every input is read before secret_out is written, so it may alias priv or
    peer_pub.
  - `ecdh_p384_keygen` / `ecdh_p384_shared` — the same at 48-byte scalars, 97-byte points,
    56 random bytes (`ECDH_P384_RAND_LEN`).
  - Length constants `ECDH_P{256,384}_{RAND,PRIV,PUB,SECRET}_LEN`.
  Constant-time in the random input and the private key. Thread-safe (no shared mutable
  state; tested from 8 threads).

### Changed

- **`pt_scalarmul_secret` / `pt384_scalarmul_secret` moved to `src/ec_ct.cyr` and run on the
  engine.** Same names and arguments; they now return the result with Z = 1 (affine), or the
  point at infinity, so a caller needs no further field operation on a secret-derived Z. The
  input point must be public (the generator or a peer's key).
- **`_nmul64_hi_sw` (`src/mul64.cyr`, every non-x86 target) is branch-free.** The three 32-bit
  column terms are summed in one word; the two `if` carry fix-ups are gone. Same results
  (`bignum.tcyr`'s 17-pair cross-check against bayan's `_mul64`, now also run on the pi and
  ecb).
- `scripts/check.sh` builds into a private `mktemp -d` directory under `$TMPDIR` instead of
  fixed `/tmp/sigil_{t,b,f}_$$` names (predictable names in the shared `/tmp`).
- The verify modules' headers and the ladder comments now say what is true: nothing in
  `ecdsa_p256.cyr` / `ecdsa_p384.cyr` is constant-time, and nothing there may be handed a secret.
  Through 3.13.7 the roadmap's scatter-store item said the signing nonce "stays on the CT
  ladder"; it did not.
- **The signers are wrappers.** `ecdsa_p256_sign` / `ecdsa_p384_sign` (same signatures, same
  output) call `_ecs_sign_p256` / `_ecs_sign_p384`, which hold the secret block, and then burn
  `_ECS_BURN_P256` / `_ECS_BURN_P384` (128 / 160 KB). `_ect_burn_stack` now covers any size
  (non-tail recursion over 16 KB frames) with 8-byte stores, so the larger burn costs no signing
  time; ECDH's 8 KB is the named `_ECDH_BURN`.
- **HMAC-SHA256 / HMAC-SHA384 wipe their SHA context and inner hash**, and `sha384_finalize` its
  scratch, through the new `_sigil_wipe64` (`src/crypto_scratch.cyr`, 8-byte stores). The exit
  wipes cost less than the byte-loop memsets they replace: a short HMAC-SHA256 went from
  ~1.90 µs to ~1.67 µs.
- **The SHA-NI compress and the AES-NI block functions clear the vector registers they used**
  (and SHA-NI its scratch state and edx) before the asm block ends; `sha256_64kb_ni` is unchanged
  within noise.
- **`_ecs256_inited` / `_ecs384_inited` are kept.** They held the 3.13.7 signer's lazy init and an
  ecosystem test reads them (abaco `tests/test_ccy_tls.tcyr`); they now live in `src/ec_ct.cyr`
  and are set to 2 when the engine's init for the curve publishes, so that snapshot still
  compiles and still sees the init. New code reads `_ect256_inited` / `_ect384_inited`.
- `tests/tcyr/batch_parallel.tcyr` and `tests/bcyr/batch_parallel.bcyr` write per-run files under
  `$TMPDIR` (else `$TEMP` / `$TMP`, else `/tmp`) with an unpredictable name and remove them — they
  wrote fixed names in the shared `/tmp` and left them behind. `batch_parallel` now also passes on
  cass, where `/tmp` does not exist. Eleven more test files and one fuzz harness have the same
  class; named for the maintainer in the roadmap.

### Removed

- `_p256_khat`, `_p384_khat`, `_p256_blind_point`, `_p384_blind_point` (private) — the 3.13.0 /
  3.13.1 mitigations for the variable-time ladder; nothing secret runs on that ladder any more.
- `_ecs_addmod_n_p256`, `_ecs_addmod_n_p384`, `_p256_scrub_secret_lanes`,
  `_p384_scrub_secret_lanes` and the banked `_ecs256_R` / `_ecs384_R` / `_ecs256_G` / `_ecs384_G`
  (private) — signing keeps its secrets in per-call `secret var` blocks now, so there are no
  banked buffers left to scrub.
- `_ecs256_init` / `_ecs384_init` (private) — the old signer's lazy init; `_ect256_init` /
  `_ect384_init` build what signing needs. (Their flags `_ecs256_inited` / `_ecs384_inited` are
  kept, see Changed.) A survey of every `.cyr` / `.tcyr` / `.bcyr` / `.fcyr` under `~/Repos`
  outside sigil and vendored copies found no other use of any removed symbol.

### Performance

`tests/bcyr` on the x86_64 dev host, same toolchain, A/B against a 3.13.7 build (rows
`v3.13.8-ct-ecdh` and `v3.13.8-baseline-3.13.7` in `benches/history.csv`):

| | 3.13.7 | 3.13.8 |
|---|---|---|
| `ecdsa_p256_sign` | 13.275 ms | **2.738 ms** (4.8x) |
| `ecdsa_p384_sign` | 30.133 ms | **7.896 ms** (3.8x) |
| `ecdsa_p256_verify` / `ecdsa_p384_verify` | 9.803 / 23.490 ms | 9.631 / 23.580 ms (unchanged code; noise) |
| `ecdh_p256_keygen` / `ecdh_p256_shared` | — | **2.565 / 2.554 ms** |
| `ecdh_p384_keygen` / `ecdh_p384_shared` | — | **7.181 / 7.481 ms** |

Every other `sigil.bcyr` row is within noise (an apparent +18% on `mldsa65_verify` in one pass
re-measured at 1.99–2.00 ms in both builds, interleaved).

The engine's Montgomery multiply is ~0.4 µs against ~1.35 µs for the verify path's
`fp_p256_mul`.
On aarch64 the high half of each product is the software form: ecb (Apple M5 Pro) runs ECDH
P-256 shared in ~4.8 ms, the pi (Cortex-A72) in ~41.7 ms (where the 3.13.7 signer's scalar multiply
took 97.5 ms and the engine's takes 45.7). Two further levers are named for the
maintainer in the roadmap (a constant-time fixed-base comb for k·G / d·G, ~4x on keygen and
signing; an aarch64 `UMULH`).

**After the review fixes** (interleaved A/B against the first draft, same toolchain and host,
rows `v3.13.8-review-fix` in `benches/history.csv`): signing and ECDH unchanged within noise
(`ecdsa_p256_sign` 2.792 → 2.774 ms, `ecdsa_p384_sign` 7.924 → 7.972 ms, the four ECDH rows
within ±0.7%) — the 128 / 160 KB stack burns with 8-byte stores cost what the 8 KB byte-loop burn
did; `hkdf_extract` 1.917 → **1.727 µs** (−10%: the HMAC exit wipes moved to 8-byte stores);
`sha256_64kb_ni` and the AES-GCM rows within noise.

### Tests

- New `tests/tcyr/ecdh.tcyr` (460 assertions): RFC 5903 §8.1 / §8.2; **all 25 + 25 NIST CAVP
  "KAS ECC CDH primitive" vectors** (Z, and QIUT = dIUT·G); 6 OpenSSL 3.6.5 cross-check vectors
  (sigil keygen from fixed input; OpenSSL loads the private key, recomputes the same public key,
  and `pkeyutl -derive` agrees in both directions); keygen at the FIPS 186-5 reduction edges
  (all-zero, all-0xFF, c = n - 2, n - 1, the largest c mapping to n - 1), determinism, short /
  long input, 16 random pairs agreeing both ways; every peer-key refusal (lengths 0 / 1 / 33 /
  64 / 66, SEC 1 infinity, prefixes 0x00 / 0x02 / 0x03 / 0x05 / 0x06 / 0x07, off-curve, (0, 0),
  x or y = p and 2^bits - 1, and the x = p **non-canonical encoding of the valid point with
  x = 0**, and — added after review — the y = 1 + p encoding of the valid point (x1, 1), the only
  vector that isolates the y < p check: it satisfies the curve equation mod p, so with that check
  deleted the suite used to stay green), each checked to zero the output; the private-scalar
  range (0, n, n + 1, 2^bits - 1 refused; 1, 2, n - 1 exact); valid edge points (x = 0, y = 1,
  -Q); an output buffer that is also an
  input (secret_out == priv, == peer_pub, priv_out == rnd: red on a draft that zeroed secret_out
  before reading its inputs); 8 concurrent callers against the
  serial results (and every worker ran); a dead-stack scan that no limb of the private key survives a keygen or a derive
  (mutation-proven: red with the stack wipe removed or pointed at the wrong end) — widened after
  review to 64 KB instead of exactly the 8 KB the burn covers, with a `secret var` function called
  after each entry point so a register still holding a secret is spilled into the scanned region,
  and a check that nothing the call wrote survives past the burn (red with a 1 KB burn: 117–138
  words; the limb scan alone was blind to the burn, because d's limbs only ever sit in the
  `secret var` block); and a timing
  smoke check (medians for d = 1, 2^k, 0x55…, n - 1 within [0.75, 1.33], every timed derive
  checked to have succeeded).
- **The timing groups fail when a timed call fails.** On ach (x86_64 macOS) under the 6.6.9 pin,
  `clock_now_ns` writes through a stale `rdx` (cyrius's Intel-Mac clock stale-register bug, fixed in 6.6.10); in the ECDH timing
  helper `rdx` held the peer key, so the clock read overwrote it, every timed derive was a
  refusal (~15 µs) and the band check passed on four refusals. Both timing tests now assert that
  every timed call returned 0 (`ecdh.tcyr` +2, `ecdsa_sign_timing.tcyr` +2). The library is not
  affected; the pin is the cause (roadmap).
- `ecdsa_sign_timing.tcyr` rewritten for the engine: `pt_scalarmul_secret` against the reference
  ladder for the old edge scalars and random ones (Z = 1 checked), the RFC 6979 KATs, and two
  timing groups — the scalar multiply, and the whole signing core with chosen (k, d) = (1, 1)
  vs (n - 1, n - 1), which covers k^-1 and r·d (142 assertions). The k_hat and blinding groups
  went with the helpers they tested.
- `tests/tcyr/ecdsa_sign.tcyr` (82 → 90) gains, after review: a "zeroisation" group — after each
  signer returns, and a `secret var` function is called so a register still holding k is spilled
  into the scanned region, no 32-bit word of k or d, plain or byte-swapped, at any byte offset of
  192 KB of dead stack (red: 21 / 24 words on the first draft, 17 / 30 on 3.13.7, 4 with only the
  SHA-NI clear removed), and nothing the signer wrote survives between its burn and 192 KB (red
  with 64 / 96 KB burns); an "HMAC" group — neither HMAC leaves its context state, SHA-384's
  finalize scratch or the inner hash in 96 KB of dead stack (red without the wipes: 3 / 4); and
  the two kept init flags.
- A live randomized cross-check outside the suite: 100 random key pairs (50 per curve) from
  sigil's keygen against OpenSSL-generated peers — 0 mismatches.
- `tests/bcyr/sigil.bcyr`: four ECDH rows.
- Suite **3229/0 across 83 files** on x86_64 at the final code (2797 at 3.13.7;
  `state-sync.sh --write --count`, and a per-file exit-code loop: 83 of 83 exit 0); fuzz 24/0;
  `check.sh` 92 passed, 0 failed.

### Verification

- **Cross-host, toolchain 6.6.9, at the final code.** Every `.tcyr` (all 83, the two that include
  `dist/sigil.cyr` too) cross-built locally for the target — `cycc_aarch64` (pi),
  `CYRIUS_MACHO_ARM=1 cycc_aarch64` (ecb, each binary ad-hoc signed there), `CYRIUS_MACHO=1 cycc`
  (ach), `CYRIUS_TARGET_WIN=1 cycc` (cass; `errno_peer` and `secureboot_tools` do not compile for
  PE) — and run on the host with a 900 s limit:

  | Host | files exit 0 | non-zero (all also non-zero on the first draft and on 3.13.7) |
  |---|---|---|
  | pi (Raspberry Pi 4, aarch64 Linux) | 83 / 83 | — |
  | ecb (Apple M5 Pro, arm64 macOS) | 80 / 83 | agnosys, random, secureboot_tools |
  | ach (Intel, x86_64 macOS) | 74 / 83 | agnosys, audit_log, fd_hygiene, mldsa_kat (900 s limit), random, secureboot_tools, verify, verify_hardening; and `ecdh` 458/2 — its two "every timed derive succeeded" assertions, cyrius's Intel-Mac clock stale-register bug under the 6.6.9 pin (460/0 built with cycc 6.6.14, flat medians) |
  | cass (Windows, PE) | 72 / 81 | agnosys, capture_bounded, fd_hygiene, policy_hardening, security, sigil, trust_hardening, verify, verify_hardening |

  `batch_parallel` now passes on cass (it was non-zero there on the first draft and on 3.13.7:
  `/tmp` does not exist on Windows). `ecdh` 460/0, `ecdsa_sign` 90/0 and `ecdsa_sign_timing`
  142/0 on the pi, ecb and cass, and `ecdsa_sign` / `ecdsa_sign_timing` on ach — so the 192 KB
  nonce scan, the 64 KB ECDH scan, the register-spill probes and both survives-past-the-burn
  checks hold on aarch64 Linux, both macOS ABIs and Win64. On cass the two burn checks first
  found 1–6 words: the PE prologue's stack probe, which writes each new page's own address into
  it; they now skip a word equal to its own address. The concurrency tests (`ecdsa_concurrent`,
  `concurrent_tls_handshake`, `banking_concurrent`, `tee_verify_concurrent`) pass on every host,
  so the 128 / 160 KB burns fit worker-thread stacks. `bignum.tcyr`'s fallback cross-check
  passes on the pi and ecb with the branch-free `_nmul64_hi_sw`.
- **Constant-time evidence, mechanical:** every `_ect_*` / `_ecdh_*` / `_ecs_sign_*` function and the
  two signer wrappers in a 6.6.9 build (x86_64 `cycc` and `cycc_aarch64`, `CYRIUS_SYMS` +
  objdump / llvm-objdump) has exactly the conditional branches its source accounts for — loop
  bounds, the public exponent bit, a pointer comparison, public sizes, public verdicts, and the
  compiler's `secret var` wipe loop; the point formulas and the wrappers have none (table in the
  audit, §F2).
- **The bundle.** A bundle-only consumer (the 26 `sigil.deps` leaves + `dist/sigil.cyr`, running
  RFC 5903 ECDH, fresh CSPRNG key pairs agreeing both ways on both curves, an RFC 6979 signature
  and the RFC 5869 A.1 HKDF-extract PRK) builds with 6.6.9 for x86_64 Linux, aarch64 Linux, agnos,
  PE, x86_64 Mach-O and arm64 Mach-O with 0 undefined, and prints `BUNDLE OK` on x86_64, the pi,
  ecb, ach and cass — rerun at the final code.
- `dist/` regenerated after the review fixes: all 14 bundles, each profile on its own, after
  `cyrius fmt`; a second pass is byte-identical; the `.deps` sidecars are unchanged. `ec_ct.cyr`
  is in `sigil.cyr`, `sigil-ecdsa.cyr`, `sigil-x509.cyr` and `sigil-authenticode.cyr`; `ecdh.cyr` in
  `sigil.cyr` and `sigil-ecdsa.cyr`; `secureboot` and `tpm` hold none of the changed modules.
- `cyrius doc --check dist/sigil.cyr`: 879 documented, 0 undocumented (875 + the four ECDH
  functions); `sigil-ecdsa` 133 / 0, `sigil-x509` 203 / 0, `sigil-authenticode` 230 / 0,
  `sigil-hmac` 42 / 0, `sigil-hkdf` 48 / 0, `sigil-sha` 40 / 0, `sigil-aes` 29 / 0.
- `state-sync.sh --check` clean.

## [3.13.7] - 2026-10-02

⛔ **Tag this release before cyrius 6.6.14 is tagged** — cyrius 6.6.14 folds it as
`lib/sigil.cyr` and switches its trust-bundle install to the new decode. One library fix,
recorded by the cyrius 6.6.13 I2 review, and a `check.sh` repair. Public API additive (two new
functions); nothing existing changes behaviour. The toolchain pin stays **6.6.9**.
Audit: [`docs/audit/2026-10-02-3.13.7-pem-trust-bundle-audit.md`](docs/audit/2026-10-02-3.13.7-pem-trust-bundle-audit.md).

### Fixed

- **One malformed block no longer costs a whole trust bundle.** `pem_decode_certs_into` is
  all-or-nothing: an unmatched BEGIN or one bad-base64 block anywhere failed the entire input.
  That is right for an attestation chain, which needs every certificate, and wrong for a trust
  bundle — an OS store of ~120–150 independent roots — where cyrius's native TLS then installed
  **zero** roots (6.6.13 at least counted them: `tls_native_ca_skipped` reported every block).
  On Arch's 121-block `/etc/ssl/cert.pem` with one corrupted block, the strict decode returns -1;
  the new decode returns 120 and reports 1 skipped. New, for trust bundles:
  - `pem_decode_certs_lenient_into(pem, pem_len, out_chain, max_certs, der_pool, der_pool_size,
    out_skipped)` — the strict decode's layout and pool; a malformed block is skipped and
    counted, every other block decodes in order. Returns the number decoded (`>= 0`; 0 when
    nothing decodes) and writes the number skipped through `out_skipped` (may be 0).
  - `pem_count_cert_blocks(pem, pem_len)` — the BEGIN-marker count that walk visits, for sizing
    `out_chain`: every non-negative return has `decoded + skipped ==` this count.

  After a failed block the walk resumes at the **next BEGIN**, never after the END it ran into:
  given an unmatched BEGIN, the strict decode walks on to the next block's END and fails on the
  BEGIN text inside, and a decode that resumed there would lose that next certificate too. Every
  decoded entry is exactly what the strict decode produces for that block alone — no entry is
  assembled across a block boundary. Keep the strict decode wherever a SPECIFIC certificate is
  wanted (cyrius's `tls_native_set_client_cert` takes the first block as the leaf): skipping a bad
  first block there would silently hand back the next certificate.

### Changed

- ⚠ **Capacity is not malformation.** The lenient decode returns -1 (with `out_skipped` 0) for a
  bad argument or when a **well-formed** block finds no entry or no pool space; a skipped block
  takes neither, whatever its size. When the pool runs out partway through a block, a
  validate-only walk decides which it was. Room never runs out with `max_certs >=
  pem_count_cert_blocks(...)` and `der_pool_size >= pem_len`.
- `_pem_b64_decode` is now a wrapper over `_pem_b64_walk`, which adds a validate-only mode and
  reports a full output buffer (-2) apart from a malformed body (-1). The wrapper still returns -1
  for both, so the strict decode and `pem_decode_privkey` are unchanged.
- `scripts/check.sh` completes again. It runs under `set -e` and ran each fuzz harness as a bare
  `timeout 5 ...` then `rc=$?`, so the timeout exit (124) it was written to accept ended the
  script first: `fuzz_ed25519` takes ~11 s here, so every run on this box exited 124 with no
  summary, after the test and bench sections had passed. The bench loop had the same shape. Both now capture the
  status with `|| rc=$?`; the audit reports 91 passed, 0 failed (lock, 82 `.tcyr`, 5 benches,
  3 fuzz).
- README and the architecture overview name the two decodes and which callers each is for.
- `dist/` regenerated: all 14 bundles (`sigil.cyr` and `sigil-x509.cyr` carry the change, the
  other twelve only the version header); a second pass is byte-identical. `dist/*.deps`
  unchanged.

### Performance

Same box, 6.6.9, DCE builds, 100 decodes of the 121-block Arch store per run, 5–7 alternating
runs:

| Decode | 3.13.6 | 3.13.7 |
|---|---|---|
| `pem_decode_certs_into` (strict) | 2.66 ms | 2.66 ms |
| `pem_decode_certs_lenient_into` | — | 2.71 ms |

A first cut that searched for the next BEGIN inside every body cost +45 %; the walk now resumes
from the END after a block that decodes (a body that decodes holds no `-`, so no BEGIN can start
inside it) and rescans from the body only after a failure.

### Tests

- `tests/tcyr/pem.tcyr`: **39 → 158** assertions —
  - one bad-base64 block first / middle / last, and a certificate-sized block whose only defect is
    its last body byte;
  - an unmatched BEGIN first / middle / last, and a run of three at the tail;
  - every malformed-body kind (empty, excess padding, alphabet after padding, partial quad, bad
    byte) with a stray END between blocks; all bad; no BEGIN; empty input;
  - capacity edges: a malformed block before or after `max_certs` good ones takes no entry; one
    entry short is -1; a pool exactly the good DER survives a certificate-sized bad block between
    them; one byte short is -1; a full pool then a MALFORMED block is a skip, then a well-formed
    one is -1; entries past the count are untouched; every bad argument, and each argument check
    again on an input where nothing else returns -1 (no BEGIN, or every block malformed before a
    byte is written), so the check alone decides;
  - the survivors parse and chain-verify (`x509_verify_chain`);
  - an END sharing its dashes with the next BEGIN: the count and the lenient walk find both
    blocks, the strict decode still finds one (pinned, unchanged);
  - two BEGIN markers overlapping (a BEGIN whose closing dashes open the next): one block, and it
    is skipped — counted markers never overlap, so the walk and the count agree and
    `decoded + skipped == pem_count_cert_blocks` holds (the identity cyrius derives its
    skipped-root count from);
  - 400 generated bundles against a model: decoded entries in order, the skipped count, the block
    count, and the strict decode's answer.

  On 3.13.6 the file does not compile (`pem_decode_certs_lenient_into` and
  `pem_count_cert_blocks` are undefined). 17 mutants of the new code each turn it red (1 to 39
  failed assertions; two crash after their first failure): all-or-nothing on a bad block,
  resuming after the END on failure, an entry claimed before the block decodes, a full pool
  always skipped / always fatal, an unmatched BEGIN at the tail not counted, the END searched only
  once, the count stepping too far, the validate-only walk taking the writing path, a success
  resuming past its END, a skipped block consuming pool, an off-by-one entry check, an empty input
  counted as -1, the count stepping one byte past a match instead of 27, a skip resuming at the
  BEGIN + 1 instead of the body start, and the `max_certs <= 0` / `der_pool_size < 0` checks
  removed. (The last four were found green by review and are pinned by the overlapping-BEGIN group
  and the decide-alone argument checks.) The fixture buffer holds 8 of the largest block and its
  appender fails an assertion rather than write past it: the 400-bundle generator can build
  4,389 B and the buffer was 4,096 (the fixed seed peaks at 3,210 today).
- Passing on x86_64 Linux, the pi (aarch64), ecb (arm64 macOS), ach (x86_64 macOS) and cass
  (Windows PE), toolchain 6.6.9.
- Suite **2797/0 across 82 files** on x86_64 (2678 at 3.13.6); fuzz 24/0.

### Verification

- A bundle-only consumer (the 26 `sigil.deps` leaves + `dist/sigil.cyr`, calling both new
  functions and the strict decode) builds with 6.6.9 for x86_64 Linux, aarch64 Linux, agnos, PE,
  x86_64 Mach-O and arm64 Mach-O, 0 undefined, and runs correctly on x86_64, the pi, ecb, ach and
  cass.
- `cyrius doc --check dist/sigil.cyr`: 875 documented, 0 undocumented (873 + the two new).

## [3.13.6] - 2026-10-01

⛔ **Tag this release before cyrius 6.6.13 is tagged** — cyrius 6.6.13 folds it as
`lib/sigil.cyr`. Three repairs for the sigil-side causes of two issues cyrius filed on
2026-09-30 from an abaco 2.4.9 TLS study (`tls-first-use-thread-race`, and part (e) of
`tls-client-memory-and-alert-gaps`). Public API unchanged. The toolchain pin stays **6.6.9**.
Audit: [`docs/audit/2026-10-01-3.13.6-first-use-races-x509-root-algorithms-audit.md`](docs/audit/2026-10-01-3.13.6-first-use-races-x509-root-algorithms-audit.md).

### Fixed

- **First use from several threads at once no longer corrupts sigil's tables.** About 30
  lazily-built tables were guarded by a plain check-then-set flag stored last: the P-256 and
  P-384 constants, scratch and fixed-base combs, ECDSA signing, SHA-256's round constants, the
  PEM and X.509 OID tables, Authenticode's OIDs and the EFI signature tables. Two threads
  making their first call together both built them and each overwrote pointers the other was
  already using. Two TLS clients whose first connects overlapped failed every handshake, and
  the process stayed broken for every thread started later. Every one of them now builds under
  a 0 → 1 → 2 claim / publish (`_sigil_once_*` in `src/crypto_scratch.cyr`, the shape the AES,
  SHA-512, Ed25519 and ML-DSA NTT inits got at 3.13.1). The 15 lazily-allocated scratch
  pointers in the P-256 / P-384 field, scalar and affine code CAS-publish their pointer
  (`_sigil_lazy_scratch`). `p256_scalarmul_base` / `p384_scalarmul_base` no longer test the
  table flag against 0 themselves (under three states that reads a half-built table).
- **A worker making the process's first crypto call no longer kills the main thread.**
  `crypto_tls_main_init` ran on whichever thread arrived first. A worker that won had its own
  `CLONE_SETTLS` thread-local block replaced (wiping every other library's slots on it) and took
  bank 0. Meanwhile the main thread never got a block, and its first crypto call read
  thread-local storage through a null thread pointer: SIGSEGV. On Linux the calling thread's
  thread pointer now decides: a thread with a block is left alone and draws a lane, and only a
  thread with none — only ever the main thread — installs one and takes bank 0. The register is
  read with `TPIDR_EL0` on aarch64 and `rdfsbase` on x86, and only once `/proc/self/auxv`
  reports HWCAP2_FSGSBASE (`rdfsbase` without it is SIGILL); otherwise the test is tid == pid.
  This also stops sigil replacing a block the program itself installed on the main thread.
  macOS, Windows, agnos and cx do not reach thread-local storage through the thread pointer,
  cannot fault, and keep the first-caller behaviour. Calling `crypto_tls_main_init()` /
  `ecdsa_p256_warm()` / `ecdsa_p384_warm()` on the main thread before spawning workers is now
  optional (ADR 0007 amended; README, CLAUDE.md quirk #7 and the `*_warm` headers updated).
- **Seven trust-store roots that `x509_parse` refused now install.** It rejected any
  certificate whose OWN signature algorithm it could not verify, so 8 of the 121 roots in
  Arch's `/etc/ssl/cert.pem` never loaded:
  - four self-signed sha512WithRSAEncryption — Certum ×2, and D-TRUST BR / EV Root CA 2 2023,
    which are current roots;
  - three sha1WithRSAEncryption;
  - one ECDSA P-521.

  `sha512WithRSAEncryption` is now parsed and verified (a private
  `_rsa_pkcs1v15_verify_sha512`), so a chain whose links are SHA-512 — D-TRUST's 2023
  hierarchy — can verify at all.

### Security

- **SHA-1 signatures are parsed, never verified.** `sha1WithRSAEncryption` parses as
  `X509_SIG_RSA_SHA1` so that a root merely self-signed with SHA-1 can be a trust anchor, whose
  own signature RFC 5280 §6.1 never checks. `_x509_verify_link` refuses every SHA-1 link
  explicitly, and the test proves it with a genuine SHA-1 link signature. Authenticode mode 0
  (a pinned `db` certificate, trusted by byte-equality) now accepts a SHA-1-signed pinned
  certificate, as firmware does; the PE's own signature is still verified with its key.
- **ECDSA P-521 is still refused** at parse: sigil has no P-521 (see *Not in this release*).

### Changed

- `src/crypto_scratch.cyr` includes `lib/sys.cyr` (`sys_gettid` / `sys_getpid`, the no-FSGSBASE
  fallback). Every profile sidecar gains `sys`, and `syscalls` and `io` are now listed explicitly
  (`result` arrives through `io`). `dist/sigil.deps` is unchanged.
- `x509.cyr`'s unused `_xp_*` globals and their 24-byte allocation removed.
- CI's security scan fails on either check-then-set lazy-init shape (31 + 15 hits on 3.13.5,
  0 now).
- `dist/` regenerated: all 14 bundles; a second pass is byte-identical.

### Performance

Same box, same 6.6.9 pin, DCE builds, user CPU, minimum of 7 alternating runs against 3.13.5
rebuilt from its tag (the box ran at load 5–35, so averages are not used):

| Workload | 3.13.5 | 3.13.6 |
|---|---|---|
| 40 × `ecdsa_p256_verify`, main thread | 0.810 s | 0.810 s |
| 20 × `ecdsa_p384_verify`, main thread | 0.540 s | 0.540 s |
| 200k × SHA-256 (64 B) + 5k PEM/`x509_parse`, main thread | 0.190 s | 0.190 s |
| the same three, one worker only, main never does crypto | 0.790 / 0.540 / 0.190 s | 0.810 / 0.550 / 0.190 s |

The worker-only row is the only cost. Until the main thread's block exists, every `cbank()`
reads the thread pointer: 0–2 ticks of 10 ms here, up to +2.5%. One `crypto_tls_main_init()`
(or any sigil crypto) on the main thread removes it. On an x86 kernel without FSGSBASE that
read is two syscalls (~660 ns on this box). Before 3.13.6 that path was broken whenever two
workers reached it cold.

### Tests

- New `tests/tcyr/lazy_init_race.tcyr`. Eight cold threads per fresh (forked) process, released
  from a barrier, each make a first call:
  - SHA-256;
  - P-256 and P-384 verify, accept and reject;
  - PEM-decode plus `x509_parse` of a P-256 certificate.

  On 3.13.5, 6 of 6 trials gave wrong answers; now 0 of 6, stable over repeated runs. Serial
  targets skip it (x86 macOS, Windows and agnos have THREADS_CONCURRENT = 0), and arm64 macOS
  runs one in-process trial, because a forked child cannot create a thread there (cyrius 6.6.9;
  that crash reproduces with no sigil code at all).
- New `tests/tcyr/cbank_main_lane.tcyr`:
  - **Worker first, then main.** Both verify, the worker draws its own lane and main keeps bank
    0. On 3.13.5 the main thread was killed by signal 11.
  - **A block the program installed on main survives sigil's first use.** On 3.13.5 it was
    replaced.
  - **The hand-encoded thread-pointer read is pinned.** It reads 0 on a cold main, then main's
    block, then a worker's own.
  - The no-FSGSBASE fallback, forced locally: the first group passes and the other two skip.
- `tests/tcyr/x509_rsa.tcyr`: +18 assertions, all 18 failing on 3.13.5. They use generated
  SHA-512 and SHA-1 RSA chains, plus three real roots (D-TRUST BR 2023, TWCA, e-Szigno 2023
  P-521).
- Suite **2678/0 across 82 files** on x86_64 (2645 across 80 at 3.13.5); fuzz 24/0. The three
  changed files also pass on aarch64 (qemu and the pi), ecb and ach.

### Verification

- The bundle builds on six targets with the 6.6.9 toolchain from its `sigil.deps` leaves, with
  all 873 public functions address-taken (so reachable): x86_64 Linux, aarch64 Linux, agnos, PE,
  x86_64 Mach-O and arm64 Mach-O. 0 undefined, 0 errors.
- Each of the 13 profile bundles builds from its own sidecar leaves alone (x86_64, 6.6.9; all
  public functions reachable). The harness was proven to bite: without `thread_local` the `sha`
  profile is refused (4 reachable undefined functions).
- `cyrius doc --check dist/sigil.cyr`: 873 documented, 0 undocumented.

### Not in this release (named in the roadmap, awaiting the maintainer)

- **ECDSA P-521** — the one stock-store root still refused (e-Szigno TLS Root CA 2023). A new
  curve is a feature.
- **x86 kernels without FSGSBASE (before Linux 5.9)** — the main thread still installs a fresh
  block over one the program installed itself, as before 3.13.6.
- **`fork()` during a first-use build** — a child forked while another thread holds a lazy-init
  claim spins forever on that table if it uses it without exec (inherent to claim / publish; the
  five 3.13.1 inits already had it).

## [3.13.5] - 2026-09-30

⛔ **Tag this release before cyrius 6.6.12 is tagged** — cyrius 6.6.12 folds it as
`lib/sigil.cyr`. Two fixes, found during cyrius 6.6.12 (bite B13, items SA1 and SA4).
Public API unchanged. The toolchain pin stays **6.6.9**.

### Fixed

- **The eight errno names whose values differ on Darwin now carry the Darwin values
  there.** `src/sys_error.cyr` declared `ENOSYS`, `ENOTEMPTY`, `ENODATA`, `EOVERFLOW`,
  `EOPNOTSUPP`, `EADDRINUSE`, `ECONNREFUSED` and `ETIMEDOUT` with their Linux values on
  every target, and cyrius's macOS peer declares none of them, so sigil alone supplied them
  program-wide on macOS — to sigil and to every consumer that reads the names. Eight were
  wrong there: ENOSYS 38 (Darwin 78; 38 is `ENOTSOCK`), ENOTEMPTY 39 (66), ENODATA 61 (96;
  61 is Darwin's `ECONNREFUSED`), EOVERFLOW 75 (84), EOPNOTSUPP 95 (102), EADDRINUSE 98
  (48), ECONNREFUSED 111 (61), ETIMEDOUT 110 (60). Inside sigil, `sigil_err_from_errno`
  misclassified a real Darwin ENOSYS and every packed not-supported Err carried 38. They
  are now declared per target (`#ifdef CYRIUS_TARGET_MACOS`, BSD values from the macOS SDK
  `sys/errno.h`), the same move 3.13.3 made for `EAGAIN`. Every other name in `Errno`
  already has the same value on both. Linux, Windows and agnos values are unchanged.
- **A refused argv/envp alloc in the subprocess helpers is an Err, not a SIGSEGV.**
  `agnosys_run_capture_timeout` and `agnosys_run_checked_timeout` (`src/sys_util.cyr`)
  used both allocs unchecked, so a refused alloc was stored through address 0. Each alloc
  is now checked before the pipe and the fork (no fd leaks, no child starts) and returns
  `sigil_err_syscall_failed(ENOMEM, errmsg)`. The body only runs on POSIX targets; agnos
  and Windows refuse the call before it.

### Tests

- `tests/tcyr/errno_peer.tcyr`: one row per Darwin-divergent name on macOS and on Linux,
  the kernel's own `-ENOTEMPTY` for rmdir of a non-empty directory, and sigil's ENOSYS
  mapping (26 assertions, was 12). Cross-built for Mach-O and run on ecb (macOS arm64) and
  ach (macOS x86_64): 26/0 on both; with 3.13.4's `sys_error.cyr` it fails 9 of 26 on
  both hosts.
- `tests/tcyr/capture_bounded.tcyr`: a refused argv alloc (an argv vector whose header
  claims 2^32 elements, past `ALLOC_MAX`) comes back Err carrying ENOMEM from both helpers.
  Without the fix the test dies of SIGSEGV. Passes on x86_64, ecb and ach.
- Suite **2645/0 across 80 files** (2627 at 3.13.4).

### Changed

- `dist/` regenerated (the fold carriers `sigil.cyr`, `sigil-tpm.cyr` and
  `sigil-secureboot.cyr` change; the rest change only their `# Version:` header).

## [3.13.4] - 2026-09-28

⛔ **Tag this release before cyrius 6.6.10 is tagged** — cyrius 6.6.10 folds it as
`lib/sigil.cyr`. One fix, found during cyrius 6.6.10. Public API unchanged. Pin moves
**6.6.6 → 6.6.9** (the released toolchain; `cyrius.lock` follows).

### Fixed

- **A subprocess deadline ends the child's whole tree, not only its pid.**
  `agnosys_run_capture_timeout` and `agnosys_run_checked_timeout` (`src/sys_util.cyr`)
  SIGKILLed only the pid they forked, on all three kill paths (the capture drain's
  deadline and both bounded reaps). Anything the tool had started itself was reparented to
  init and kept running past the deadline: a shell's background job in the test, a
  `cryptsetup` / `veritysetup` / tpm2 helper in production, which under kybernet as PID 1
  outlived the boot step that had given up on it. The child now calls `setsid()` between
  fork and execve, so it leads a process group that its descendants inherit, and the new
  `_agnosys_kill_tree` SIGKILLs that group (`kill(-pid)`) and then the pid. A descendant
  that leaves the group on purpose (its own `setsid`) is still out of reach, as with any
  process-group kill. The same defect was fixed in cyrius 6.6.10's stdlib and CLI.

### Changed

- The agnos refusal note in `agnosys_run_capture_timeout` is corrected (from cyrius 6.6.10
  bite 13): agnos has had `fork` since 1.56.55 and a wait status since 1.57.7. What it lacks
  is `execve`, `dup2`, a three-argument `waitpid`, `WNOHANG` and `SYS_FCNTL`, so the refusal
  stays. The note names cyrius's `lib/process_agnos.cyr` `exec_capture_status` as the port
  target.

### Tests

- New `tests/tcyr/subprocess_tree.tcyr` (5 assertions; agnos and Windows report the refusal).
  - **Capture row:** a shell records its background child's pid and waits, under a 500 ms
    deadline. The result is `Err`, and the background child is gone.
  - **Checked row:** a background subshell would write a marker about 1 s after a 300 ms
    deadline. The result is `Err`, and the marker never appears.
  - **Mutation run:** with `_agnosys_kill_tree` reduced to `sys_kill(pid, SIGKILL)`, both
    rows fail.
- Suite: **2627 / 0 across 80 files** on x86_64 (6.6.9 toolchain). The new file also
  passes as aarch64 under qemu (`cyrius test --aarch64`), on real macOS arm64 (ecb) and on
  Intel macOS (ach).

### Verification

- **The bundle builds on six targets** with the 6.6.9 toolchain, with no undefined function
  or error: x86_64 Linux, aarch64 Linux, agnos, PE, x86_64 Mach-O and arm64 Mach-O. The
  probe includes the `sigil.deps` leaves.
- **All 14 bundles were regenerated and are reproducible:** a second `cyrius distlib` pass
  is byte-identical. `dist/sigil.deps` is unchanged. All 13 profile sidecars recompute their
  leaf sets under 6.6.9, because its stdlib modules include their own definers since 6.6.9.
  Each profile bundle still builds from its own sidecar leaves alone (x86_64, 6.6.9).

## [3.13.3] - 2026-09-27

Three fixes, found while preparing the cyrius 6.6.7 fold of `lib/sigil.cyr`.
Public API unchanged. Pin stays 6.6.6.

### Fixed

- **sigil no longer overrides the platform's `EAGAIN`.** `src/sys_error.cyr` declared a
  global `EAGAIN = 11` in its `Errno` enum. cyrius resolves a redeclared enum name
  program-wide with "last definition wins", so on macOS any program that included sigil
  after `lib/syscalls.cyr` had Darwin's `EAGAIN` (35) replaced by Linux's 11, in its own
  code too. cyrius 6.6.6 warns about it on both Mach-O targets (`duplicate symbol 'EAGAIN'
  redefined with conflicting value`). The name now comes from the platform peer on Linux
  and macOS. The Windows and agnos peers declare no `EAGAIN`, so sigil still defines it
  there (as 11) and the constant stays available on every target.
- **`agnosys_run_capture_timeout` drained only one poll on macOS.** Its would-block test
  was the literal `-11`. Darwin's empty non-blocking read returns `-35`, which fell into
  the "real read error" arm: the drain stopped on its first empty poll and closed the
  pipe, so a child that wrote later died of SIGPIPE and the capture came back `Err`. The
  test is now `0 - EAGAIN`. Every capture goes through this function:
  `agnosys_run_capture`, `agnosys_capture_n`, `tpm_run_capture_timeout`, and the luks and
  dm-verity captures.
- **`src/sysinfo.cyr` includes `lib/sys.cyr` itself.** `agnosys_uname` calls `sys_uname`,
  and the Secure Boot kernel-version read calls `uname_release`, and both live there.
  Before this, a consumer whose include list had `lib/sigil.cyr` without `lib/sys.cyr`
  (cyrius's `lib/tls_native.cyr` is one) was left with both undefined. cyrius 6.6.6
  refuses that build on Linux and Mach-O, and compiles trap stubs on agnos and PE. The
  bundle now carries `include "lib/sys.cyr"`, and `src/sys_error.cyr` includes
  `lib/syscalls.cyr` for `EAGAIN`. `dist/sigil.deps` lists the same 26 leaves as before;
  only their order changed. The README "Usage" section says `lib/sys.cyr` is not needed
  in a hand-written list.

### Tests

- New `tests/tcyr/errno_peer.tcyr` (12 assertions). It checks that `EAGAIN` is 11 on Linux
  and 35 on macOS, and compares it with what the kernel returns for an empty non-blocking
  pipe read. It checks that `sigil_err_would_block` and `sigil_err_from_syscall_ret` map
  that return to `SIGIL_ERR_WOULD_BLOCK`, and that a capture whose child writes after
  300 ms returns all six bytes. It deliberately does not include `lib/sys.cyr`, so it only
  builds if `src/sysinfo.cyr` includes it. Suite: **2622 / 0 across 79 files** on x86_64
  and **2613 / 0** cross-built for aarch64 under qemu (`cyrius test --aarch64`); the
  9-assertion gap is the same x86 CPU-feature-gated set as 3.13.2.

### Verification

- **The bundle builds on six targets** with the 6.6.6 toolchain: x86_64 Linux, aarch64
  Linux, agnos, PE, x86_64 Mach-O and arm64 Mach-O. The probe includes the `sigil.deps`
  leaves without `lib/sys.cyr`, and every target builds with no undefined function and no
  `EAGAIN` redefinition. The 3.13.2 bundle, built the same way, fails with a reachable
  undefined `sys_uname` on x86_64 Linux, aarch64 Linux and both Mach-O targets. It also
  warns `duplicate symbol 'EAGAIN'` on both Mach-O targets.
- **The probe was run on real macOS hardware**: ecb (macOS arm64) and ach (macOS x86_64).
  To isolate `EAGAIN`, the 3.13.2 build added `lib/sys.cyr` by hand. It failed 5 of 9 checks
  on both hosts:
  - `EAGAIN` was 11.
  - The kernel returned -35.
  - That return mapped to `SIGIL_ERR_SYSCALL_FAILED`, not `WOULD_BLOCK`.
  - The late-writer capture returned `Err`.
  The 3.13.3 bundle passes 9 of 9 on both hosts. The probe also passes on x86_64 Linux,
  on aarch64 under qemu, and on PE under wine, where `EAGAIN` is sigil's 11. agnos was
  compile-checked only.

## [3.13.2] - 2026-09-25

The closeout pass that CLAUDE.md requires before the 3.14.0 minor (the `cbank()` retirement),
the benchmark 3.13.1 shipped without, a release hook for `docs/development/state.md`, and a
`cyrius.lock` gate. No behaviour change: the only source edit besides comments removes one
private function nothing called.

### Performance

- **The benchmark 3.13.1 shipped without.** Measured as an interleaved A/B on one host at
  pin 6.6.6, with 3.13.0 rebuilt from its tag as the baseline, two rounds
  (`benches/history.csv` blocks `v3.13.1-issue-cleanup` / `v3.13.1-baseline-3.13.0`, from
  round 1):

  | Benchmark | 3.13.0 | 3.13.1 | Round 1 | Round 2 |
  |---|---|---|---|---|
  | `sha512_4kb` | 189.389 µs | 220.300 µs | +16.3% | +18.8% |
  | `aes256_encrypt_block` | 21 ns | 11 ns | −47.6% | −45.0% |
  | `aes128_key_expansion` | 719 ns | 745 ns | +3.6% | +4.1% |
  | `ed25519_sign` | 1.824 ms | 1.875 ms | +2.8% | +3.8% |
  | `ed25519_verify` | 5.414 ms | 5.486 ms | +1.3% | +3.8% |
  | `ecdsa_p256_sign` | 13.856 ms | 14.007 ms | +1.1% | +1.4% |
  | `ecdsa_p256_verify` | 10.350 ms | 10.557 ms | +2.0% | +2.9% |

  - `sha512_4kb` is the message-schedule wipe on every block (L19). 3.13.1's entry estimated
    +10–15%; it is +16–19%.
  - `aes256_encrypt_block` halved in both rounds, but it is below the timer's resolution
    (the harness marks it UNRESOLVED), so no cause is claimed.
  - 3.13.1 predicted small costs for `ed25519_verify` (three extra doublings, the
    small-order check) and `ecdsa_p256_sign` (one hash and five field multiplies, the
    blinding). Both measured larger than that, at +1–4%, which is close to this host's
    noise. No cause is claimed for `ed25519_sign`, `aes128_key_expansion` or
    `ecdsa_p256_verify` either.
  - `aes_gcm_encrypt_1kb` / `aes_gcm_decrypt_1kb_valid` moved +1.6% to +7.4%. Everything
    else is within ±3% in round 1. Round 2's 3.13.0 run was faster than round 1's across the
    board, so round 2's deltas lean positive.
- **Against the `v3.13.0-closeout` rows, everything reads 4–7% slower**, including code
  3.13.1 never touched (`sha256_64b_ni` 522 → 548 ns, `hex_encode_32b` 156 → 166 ns). 3.13.0
  rebuilt the same day reads the same way (`sha256_4kb` 13.014 µs against its own closeout's
  12.192 µs), so that gap is the host, not the code.
- 3.13.2 changes no code a benchmark runs, so these numbers stand for it too.

### Changed

- **Closeout pass** (CLAUDE.md § "Closeout Pass"), ahead of 3.14.0:
  - Full suite: 78 files, 2610 assertions, 0 failures; fuzz 24 / 0.
  - Clean build from an empty `build/`: `cyrius deps`, `cyrius deps --verify` (40 verified,
    0 failed), and the smoke binary builds and runs. It is 623,976 B with `CYRIUS_DCE=1` and
    1,553,768 B without, the same as 3.13.1 built the same way.
  - All 14 bundles regenerated after the version bump; `cyrius distlib --check` reports
    every one current, and `cyrius doc --check dist/sigil.cyr` reports 0 undocumented.
  - Dead code: removed `_ecdsa_der_int` (`src/ecdsa_p256.cyr`), the P-256 wrapper around
    `_ecdsa_der_int_w` that lost its last caller when 3.13.1 moved the DER signature
    wrappers to `_ecdsa_der_int_strict`. It was the only private function with no caller in
    `src/`, `tests/`, `programs/` or `fuzz/`. The 90 public functions with no in-repo caller
    are exported API and stay.
  - Stale comments: `src/sysinfo.cyr`'s header said aarch64 was out of scope; since 3.12.18
    it goes through `sys_uname`, which covers Linux on both architectures, macOS and agnos.
    `src/dmverity.cyr`'s hand-written serializer now points at the roadmap item that tracks
    it.
  - Security re-scan (grep): no `sys_system` / `exec_cmd`, no `defer`, no raw syscall but
    the tracked `SYS_FCNTL` pair, no numeric open flags, and no non-constant-time compare
    on secret data. All 50 hand-written byte counts passed next to a string literal
    (`sys_write`, `file_write`, `memcpy`, `memeq`) match the literal's length.
  - `secret var` arrays: three, all in key generation (`ed25519_keypair`,
    `ed25519_generate_keypair`, `generate_keypair`). Re-probed under 6.6.6 they are per-call:
    four non-tail recursion depths got four stack addresses 112 B apart, and two threads got
    addresses ~2 MiB apart. CLAUDE.md's 3.9.7 caveat that they are shared statics was
    measured under 6.3.5, before cyrius 6.3.15 moved array locals to the stack.
  - One pre-existing note, not changed: the public `json_write_escaped` ignores
    `file_write` failures. Nothing in `src/` calls it (the save paths escape into a string
    builder).
  - Downstream: the eight consumers in state.md, each built and tested from a
    `git archive` copy in a scratch directory (the consumer repos were not touched). None
    is on sigil 3.13.x yet, and none takes `lib/sigil.cyr` from a sigil release directly:
    cyrius's stdlib snapshot copy wins over a same-named `[deps.sigil]` (the 6.6.6
    snapshot carries 3.12.18, 6.6.2's carries 3.12.16). So 3.13.2 was put into a scratch
    `CYRIUS_HOME`, and each consumer was compared on one toolchain.
    - daimon, kavach, ark, aegis, mela and stiva: the same build and test results on
      3.12.18 and 3.13.2 at pin 6.6.6 (daimon 17 / 17, stiva 6 / 6, the others 1 / 1).
      kavach fails one assertion on both; it checks that the working copy is not under
      `/tmp`, and the scratch copy was.
    - The five consumers pinned to cyrius 6.6.2 (ark, aegis, phylax, mela, stiva) cannot
      take sigil 3.12.18 or later without moving to 6.6.6. At 6.6.2 `O_NOFOLLOW` (a stdlib
      symbol since 6.6.4) and `file_read_whole` (used since 3.13.1) are missing: ark and
      mela fail to build, and aegis and stiva build with those calls compiled as traps.
    - phylax and argonaut also take sigil pieces through libro, which pins its own sigil
      (libro 2.10.0: 3.12.9; 2.10.3: 3.12.18). A 3.13.x `lib/sigil.cyr` next to libro's
      3.12.9 `sigil-mldsa.cyr` does not compile — the `_mldsa_sv_*` arities changed at
      3.13.0 — so phylax (18 / 18 on 3.12.18) needs a libro release on sigil 3.13.x
      first. argonaut uses only libro's pieces and is unaffected until then (33 / 33).
    - The same on both versions: all five 6.6.2-pinned consumers compile `sys_uname` as
      undefined, because the opt-in `sys` module the README requires since 3.12.18 is not
      in their stdlib lists. On 3.13.2, aegis and stiva also lack `uname_release`, which
      3.13.1 left to `lib/sys.cyr`. Both calls trap if reached (the Secure Boot
      kernel-version read).
- **`docs/development/state.md` has a release hook.** CLAUDE.md says one keeps state.md
  current, but none existed: nothing in `scripts/` or `.github/` touched the file, and its
  fields drifted three times (3.9.0–3.9.5, 3.9.6–3.11.0, 3.12.0–3.12.1). New
  `scripts/state-sync.sh`:
  - `--check` (the default, run by CI's lint job) exits 1 naming each stale field.
  - `--write` rewrites what the repo owns: version, pin, release date (from the CHANGELOG
    heading), the sakshi / bayan versions (from `lib/`), and the `.tcyr` / fuzz file counts.
  - `--write --count` also runs every `.tcyr` file and fuzz harness and writes the
    assertion totals. It writes nothing if any of them fails.
  - Prose is not generated. `--check` fails until the Phase row and the top "Recently
    shipped" row name the current version, so they have to be written before a release.
  - Tested under dash and mawk, which Ubuntu CI uses, including a failing-suite run that
    leaves state.md untouched.
- **`cyrius.lock` gate.** CI's build job and `scripts/check.sh` run `cyrius deps --verify`.
  The roadmap item this closes, "`cyrius.lock` no longer self-refreshes", was already fixed
  upstream in cyrius 6.6.4. Checked on sigil's manifest in a scratch copy:
  - A pin change re-locked by itself (17 hashes moved).
  - A one-digit edit to the lock made `cyrius deps` exit 1 naming both hashes, without
    re-locking.
  - A one-byte edit to a `lib/` file failed `--verify`.
- **Roadmap:**
  - The `cyrius.lock` item is closed.
  - The closeout prerequisite for 3.14.0 is marked done.
  - The 4.0 removal of `verification_result_new` / `trusted_artifact_new` /
    `trust_check_new` (decided at 3.2.0) is tracked again under "Towards v4.0". The section
    `src/verify.cyr` points to had dropped out of the roadmap.
  - The `#derive(Serialize)` item names both hand-written serializers.
  - The CLMUL-GHASH item's AES-GCM figure is corrected: ~690 µs until 3.13.0, ~66 µs since.
  - "Open audit findings" lists the one open LOW (L23, the IMA issue) instead of none.
- **state.md:**
  - The in-flight table's `cbank()` row said 3.13.0 and linked a roadmap anchor that no
    longer exists; it says 3.14.0 now.
  - The drift note is replaced with a description of the hook.
  - The carried-forward backlog list matches the roadmap again. It still named the
    TDX/SGX in-quote PCK chain walk (found shipped at 3.8.0) and retire-bank-indexing
    (folded into 3.14.0), and it was missing the items opened since 3.12.8.
  - The audit floor lists the open LOW (L23) instead of zero.
- **CHANGELOG:** the empty `[Unreleased]` heading left between 3.12.15 and 3.12.14 is back
  at the top.

### Tests

- No new `.tcyr` files. Suite **78 files, 2610 assertions, 0 failures**; fuzz
  24 / 0.

## [3.13.1] - 2026-09-23

Cleanup of the eight issues filed at 3.13.0 (`docs/development/issues/archive/2026-09-23-*`).
One item stays open, since it needs a host with IMA enabled:
`docs/development/issues/2026-09-23-ima-policy-loaded-needs-ima-host.md`.

### Security

- **A forged X.509 link could verify under concurrency.** `_x509_verify_link` hashed every
  TBS into one module-global buffer, so two concurrent chain verifies could check a signature
  against each other's digest. The probe accepted 5 forged links and rejected 2 genuine ones
  in 8 × 300. The digest is a per-call stack local now, so `*_verify_full_into` is safe from
  several threads, each with its own arena, after one warm-up call.
- **A stored `TRUST_REVOKED` entry was lifted to Verified by a valid signature.** It now
  fails ("Revoked in trust store"). `sv_trust_level_for`, `sv_stats` and
  `sv_compliance_report` also reflect the revocation list now; before, they read only stored
  levels.
- **`certpin_compute_spki_pin` returned the SHA-256-of-empty pin as `Ok` for a missing or
  bad cert.** It is computed in-process now (PEM → DER → SubjectPublicKeyInfo → SHA-256 →
  base64), with no shell pipeline, and a bad input is `Err`.
- **ECDSA signing:** a one-bit ladder timing residual (G entered with Z = 1). P's
  coordinates are now rescaled by a secret per-signature λ before the ladder. Signatures are
  byte-identical. The sign path also wipes the field-inverse and reduction scratch (L16).
- **Ed25519:** `ed25519_verify` refuses small-order public keys, as libsodium does; under
  one, `R = B, S = 1` verified any message. `sc_muladd` now carries into limbs 5–7 (L18).
  The one-shot `sha512()` and `sha512_transform` wipe their context and message schedule
  (L19).
- **Read errors taken as EOF:** `agnosys_read_fd_to_str` returns 0 and `ima_get_status`
  returns `Err`.
- **Strict parsing:**
  - `ecdsa_p256_verify_der` and the Authenticode digest variant accept only canonical DER:
    exact length, minimal non-negative INTEGERs (L17).
  - `sgx_quote_parse` / `tdx_quote_parse` refuse bytes after the signature section (L5), and
    verify refuses a struct that was never parsed (L4).
  - `_rj_parse_string` no longer reads past `end` (L13).
- **Trust store and keyring:**
  - `sv_load_trust_store` refuses a group- or world-writable store file (L11).
  - `sv_save_trust_store` and `keyring_save` write atomically and report a failed write;
    `alog_save` reports one too (L9).
  - `sign_data` returns 0 when `ed25519_sign` refuses, and `sv_sign_artifact` registers
    nothing in that case.
  - `keyring_rotate_key` carries the key's restrictions into the new version (L12), and
    verify accepts the previous version inside the overlap window.
  - `keyring_sign_issuance` reuses the child's signature buffer.
- **Concurrency:**
  - The JSON parser state is per-call, where it was module globals (L15).
  - The AES, BLAKE2b, SHA-512 and Ed25519 lazy table inits are CAS-guarded (L21).
  - Seal info is per call (L20), and `_alog_write_int`'s buffer is per call.
- **Audit log:**
  - A torn line completed by a later append is rejected.
  - Negative timestamps round-trip.
  - The revocation reason is recorded (L10: new `ae_reason` / `ae_set_reason`).
- **Other fixes:**
  - The CRL reader counts rejected entry lines (new `crl_load_bad_count`), and `rl_merge`
    compares `revoked_after` (L14).
  - The JSONL loaders are capped at 64 MiB (an error, never a truncation) and free their
    read buffer.
  - `tpm_seal` overwrites its staged plaintext before unlinking it (L24).
  - `luks_open` detaches its loop device when `cryptsetup open` fails (L25).
  - `iv_verify_all` writes every status back and calls the verifier callback on each
    violation (L22).
  - `ipolicy_remove` frees the removed measurement.
  - The software AES wipes its `ShiftRows` copy.
  - The TEE `*_alloc` functions check for allocation failure (L6).

### Breaking

- `ed25519_verify` returns 0 for a small-order public key. No honestly generated key is
  small-order.
- `ecdsa_p256_verify_der`: `sig_der_len` must be the exact DER length, and each INTEGER must
  be canonical.
- `sgx_quote_parse` / `tdx_quote_parse`: `buf_len` must be the exact quote length.
- `sv_load_trust_store` loads nothing from a group- or world-writable file; use mode 0644 or
  stricter.
- `sign_data` / `sv_sign_artifact` return 0 for a key whose public half is not its seed's.
- The JSONL / JSON loaders return their failure value for a file larger than 64 MiB.

### Added

- `crl_load_bad_count`, `ae_reason`, `ae_set_reason`, `tdx_quote_tee_tcb_svn_ptr`,
  `tdx_quote_seam_attributes_ptr`, `tdx_quote_mrownerconfig_ptr` (L7).

### Changed

- Documented as intended (no behaviour change):
  - L1: the TDX type-3 AK binding layout.
  - L2: SEV-SNP report versions other than 2 fail closed.
  - L3: compare TCB components per byte, unsigned.
  - L26: Windows reparse points; LUKS has no Windows path.
- The duplicate `uname_release` in `src/sysinfo.cyr` is removed (L27; `lib/sys.cyr`'s is
  used).
- The stale-comment list is corrected throughout.

### Performance

- **Not measured cleanly.** Other builds loaded the host throughout (load average 10–14), so
  nothing was added to `benches/history.csv`.
- An interleaved A/B against 3.13.0, taking the pair with a fair load factor, shows:
  - `sha512_4kb` is **+10–15%**, from wiping the message schedule every block (L19).
  - Everything else is within that run's ±5% noise.
- Expected costs, by construction:
  - `ed25519_verify` does +3 point doublings (the small-order check).
  - ECDSA sign does +1 hash and 5 field multiplies (the blinding).
- The lazy-init fast path stays a plain load on x86; it fences on aarch64 only.
- **Pending follow-up (for the next agent):** 3.13.1 shipped without a clean benchmark. When
  the host is idle, run `CYRIUS_DCE=1 cyrius bench tests/bcyr/sigil.bcyr`, plus
  `tests/bcyr/{rsa,ecdsa_p256,ecdsa_p384}.bcyr`. Compare against the `v3.13.0-closeout` rows,
  then append a `v3.13.1-issue-cleanup` block to `benches/history.csv`. **Done in 3.13.2** —
  see its Performance section.

### Tests

- New groups in `tee_verify_concurrent`, `verify_hardening`, `trust_hardening`, `audit_log`,
  `policy_hardening`, `ecdsa_sign`, `ecdsa_sign_timing`, `ed25519_strict`, `capture_bounded`,
  `agnosys` and `sigil`.
- Suite **78 files, 2610 assertions, 0 failures**; fuzz 24 / 0.

## [3.13.0] - 2026-09-23

### Security

- **The LUKS key was left in `/tmp` after every `luks_format` / `luks_open`.** Its unlink sat
  in a `defer`, and cyrius 6.6.0–6.6.6 skip a `defer` with no diagnostic when the fn returns a
  value-form Result. `_luks_run_with_keyfile` now removes the keyfile on every exit and returns
  `Err` if that unlink fails (other than ENOENT); `luks_write_keyfile` writes the whole key or
  unlinks and fails. Issue:
  `docs/development/issues/archive/2026-09-22-luks-keyfile-left-in-tmp-defer-skipped.md`.
- **None of sigil's 8 `defer`s ever ran** — all sat in Result-returning fns, so
  `luks_write_keyfile`, `tpm_seal`, `secureboot_read_efi_variable` and three IMA
  readers/writers each leaked an fd per call. Every `defer` is removed; each exit path releases
  explicitly. New `tests/tcyr/fd_hygiene.tcyr` (37 assertions, red 7/17 on the old code).
- **Short writes.** New `agnosys_write_all(fd, buf, len)` loops until done (a 0-byte write is
  -5); the LUKS keyfile and `tpm_seal` staging writes use it.
- **`tpm_seal` staging file** is created fresh — stale path removed, then
  `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600 — written in full, unlinked on failure.
- **ECDSA signing leaked the nonce's bit length through timing** (Minerva / TPM-Fail class): the
  ladder started at infinity and skipped work for every leading zero bit of `k`. It now ladders a
  fixed 257 / 385 bits over `k + n` or `k + 2n`, picked by a constant-time mask
  (`pt_scalarmul_secret`, `pt384_scalarmul_secret`). Signatures are byte-identical. Test:
  `ecdsa_sign_timing.tcyr`.
- **SGX / TDX quote and SEV-SNP report verify shared module-global scratch across threads**, so
  a concurrent call could let a forged quote pass the AK-binding check.
  `sgx_quote_verify_with_pck`, `tdx_quote_verify_with_pck` and `snp_report_verify` now use
  per-call scratch. Not covered: `x509_verify_chain`'s `_xvl_digest` is still shared, so
  `*_verify_full_into` is not yet safe to call concurrently. Test: `tee_verify_concurrent.tcyr`.
- **`alog_save` wrote unescaped, unbounded JSONL**: a `"`, `\` or newline in a path injected
  events that `alog_load` replayed as real, and a field over ~340 bytes overflowed its 512-byte
  heap block. Lines are escaped and sized to fit; a torn final line is rejected. Test:
  `audit_log.tcyr`.
- **Loaders stopped at 64 KiB without saying so** — `alog_load`, `sv_load_trust_store`,
  `rl_load` and `crl_load` read through a fixed 65,536-byte buffer. They read the whole file.
- **`sv_verify_boot_chain` failed open** on unknown, revoked and unsigned components (and
  mismatched duplicate paths, and overwrote the verifier's integrity policy). `allow_unsigned`
  is now enforced on the verify path, signatures survive a trust-store save / load, and
  `sv_verify_agent` / `sv_verify_package` audit the final outcome. Test: `verify_hardening.tcyr`.
- **`keyring_validate_chain` never checked a signature** — any key claiming
  `issued_by = <root>` validated. Every non-root link now needs its parent's Ed25519 signature
  over a domain-separated issuance message; see **Breaking**. Test: `trust_hardening.tcyr`.
- **Read errors were taken as EOF**: `hash_file` / `hash_file_into` / `hash_file_with` returned
  the digest of the prefix on EISDIR / EIO (for a directory, SHA-256 of ""), and
  `ima_read_measurements` parsed a partial log as complete. Both fail now.
- **Ed25519.** `ge_from_bytes` enforces RFC 8032 §5.1.3 (non-canonical y, non-square x²,
  x = 0 with the sign bit set); the old decoder let `R = B, S = 1` forgeries verify against
  small-order and non-canonical keys. `ed25519_sign` re-derives `A = [a]B` and refuses if it is
  not `sk[32..64]`, closing the double-public-key oracle that recovers the secret scalar. Test:
  `ed25519_strict.tcyr`. Cost: see **Performance**.
- **Secure Boot helpers exec'd tools out of the cwd.** `mokutil`, `kmodsign`, `modinfo` and `ls`
  reached execve as bare names, and execve does no PATH search. They are now resolved to an
  absolute path from a fixed trusted-directory list. Test: `secureboot_tools.tcyr`.
- **`agnosys_run_capture` was unbounded and ignored the exit status**, so a missing or failing
  `losetup` / `veritysetup` came back `Ok`. It now uses `agnosys_run_capture_timeout` and checks
  the status. Test: `capture_bounded.tcyr`.
- **The revocation / CRL JSONL readers parsed integers loosely**; header and entry numbers are
  strict now. Test: `policy_hardening.tcyr`.
- **ML-DSA-65 signing advanced ExpandMask's κ by 1 per attempt instead of ℓ = 5** (FIPS 204
  Alg. 7), so a retry reused 4 of its 5 mask polynomials and any signature that needed a retry
  differed from FIPS 204. Output is now byte-identical to OpenSSL 3.6.4 (`mldsa_kat.tcyr`).
  Verify never sees the mask, so earlier signatures still verify. Also: the lazy NTT zetas init
  is CAS-guarded, workspaces come from a 64-slot pool (the per-call mmap leaked on Windows), and
  secret workspace state is wiped.
- **GHASH and software AES branched on secret data** (`_ghash_mul`,
  `_ghash_shift_right_and_reduce`, `_aes_xtime`), and with no CLMUL path every host ran it. Now a
  branch-free 64-bit-word masked form. Test: `ghash_ct.tcyr`.
- **IMA policy injection through `obj_type`.** `ima_rule_validate` never checked it: a newline
  injected extra kernel policy rules (e.g. `dont_measure func=BPRM_CHECK`) and a long value
  overflowed the 512-byte line. `obj_type` must be 1–255 bytes of `[A-Za-z0-9_.-]`, and the line
  and policy buffers are sized to what they hold. Test: `ima_policy_rules.tcyr`.

### Breaking

- **`keyring_validate_chain` rejects a non-root key without a valid issuer signature.** Set every
  child field (issued_by, role, validity, allowed types, publisher info), then call
  `keyring_sign_issuance(parent_secret_key, child_kv)` (returns 1 when attached); changing a
  signed field afterwards invalidates it. New: `kv_issuer_sig`, `kv_issuer_sig_len`,
  `kv_set_issuer_sig`, `kv_issuance_message_len`, `kv_issuance_message_into`.
- **`sv_verify_boot_chain` fails closed** on unknown / revoked / unsigned components, and an
  unsigned artifact is refused unless the policy's `allow_unsigned` is set.
- **`ed25519_sign` returns -1 with `sig_out` zeroed** when `sk[32..64]` is not the seed's public
  key (0 on success).
- **`hash_file` / `hash_file_into` / `hash_file_with` return 0 on a read error.**

### Changed

- **Toolchain `6.6.4` → `6.6.6`**; `cyrius.lock` refreshed (40 deps). The snapshot carries
  sakshi 2.5.2 and bayan 1.5.6 (README corrected).
- **No raw syscalls.** Every `syscall(N, …)` in `src/`, `tests/`, `fuzz/`, benches and
  `programs/` now goes through the stdlib helpers (`sys_exit`, `sys_write`, `xunlink`,
  `file_open`, `sys_uname`, …), and every numeric open flag is its per-target `O_*` name — `577`
  / `1089` are x86_64-Linux values and drop `O_TRUNC` / `O_APPEND` on Darwin. One tracked
  exception: `syscall(SYS_FCNTL, …)` in `src/sys_util.cyr` until cyrius ships `sys_fcntl`
  (cyrius issue `2026-09-23-sigil-sys-fcntl-wrapper.md`).
- **429 undocumented public fns documented** across 34 modules, which cyrius 6.6.6's
  `cyrius doc --check` requires.
- **CLAUDE.md:** two new hard rules — no raw syscalls; no `defer` in a Result-returning fn.
  Quirk #1 citations and the 6.6.5+ warning text updated; quirk #7 rewritten (`alloc`
  thread-safe since 6.0.64, `fl_alloc` since 6.5.19; `vec` / `hashmap` still not).
- **Roadmap:** the `cbank()` retirement moves from 3.13.0 to 3.14.0.

### Performance

Same host, pin 6.6.6 on both sides — 3.12.18 rebuilt as the baseline (`benches/history.csv`
blocks `v3.13.0-closeout` / `v3.13.0-baseline-3.12.18`):

| Benchmark | 3.12.18 | 3.13.0 | |
|---|---|---|---|
| `aes_gcm_encrypt_1kb` | 719.503 µs | 65.577 µs | **11.0× faster** (word-wide GHASH) |
| `aes_gcm_decrypt_1kb_valid` | 712.972 µs | 66.488 µs | 10.7× faster |
| `aes_128_gcm_encrypt_1kb` | 710.729 µs | 64.653 µs | 11.0× faster |
| `ed25519_sign` | 926.816 µs | 1.704 ms | **1.84× slower** — the `A = [a]B` re-derivation is one extra base-point multiply |
| `mldsa65_sign` | 4.826 ms | 3.280 ms | 1.47× faster on the bench's one message; sign time is message-dependent and the κ fix changes which retries run, so not a general claim |
| `ecdsa_p256_sign` | 13.097 ms | 13.185 ms | +0.7% (fixed-length ladder) |
| `ecdsa_p384_sign` | 29.872 ms | 30.004 ms | +0.4% |

Everything else, including RSA-2048 verify / sign and ECDSA P-256 / P-384 verify, is within ±3%
(this host's noise).

### Tests

- 13 new files: `fd_hygiene`, `ima_policy_rules`, `ecdsa_sign_timing`, `tee_verify_concurrent`,
  `audit_log`, `verify_hardening`, `trust_hardening`, `policy_hardening`, `ed25519_strict`,
  `secureboot_tools`, `capture_bounded`, `mldsa_kat`, `ghash_ct`.
- Suite **78 files, 2433 assertions, 0 failures**; fuzz 24 / 0.

## [3.12.18] - 2026-09-13

### Fixed

- **`agnosys_uname` was dead on aarch64-Linux and a SIGSYS on Intel-Mac.** `src/sysinfo.cyr`
  issued raw `syscall(63, out)` — x86_64 uname(2). On aarch64 63 is READ(2) (EBADF → `Err`,
  so every uname consumer took its error path); on x86 Mach-O it was unrouted. Now
  `sys_uname` from `lib/sys.cyr` (added to the stdlib set), which spells `SYS_UNAME` per
  peer and synthesises the utsname from sysctl on Darwin. Found by the cyrius 6.6.4
  raw-syscall sweep (`raw_syscall_literals_routed` gate; issue 2026-09-12).
- **`luks_write_keyfile`'s `O_NOFOLLOW` was the x86_64 bit, spelled numerically.** On aarch64
  131072 is O_LARGEFILE, so the symlink refusal was silently lost (O_EXCL still caught the
  final component). `O_NOFOLLOW` is a stdlib symbol since cyrius 6.6.4 with each peer's own
  value.

### Changed

- **Toolchain `6.6.2` → `6.6.4`** — the release that defines `O_NOFOLLOW` / `O_DIRECTORY` per
  target and routes raw fstat/lstat on aarch64.

## [3.12.17] - 2026-09-12

### Changed

- **Toolchain `6.6.0` → `6.6.2`.** No source change: this repo was already on the
  value form, so the flip cost it nothing. Re-verified on every surface it ships —
  build, tests, and any bench/fuzz/distlib target, including every
  `[lib.<profile>]` bundle.

## [3.12.16] — 2026-09-06

**Changed**

- Toolchain pin **6.5.47 → 6.6.0**, and the whole of `src/` migrated to cyrius 6.6.0's
  **Result/Option/Either VALUE FORM**. A payload variant is now a REGISTER PAIR (tag in rax,
  payload in rdx) that allocates **zero** bytes — there is no heap box, so the `tag at +0 /
  payload at +8` layout sigil's trust stack was written against no longer exists.

  **40 declarations** across 12 files became two-value binds
  (`var res_tag, res = f();` — the payload deliberately keeps the ORIGINAL name so every
  downstream use is untouched), and every tag-reading call took its new arity:
  `is_ok`/`is_err_result` keep one argument but now receive the TAG, `result_unwrap(t, v)` and
  `err_code_of(t, v)` take two, `result_unwrap_or(t, v, fb)` takes three, and `payload(x)` is
  **deleted** with no one-argument replacement (under the value form the payload is already a
  plain variable, so `payload(res)` is just `res`).

  Files migrated: `certpin.cyr`, `certpin_core.cyr`, `dmverity.cyr`, `ima.cyr`, `ima_core.cyr`,
  `luks.cyr`, `secureboot.cyr`, `secureboot_core.cyr`, `sys_error.cyr`, `sys_util.cyr`,
  `tpm.cyr`, `tpm_core.cyr` — i.e. the entire internalized trust stack (TPM seal/unseal, IMA
  policy, Secure Boot detection/enrollment, cert-pin, dm-verity, LUKS) plus its `agnosys_*`
  support layer.

**Fixed**

- ⛔ **`return res;` on an error path is a SILENT fail-OPEN under the value form, and the
  mechanical migration produces it.** The pre-6.6.0 propagation idiom was

      var res = f();
      if (is_err_result(res) == 1) { return res; }   # propagate the whole boxed Result

  Rewriting only the declaration and the predicate leaves `return res;` returning the **payload
  alone** — the Err tag is dropped, rax carries the error *value*, and the caller's
  `var t, v = ...` binds `t` to that value. Measured directly against a 6.6.0 `cycc`: an
  `Err(77)` propagated this way arrives as `tag=77, is_err=0` — **an error that reads as
  success**. Every propagating site therefore reconstructs the pair explicitly,
  `return Err(res);`, which round-trips as `tag=1, val=77, is_err=1`. **19** propagation sites
  were involved; on this codebase they are `veritysetup verify`, `cryptsetup`, `tpm2_*` and IMA
  policy-write failures, i.e. exactly the paths whose whole job is to refuse.

  The same shape has a second variant worth naming: a pure pass-through
  (`var x = f(); return x;`) must drop the bind entirely and `return f();` — binding it and
  returning the payload loses the tag on the **Ok** arm too. `tpm_unseal` was the one instance.

- `result_print_err` was **1-arg over the boxed Result** and is now `result_print_err(res_tag, res)`.
  ⚠ This is a **breaking signature change on exported API surface** — it has no in-repo caller,
  so nothing here fails if a consumer is missed. Consumers calling it must pass both halves.

- Two sites the mechanical rule got **wrong in opposite directions**, both worth recording
  because both were silent:
  - `src/sys_util.cyr` — the rule is per-function-scope, but a whole-file rewrite sees the name
    `r` used for a Result in `agnosys_capture_n` and rewrites the **unrelated**
    `var r = sys_waitpid(pid, &st, WNOHANG);` in two *other* functions. `sys_waitpid` returns a
    plain `i64` (`lib/syscalls_linux_common.cyr:243`), not a Result. Reverted.
  - `src/luks.cyr` — `luks_validate_cipher(...)`'s call spans two lines, so a
    single-line `var X = call();` pattern skips it and the site stays silently un-migrated.

**Verification**

- `is_err_result(f(...))` **nested directly on the call** needs no change: one argument receives
  rax, which IS the tag. Confirmed against `lib/result.cyr`'s own note and left alone at
  `src/dmverity.cyr:507` and six assertions in `tests/tcyr/agnosys.tcyr`.
- Audited for hand-rolled box reads (`load64(r)` as tag / `load64(r + 8)` as payload) — the
  shape that does **not** fail loudly, since a register pair dereferenced as a pointer is a
  plausible-looking address. sigil has **none**: every `load64(x + 8)` in `src/` is a field read
  on one of its own `fl_alloc`'d structs (`verification_result`, `integrity_report`,
  `attestation_result`, bignum limb arrays), not a Result.
- `tests/tcyr/agnosys.tcyr` migrated, preserving every assertion's intent — the
  `assert(payload(good_res) >= 5, ...)` byte-count check became `assert(good_res >= 5, ...)`,
  still asserting that stdout was actually captured.
- All **14** bundles regenerated (monolith + 13 profiles), each with its own `cyrius distlib`
  call. `tests/tcyr/x509_ed25519.tcyr` and `x509_keyusage_eku.tcyr` compile against
  `dist/sigil.cyr` rather than `src/`, so they held the stale bundle red until it was
  regenerated — the bundle is a real gate here, not a build artifact.

## [3.12.15] — 2026-09-04

**Fixed**

- `sigil_perror`'s `SIGIL_ERR_MODULE_NOT_LOADED` arm declared **25** bytes for a **26**-byte
  literal (`src/sys_error.cyr:235`), so `"kernel module not loaded: "` printed without its
  trailing space and ran straight into the message that follows it.

  ⛔ **The class is worth carrying, not just the line.** Every `sys_write(fd, LITERAL, N)` here
  carries a hand-written byte count — there is no `strlen` at the call site — so any edit to a
  message that leaves the number alone silently truncates it or over-reads past it. cyrius found
  **24** of these in its own `programs/` at v6.5.47 and now gates the pattern
  (`tests/gates/frontend/write_literal_lengths.sh`); that gate is small, has no cyrius-specific
  dependencies, and is worth porting here. A full scan of sigil found exactly this one — the
  other 43 sites are correct.

  ⚠ **The usual cause is a multi-byte character**: an em-dash is three bytes and one glyph, so a
  count written by eye is short by two. This one was a trailing space, which is the other easy
  one to miss.

**Changed**

- Toolchain pin **6.5.35 → 6.5.47**. ⚠ 6.5.35 sits inside the band carrying cyrius's v6.5.36
  enum Critical (constants ≥ 2^62 read back as -1); cyrius 6.5.47 warns on pins in that range.
- Vendored `lib/` refreshed against the 6.5.47 snapshot — **30 files** were stale, including
  everything cyrius changed in 6.5.44–6.5.46 (`thread_local.cyr`, `sync_macos.cyr`, `thread*.cyr`,
  `sys.cyr`, `io.cyr`). ⚠ `cyrius deps` refreshes only the declared `[deps].stdlib` closure, so
  the ~30 transitively-present files outside it had drifted and had to be refreshed explicitly.
- All **14** bundles regenerated (monolith + 13 profiles), each with its own `cyrius distlib`
  call — passing several names to one invocation does not regenerate them all.

## [3.12.14] — 2026-08-28 — the subprocess guard covers Windows too, not only agnos

### Fixed — `agnosys_run_checked_timeout` had NO target guard at all

⛔ **3.12.13 added this function — the release headlined "every exec in sigil is bounded and
status-checked" — and shipped it unguarded, one release after 3.12.12 guarded its sibling.**
The fix and the regression landed together: the agnos/Windows break simply moved to the new
function. cyrius 6.5.36's `folds_agnos_parity` gate reported **11 of 11 folds broken on agnos**,
every one of them this single root cause (`WNOHANG` undefined, `sys_waitpid` arity 1 not 3) —
sigil is in the preamble of every fold, so one line took out the whole set.

⚠ **The lesson is the one 3.12.12 already wrote down**: fork/exec is the exception, not the
default. A new subprocess helper needs its target arms on the way in, not a release later.

### Fixed — `agnosys_run_capture_timeout` broke every **Windows** build, the same way it broke agnos

3.12.12 guarded this function behind `#ifndef CYRIUS_TARGET_AGNOS` because agnos has no
fork/execve/fcntl. **The reasoning was never agnos-specific and the guard should not have been.**
Windows has none of them either, and the cyrius PE peer (`lib/syscalls_windows.cyr`) does not
define `SYS_FCNTL` at all — so by the exact mechanism 3.12.12's own note describes (cyrius treats
an undefined **variable** as a hard error regardless of reachability, unlike an undefined
function), this function failed the whole compile on PE.

The blast radius repeated too: sigil is in mabda's and yukti's closure, so **their** Windows
builds died as well, on a line neither repo contains. Found by cyrius 6.5.36's
`pe_reloc_cap_full_stdlib` gate while folding 3.12.13 — the gate reported "PE build produced no
binary" for mabda, yukti and sigil, and the cause was one unguarded `SYS_FCNTL`.

Now `#ifdef CYRIUS_TARGET_WIN` returns `sigil_err_not_supported("subprocess capture (no
fork/execve on windows)")` and the POSIX body is nested under both `#ifndef`s.

⚠ **Guarding one target and stopping is what made this a second incident.** Any future target
without fork/exec needs an arm here; the POSIX body is the exception, not the default.

## [3.12.13] — 2026-08-27 — every exec in sigil is bounded and status-checked

3.12.11 gave `agnosys_run_capture` a bounded, status-checked sibling and threaded it
through the TPM path. This finishes the job: **no module outside `sys_util.cyr` calls
the cyrius stdlib's `exec_vec` or `exec_capture` any more.** Suite 32 → 40 assertions
in `tests/tcyr/agnosys.tcyr`; all 65 suites pass.

Raised by kybernet's P(-1) audit, which lists this as a standing-rule-17 violation:
"NEVER exec anything security-relevant through the stdlib's `exec_vec` /
`exec_capture`". Both wait unbounded, and both discard `waitpid`'s return before
reading a `stbuf` that is STATIC storage in cyrius — so a wait that does not land
decodes status 0 as **success**.

### Added

- `agnosys_run_checked_timeout(args, timeout_ms, errmsg)` — bounded, status-checked
  replacement for `exec_vec`. The child's stdout and stderr go to `/dev/null` rather
  than a pipe, deliberately: a checked run does not want the output, and a pipe the
  parent stops draining would hand a chatty tool EPIPE and turn a successful command
  into a reported failure.
- `agnosys_capture_n(args, buf, buflen, timeout_ms)` — a **drop-in** for
  `exec_capture` with the same shape, returning the byte count, but **-1** when the
  child timed out, could not be spawned, or exited non-zero. Every existing call site
  already tested `n <= 0`, so converting turned a fail-OPEN read into a fail-CLOSED
  one with no change at the call site.

`agnosys_run_checked` now delegates to the bounded form, so it is bounded by default
rather than unbounded, and its arity is unchanged.

### Fixed — ⚠ `dmverity_verify` reported a verification that never ran as VERIFIED

The worst of the converted sites. It was `var rc = exec_vec(args); return Ok(rc == 0);`
— so a `veritysetup verify` that never ran, or that the parent never reaped, decoded
as exit 0 and this returned **Ok(true)**, on the one call whose entire purpose is to
answer whether an image matches its pinned root hash.

Both failure shapes now answer NOT VERIFIED: a non-zero exit (the image does not
match) and a failure to run at all. Collapsing them is correct for a boolean
predicate — "I could not establish that this matches" is not a pass.

### Converted

`exec_vec` → bounded: `dmverity.cyr` (verify, and the `--version` capability probe),
`luks.cyr` (the `losetup -d` cleanup on the failure path, and `mkdir -p` before
mount), plus `agnosys_run_checked` itself.

`exec_capture` → `agnosys_capture_n`: `dmverity.cyr` ×1, `ima_core.cyr` ×2,
`secureboot_core.cyr` ×7.

A bounded capability probe matters as much as a bounded verify: `dmverity_supported`
runs `veritysetup --version`, and a probe must never be the thing that hangs its
caller.

## [3.12.12] — 2026-08-27 — `agnosys_run_capture_timeout` no longer breaks every agnos build

### Fixed

- **`agnosys_run_capture_timeout` is guarded behind `#ifndef CYRIUS_TARGET_AGNOS`**, with an agnos arm
  returning `sigil_err_not_supported("subprocess capture (no fork/execve on agnos)")` (`ENOSYS`).

The helper added in 3.12.11 is pipe → `sys_fork` → `sys_dup2` → `sys_execve` → non-blocking drain →
`sys_waitpid`. **agnos has none of those**: no fork, no execve, no three-argument `sys_waitpid`, no
`SYS_FCNTL`, no `WNOHANG`. Ring 3 is reached through `spawn_path #43` — a spawn with no fork and no
wait-with-status.

⛔ **UNGUARDED, THIS BROKE THE BUILD OF EVERY AGNOS CONSUMER, NOT JUST THIS CALL.** Cyrius treats an
undefined **variable** as a hard error regardless of reachability — unlike an undefined *function*,
which is downgraded to a warning — so `SYS_FCNTL` and `WNOHANG` failed the entire compile:

    error: lib/sigil.cyr:447: undefined variable 'SYS_FCNTL'
    error: lib/sigil.cyr:470: 'sys_waitpid' expects 1 argument, got 3
    error: lib/sigil.cyr:479: undefined variable 'WNOHANG'

**aethersafha could not build its `--agnos` target at all**, and it presented as "the desktop is
broken" four repos from the line that caused it. The compositor's own source was never at fault: a
detached worktree at the same commit — where `../sigil` does not exist, so the toolchain snapshot is
used — built successfully. `cyrius deps` prefers a sibling checkout, so the local 3.12.11 dist
replaced the agnos-clean snapshot byte-for-byte.

⚠ **The header comment was accurate and still misled.** It called `SYS_FCNTL` "an arch-dispatched
stdlib enum (x86_64 72, aarch64 25), not a literal, so this satisfies the no-raw-syscall rule" —
true, and about the wrong axis. **Arch-dispatched is not target-dispatched.** agnos is a target, not
an architecture, and it has no `SYS_FCNTL` on either arch.

⚠ **REFUSE, DO NOT SILENTLY SUCCEED.** `Ok(0)` on agnos would mean "the tool ran and produced no
output" — exactly the lie 3.12.11 added this function to remove (see its note on `agnosys_run_capture`
reporting a tool that never ran as a successful capture of zero bytes). `ENOSYS` says the feature is
absent on this target rather than failing on it.

### Testing

Host suites unchanged and green. ⭐ **`cyrius build --agnos programs/smoke.cyr` now succeeds** —
mutation-verified: deleting the guard reproduces all three errors exactly.

⚠ The `tests/tcyr/agnosys.tcyr` cases for this helper are host-only, so they never exercised the agnos
arm and could not have caught this. The gate that would have is **building the agnos target at all**.

## [3.12.11] — 2026-08-27 — the tpm2 capture is bounded, and its child's exit status is checked

Found by kybernet's 2026-08-26 P(-1) audit (MEDIUM-8). kybernet is PID 1, and it
calls `tpm_read_pcr` at boot phase 6c — before its event loop exists, with every
signal blocked into a signalfd.

### Fixed — `agnosys_run_capture` was unbounded AND failed open

It delegates to the cyrius stdlib's `exec_capture`, which has two properties that
are unremarkable in a CLI and wrong in an init system:

1. **Unbounded.** The drain is a blocking `sys_read` loop and the reap is
   `sys_waitpid(pid, &stbuf, 0)` — no WNOHANG, no deadline. A wedged tool blocks
   the caller forever. For `tpm2_pcrread` that is an ordinary condition, not an
   exotic one: `/dev/tpm0` held open by another consumer, a tabrmd/D-Bus TCTI
   wait, or firmware in a bad state. In kybernet the board then looks dead with
   `edge boot: reading PCRs` as its final console line — nothing reaping, nothing
   servicing a watchdog, no service started, no signal deliverable.
2. **Fails open.** `exec_capture` DISCARDS waitpid's status and returns the byte
   count regardless, so a missing or failing tool comes back as `Ok(0)` — and
   `tpm_read_pcr`'s parser then zero-fills every PCR it cannot find. An
   attestation "pass" derived from a tool that never ran.

New `agnosys_run_capture_timeout(args, buf, buflen, timeout_ms, errmsg)`, modelled
on argonaut 1.13.2's `run_safe_cmd_timeout` after the same class of finding:
non-blocking drain against a deadline, SIGKILL + reap on expiry, `waitpid`'s
return checked **before** the status is read, and a non-zero exit returned as
`Err`. `timeout_ms <= 0` takes the default rather than meaning "forever" — an
unbounded exec is the thing being removed.

`tpm_run_capture_timeout` and `tpm_read_pcr_timeout` thread a caller-supplied
bound through; the existing `tpm_run_capture` / `tpm_read_pcr` arities are kept
and are now bounded by the default instead of unbounded, so no caller breaks and
none stays unbounded.

⚠ One aggravator worth recording because it inverts the usual trust reasoning: in
kybernet the PCR read runs **before** the dm-verity verify, so an attacker who
has already tampered with the rootfs can plant a `tpm2_pcrread` that simply
sleeps and wedge PID 1 before verification ever executes.

`SYS_FCNTL` is used for the non-blocking drain via the stdlib's arch-dispatched
enum (x86_64 72, aarch64 25), not a literal — and neither value collides with the
aarch64 ESYSXLAT compat table, so it is correct on both targets.

### Tests

`tests/tcyr/agnosys.tcyr` gains a "bounded capture" group asserting all four
arms: a child that outruns its bound is `Err` and returns near the bound rather
than after the child exits; a non-zero exit is `Err`, never `Ok(0)`; a missing
binary is `Err`; and an ordinary child still returns `Ok` with its stdout
captured. Verified the group actually executes by deliberately breaking one
assertion and watching it fail. All 65 suites pass.

### Regenerated

All fourteen bundles. `dist/sigil-tpm.cyr` and `dist/sigil.cyr` are the only two
whose closure contains `sys_util.cyr` / `tpm_core.cyr`, but every profile embeds a
`# Version:` header, so the bump alone makes all thirteen stale — CI regenerates
each one individually and diffs.

⚠ The first cut of this release went red on exactly that, twice over, and both
traps are now recorded in CLAUDE.md's CI/Release section:

* **`cyrius fmt` ran AFTER the bundles were generated.** They are produced from
  `src/` verbatim, so reformatting a source afterwards leaves every bundle
  containing it stale by precisely the reformatted lines — a diff that is
  invisible in `src/` and shows up only when CI regenerates. Correct order:
  edit -> fmt -> bump VERSION -> regenerate.
* **Doc coverage.** `cyrius doc --check dist/sigil.cyr` requires 0 undocumented
  public fns, and the doc comment must sit **immediately** above its `fn`.
  `agnosys_run_capture_timeout` had an `enum` between its comment block and the
  function; `tpm_read_pcr_timeout` was preceded by the comment for the wrapper
  above it. Both read as documented and neither was.

Verified after fixing: regenerating every bundle a second time is byte-identical
(so CI's regenerate-and-diff passes), `cyrius doc --check` reports 0 undocumented,
lint is clean, the smoke binary runs, and all 65 suites pass.

## [3.12.10] — 2026-08-25 — toolchain 6.5.21 -> 6.5.35; the Argon2 working lane comes off the caller's arena

### Changed — toolchain pin 6.5.21 -> 6.5.35 (14 releases)

sigil was the only repo in the AGNOS pack front still on 6.5.21 — kybernet,
argonaut, libro, agnostik and agnostic all pin **6.5.35**, which is also the
newest release both installed and tagged upstream. A dep that builds and tests
on a different compiler from the consumer that links it is a gate that proves
nothing: the Argon2 arena work below was originally validated on 6.5.21 while
kybernet compiles the same source on 6.5.35.

Re-validated on 6.5.35 rather than assumed: `cyrius deps` resolves clean, the
smoke build links, **all 14 distlib bundles were regenerated on the new
toolchain**, and the full 65-file `tests/tcyr` suite passes — 1,681 assertions, 0 failures.
No source change was needed for the bump — sigil declares no git dep blocks
(stdlib-only, and `sakshi` is correctly a `[deps].stdlib` entry rather than a
git pin, so the 6.5.20+ fold does not downgrade it), and it has no
`cyrius fmt` gate to trip the 6.5.28 in-place-rewrite change. CI reads the pin
straight out of `cyrius.cyml`, so it follows automatically.

### The Argon2 working lane comes off the caller's arena; 352 KB of `.bss` goes with it

Same shape as 3.12.9's RSA work, one module further on. `argon2_hash_into`
held its per-call working state in a function-local `var SCR[352256]` — 5,504
bytes per lane x 64 `SIGIL_CRYPTO_BANKS` — and the compiler promotes a
function-local array over the 122,880 B per-fn budget to a **shared global**.
`.bss` is not code, so DCE cannot strip it: a binary that merely *linked* the
argon2 profile paid the whole 352 KB whether it ever hashed a password or not.

### Changed

- **`argon2_mem_bytes(m_cost, parallelism)` now returns `m' blocks + _ARGON2_SCR_LANE`**
  (5,504 bytes more than before), and `argon2_hash_into` takes its lane off the
  **tail** of the caller-supplied arena rather than from the bank.

  Measured on kybernet, a PID-1 consumer that links the profile for a single
  emergency-shell password check. Both rows below merely *link* the module —
  neither calls it — which is the point: DCE NOPs an unreachable function's code
  and keeps its static arrays.

  | build | bytes | `.bss` |
  |---|---|---|
  | without the argon2 profile | 1,448,600 | 121,632 |
  | + profile, sigil 3.12.9 | 1,825,648 | 474,104 |
  | + profile, sigil 3.12.10 | 1,473,384 | 121,840 |

  **+377,048 bytes of binary and +352,472 of `.bss` become +24,784 and +208.**
  93 % of the cost was one static that existed to make a function safe to call
  concurrently — charged in full to consumers that call it once per boot, and to
  consumers that never call it at all.

  A side effect worth having: the lane is now per-CALL, so this path has no
  `SIGIL_CRYPTO_BANKS` ceiling at all. Concurrency is bounded by how many
  arenas the caller owns. `cbank()` is still used by `_argon2_h0`,
  `_argon2_h_prime` and blake2b, whose scratch stays banked and stays under
  the per-fn budget (so it is per-thread stack, not `.bss`).

  ⚠ **This is a contract change for `*_into` callers who sized their arena by
  hand.** An arena computed as `m_cost * 1024` is now 5,504 bytes short. Callers
  that used `argon2_mem_bytes` — which is the documented way, and what
  `argon2id`/`argon2i`/`argon2d` do internally — need no change.

  Correctness is unaffected and was verified rather than assumed: the lane is
  self-initialising (R and Q are fully written before being read, `zero_b` /
  `input_b` / `addr_b` are explicitly `memset`, `h0` is fully written by
  `blake2b_finalize`, and all 72 bytes of `ib` are written before use), so it
  never depended on `.bss` zeroing. The two end-of-call wipes cover disjoint
  regions under tail placement, and `m_prime * 1024` is 1024-aligned so the
  lane inherits the arena's alignment.

### Documentation

- The module header now states plainly that `argon2id`/`argon2i`/`argon2d` are
  **unsafe for PID 1**, and why it is not only a thread-safety matter:
  `fl_alloc`'s large path stores through the raw `_fl_mmap` return without
  checking it (`freelist.cyr:404-406`), and that return is a small negative
  errno on failure — so on exhaustion it faults at `store64(-12, 0)` instead of
  returning the `0` that `argon2id`'s own `if (mem == 0)` guard is written to
  catch. That guard is dead code. `argon2id_into` over an `alloc()` arena is
  the entry point that fails cleanly.

### Fixed

- **`argon2_mem_bytes(m, 0)` was a SIGFPE, and this release makes it the
  mandatory first call.** `argon2_mem_blocks` computed
  `m_cost / (ARGON2_SYNC_POINTS * parallelism)` with no guard — an unhandled
  fatal signal, not an error code. That was survivable while the only callers
  were `argon2id`/`argon2i`/`argon2d`, which validate `p` first. It stopped
  being survivable here: the `*_into` idiom this release documents as mandatory
  requires the caller to call `argon2_mem_bytes` to size the arena, strictly
  **before** `argon2_hash_into`'s own `parallelism < 1` guard can run. The one
  entry point every caller must pass through was the one with no guard, and in
  a PID-1 consumer a SIGFPE is `Attempted to kill init!`.

  `argon2_mem_blocks` now returns 0 for `parallelism < 1`, for
  `parallelism > 2^24 - 1` (RFC 9106 §3.1), and for `m_cost < 8 * parallelism`.
  0 propagates safely — `argon2_mem_bytes` returns the lane size alone and
  `argon2_hash_into` rejects the parameters before touching the arena.

- **The overflow twin, same line.** `8 * parallelism` wraps negative for
  p >= 2^60, so `argon2_hash_into`'s `m_cost < (8 * parallelism)` floor check
  would **pass** with a negative right-hand side, `m'` would be 0, and the
  per-lane init loop would run `parallelism` times. Every write stayed in
  bounds, so nothing faulted — it simply never returned. Now rejected at the
  same ceiling.

  Found by an adversarial review of the consumer, not by this repo's own tests.

### Changed — all 14 distlib bundles regenerated

Only `dist/sigil-argon2.cyr` was rebuilt initially, so `dist/sigil.cyr` and the
other twelve profiles still carried the 3.12.9 Argon2 — a monolith whose header
said 3.12.9 while `VERSION` said 3.12.10, still shipping `var SCR[352256]`. All
fourteen are now at 3.12.10.

### Tests

- `tests/tcyr/argon2.tcyr` — the sizing group now pins `_ARGON2_SCR_LANE` and
  asserts the arena contract at both m=32/p=4 and m=19456/p=1. It is the canary
  for a caller that goes back to hand-sizing. The validation group gained the
  `p = 0` SIGFPE case, negative `p`, `m < 8p`, and both `p` ceilings. 20 -> 29
  assertions, all RFC 9106 official vectors and the OpenSSL cross-check
  unchanged and passing; the full 65-file suite is green (1,681 assertions).

## [3.12.9] — 2026-08-14 — the RSA sign path is no longer banked; 9.53 MiB of `.bss` goes with it

Closes the two wider-scope items left open by the 2026-08-08 forged-signature
issue. **Nothing in `rsa.cyr` or `bignum.cyr` uses a `cbank()` lane any more.**

### Security

- **The RSA sign / blind / CRT workspace is localised — 23 banked globals gone.**
  `_rsa_sign_*` (5), `_rsa_blind_*` (7) and `_rsa_crt_*` (11) are now
  function-scope stack locals in `_rsa_raw_sign` (5,632 B), `_rsa_crt_modexp`
  (3,328 B), `_rsa_gen_blind` (512 B) and `_rsa_pkcs1v15_sign` (512 B) — each a
  few percent of the 122,880 B per-fn budget.

  ⚠ **"Banked by design" understated this.** The Bellcore verify-after-sign
  guard ran `bn_cmp(schk, sm, limbs)` with **both operands in the same shared
  lane** — structurally identical to the v1.5 verify bypass fixed in 3.12.3,
  where a colliding thread leaving a consistent pair behind made the compare
  succeed on bytes that were never its own. Here that would wave through
  precisely the faulty signature the guard exists to catch.

- **The bignum engine is localised too — 17 more banked globals gone.**
  `_bn_mont_t/_r2/_r2src/_base/_res/_tmp/_one` (→ `bn_mont_modexp`),
  `_bn_exp_result/_prod/_base` (→ `bn_modexp`), `_bn_inv_u/_v/_x1/_x2`
  (→ `bn_modinv`), `_bn_m64` (→ `bn_mul`), and `_bn_modrem`/`_bn_modn1`, which
  had been **dead since 3.12.5** localised `bn_mod` but were never deleted.

- **Secret zeroization is now per CALL, not per lane.** `_rsa_sign_scrub`,
  `_rsa_crt_scrub`, `_bn_mont_scrub` and `_bn_inv_scrub` wipe the calling
  frame's own buffers. This is strictly tighter than the whole-lane memset it
  replaces — and removes a hazard of its own, since the per-lane version would
  zero a *sibling's* in-flight secret residue mid-sign whenever two threads
  aliased a lane.

- **`cbank()` lane exhaustion is detectable.** New `crypto_banks_exhausted()`
  returns 1, stickily and monotonically, once the lane counter passes
  `SIGIL_CRYPTO_BANKS - 1` — i.e. once at least two threads share a lane;
  `crypto_banks_claimed()` exposes the raw counter for pool sizing. This
  answers the issue's "at minimum, a consumer should be able to detect that it
  has crossed the line". It **detects rather than prevents**: a hard abort was
  considered and rejected as too severe a failure mode for a library to impose.

  Scope, so a `1` is not misread as an incident: the asymmetric stack no longer
  uses lanes at all, so exhaustion cannot affect a signature verdict. What
  still banks is symmetric/EC scratch (sha2, hmac, hkdf, aes-gcm,
  chacha20-poly1305, ecdsa, ed25519, x25519), where a collision is a corrupted
  digest or a failed handshake — fail-closed noise, not a forged accept.

### Changed

- **Static data: 10,779,648 → 785,408 bytes — 9,994,240 B (9.53 MiB) removed,
  −92.7%.** A/B-measured on the same `cyrius build programs/smoke.cyr` command,
  with only these four `src/` files swapped.

  ⚠ **The saving is 8× the declared array sizes, and that is the interesting
  part.** A **module-level** `var X[N]` allocates N *eight-byte slots* = 8N
  bytes, whereas a **function-local** `var X[N]` really is N bytes — CLAUDE.md
  quirk #3 documents only the local case. Probe-verified under cycc 6.5.21
  (`var G[20000]` → 160,000 B of static data), and confirmed independently by
  the codebase itself: the 40 deleted declarations sum to 1,249,280 declared
  units, and 1,249,280 × 8 = 9,994,240 — exactly the measured reduction. **Every
  remaining banked global in the tree costs 8× what its
  `# N * SIGIL_CRYPTO_BANKS` comment implies.**

### Added

- **`tests/tcyr/rsa_lane_race.tcyr` — a sign group (7 assertions, was 4).** Two
  threads pin to lane 1 with `crypto_bank_set(1)` and sign concurrently. Because
  PKCS#1 v1.5 signing is **deterministic**, the only correct outcome is 80
  byte-identical signatures matching the KAT — base blinding draws a fresh `r`
  per signature but the unblinded result is unchanged, so any difference is
  corruption, not entropy.

  **Mutation-proven**, as this issue's own history demands ("a probe that cannot
  see the defect is not evidence of absence"): re-banking `sm`/`schk` alone
  makes it report **1 corrupted signature of 80 and 79/80 KAT matches** — the
  same 1-in-N shape as the original 888-of-400,000 report.

- **`tests/tcyr/banking_concurrent.tcyr` — a lane-exhaustion group (9, was 5).**
  Asserts the flag is clear beforehand, trips once enough auto-assigning threads
  cross the lane count, and is sticky afterwards. Runs **last** by construction:
  it deliberately drives lanes into aliasing, so no banked assertion may follow.

### Verified

- `scripts/check.sh` — **70 checks, 0 failures**; `tests/tcyr` **1,672
  assertions / 0 failures across 65 files** (1,665 → +3 sign race, +4
  exhaustion). `fuzz/*.fcyr` **3/3**.
- **No performance change.** RSA-2048 verify **1.174 ms** (3.12.8: 1.178),
  CRT sign **41.278 ms** (41.276), `bn_mont_modexp_pub` 1.165 ms — all within
  run-to-run noise, on the same host and pin.
- `cyrlint` on all four changed `src/` files — 0 warnings, 0 untracked
  deferrals. `cyrius doc --check dist/sigil.cyr` — 0 undocumented.
  `cyrius distlib --all` — 14 bundles at v3.12.9.

### Fixed

- `docs/development/issues/archive/2026-08-08-rsa-verify-shared-lane-accepts-forged-signature.md`
  is **CLOSED**. The consumer-side workaround it tracks (agnosai's serialising
  mutex around RSA verify) has no remaining justification.

## [3.12.8] — 2026-08-14 — toolchain 6.5.21; the bare `err_*` namespace was already colliding in kavach

Toolchain + deps refresh, plus one **breaking rename**: the 14 bare `err_*` error
constructors are now `sigil_err_*`. No behavioural change — every rename is
name-only, and the bodies, signatures, packing and errno mapping are untouched.

### Breaking

- **The 14 bare `err_*` constructors in `src/sys_error.cyr` are now `sigil_err_*`.**
  124 call sites across 9 `src/` files updated in the same pass; zero bare `err_*`
  identifiers remain under `src/` or in any `dist/` bundle.

  | Was | Now |
  |---|---|
  | `err_syscall_failed_nr` | `sigil_err_syscall_failed_nr` |
  | `err_permission_denied_nr` | `sigil_err_permission_denied_nr` |
  | `err_would_block` | `sigil_err_would_block` |
  | `err_invalid_argument_nr` | `sigil_err_invalid_argument_nr` |
  | `err_not_supported_nr` | `sigil_err_not_supported_nr` |
  | `err_syscall_failed` | `sigil_err_syscall_failed` |
  | `err_invalid_argument` | `sigil_err_invalid_argument` |
  | `err_permission_denied` | `sigil_err_permission_denied` |
  | `err_module_not_loaded` | `sigil_err_module_not_loaded` |
  | `err_not_supported` | `sigil_err_not_supported` |
  | `err_unknown` | `sigil_err_unknown` |
  | `err_io` | `sigil_err_io` |
  | `err_from_errno` | `sigil_err_from_errno` |
  | `err_from_syscall_ret` | `sigil_err_from_syscall_ret` |

  The names now match the `sigil_err` / `sigil_err_code` / `sigil_err_msg` /
  `sigil_err_free` convention `src/error.cyr` has always used, and the
  `SIGIL_ERR_*` kind constants that `sys_error.cyr` itself already declared.
  (`syserr_*`, `wrap_syscall`, `is_syscall_err` and `result_print_err` are
  unchanged — this release renames the `err_*` prefix only.)

  ⚠ **This was not a hypothetical collision — it is live in kavach today.**
  Two things changed underneath sigil since these names were internalised at
  3.8.1: the toolchain snapshot now vendors sigil's own bundle as
  `lib/sigil.cyr`, and consumers grew their own error layers. kavach pins
  `[deps.sigil] tag = "3.12.7"`, so its `lib/sigil.cyr` defines all 14 bare
  `err_*` — **and its own `src/sys_error.cyr` defines the same 14 names**, for
  14 duplicate definitions in one link. `agnodrm`, `yukti`, `shabdakosh`,
  `agnostik`, `shabda` and `aegis` each define bare `err_*` of their own and
  would have hit the same wall the moment they took a sigil dep. Prefixing is
  the only fix that scales: a library that publishes a bundle cannot own an
  unprefixed name.

  **Migration.** A consumer that *calls* sigil's constructors prefixes the call
  (`err_invalid_argument(...)` → `sigil_err_invalid_argument(...)`). A consumer
  that *defines its own* bare `err_*` — kavach, today — needs no edit at all:
  the duplicate simply disappears, and its own definitions become unambiguous.

### Changed

- **Toolchain pin 6.5.17 → 6.5.21.**
- **`lib/` re-synced to the 6.5.21 snapshot** — all 107 vendored `.cyr` files
  now match the pinned snapshot byte-for-byte; the "`./lib/` shadows
  version-pinned … sigil 3.12.6 (pinned: 3.12.7)" warning is gone.
- **`cyrius.lock` hash-refreshed** (10 of 107 entries: `alloc`, `assert`,
  `atomic`, `bench`, `fdlopen`, `freelist`, `patra`, `sandhi`, `sigil`,
  `syscalls_windows`). Path set unchanged — a pure hash refresh.
  `cyrius deps --verify`: **107 verified, 0 failed** (was 97/10 after the sync).

  Worth recording for the next bump: with sakshi moved into `[deps].stdlib` at
  3.12.7, sigil has **zero git deps**, and `cmd_deps_lock()` only fires when
  `cyrius deps` actually copied something. So `cyrius deps` no longer refreshes
  the lock at all, and it will silently drift on every future toolchain bump
  until it is refreshed by hand as it was here.

### Verified

- `scripts/check.sh` — **70 checks, 0 failures** (65 `tests/tcyr` + 5
  `tests/bcyr`).
- `tests/tcyr` — **1,665 assertions, 0 failures across 65 files**, measured two
  independent ways (`scripts/check.sh`, and CLAUDE.md's canonical
  `for t in tests/tcyr/*.tcyr; do cyrius test "$t"; done` loop). All 65 files
  emit their summary through a redirect — the pre-3.12.0 `*_verify_full`
  tty-only counting caveat remains retired.
  ⚠ 3.12.7's CHANGELOG claimed **1,730**; that figure does not reproduce under
  either method at 3.12.7's own tree or this one, and no test was removed this
  cycle (file count went 64 → 65 since 3.12.2, assertions 1,661 → 1,665).
  **1,665 is the measured number; the 1,730 appears to have been miscounted.**
- `fuzz/*.fcyr` — **3/3 clean** (`fuzz_ed25519` 11, `fuzz_integrity` 6,
  `fuzz_revocation` 7 = 24 assertions, 0 failures).
- `cyrlint` on all 9 changed files — 0 warnings, 0 untracked deferrals.
- `cyrius doc --check dist/sigil.cyr` — **74 documented, 0 undocumented**.
- `cyrius vet` — 0 untrusted, 0 missing. `cyrius deny` — 0 violations.
- `cyrius distlib --all` — 14 bundles regenerated at v3.12.8.

### Security

- **Quirk #1 re-probe under 6.5.21 — clean, no action needed.** The smoke build
  emits two `oversized array local kept in shared global (not per-thread)`
  notes, which CLAUDE.md quirk #1 names as the only reliable signal that an
  array local escaped the 122,880-byte per-fn stack budget. Both come from a
  single function, `hash_file_into` (`src/trust.cyr:501-502`, `buf[262144]` +
  `digest[2048]` = 264,192 B cumulative) — and **both are already correctly
  banked** across `cbank()` lanes (4096 × 64 and 32 × 64). A cumulative-budget
  scan over every function in `src/` found **no other** over-budget function,
  so there is no unbanked shared-global array on any path. The notes are
  pre-existing and identical under the old 6.5.17 pin; this is a confirmation,
  not a regression.
- The `err_*` → `sigil_err_*` rename touches no crypto path, no key material
  and no comparison — `src/sys_error.cyr` and its callers are the trust-core
  syscall/plumbing layer. Constant-time posture and zeroization are unchanged.

### Known residual

- 15 files under `src/` remain `cyrius fmt --check` dirty — pre-existing, and
  mostly the multi-line-string-literal reindent filed as
  `cyrius/docs/development/issues/2026-08-09-cyrius-fmt-reindents-inside-multi-line-string-literals.md`,
  where accepting fmt's output would edit the contents of string literals.
  `scripts/check.sh` does not gate on fmt.

## [3.12.7] — 2026-08-10 — toolchain + deps; the sakshi git dep was downgrading every consumer

Maintenance only: **no `src/` file changed**, `dist/sigil.cyr`'s body and
`dist/sigil.deps` both regenerate **byte-identical**, and the full audit is green.

### Changed

- **Toolchain pin 6.5.14 → 6.5.17.**

- **`sakshi` moved from `[deps.sakshi]` into `[deps].stdlib`, at 2.4.10.** The git dep's
  own comment said to pin it "until the toolchain vendors it" — 6.5.17's snapshot ships
  sakshi 2.4.10, so that condition is met. sigil's `src/` references **no** sakshi symbol
  at all (only `tests/tcyr/x509_offdiag.tcyr` does, for `sakshi_set_level`), and
  `dist/sigil.cyr` contains zero, so the dep was provisioning a module the library never
  used.

  ⚠ **Keeping it was actively harmful to consumers, not merely redundant.** `cyrius deps`
  overlays a git dep's resolution on top of the toolchain snapshot, so **every project
  depending on sigil had its `lib/sakshi.cyr` silently downgraded to whatever tag sat
  here** — 2.4.8 — undoing its own `cyrius lib sync --full` on the very next build. The
  only signal was an unnamed "1 bundled lib(s) differ" shadow warning, and
  `deps --verify` cannot catch it because the lock is written *from disk* and records the
  downgraded file's hash.

  kavach hit exactly this and could not fix it from its own side: adding a defensive
  `[deps.sakshi]` to *its* manifest — the workaround agnosai and majra use — makes
  `distlib` reclassify sakshi out of the **stdlib leaves**, dropping it from
  `dist/kavach.deps` so a clean-room consumer fails with undefined `sakshi_*` symbols.
  Safe for a binary, unsafe for a library that publishes a bundle. Removing the dep here
  clears it for every sigil consumer at once, which is where the fix always belonged.

### Verified

- `scripts/check.sh` — **70 checks, 0 failures** (compile, `tests/tcyr`, `tests/bcyr`),
  plus all three `fuzz/*.fcyr` targets clean.
- `tests/tcyr` — **1,730 assertions, 0 failures**.
- `cyrius distlib` exits 0; `dist/sigil.deps` unchanged and `dist/sigil.cyr` unchanged
  apart from its version header.
- doc / vet / deny clean; `lib/sakshi.cyr` now holds at 2.4.10 **through a build**, with
  no shadow warning.

### Known residual

- 15 files under `src/` are `cyrius fmt --check` dirty. Pre-existing and untouched by this
  release — no `src/` file changed — and `scripts/check.sh` does not gate on fmt. Most are
  the multi-line-string-literal reindent filed as
  `cyrius/docs/development/issues/2026-08-09-cyrius-fmt-reindents-inside-multi-line-string-literals.md`,
  where accepting fmt's output would edit the contents of string literals.

## [3.12.6] — 2026-08-08

### Fixed — RSA-PSS verify had the SAME authentication bypass 3.12.3 fixed for v1.5

**Requires cyrius >= 6.5.14** (`cyrius.cyml` pins it). The whole PSS workspace — 14
buffers across `_rsa_pss_verify`, `_rsa_emsa_pss_verify`, `_rsa_mgf1` and `_rsa_pss_sign`
— is now function-scope, so it is per-call and therefore per-thread. `_rsa_em`,
`_rsa_hash`, `_rsa_di`, `_pss_*` and `_mgf_*` are deleted: **12 banked globals,
196,096 B (191.5 KiB) of `.bss`**, replaced by 4,664 B of stack per call.

Measured on the pinned-lane harness (both threads `crypto_bank_set(1)`):

| PSS verify | valid verified | forged accepted |
|---|--:|--:|
| 3.12.5 (banked) | 791 / 800 | **1** |
| **3.12.6** | **800 / 800** | **0** |

A forged PSS signature verifying is the same class of defect agnosai reported against
PKCS#1 v1.5 in 3.12.2 (888 of 400,000). PSS carried it three releases longer **because
the fix kept "failing" and the failure was read as sigil's bug** — 3.12.3, 3.12.4 and
3.12.5 each shipped a comment in `rsa.cyr` saying localisation "regressed tests, cause not
understood", and the shared lanes that comment justified were the bypass.

### The cause was never in sigil — cyrius 6.5.14

Every buffer that resisted localisation sat in a function ending
`return <helper>(... pointer-into-this-frame ...)` with **exactly six arguments**. That is
cycc's tail-call path, whose epilogue frees the frame *before* jumping, so the callee read
a released frame. cycc already declines TCO above 6 args — which is the entire reason
3.12.3's verify wrappers (10 args) localised cleanly while their sign twins (6 args)
"broke the KATs". **The arity was the variable, not the buffer.** cycc's own guard for
this (v5.8.16 §8) fired only on a `&` spelled literally in the arg list, so
`var rh = &hbuf; ... return f(rh)` walked past it. Fixed in cyrius 6.5.14.

Three release notes recorded a symptom-shaped theory ("callee clobbers caller was ruled
out") that was never tested against the compiler. The probe that settled it was two
addresses: a callee local sat *above* every caller local, which only happens if the
caller's frame is already gone.

### Changed — the two PKCS#1 v1.5 SIGN wrappers localised too

`rsa_pkcs1v15_sign_sha256` / `_sha384` held their digest and DigestInfo in banked
`_rsa_hash` / `_rsa_di` for the same reason (6-arg tail call into `_rsa_pkcs1v15_sign`).
Both are now stack locals, 88 B each. The sign **core** (`_rsa_sign_*`, `_rsa_blind_*`,
`_rsa_crt_*`) stays banked-and-wiped by design — it carries the secret-exponent residue —
so concurrent same-lane *signing* keeps the 63-lane ceiling. Only verify is now
ceiling-free.

### Added — PSS coverage in `tests/tcyr/rsa_lane_race.tcyr`

Two more pinned-lane threads over PSS verify, same invariant: a valid signature always
verifies, a forged one never does. **Mutation-verified** — re-banking the PSS workspace
turns it red (1 forged accepted, 791/800 valid).

⚠ **Sensitivity, stated honestly:** this pair detects a shared workspace *in aggregate*.
Re-banking one buffer alone (tried `db`; tried the MGF1 block) leaves it green at 800/800,
because a single narrow window rarely collides in 1,600 verifies. Read it as "the PSS
workspace is private", not as per-buffer coverage.

## [3.12.5] — 2026-08-08

### Fixed — `bn_mod`, the last shared buffer on the public verify path

The measured remainder after 3.12.4. `bn_mont_modexp_pub` calls `bn_mod` for the R^2
setup (`bignum.cyr:661`/`:740`), so a localised Montgomery ladder still reached banked
lanes there. `_bn_modrem` / `_bn_modn1` are now stack locals.

Measured on the pinned-lane harness (both threads `crypto_bank_set(1)`):

| sigil | valid verified | forged accepted |
|---|--:|--:|
| 3.12.2 | 1 / 2,000 | **888** |
| 3.12.3 | 1 / 2,000 | 0 |
| 3.12.4 | 712 / 2,000 | 0 |
| **3.12.5** | **800 / 800** | **0** |

⚠ **Not a copy-paste of the earlier localisations.** `bn_mod` also sees SECRET operands
on the CRT sign path (`rsa.cyr:538`/`:539`/`:547`), and `_rsa_scrub_sign_lanes` wiped the
shared lane on the sign return. Moving to stack locals would have made that scrub a no-op
on a dead global while leaving the residue live on the stack — so **the buffers zero
themselves before returning**, which is strictly better: it wipes exactly this call's data
rather than a whole lane, and cannot miss a lane a sibling is using. The two now-dangling
`memset`s in `rsa.cyr` are **deleted** rather than left pointing at nothing; a scrub that
wipes memory nobody uses reads as coverage.

### Added — `tests/tcyr/rsa_lane_race.tcyr`, and why the earlier attempts were vacuous

Both threads pin to lane 1 via `crypto_bank_set(1)`, reproducing by construction the
aliasing that >63 lifetime crypto threads reach by wrap. **Mutation-verified**: reverting
`bn_mod` to the 3.12.4 banked lanes gives **405 of 800** valid verified and the gate goes
red; 3.12.5 gives 800/800.

⛔ **3.12.4 recorded three failed harness attempts — this is why.** They waited for the
lane counter to WRAP, and the workers landed on lanes 0 and 1, never colliding. A test that
cannot collide passes against the unfixed code and proves nothing. Pinning is the trick,
and the shape is borrowed from `agnosai/tests/server_auth_lane_race.tcyr`.

**65/65 suites pass** (64 + the new gate), `rsa.tcyr` 38/38.

### Still open

PSS (`_rsa_em` in `_rsa_pss_verify`) is **NOT** fixed and remains banked. Localising it
still fails all four PSS tests. New evidence, recorded in the issue rather than guessed at:
the failure is **size-dependent** — `rembuf[256]` and `[1024]` leave the probe window
intact while `[512]` shows the caller's buffer altered across the `_rsa_mgf1` call, with a
banked control on the same probe reading clean. That points at cyrius stack-slot layout
rather than sigil logic, so it is not fixed here. **3.12.3's claim that
callee-clobbers-caller was "ruled out" is disproven** — something is altering that buffer.

The secret ladder, the two sign wrappers, and `cbank()`'s silent aliasing past lane 63 are
also unchanged.

## [3.12.4] — 2026-08-08

### Fixed — the bignum engine's banked scratch, which 3.12.3 named as its blocker

3.12.3 closed the v1.5 verify bypass and left a **fail-closed DoS**: two threads on one
`cbank()` lane gave 0 forged accepted but only **1 of 2,000 VALID** signatures verified,
because `_rsa_recover_em` → `bn_mont_modexp_pub` ran on scratch that was still file-scope
and lane-banked. That scratch is now **stack locals**:

- `_bn_mont_mul` — the CIOS accumulator (`t`, 528 B) and `_nmul64`'s lo||hi slot (`m64`).
  Both are zeroed-at-entry, consumed-before-`out` scratch; neither ever needed a lane.
- `bn_mont_modexp_pub` — `r2src` / `r2` / `one` / `basem` / `res`.

The PUBLIC verify path now shares **no mutable state between threads**: no lane to collide
on, and no 63-lifetime-thread ceiling.

⭐ **The root cause was a cyrius quirk that had been fixed for eight releases.** The banking
existed for quirk #1 — "function-scope `var X[N]` arrays are static globals", confirmed
under cycc 6.0.52. cyrius **6.3.15** routed array locals to per-thread STACK slots
(`_STACK_ARRAYS = 1`) and sigil never revisited it. Re-verified directly on cycc 6.5.12:
two real threads writing distinct sentinels into their own `var buf[64]` read back
111111 / 222222 — no collision. The workaround had outlived the defect, and the workaround
is what shipped the bypass.

### Verification — and what is NOT claimed

**64/64 suites pass**, `rsa.tcyr` **38/38** (the 3.12.3 baseline), on cycc 6.5.12.

⚠ **I did not independently reproduce the 2-threads-on-1-lane measurement.** Three harness
attempts failed to create the collision — instrumenting the last one showed the two workers
landed on lanes **0 and 1**, never the same lane, so the test would have passed against the
unfixed code and proved nothing. It is recorded here rather than quietly dropped, because a
green test that cannot fail is worse than no test. The agnosai measurement was taken with
that consumer's serialising mutex removed; reproducing it needs the counter to wrap while an
earlier thread is still live, which this harness did not achieve.

So the claim is: **the shared mutable state is gone from the public path and every suite
passes** — not "the DoS is measured fixed". Consumers should re-run the agnosai staging
before dropping their serialising mutex.

### Known residuals — unchanged from 3.12.3

- `_rsa_em` in `_rsa_pss_verify` still banked (localising it fails all four PSS tests, cause
  not understood). **PSS still carries the ceiling**, and `tls_native_hs13.cyr` routes TLS
  1.3 CertificateVerify through it.
- `_rsa_hash` / `_rsa_di` in the two sign wrappers still banked.
- `_bn_mont_modexp` (the SECRET ladder) still banked — its per-lane scrub is tied to the
  lane model. Only the public path moved here.
- `cbank()` still aliases silently past lane 63 rather than failing closed.

## [3.12.3] — 2026-08-08

### Security — the banked RSA verify lane accepted forged signatures

- **`src/rsa.cyr`: `rsa_pkcs1v15_verify_sha256` could return 1 for an INVALID
  signature.** Not a corrupted-scratch DoS — a genuine authentication bypass.

  `_rsa_pkcs1v15_check` ended with **both operands of its decision** in the same
  lane-indexed file-scope global:

  ```
  var rem  = &_rsa_em + bk * 512;          # recovered EM, from the signature
  var rexp = &_rsa_expected + bk * 512;    # expected EM, from the digest
  ...
  return ct_eq_bytes(rem, rexp, n_len);
  ```

  A colliding thread that left a *consistent* valid pair there made the next
  thread's compare succeed on bytes that were never its own. Nothing downstream
  caught it: `ct_eq_bytes` is a plain OR-accumulating XOR with no structural
  gate, and `_rsa_recover_em` performs no PKCS#1 structural validation — that
  one comparison was the entire decision.

  **Collisions are structural, not a load threshold.** `cbank()` assigns
  `(atomic_fetch_add(&_crypto_next_bank, 1) % 63) + 1` and **never releases a
  lane** — no decrement exists — so the ceiling is **63 lifetime
  crypto-touching threads**, not 63 concurrent ones.

  Reported by agnosai (100 sandhi pool workers over 63 lanes) and measured
  there: **888 of 400,000 forged signatures accepted** (~1 in 450), and 281,965
  of 400,000 valid ones rejected. Reproduced three times independently by
  reviewers each trying to refute it (888 / 1674 / 314).

  ⚠ **Pinning every thread to one lane shows zero false accepts** and near-total
  false rejects, which reads as fail-closed and is wrong — extreme contention
  corrupts the lane so continuously that no clean snapshot survives to match
  against. The bypass lives in the low-multiplicity regime a real pool produces.

### Fixed — the premise that forced banking was eight releases stale

- **`CLAUDE.md` quirk #1 ("function-scope `var X[N]` arrays are static
  globals") is superseded.** It was confirmed under cycc **6.0.52**; **cyrius
  6.3.15 flipped array locals to the stack** (`_STACK_ARRAYS = 1`,
  `src/frontend/parse.cyr:287`) and sigil never revisited it.

  Re-probed under 6.5.11: an array inside the **122,880-byte** per-fn budget
  (`src/frontend/parse_decl.cyr:89`) is per-call and per-thread — non-tail
  recursion gives four frames 576 B apart, two threads land ~2 MB apart. Past
  the budget it does become shared, and the compiler emits `note: oversized
  array local kept in shared global (not per-thread)`.

  The v1.5 verify workspace is now function-scope: `_rsa_recover_em` 3×512 =
  1,536 B, `_rsa_pkcs1v15_check` 2×512 = 1,024 B, the two verify digest
  wrappers 88 B — 1.3%, 0.8% and 0.07% of the budget. `_rsa_n`, `_rsa_s`,
  `_rsa_m` and `_rsa_expected` are **deleted**.

### Known residuals — still banked, still 63-lane-capped

Both were attempted and **reverted**: they regressed tests for reasons not yet
understood, and a half-understood change to a crypto path is worse than a
documented one. Neither is a bypass on its own — the accept required *both*
compare operands shared, and both are now private, so anything else corrupting
yields a mismatch (fail-closed).

- **`_rsa_em` in `_rsa_pss_verify`** — localising it fails all four PSS tests
  with the surrounding logic unchanged. Ruled out: zero-initialisation,
  `cbank()` ordering, and callee-clobbers-caller (probed). **PSS still carries
  the ceiling**, and `tls_native_hs13.cyr` routes TLS 1.3 CertificateVerify
  through it.
- **`_rsa_hash` / `_rsa_di` in the two sign wrappers** — localising all four
  digest wrappers broke the sign KATs; localising only the two verify wrappers
  is green and is what shipped.

⚠ **The bignum engine is the remaining blocker, and it was measured.** Staging
this release into agnosai and removing its serialising mutex — two threads
pinned to one lane, 2,000 verifications each — gives:

| | result |
|---|---|
| forged signatures accepted | **0** ✅ bypass closed |
| valid signatures verified | **1 of 2,000** ❌ |

So 3.12.3 turns a **fail-open auth bypass** into a **fail-closed DoS**. Real
progress in kind, not yet a fix. The cause is outside `rsa.cyr`:
`_rsa_recover_em` calls `bn_mont_modexp_pub`, and the engine's scratch
(`_bn_mont_*`, `_bn_exp_*`, `_bn_inv_*`) is still file-scope and lane-banked, so
two threads on one lane corrupt each other's modexp and the compare rightly
rejects. **Consumers must keep serialising until that lands** — agnosai does.

Fixing the engine fixes RSA, PSS, ECDSA and Ed25519 at once and is almost
certainly the right place to fix it rather than module by module. 62 file-scope
banked globals remain in total. At minimum, `cbank()` should fail closed past
lane 63 rather than silently aliasing.

### Changed

- Toolchain pin `6.5.10` → **`6.5.11`**, by the three-step
  (`deps --no-lock` → `lib sync --full` → `deps --lock`) with `lib/` diffed
  against the snapshot: 100 files, zero content differences.

64/64 suites pass; `rsa.tcyr` 38/38 (baseline confirmed 38/38 before the change,
so the reverted regressions were genuinely introduced and genuinely backed out).

## [3.12.2] — 2026-07-30

### Security — `authenticode_pe_sign` hashed the wrong byte range for unaligned images

- **`src/authenticode.cyr`: the Authenticode image hash excluded the alignment padding it
  wrote into the file.** The signer hashed `pe[0, pe_len)`, then placed the attribute-
  certificate table at `cert_start = (pe_len + 7) & ~7`, zero-padding `[pe_len, cert_start)`.
  The Authenticode specification hashes the image up to the *start of the certificate table*
  — which **includes** that pad, and is what firmware, `sbverify` and Windows recompute. For
  any `pe_len` not a multiple of 8, sigil's signature therefore covered a different byte range
  than any spec verifier checks: a structurally valid signature on an image firmware would
  **reject**.
- **Impact.** Not a forgery or key-recovery defect — no signature over the wrong content is
  ever *accepted*; correctly signed images fail *closed*. The consequence is an
  unbootable-image class of failure, on the sovereign UEFI Secure Boot path gnoboot depends
  on. **Aligned inputs are unaffected and produce byte-identical signatures to 3.12.1** — PE
  file alignment is 512 and the test fixture was 256 bytes, both 8-aligned, which is why it
  went unnoticed since 3.10.0.
- **Fix.** The image and its pad are laid down first, and the digest is taken over
  `out[0, cert_start)`. Regression-locked by a **253-byte** (deliberately unaligned)
  sign→verify round trip in `tests/tcyr/authenticode.tcyr`, which is **mutation-proven**: it
  fails against the 3.12.1 signer body and passes against the fix.

### Security — hardening of the PE parser (all inputs untrusted)

Found while building the verifier; each is reachable from an attacker-supplied PE.

- **`sha256_init()` leaked 144 bytes per `authenticode_pe_hash` call** — the context comes
  from `fl_alloc(144)` and its caller must `fl_free`, which this path never did. It is now a
  `cbank()`-banked lane plus `sha256_init_into`: allocator-free (so it no longer touches the
  non-thread-safe freelist, quirk #7) and race-free.
- **The optional-header magic is now an allow-list** (`0x10B` PE32 / `0x20B` PE32+). Anything
  other than `0x10B` was previously treated as PE32+, so a crafted magic silently selected the
  PE32+ data-directory offsets.
- **`NumberOfRvaAndSizes >= 5` is now required.** Without it, an image declaring fewer than
  five data directories had its *section-header* bytes read as a security directory entry.
- **`e_lfanew >= 0x40` is now required** — a PE header claiming to start inside the DOS stub
  would otherwise let the first hash segment overlap the signature area.
- The certificate table must be 8-byte aligned, inside the file, disjoint from the hashed
  headers, and the file trailer; the `WIN_CERTIFICATE` entry must fill it, so no trailing
  un-inspected entry can ride along inside a file that verifies.

### Added — Authenticode **verification** (`authenticode_pe_verify`), closing P4

Closes the last open item of [`2026-07-03-authenticode-pe-signing`](docs/development/issues/archive/2026-07-03-authenticode-pe-signing.md)
(P1/P2 shipped 3.10.0, P3 3.11.1). sigil can now verify what it signs — the sovereign
`sbverify` to match its `sbsign`, and what gnoboot needs to verify a kernel.

- **`authenticode_pe_verify(pe, pe_len, trust_der, trust_len, now_unix)`** — the signer
  certificate must **be** the trust anchor (a UEFI `db` holding a leaf cert).
  **`authenticode_pe_verify_chain(...)`** takes a CA anchor instead and layers on
  `x509_verify_chain` (a `db` holding a CA). Both have `_ex` variants that report an
  `AC_VERR_*` code. Predicates return **1/0 only** — every malformed-input path folds to 0,
  matching `x509_verify_chain` / `rsa_pkcs1v15_verify_sha256`.
- **`authenticode_pe_hash_signed`** — the Authenticode digest of an *already-signed* image
  (final segment stops at the certificate table rather than EOF; hashing the signature into
  the digest that authenticates it would be unsatisfiable).
- **Interoperable, not just self-consistent.** Accepts sigil's own output (no signedAttrs,
  `rsaEncryption`) **and** third-party binaries: CMS `signedAttrs` per RFC 5652 §5.4, where
  the signature covers `DER(SET OF Attribute)` — the `[0] IMPLICIT` span with tag `0xA0`
  re-encoded as `0x31`, length bytes unchanged. That substitution is done **while streaming
  into SHA-256**, so nothing is copied and no attributes-sized buffer exists to overflow. Both
  `rsaEncryption` and `sha256WithRSAEncryption` are accepted in
  `digestEncryptionAlgorithm`. The `contentType` and `messageDigest` signed attributes are
  both verified — without the latter, `signedAttrs` would be a signed statement about content
  nothing binds to this image.
- Every structural read goes through either the explicit bounds checks above or x509.cyr's
  audited `der_walk`. No raw pointer arithmetic on untrusted offsets outside those helpers.
- **The signedAttrs branch is tested against an independent implementation, not a
  self-round-trip.** sigil's signer never emits signedAttrs, so signing-then-verifying would
  have left that entire branch unexercised. `tests/tcyr/authenticode.tcyr` carries a signed
  image produced by a separate Python DER writer + `cryptography` RSA signer, using the
  third-party shape throughout; it verifies, and its mutations fail at the expected steps.

### Added — ECDSA P-256 Authenticode signer (the other half of P4)

- **`authenticode_pe_sign_p256`** / **`authenticode_pkcs7_sign_p256`** — the same container
  and image layout as the RSA path with an `ecdsa-with-SHA256` SignerInfo, signed
  deterministically per RFC 6979 (`ecdsa_p256_sign_der`), so no entropy source is consulted
  and output is reproducible. `ecdsa-with-SHA256` takes **absent** parameters (RFC 5758 §3.2),
  not `NULL`, so that AlgId is built directly rather than through `der_algid_null`.
- **`_ecdsa_p256_verify_digest_der`** (`src/ecdsa_p256.cyr`) — verify a DER `SEQUENCE{r,s}`
  over a *pre-computed* digest, which the CMS `signedAttrs` path needs because the signed
  content is a re-encoding that is never materialised as a contiguous message.
- Note on scope: UEFI firmware overwhelmingly expects RSA. This variant exists for
  AGNOS-internal verification (sigil on both ends); use the RSA path for anything third-party
  firmware must accept.

### Added — `src/mul64.cyr`: a native 64×64→128 multiply

- **`_nmul64` / `_nmul64_hi`** — one x86-64 `MUL r/m64` in an `asm{}` block, replacing **four**
  separate portable 32-bit-halves implementations (bayan's `_mul64` under `bignum.cyr`,
  `_p384_mul64`, and two copies inlined into `bigint_ext.cyr`), each of which cost four 32×32
  multiplies plus two comparison-based carry fixups per product.
- **No CPUID probe and no runtime dispatch** — unlike the SHA-NI / AES-NI paths. `MUL r/m64`
  is baseline x86-64, not an ISA extension, so the gate is a compile-time
  `#ifdef CYRIUS_ARCH_X86` with a portable aarch64 fallback. This is the third `asm{}` site in
  `src/`. See [architecture note 002](docs/architecture/002-native-asm-multiply.md).
- **This is also a side-channel improvement, not a trade.** The portable code it replaces
  carries two *value-dependent* branches per product; `MUL r64` is data-independent. On RSA's
  secret-exponent ladder and ECDSA P-384's signing nonce, two data-dependent branches per limb
  product are now gone.
- `_nmul64_hi` returns through `rax` by falling through its asm block with no trailing
  `return` — a real dependency on cyrius codegen, **gated** by a 17-vector differential KAT
  against bayan's `_mul64` in `tests/tcyr/bignum.tcyr` that fails at build time rather than
  silently corrupting signatures.

### Added — `bn_mont_modexp_pub`: a public-exponent Montgomery modexp

Closes [`2026-07-30-rsa-verify-uses-secret-exponent-ladder`](docs/development/issues/archive/2026-07-30-rsa-verify-uses-secret-exponent-ladder.md),
filed by agnosai against its RS256 JWT path.

- RSA *verification* is a public operation on public operands, but routed through
  `bn_mont_modexp` — the constant-time ladder built for the secret exponent, which walks every
  bit of the exponent's byte width with an unconditional multiply. For `e = 65537` (3 bytes)
  that is **51 Montgomery multiplies where a public schedule needs 20**.
- `bn_mont_modexp_pub` reuses the same CIOS core with `bn_modexp`'s high-bit scan and a
  conditional multiply. **It must never be called with a secret exponent** — `d`/`dp`/`dq`
  keep `bn_mont_modexp`. Both entry points state the rule; the three converted call sites
  (`_rsa_recover_em`, and the sign path's blinding `r^e` and verify-after-sign `s^e`) each
  carry a justification that their exponent is public. Recorded as
  [ADR 0008](docs/adr/0008-native-asm-multiply-and-public-modexp.md) because sigil is the
  trust boundary and a non-constant-time modexp in a crypto library deserves an explicit rule.

### Performance

All measured on one host with **both sides at pin 6.5.3**, so the delta isolates the source
changes rather than the toolchain bump. The ML-DSA and SHA-256 rows are **controls** — they do
not use the 64×64 limb multiply, and they did not move.

| Benchmark | 3.12.1 | 3.12.2 | |
|---|---|---|---|
| `rsa2048_verify_sha256` | 3.276 ms | **1.178 ms** | 2.78× |
| `rsa2048_sign_sha256_crt` | 70.132 ms | **41.276 ms** | 1.70× |
| `rsa2048_modexp_fullwidth` (secret ladder) | 232.807 ms | 132.376 ms | 1.76× |
| `bn_mont_mul_32limb` *(new row)* | 42 µs † | **20.264 µs** | 2.07× |
| `ecdsa_p256_verify` | 10.539 ms | **9.732 ms** | 1.08× |
| `ecdsa_p384_verify` | 25.936 ms | 23.604 ms | 1.10× |
| `ecdsa_p256_sign` | 14.110 ms | 13.053 ms | 1.08× |
| `ecdsa_p384_sign` | 32.755 ms | 30.208 ms | 1.08× |
| `ed25519_verify` | 6.425 ms | **5.146 ms** | 1.25× |
| `ed25519_sign` | 1.103 ms | 0.899 ms | 1.23× |
| `x25519_base` | 2.890 ms | 2.296 ms | 1.26× |
| `fp_mul` | 900 ns | 721 ns | 1.25× |
| `fp_inv` | 241.430 µs | 195.553 µs | 1.23× |
| `mldsa65_sign` *(control)* | 4.758 ms | 4.714 ms | — |
| `sha256_1kb_ni` *(control)* | 3.171 µs | 3.161 µs | — |

† the 42 µs figure is agnosai's measurement in the filed issue; the row itself is new in
3.12.2, so there is no prior sigil-side recording of it.

**`ecdsa_p256_verify` at 9.732 ms is below the ≤ 10 ms target that
[ADR 0006](docs/adr/0006-park-ec-scalarmul-10ms-target.md) parked as "not reachable with
current approaches."** ADR 0006 is deliberately **not** superseded here: the crossing is
narrow (7 %) and single-host, and closing that target is the maintainer's call, not a side-effect of a
performance change. What 3.12.2 records is that the *premise* changed — ADR 0006 named a
hand-written asm multiply as an unavailable lever "gated on the cyrius `asm`-block
global-symbol pseudo", and it turns out a leaf multiply needs no such pseudo. The roadmap
backlog item is updated to say so. See ADR 0008.

### Changed — toolchain and dependencies

- **Toolchain pin `6.4.65` → `6.5.3`.** Suite is identical at 1587/0 across the bump with no
  source change, so nothing in 3.12.2's numbers is attributable to the toolchain.
- **sakshi `2.4.3` → `2.4.7`**; bayan `1.1.0` → `1.3.0` (bundled with the toolchain, not a
  pinned dep). bayan 1.3.0 carries a breaking rename (`bayan_json_v_parse_str` → `_parse_buf`)
  that **does not affect sigil** — sigil uses only the `u256_*` compat aliases and `_mul64`.

### Documentation

- **[architecture note 002](docs/architecture/002-native-asm-multiply.md)** — the asm
  multiply's register discipline, why it has no runtime dispatch, and why `_nmul64_hi`
  returns a scalar (it would otherwise need a `var lo[8]`, which is a static global — quirk
  #1 — on the Ed25519 parallel batch-verify path).
- **[ADR 0008](docs/adr/0008-native-asm-multiply-and-public-modexp.md)** — the multiply, the
  non-constant-time modexp policy, and the disposition of ADR 0006's premise.
- A **full doc-currency pass** repaired drift that predates this release: `docs/doc-health.md`
  was three minors stale, `README.md` cited pin 6.4.45 / sakshi 2.3.0 / "1576 assertions
  across 60 test files" and omitted `authenticode.cyr` and `efi_sigdb.cyr` entirely,
  `SECURITY.md`'s supported window stopped at 3.11.x, `benches/history.csv` had no rows since
  3.9.6, and `docs/sources.md` had no Authenticode / CMS / UEFI citations at all.

### Fixed — portability and build-surface repairs

- **`src/secureboot_core.cyr` no longer hand-rolls `sys_open`.** Three sites used the
  Linux-shaped `sys_open(path, 0, 0)`. agnos's `sys_open` is **length-carrying** —
  `(name, namelen, flags)` — so on that target the flags word lands in `namelen`, i.e. a
  zero-length name: a silent ABI miscompile with no diagnostic. The EFI-variable read now
  uses `io.cyr`'s namelen-bridged `xopen` (+ `file_close`), and the two directory probes use
  `file_exists`, which is what they were open-then-closing to emulate. Behaviour on Linux is
  unchanged (verified: `file_exists` returns 1 for `/sys/firmware/efi` and
  `/sys/firmware/efi/efivars` on an EFI host, 0 for a nonexistent path). This clears the
  `cyrlint` `xsys` notes; the one remaining lint warning is the `mldsa_ntt.cyr` NTT-constant
  line length, which CI exempts by name.
- **`src/efi_sigdb.cyr` is now included by `src/lib.cyr`.** It had been listed in
  `cyrius.cyml [lib].modules` but never included, so every `dist/` consumer got it while the
  `programs/smoke.cyr` build surface did not — nothing compiled it through that path. The two
  lists are now both **65 entries** and must stay in step.
- **`cyrius.cyml` comment hygiene, with a trap documented.** `distlib` scans a `modules`
  array for quoted strings **without skipping `#` comments**, so a double-quoted phrase in a
  comment inside the array is parsed as a module path and fails the build with
  `module not found`. The rule is now stated inline where it bites.
- **CI's distlib drift gate was missing `argon2`.** The per-profile loop in
  `.github/workflows/ci.yml` listed twelve profiles; `[lib.argon2]` shipped at 3.12.0 and was
  never added, so `dist/sigil-argon2.cyr` went three releases **with no staleness gate at
  all** — it could have drifted from `src/` silently. Added, the echo corrected to thirteen,
  and the loop now carries a note that it must track `[lib.*]` in `cyrius.cyml`. Verified: the
  loop and the manifest now list the same thirteen profiles, and all fourteen bundles
  regenerate byte-identically.

### Still open (named, not buried)

- **`ecdsa_p256_verify` ≤ 10 ms** — now measured below the target; ADR 0006's disposition
  awaits an explicit decision.
- The 3.10 / 3.11 gap in `benches/history.csv` is **real and unfilled** — those runs were
  never recorded, and fabricating them would corrupt the history.
- One `cyrlint` line-length warning remains, on `mldsa_ntt.cyr`'s 2048-char NTT twiddle
  constant. CI exempts it by name; the exit condition is a per-line cyrlint allow annotation,
  not a source change.

Suite: **1661 assertions, 0 failed** across 64 `tests/tcyr/` files (was 1587); fuzz **24, 0
failed** across 3 `fuzz/*.fcyr` files.

## [3.12.1] — 2026-07-17

### Changed — migrate the crypto-bank thread-local slot off a hardcoded literal

- **`src/crypto_scratch.cyr`: `_SIGIL_CBANK_SLOT` is now claimed from cyrius's
  slot allocator (`thread_local_alloc`, cyrius ≥ 6.4.65) instead of the hardcoded
  literal `8`.** The 3.9.9 stopgap moved the slot 0 → 8 by hand to dodge patra's
  0-4 range; the real fix is a slot allocator, which cyrius shipped in v6.4.65
  (issue `2026-07-01-thread-local-slot-namespace-no-allocator`). `_sigil_ensure_slot()`
  claims one allocator-managed slot (always ≥ 16, so it can never alias patra's
  0-4 or any app's frozen 0-15 slot) exactly once at runtime, via a CAS gate.
  Behaviour is otherwise unchanged: same per-thread bank semantics, same
  `crypto_tls_main_init` CAS. Concurrency suite (`banking_concurrent`,
  `concurrent_tls_handshake`, `bignum_tls12_concurrent`, `ecdsa_concurrent`) green.
- **Toolchain pin `6.4.48` → `6.4.65`** — `thread_local_alloc` requires it.

## [3.12.0] — 2026-07-14

### Added — sovereign password hashing: BLAKE2b + Argon2id

- **`src/blake2b.cyr` — BLAKE2b (RFC 7693).** Keyed and unkeyed, 1–64 byte digests,
  streaming (`blake2b_init`/`_update`/`_finalize`) and one-shot (`blake2b`,
  `blake2b_key`, `blake2b_512`), plus alloc-free `_into` variants. Little-endian
  (unlike the SHA-2 family here); working state is `cbank()`-banked, so concurrent
  callers never share scratch. Test: `tests/tcyr/blake2b.tcyr` (14 assertions) —
  RFC 7693 Appendix A, the blake2b-kat keyed vector, and the 127/128/129-byte
  block-boundary cases that catch the classic "final block flushed early" bug.
- **`src/argon2.cyr` — Argon2id / Argon2i / Argon2d (RFC 9106).** The memory-hard
  password KDF, built entirely on the BLAKE2b above. `argon2id` (allocating),
  **`argon2id_into`** (caller-supplied arena — allocator-free, so it is safe to call
  concurrently; size it with `argon2_mem_bytes`), and `argon2_hash_into` for the full
  parameter set including secret and associated data. Test: `tests/tcyr/argon2.tcyr`
  (20 assertions).
- **Verified against independent implementations, not itself.** All three **RFC 9106 §5
  official vectors** (Argon2d/i/id at t=3, m=32, p=4 with secret + associated data — the
  configuration that exercises cross-lane referencing and the lane-wise XOR
  finalisation) pass, and were reconfirmed byte-for-byte against **OpenSSL 3.6's**
  ARGON2D/ARGON2I/ARGON2ID providers. Additional vectors cross-check `argon2id` against
  `openssl kdf`, including **m=19456, t=2, p=1** — the parameters Rust's `argon2` 0.5
  `Argon2::default()` emits.
- **New `[lib.argon2]` distlib profile** — `cyrius distlib argon2` → `dist/sigil-argon2.cyr`,
  a 4-module (1050-line / 44 KB) self-contained password-hashing bundle, so a login
  endpoint need not pull the full 26k-line bundle.
- **Performance:** `argon2id` at m=19456, t=2, p=1 measures **244 ms/hash** (avg of 5,
  after warm-up, on this host) versus **~30 ms** for OpenSSL's SIMD-optimised C at the
  same parameters — roughly 8× slower, as expected for a scalar implementation. That sits
  inside RFC 9106's interactive-login budget, but it is a real cost: one hash allocates
  and touches ~19 MiB, so a login endpoint **must rate-limit** or the KDF becomes a
  memory-amplifying DoS vector.

### Why

Requested by a consumer: the **SecureYeoman** Cyrius port (`yeo-cy-test`) needs Argon2id
for its `auth` module — sy-core's Rust `verify_admin_password` is `argon2` 0.5 — and sigil
had no password KDF at all (HKDF is key derivation, not password hashing: no
memory-hardness, no work factor). The only way to reach Argon2id was escaping to
OpenSSL's libcrypto `EVP_KDF` through cyrius's soft-deprecated `tls_dlsym` hatch, which
would have broken sigil's **"zero external crypto dependencies"** contract and bound
password auth to the libssl ABI. Owning the primitive keeps the stack sovereign.

Suite: **1587 assertions, 0 failed** across `tests/tcyr/` (was 1567).

## [3.11.1] — 2026-07-10

### Added — UEFI Secure Boot enrollment (`src/efi_sigdb.cyr`)

- **`efi_signature_list_from_cert`** — build an `EFI_SIGNATURE_LIST` (`.esl`) wrapping an
  X.509 cert for the UEFI db / KEK / PK variables. **Byte-identical** to efitools'
  `cert-to-efi-sig-list`.
- **`efi_auth_from_esl`** + **`efi_time`** — sign an enrollment variable into a `.auth`
  (`EFI_VARIABLE_AUTHENTICATION_2`): `EFI_TIME` + `WIN_CERTIFICATE_UEFI_GUID` (a *detached*
  PKCS#7 under `EFI_CERT_TYPE_PKCS7`, not SpcIndirectData) + the ESL, signed by the parent
  key (KEK signs db, PK signs KEK). The PKCS#7 covers
  `SHA-256(VariableName ‖ VendorGuid ‖ Attributes ‖ TimeStamp ‖ ESL)` — verified against
  openssl (same message digest as `sign-efi-sig-list`; signature valid → UEFI-acceptable).
- Pairs with 3.10's `authenticode_pe_sign`: sigil now covers **both halves** of the cyrius
  UEFI Secure Boot arc — signing binaries *and* enrolling keys. Folded into the
  `[lib.authenticode]` distlib profile. Test: `tests/tcyr/efi_sigdb.tcyr`.

### Changed

- **Cyrius pin `6.4.45` → `6.4.48`.** 6.4.48 fixes the per-profile `.deps` sidecar (it was
  carrying the whole bundle's stdlib chain); the `[lib.<type>]` profile sidecars are now
  subsetted (e.g. `sha` 23 → 6 leaves).

## [3.11.0] — 2026-07-10

### Added

- **Per-primitive `[lib.<type>]` distlib profiles — pull only the crypto you need.**
  Twelve new profiles extract a single primitive's self-contained closure instead of
  the full 61-module bundle: `cyrius distlib sha` → `dist/sigil-sha.cyr` (a 5-module
  SHA-2 closure), plus `hmac` (7), `hkdf` (9), `aes` (5), `chacha` (5), `ed25519` (6),
  `ecdsa` (11), `mldsa` (14), `x509` (16), `authenticode` (15), `secureboot` (5), and
  `tpm` (5). Every closure is compile-verified self-contained (no undefined sigil
  symbol) and ordered to match the single-pass `[lib]` include chain. Motivation: a
  downstream that only needs SHA-256 or ChaCha20-Poly1305 (~41 KB) stays well under
  its initialised-globals budget instead of dragging the whole crypto suite. CI
  regenerates all twelve and fails on drift.

### Changed

- **Cyrius pin `6.4.26` → `6.4.45`.** Re-resolved the stdlib snapshot (bayan / alloc /
  syscalls / process_win refreshed across 6.4.42–6.4.45); `cyrius deps` idempotent,
  smoke build + run green on 6.4.45.
- **Doc sweep to current state.** The pin bump surfaced stale toolchain/version refs
  the last two cuts left behind: `README.md` (Cyrius pin `6.3.5` → `6.4.45`, two
  places), `SECURITY.md` (supported window → 3.11.x current / 3.10.x prior), and
  `docs/development/state.md` (version 3.9.7 → 3.11.0, pin → 6.4.45, sakshi 2.3.0 →
  2.4.3, release date). These were pre-existing drift, corrected here.

### Notes

- The per-profile `.deps` sidecar is not yet subsetted — `cyrius distlib` emits the
  package's full stdlib dep list for every profile (a `sha` consumer is told to pull
  `process`/`keccak`/`thread` it never references). The `.cyr` bundle *is* subsetted,
  so the global-footprint win holds; subsetting the `.deps` is a `cyrius distlib`
  toolchain follow-on, not a sigil change.
- `docs/doc-health.md` still carries a 3.9.7-dated currency ledger and is left as-is:
  bumping only its version strings would misrepresent its "Last refresh" date. A full
  doc-health currency pass is a separate follow-on, tracked here.

## [3.10.1] — 2026-07-08

### Fixed

- **`authenticode_pe_hash` 1–2 byte OOB read of the PE optional-header magic.**
  `src/authenticode.cyr` read the 2-byte magic at `opt = lfanew + 24` before validating
  `opt + 2 <= pe_len` — the existing guard only ensured `opt <= pe_len`. On a PE truncated
  at the optional header, `_pe_rd16(pe, opt)` read 1–2 bytes past the buffer. Hoisted
  `if (opt + 2 > pe_len) { return 0 - 1; }` above the magic read; the downstream
  checksum/ddir/secdir reads are covered by the existing `secdir_off + 8 > pe_len` guard.
  Exercised on the UEFI Authenticode signing path (`cyrius sign-efi`).

## [3.10.0] — 2026-07-03

### Added
- **Native UEFI Authenticode PE signing (`src/authenticode.cyr`).** The sovereign
  equivalent of `sbsign` — signs a PE32+ EFI Application for UEFI Secure Boot using
  keys AGNOS controls, with no shell-out to `sbsign` / `osslsigncode` / host openssl.
  Closes the boot-trust sovereignty gap flagged in
  `docs/development/issues/2026-07-03-authenticode-pe-signing.md` (P1 + P2) and the
  cyrius toolchain proposal `2026-07-03-uefi-secure-boot-signing.md`. Built entirely
  on sigil's *existing* crypto floor — RSA PKCS#1 v1.5 sign (`rsa_pkcs1v15_sign_sha256`),
  X.509 + DER (`der_walk`), SHA-256 — so the new surface is only the UEFI packaging:
  - **A bottom-up definite-length DER encoder** (`der_tlv` / `der_seq` / `der_set` /
    `der_ctx` / `der_int_small` / `der_int_bytes` / `der_octet` / `der_oid_raw` /
    `der_null` / `der_algid_null` / `der_raw`, on 16-byte `{ptr,len}` `dv_*` handles) —
    sigil previously had only a DER *parser* (`der_walk`), no encoder.
  - **`authenticode_pe_hash`** — the Authenticode SHA-256 digest, skipping the
    optional-header `CheckSum` and the security data-directory entry per spec.
  - **`_spc_indirect_data` / `authenticode_pkcs7_sign`** — the `SpcIndirectDataContent`
    (obsolete `<<<Obsolete>>>` moniker + `SpcPeImageData` + `DigestInfo`) wrapped in a
    PKCS#7 / CMS `SignedData` (`ContentInfo` → `SignedData` + `SignerInfo`, with the
    signer's issuer-and-serial from the cert).
  - **`authenticode_pe_sign`** — the top-level entry: appends the
    `WIN_CERTIFICATE`-framed PKCS#7 to the PE (8-byte aligned) and updates the
    security data directory. This is what a `cyrius sign-efi` driver will call.

  Validated end-to-end against openssl on a real gnoboot `BOOTX64.EFI`
  (30208 → 31584 bytes): `openssl pkcs7 -print_certs` shows the embedded db cert,
  `openssl asn1parse` confirms the `SignedData` / `SpcIndirectData` structure, and
  `openssl dgst -sha256 -verify` over the extracted `SpcIndirectData` returns
  **`Verified OK`**. Regression-locked by `tests/tcyr/authenticode.tcyr` (DER-encoder,
  `SpcIndirectData`, and Authenticode-PE-hash known-answer vectors). Firmware-interop
  (booting the signed EFI under OVMF Secure Boot with AGNOS-owned PK/KEK/db enrolled)
  is the documented remaining gate, blocked here only by absent key-enrollment tooling.

### Changed
- **cyrius pin 6.3.15 → 6.3.41.** The 6.3.15 snapshot's vendored `lib/thread.cyr`
  no longer matched the toolchain (`_threads_active` undefined on cycc 6.3.4x);
  re-pinned to a current toolchain and re-hydrated `lib/`. No source changes required.

## [3.9.9] — 2026-07-01

### Fixed
- **Crypto-bank thread-local slot moved off 0 → 8 (fixes a cross-lib collision that
  corrupted TLS handshakes).** `_SIGIL_CBANK_SLOT` (the per-thread crypto-bank lane,
  `src/crypto_scratch.cyr`) squatted cyrius thread-local **slot 0**, which patra also
  owns (patra uses slots 0-4 for its SQL-parse scratch + page-slab). In a server that
  links **both** sigil and patra — e.g. a TLS termination pool serving a patra-backed
  API (SecureYeoman's `yeo-cy-test`) — a patra query clobbered sigil's pinned bank in
  slot 0, so a later `cbank()` read patra's scratch as the bank index and pointed sigil
  at the **wrong lane of the process-global banked crypto buffers**, corrupting an
  in-flight handshake's key schedule → the client saw `RECORD_LAYER_FAILURE`. It
  reproduced deterministically as "every 4th TLS handshake fails" under a specific
  worker layout (root-caused cyrius-side; misfiled there as an aborted-handshake /
  multi-worker-state bug — it is neither: single-threaded, deterministic, every 4th).
  cyrius's thread-local namespace is a tiny (16-slot) shared integer space with no
  allocator; slot 8 is clear of patra (0-4) and the common consumer high slots (15).
  The underlying fix is a slot allocator in cyrius `thread_local.cyr` (filed upstream);
  until then leaf crypto owns slot 8 by convention. No API change; the banking
  mechanism is otherwise identical.

## [3.9.8] — 2026-06-30

**agnos base-stack migration — pin → 6.3.15 + `sys_unlink` arity fix.** Part of
the coordinated base security-stack agnos-readiness migration (tier 1; sigil sits
above sakshi, below majra/libro/bote). Fixes four `sys_unlink(path)` calls in the
TPM (`tpm_core.cyr`) and LUKS (`luks.cyr`) temp-file cleanup paths that passed the
Linux 1-arg form — but the agnos syscall peer's `sys_unlink` is `(path, pathlen)`,
so on agnos those calls passed garbage as the length. Routed through a new portable
`_sig_unlink` helper (`sys_util.cyr`) that computes the length on agnos and keeps
the 1-arg form on host/Linux. These paths are host-only (they shell out to
`tpm2_*`/`cryptsetup`), so the bug was latent, but the LUKS ones run in `defer`
cleanup blocks reached on any exit — now correct on every target. Bumped the
`sakshi` dep → 2.4.3 and the toolchain pin `6.3.5` → `6.3.15`. Verified: `src/lib.cyr`
compiles clean on both host and `--agnos` with no `sys_unlink` arity warnings.

### Fixed
- `tpm_core.cyr` / `luks.cyr`: `sys_unlink` now passes the correct arity on agnos
  via the portable `_sig_unlink` helper (was Linux 1-arg → garbage pathlen on agnos).

### Changed
- Toolchain pin `6.3.5` → `6.3.15`; `sakshi` dep `2.3.0` → `2.4.3`.

## [3.9.7] — 2026-06-29

**Thread-safety banking, completed.** Finishes the 3.9.6 concurrent-TLS
follow-up ([ADR 0007](docs/adr/0007-auto-banking-for-concurrent-tls.md)): every
remaining per-call crypto scratch buffer that was a shared function-scope static
(quirk #1) or `fl_alloc` is now lane-banked across `cbank()`, so **every
reachable concurrent crypto path is race-free**. The 3.9.6 fix covered the
reproduced Ed25519-cert + AEAD crash path; this closes the latent sites.

### Changed
- **ChaCha20-Poly1305 — last concurrent `fl_alloc` removed.** Added a streaming
  Poly1305 API (`poly1305_init`/`poly1305_update`/`poly1305_finalize`,
  `src/poly1305.cyr`); `_cp_tag` now streams the RFC 8439 §2.8 mac_data segments
  in place instead of assembling them in a per-record `fl_alloc`'d concat buffer.
  The benched one-shot `poly1305_mac` is unchanged; AEAD encrypt is marginally
  faster (56.4 vs 57.5 µs/1 KB — the dropped heap alloc + AAD/ct copies).
- **ECDSA P-256 / P-384 sign + verify — fully banked** (`src/ecdsa_p256.cyr`,
  `src/ecdsa_p384.cyr`, `src/ecdsa_sign.cyr`). ~150 process-global field/scalar/
  point scratch buffers lane-sliced; the RFC 6979 HMAC-DRBG state, the per-sign
  `k·G` output, and the sign function's secret scratch banked (plain `var` +
  per-lane `memset`, never `secret var` — quirk #9 / ADR 0004). P-384's
  `_p384_mul64` 128-bit return slots (module-global scalars, unbankable as
  scalars) were restructured to a caller-provided banked out-buffer. Added
  `ecdsa_p256_warm()` / `ecdsa_p384_warm()` — a one-time **main-thread prewarm**
  (same contract as `crypto_tls_main_init`) so the lazy `_init` allocations run
  before worker fan-out (the bump allocator is not thread-safe — quirk #7).
- **bignum / RSA / TLS 1.2 PRF — banked** (`src/bignum.cyr`, `src/rsa.cyr`,
  `src/tls12_prf.cyr`). Lowest priority — off the TLS 1.3 server path (RSA is
  rejected by `tls_native`; TLS 1.3 does not use the 1.2 PRF) — banked for
  completeness. Covers the Montgomery modexp scratch (shared by RSA sign/verify),
  the `_mul64` lo/hi output locals, the RSA verify/sign/blind/CRT workspaces, and
  the P_hash PRF buffers.

### Security
- **Latent race fixed in the ECDSA DER wrappers** (`ecdsa_p256_sign_der`,
  `ecdsa_p384_sign_der`, `ecdsa_p256_verify_der`). Their `secret var sig`/
  `raw_sig` scratch was assumed per-call ("arena/stack-local"), but a 2-thread
  probe proved `secret var X[N]` **arrays are function-scope statics that race**
  (the v6.2.25 arena fix only removed a heap leak — it did not make them
  thread-safe). These wrappers are exactly the TLS CertificateVerify path, so
  concurrent callers could corrupt a signature / verify input. Now banked.
- **RSA-sign secret-residue gap closed.** The sign path previously left
  secret-exponent intermediates (`_bn_mont_*`, `_rsa_blind_*`, `_rsa_crt_*`) in
  process-global scratch after returning. Banking forces a per-lane `memset` of
  exactly those buffers on every sign return path, zeroizing the residue.

### Tests
- New `tests/tcyr/ecdsa_concurrent.tcyr` (P-256 + P-384 concurrent sign / verify /
  DER round-trip across 8 lanes) and `tests/tcyr/bignum_tls12_concurrent.tcyr`
  (concurrent Montgomery modexp + PRF) — both red on the unbanked code, green
  after. Extended `poly1305.tcyr` (streaming-equivalence across arbitrary chunk
  splits) and `banking_concurrent.tcyr` (concurrent AEAD). Full suite **60/60**.

### Notes
- 64-lane banking of the large RSA/bignum scratch grows static `.bss` (~14 MB
  total; lazily faulted zero-pages). Informational — the same accepted tradeoff
  as the prior SHA/HMAC/ECDSA banking. A future optimization could use fewer
  lanes for the off-path RSA/bignum scratch.

## [3.9.6] — 2026-06-29

**Concurrent TLS handshakes no longer race sigil's crypto scratch.** A TLS 1.3
server crashed (SIGSEGV / ECONNRESET) the moment two handshakes ran concurrently:
the handshake-critical crypto scratch was process-global and shared across threads.
Root cause was two-fold — (1) the per-worker crypto banks
(`src/crypto_scratch.cyr`) existed since 3.6 but were only ever activated by the
batch-verify path, so concurrent TLS workers all collided on bank 0; and (2) the
primitives the TLS 1.3 key schedule actually drives (HKDF, HMAC, `ed25519_sign`,
the one-shot SHA-2 hashes, and **both** AEAD suites) were either unbanked or used
the non-thread-safe `fl_alloc`. Fixed by making `cbank()` **auto-assign** a
per-thread lane (no consumer cooperation needed) and banking every affected
primitive. Surfaced by `yeo-cy-test` pointing concurrent clients at sandhi's
multi-worker `sandhi_server_run_pooled_tls`. Toolchain pin 6.2.48 → **6.3.5**.
Issue: [`…concurrent-tls-handshake-global-scratch-race`](docs/development/issues/archive/2026-06-28-concurrent-tls-handshake-global-scratch-race.md);
decision: [ADR 0007](docs/adr/0007-auto-banking-for-concurrent-tls.md);
audit: [`2026-06-29-3.9.6-concurrent-tls-handshake-banking-audit`](docs/audit/2026-06-29-3.9.6-concurrent-tls-handshake-banking-audit.md).

### Security
- **Concurrent-TLS-handshake crash (HIGH 🔴) fixed.** Auto-assigned crypto banks
  + banked HKDF/HMAC/`ed25519_sign`/AEAD scratch eliminate the cross-thread
  scratch race that crashed a multi-worker TLS server. The Ed25519 signing path
  (`ed25519_sign` / `sc_muladd`) also carried a nonce-corruption hazard beyond
  the crash; both the nonce scratch and the secret product are now banked +
  per-lane-wiped. See the audit for the 10-finding table (CRITICAL×3, HIGH×5,
  MEDIUM×2).

### Changed
- **`cbank()` auto-assigns a private lane per thread** on first use
  (`atomic_fetch_add` into lanes `1..63`; bank 0 reserved for main/serial). No
  TLS consumer needs to call `crypto_bank_set` — that call is retained only for
  the batch path. `SIGIL_CRYPTO_BANKS` 8 → **64** (covers a 63-core TLS pool);
  every banked array widened ×8.
- **HKDF / HKDF-SHA384 rewritten allocation-free** — each round's HMAC is
  streamed over `(T(i-1), info, counter)` segments (new internal
  `_hkdf_hmac_seg3` / `_hkdf384_hmac_seg3`), removing the process-global
  `fl_alloc` concat scratch and its module-global pointers. Exact RFC 5869
  contract preserved (no info-length cap, no leak).
- **One-shot `sha256` / `sha512` / `sha384`** now use a banked `_into` context
  instead of `fl_alloc` — thread-safe at the source for every caller.
- **HMAC / HMAC-SHA384, `ed25519_sign` / `sc_muladd`, `sha384_finalize`, the full
  AES-GCM AEAD path (GHASH/CTR/encrypt/decrypt + the round-key schedule), and
  ChaCha20-Poly1305 / Poly1305** scratch are banked across `cbank()` lanes (plain
  `var` + per-lane wipe, ADR 0004). The AES-GCM round-key schedule moved off
  `fl_alloc` to a banked static (240 B/lane keeps AES-NI 16-byte alignment).
- **NI self-test probes** (`aes_ni_available` / `sha_ni_available`) CAS-guarded so
  concurrent first-probes can't race the one-time self-test scratch.
- Toolchain pin `6.2.48` → `6.3.5`.

### Added
- `tests/tcyr/concurrent_tls_handshake.tcyr` — race-detector: 16 auto-banked
  worker threads (no `crypto_bank_set`, exceeding the old 8-bank cap) recompute
  `ed25519_sign` + HKDF-SHA256/384 + SHA-384 transcript + AES-256-GCM +
  ChaCha20-Poly1305 vs. a serial reference. Caught two of the races live; stable
  30/30 after the fixes. (+7 assertions.)

### Fixed
- **Test + fuzz include-chain drift repaired** — 9 `.tcyr` files (`pem`, `x509`/
  `x509_offdiag`/`x509_p384`/`x509_rsa`, `tdx`, and the 3 `*_verify_full`) had
  incomplete `src/` include lists and failed to compile (pre-existing on both
  6.2.48 and 6.3.5); the 3 `fuzz/*.fcyr` harnesses additionally lost compilation
  once banking made `cbank()` reachable in their call graph (they lacked
  `crypto_scratch`/`thread_local`/`bayan`/`random`). All now compile and pass —
  the suite goes 49→**58 compiling files, 1509 assertions / 0 failures**; fuzz
  3/3.

### Deferred (tracked, not buried → 3.9.7)
- ChaCha20-Poly1305's `_cp_tag` `fl_alloc` mac_data buffer (the only remaining
  concurrent-path `fl_alloc`; needs a streaming Poly1305). AES-GCM — the issue's
  `TLS_AES_256_GCM_SHA384` repro suite — is fully fixed.
- ECDSA P-256/P-384 sign+verify banking (~100 pointer-globals/curve; latent —
  `tls_native` rejects RSA and the probe cert is Ed25519).
- `bignum` (RSA modexp/Montgomery) and `tls12_prf` (TLS 1.2) statics — off the
  TLS 1.3 server path.

## [3.9.5] — 2026-06-27

**Re-fold via `cyrius distlib` + ship the `dist/sigil.deps` dependency sidecar.**
sigil's dist is now produced by the sovereign `cyrius distlib` (≥6.2.48) instead of
the hand-rolled `scripts/regen-dist.sh` (deleted). distlib emits `dist/sigil.deps` —
a sidecar listing the 23 stdlib `lib/` leaves the fold needs in scope (captured from
the folded modules + the `src/lib.cyr` umbrella via cyrius 6.2.48's umbrella scan;
sigil's own `[deps.sakshi]` named dep is excluded — it resolves transitively) — so a
consumer can declare just `[deps.sigil]` and `cyrius deps` auto-pulls
ct/keccak/random/thread/thread_local/… in topological order, with **no hand-ordered
stdlib list and no omit-one→SIGILL landmine**. The bundle keeps its `lib/` includes
(staying self-contained for raw `include "dist/sigil.cyr"` consumers — sigil's own tcyr
suite) and strips only `src/` self-refs; the sidecar additionally declares the leaves
for `cyrius deps` consumers. Toolchain pin 6.2.30 → **6.2.48**.

### Changed
- **`dist/sigil.cyr` regenerated via `cyrius distlib`** (≥6.2.48) — strips `src/`
  self-refs but KEEPS `lib/` includes (the bundle stays self-contained for raw-include
  consumers; cyrius distlib is now a superset of `regen-dist.sh`, hence sigil can return
  to it). The bash `scripts/regen-dist.sh` retired; CI's doc-coverage stale-check now
  runs `cyrius distlib` (was the deleted script).

### Added
- **`dist/sigil.deps`** — the dependency sidecar (23 stdlib leaves; the `sakshi` named
  dep excluded). Consumed automatically by `cyrius deps` ≥6.2.47; lets consumers drop
  hand-ordered sigil-prereq lists (ct/keccak/random/thread/thread_local + the rest).

## [3.9.4] — 2026-06-25

**Namespace all sigil error codes `ERR_*` → `SIGIL_ERR_*` (BREAKING).** sigil's
`SigilError` (`src/error.cyr`) and system-error (`src/sys_error.cyr`) enums
defined bare `ERR_*` names — notably `ERR_IO = 6` — that collide with other
stdlibs' error enums under cyrius's flat symbol namespace (e.g. yukti
`ERR_IO = 14`; the cyrius `CHKDUPVAL` guardrail warns on the conflicting-value
duplicate). All 15 sigil-defined error constants are renamed to the
`SIGIL_ERR_*` prefix so sigil owns its namespace and never collides again. No
compat aliases — the bare names are *dropped* (an alias would re-introduce the
colliding name). Enum **values are unchanged**; only the identifiers move.
Resolves cyrius issue `2026-06-14-stdlib-constant-value-collisions` (sigil
half). All sigil tests pass (sigil 96/96, verify 48/48, x509, types, …).

### Changed (BREAKING)
- `SigilError`: `ERR_NONE`/`ERR_KEY_NOT_FOUND`/`ERR_SIGNATURE_INVALID`/
  `ERR_REVOCATION`/`ERR_INTEGRITY_MISMATCH`/`ERR_INVALID_INPUT`/`ERR_IO`/
  `ERR_SERIALIZATION`/`ERR_CRYPTO` → `SIGIL_ERR_*`.
- `sys_error` (`SysErrorKind` codes): `ERR_SYSCALL_FAILED`/`ERR_INVALID_ARGUMENT`/
  `ERR_PERMISSION_DENIED`/`ERR_WOULD_BLOCK`/`ERR_MODULE_NOT_LOADED`/
  `ERR_NOT_SUPPORTED` → `SIGIL_ERR_*`.
- Consumers referencing sigil's bare `ERR_*` must update to `SIGIL_ERR_*`.

## [3.9.3] — 2026-06-25

**Fix `certpin_compute_spki_pin` — it called an obsolete `run_capture` API and
never worked.** `certpin_core.cyr` built an `argv` array and called
`run_capture(cmd, argv)`, but the current stdlib contract is
`run_capture(cmd, arg1, arg2, buf, buflen): Result` — it execs `cmd arg1 arg2`,
writes stdout into `buf` (raw, not NUL-terminated), and returns
`Ok(bytes_read)`. The old call mis-bound the args (only 2 of 5) and treated the
`Ok(bytes_read)` Result as an output pointer, so the openssl-pipeline SPKI pin
computation produced garbage / empty output against any current toolchain. Now
calls `run_capture("sh", "-c", <pipeline>, outbuf, outcap)`, reads the captured
bytes from `outbuf` using the returned count, NUL-terminates, strips the
trailing newline, and returns `Ok(outbuf)`. Surfaced by the cyrius v6.2.41
call-site arity check (`warning: 'run_capture' expects 5 arguments, got 2`);
tracked as cyrius issue `2026-06-24-sigil-certpin-run-capture-signature-mismatch`.

### Fixed
- `certpin_compute_spki_pin`: obsolete 2-arg `run_capture(cmd, argv)` call →
  current 5-arg positional `run_capture(cmd, arg1, arg2, buf, buflen)` with a
  dedicated output buffer (was: silently broken cert-pin-via-openssl).

## [3.9.2] — 2026-06-20

**PE (Windows) cross-compile fix — route the last raw-getrandom sites through the
portable entropy boundary.** `src/luks.cyr` filled keyfile/key bytes via raw
`syscall(SYS_GETRANDOM, …)` (Linux-only); the constant is undefined on the PE
target, so **any PE consumer of sigil failed to compile** (surfaced by cyrius's
`cyrsign` Ed25519 release signer, the first Windows consumer of sigil's crypto).
Both sites now call `_sigil_random_fill` — sigil's existing single CSPRNG boundary
over the stdlib `random_bytes` (per-target getrandom / getentropy / **ProcessPrng**),
which already backed ed25519/mldsa/trust. Behavior-preserving on Linux/macOS;
unblocks Windows. `dist/sigil.cyr` regenerated.

## [3.9.1] — 2026-06-19

**Arena/flat-RSS fixes for cyrius's v6.2.25 native-TLS server-ctx leak work.** Two
small, behavior-preserving allocation fixes so a long-running TLS server that
draws its per-connection state from a caller arena stays flat-RSS:

- **`sha384_init_into(ctx)` (new).** The alloc-free sibling of `sha384_init`,
  mirroring `sha256_init_into`: initializes a SHA-384 context into a
  caller-provided 208-byte buffer instead of `fl_alloc(208)` (the freelist). Lets
  a consumer draw the SHA-384 transcript-hash context from its own arena.
  `sha384_init` now wraps it (`fl_alloc` + `sha384_init_into`) — behavior
  byte-identical.
- **`ecdsa_p256_verify_der`: `raw_sig` → stack.** The per-call `alloc(64)` for the
  decoded `r‖s` scratch (hit per mTLS client-CertificateVerify) becomes a
  `secret var raw_sig[64]` stack local — consumed by `ecdsa_p256_verify` before
  return, matching the `secret var sig[N]` sign-side pattern. No global-bump
  allocation, no signature change. (No `ecdsa_p384_verify_der` exists; P-384
  verify takes a raw signature, so no sibling site.)

Both are additive / internal — the public surface is unchanged. All tests green.

## [3.9.0] — 2026-06-19

**Promotes the trust API to first-class in `dist/sigil.cyr`** (decomposition
follow-up P2). 3.8.1 internalized the trust primitives and dropped the agnosys
dep, but the trust modules stayed **out** of the dist bundle — so bundle
consumers (anyone pulling `dist/sigil.cyr`) got only the crypto core, not TPM /
IMA / SecureBoot / cert-pin / dm-verity / LUKS. This cut bundles them.

### Added

- **The full trust engine is now in `dist/sigil.cyr`** — **105 trust functions**
  (`tpm_seal` / `tpm_unseal` / `tpm_detect` / `tpm_verify_measured_boot`, IMA
  measurement, SecureBoot state, cert-pinning, `dmverity_verify`, `luks_format`,
  …). Bundle consumers get the same trust surface as sibling-checkout
  (`src/lib.cyr`) consumers. 13 modules added to the `[lib]` list and the
  `scripts/regen-dist.sh` `MODULES` list, both in `src/lib.cyr` src-include order:
  the 3 support modules (`sys_error` / `sys_util` / `sysinfo`) + 6 cores
  (`certpin_core` / `tpm_core` / `ima_core` / `secureboot_core` / `dmverity` /
  `luks`) **before** `types`, and the 4 wrappers (`tpm` / `ima` / `secureboot` /
  `certpin`) **after** `audit`, before `verify`.

### Notes

- **Verified:** no duplicate-fn definitions in the bundle; `dist/sigil.cyr`
  compiles clean and `tpm_detect()` resolves from it; self-containment intact
  (no un-inlined `src/` includes, no external agnosys reference); full suite
  green (**1475 passed, 0 failed**).
- **Unblocks the downstream tpm rewire.** libro (`tpm_seal`/`tpm_unseal`/
  `tpm_detect`) and kybernet (the `agnosys-trust` profile) can now re-source the
  TPM primitives from sigil's dist instead of agnosys — the blocker their
  roadmaps named (sigil P2) is cleared. The rewire itself is triggered by the
  `agnosys → agnodrm` rename.
- The interim `src/sysinfo.cyr` (uname) stays — its retirement is still gated on
  cyrius adopting the sysinfo value-add (filed
  `cyrius/docs/development/issues/2026-06-19-stdlib-sysinfo-uname-process-identity-cross-target.md`).

## [3.8.1] — 2026-06-18

**Internalizes the trust primitives — sigil drops its agnosys dependency.** Part
of the `agnosys → agnodrm` ecosystem decomposition (agnosys narrows to the device
model; its trust/firmware subsystems fold to their proper homes). sigil owned the
*policy* surface (thin `sigil_*` wrappers) over agnosys's *primitives*; it now owns
both, self-contained. No public crypto/trust API change for callers.

### Changed

- **Internalized the trust primitives** previously pulled from `agnosys`:
`certpin`/`tpm`/`ima`/`secureboot` (as `src/*_core.cyr`) plus `dmverity`/`luks`,
and their support — `src/sys_error.cyr` (Result/error), `src/sys_util.cyr`,
`src/sysinfo.cyr` (interim uname surface). `src/lib.cyr` now includes these
directly instead of the agnosys bundle.
- **Dropped `[deps.agnosys]`.** sigil was pulling the *entire* agnosys
distribution (Landlock/journald/LUKS/DRM and all) just to reach four trust
primitives. Removing it shrinks the build surface and the resolved dep graph.

### Fixed

- **`ERR_IO` / `ERR_UNKNOWN` duplicate-symbol conflicts.** The agnosys bundle's
system-error taxonomy collided with sigil's crypto-domain `SigilError` (`ERR_IO`
was redefined with a conflicting value at every build). The internalized
system-error constants are namespaced (`SYSE_IO`, `SYSE_UNKNOWN`); the helper
functions (`err_io()` etc.) are unchanged.

### Notes

- `src/sysinfo.cyr` (uname) is an **interim** home; it relocates to cyrius's
syscall layer when the sysinfo value-add lands there (decomposition decision 1).
- Verified: `cyrius build programs/smoke.cyr` clean (no duplicate/undefined
warnings) + smoke green.

## [3.8.0] — 2026-06-16

**Opens the 3.8.x cycle as a housekeeping bookend to 3.7.x:** ChaCha20 + X25519
parallel-path banking (the one buildable Backlog item), a backlog-accuracy sweep,
the Windows-entropy issue archived after wine/ProcessPrng runtime verification,
and the issues folder cleared. No new crypto surface; no behavior change for
serial callers.

### Added

- **ChaCha20 + X25519 per-worker banking** (`src/chacha20.cyr`, `src/x25519.cyr`).
  Their function-scope `var` working state (chacha20 `st`/`ws`/`ks`; x25519
  `W`/`ub`/`base` — Cyrius static globals, quirk #1) is now widened to
  `SIGIL_CRYPTO_BANKS` lanes and indexed by `cbank()` (the 3.6
  `src/crypto_scratch.cyr` mechanism), so concurrent callers operate on disjoint
  lanes and can't race. **Plain `var` + an explicit per-lane zeroize on exit** —
  a `secret var` whole-array wipe would zero *all* lanes and clobber a concurrent
  worker's in-flight lane (that exact bug was caught and fixed during development).
  Verified by a new **`tests/tcyr/banking_concurrent.tcyr` race-detector** (4
  concurrent workers on banks 1–4 vs serial reference, 5/5 clean runs) + the
  existing RFC 8439 / RFC 7748 serial KATs. **Defensive**: no in-tree concurrent
  caller exists yet (neither is on `sv_verify_batch`), but the latent race is now
  closed. +2 assertions.

### Changed

- **Backlog-accuracy sweep** (decisions recorded in `docs/development/roadmap.md`):
  - **TDX/SGX in-quote PCK X.509 chain walk — found already shipped** (3.5,
    hardened 3.7.3): `sgx_quote_verify_full` / `tdx_quote_verify_full` do the
    complete in-quote walk internally (`pem_decode_certs_into` → `x509_parse_into`
    → `x509_verify_chain` → leaf PCK pubkey → `*_verify_with_pck`), end-to-end
    tested incl. wrong-root rejection. The backlog text was stale; marked DONE.
    (Root CA stays caller-supplied by design — consumers own trust roots.)
  - **`bn_modexp` dead-code decision — RESOLVED: KEEP.** It has no production
    call sites, but is retained as the independent differential oracle that
    cross-checks the CT `bn_mont_modexp` (carrying live RSA) in `bignum.tcyr` +
    the schoolbook baseline in `rsa.bcyr`. Comment reworded to "no production
    call sites — test oracle".
  - **Scatter-store comb (cache-timing) — re-scoped MOOT/parked.** The comb only
    processes the public scalar `u1`; the secret signing nonce stays on the CT
    ladder and never touches it. Only relevant under multi-tenant + a secret-on-comb
    (neither holds). Note corrected (64-byte affine, not 128).

### Housekeeping

- **Windows-entropy issue (3.7.15) archived** after **wine/ProcessPrng runtime
  verification**: the entropy path was cross-compiled to Windows PE
  (`cyrius build --win`) and run under wine — `random.tcyr`, `ed25519.tcyr`, and
  the new consumer-shape `programs/win_entropy_probe.cyr` (dist + opt-in libs) all
  exit 0 (fresh, unique entropy + working ed25519 keygen on the Windows binary;
  same probe green on Linux). sigil-side is done & verified; the `cass`
  real-hardware confirmation + the cyrius-owned `tls_native` re-fold are the
  downstream residual, roadmap-tracked. The `docs/development/issues/` folder is
  now **clear** (all 12 archived).
- **3.7.x EC-squeeze perf cycle closed.** Full bench re-run captured (no
  regressions). The ≤ 10 ms P-256 target was not reached (~10.9 ms floor after all
  four levers; parked — see roadmap).

## [3.7.17] — 2026-06-16

**EC-squeeze levers 2b + 3 — closes the perf cycle: Karatsuba `u256_mul_full`
(+~3–4% across all 256-bit ECC) + the `u2·Q`-window mixed add.** The ≤ 10 ms
P-256 target is **not** reached (~10.9 ms floor — at 256-bit, fast hardware
multiply caps Karatsuba's gain); the known levers are now exhausted.

### Performance

- **Karatsuba `u256_mul_full` (EC-squeeze lever 3).** The 256×256→512 multiply
  under **all of sigil's 256-bit ECC** (Ed25519, X25519, ECDSA P-256) moved from
  schoolbook (16 × 64×64) to Karatsuba (12 × 64×64 via
  `z1 = (aL+aH)(bL+bH) − z0 − z2`). **~3–4% across the board** — Ed25519 verify
  6.90 → 6.63 ms, `ecdsa_p256_verify` ~11.58 → ~11.25 ms (clean A/B vs the retained
  schoolbook), X25519 too. **THREAD-SAFE** (scalar locals + caller's `out` + the
  stateless `_u256k_mul128` helper — no static scratch, safe on the Ed25519
  parallel batch path). The schoolbook is retained as `_u256_mul_full_schoolbook`
  (KAT oracle). **Verification is conclusive** (the crown-jewel multiply — a carry
  bug = signature mis-accept): a differential KAT (200 random + 14 carry-boundary /
  adversarial edges == schoolbook), the full real-vector suite (RFC 8032 / 7748 /
  6979 + x509 + TEE), the concurrent batch path, AND a **5-lens adversarial
  carry-propagation review** (each lens bit-exact-emulated and differentially
  tested against arbitrary-precision multiply over millions of cases + exhaustive
  corners + structural proofs — zero discrepancies). Constant-time posture
  unchanged from the schoolbook (same operand-dependent carry branches; no new
  side-channel class). +2 assertions. Audit:
  `docs/audit/2026-06-16-3.7.17-karatsuba-multiply-audit.md`. `history.csv` row
  `v3.7.17-karatsuba`.
- **P-256 verify `u2·Q`-window mixed addition (EC-squeeze lever 2b).** The
  variable-point `u2·Q` window now builds its 15-entry table with `pt_add_mixed`
  (Q is affine), **Montgomery-batch-inverts** the 15 `Z`-coordinates (1 field
  inversion + ~3·14 muls) so the whole table goes affine, runs the 64-window
  double-and-add with `pt_add_mixed`, and skips the identity nibble.
  `ecdsa_p256_verify` ~11.00 → **~10.89 ms** — a deliberately-kept **marginal**
  (~0.1 ms) result: the single batch field-inversion (~267 Solinas ops) nearly
  cancels the mixed-add savings (~316 ops), so most of the net is the free
  identity-nibble skip. **Verify-only / non-CT** (the secret-nonce signing path
  stays on the CT ladder `pt_scalarmul`, untouched). KAT-gated:
  `p256_scalarmul_var == pt_scalarmul` (the trusted CT ladder) over 16 random
  `(k, Q)` + the real RFC 6979 verify vectors. **≤ 10 ms still needs lever 3
  (Karatsuba `u256_mul_full`)**, which speeds the dominant 256 doublings.
  +1 assertion. `history.csv` row `v3.7.17-window-batchinv`.

## [3.7.16] — 2026-06-16

**P-256 verify perf — EC-squeeze levers 1 + 2a (modular inversions + mixed
addition on the affine comb): `ecdsa_p256_verify` 12.50 → ~11.00 ms (~12%).**
Plus the buried-deferral gate folded into `cyrlint`. All verify-path / non-CT
(public data); the secret-nonce signing path is untouched.

### Changed

- **Process: the buried-deferral gate is now enforced natively by `cyrlint`**
  (the cyrius linter), not a sigil-local script — it flags any untracked deferral
  (`TODO` / `FIXME` / `XXX` / `deferred` / …) as `untracked '<token>'
  (cross-reference a CHANGELOG/issue/roadmap entry, or #skip-lint)`, covering every
  AGNOS repo. The two `\uXXXX` JSON-notation false positives in `src/policy.cyr`
  are now `#skip-lint`-suppressed; `cyrlint src/*.cyr` reports 0 untracked
  deferrals. (The roadmap's "buried-deferral gate" item is closed by this.)

### Performance

- **P-256 verify inversion speedup — `ecdsa_p256_verify` 12.50 → 11.37 ms (~9%,
  clean A/B on cyrius 6.2.12).** Both modular inversions on the verify path moved
  off generic binary square-and-multiply (Fermat). The **field** inverse
  `fp_p256_inv` (`a^(p-2) mod p`) now uses a fixed `2^k-1`-block addition chain
  (~255 sq + 12 mul vs 256 sq + ~128 mul); the **scalar** inverse `fn_p256_inv`
  (`a^(n-2) mod n`) uses a 4-bit fixed window (`n-2`'s low half is irregular, so no
  clean optimal chain — ~14 + 256 + ~55 vs 256 + ~128 `fn_p256_mul` calls, and
  every saved mul avoids a 256-iteration long-division `n_reduce`, where this
  path's cost lives). **Verify-path only**; the exponents (`p-2`, `n-2`) are public
  constants → no constant-time concern. The generic implementations are retained as
  `_fp_p256_inv_generic` / `_fn_p256_inv_generic` KAT oracles. **The ≤ 10 ms target
  is still open** — remaining levers: mixed Jacobian+affine addition and Karatsuba
  `u256_mul_full` (the latter touches the audited shared 256-bit multiply → security
  re-review). +7 assertions (`ecdsa_p256.tcyr`: chain/window == generic + `a*inv ≡ 1`
  over 64 random field elems / scalars + edges). `history.csv` rows
  `v3.7.16-inv-chain`.

- **P-256 verify mixed Jacobian+affine addition — `ecdsa_p256_verify` ~11.37 →
  ~11.00 ms** (isolated A/B on the affine comb: general add 11.32 → mixed 11.00,
  ~2.8%). The fixed-base comb-G table for the `u1·G` term is now stored **affine**
  (`x‖y`, 64 B/entry) and its 64 hot-path adds use a new `pt_add_mixed` (Jacobian +
  affine, formula "madd-2007-bl", ~7M+4S vs the general add's ~11M+5S — the `Z2=1`
  multiplies vanish); the identity (nibble 0) entry is now skipped outright. The
  one-time affine table build does ~960 `pt_to_affine` inversions, amortized over
  the process. **Verify-path only / non-CT** (public comb, same caveat as the
  fixed-base table). The win is bounded — `ecdsa_p256_verify` is dominated by the
  variable-point `u2·Q` window's 256 doublings + the inversions, which mixed-add
  does not touch — so **≤ 10 ms is still open**: the remaining `u2·Q`-window adds
  (79 of the ~143) would need a per-verify batch-inversion to go affine, and
  Karatsuba `u256_mul_full` (lever 3, touches the audited multiply → security
  re-review) is what actually crosses 10 ms. +3 assertions (`ecdsa_p256.tcyr`:
  `pt_add_mixed == pt_add` over 24 (P,Q) pairs + the `P==Q` double and `P==-Q`
  infinity branches). `history.csv` rows `v3.7.16-mixed-comb`.

## [3.7.15] — 2026-06-15

**Windows entropy fix — sigil keygen / nonce / blinding now route through the
stdlib kernel CSPRNG instead of opening `/dev/urandom` directly + cyrius pin
`6.2.11` → `6.2.12`.**

### Security

- **sigil gathered entropy by opening `/dev/urandom` directly, which is
  non-functional on Windows even after the v6.2.12 ProcessPrng CSPRNG.** Every
  keygen / nonce / blinding site (`generate_keypair`,
  `ed25519_generate_keypair`, `mldsa65_keypair`, `_rsa_gen_blind`,
  `_rsa_pss_rand`) called `file_open("/dev/urandom")` — on Windows (PE) there
  is no `/dev/urandom` and no path translation for it, so the open failed and
  these paths fell **closed** (fail-CLOSED, **not** fail-weak: the fail-closed invariant of cyrius's
  entropy-fallback hardening item held — no weak / partial entropy was ever emitted). But sigil
  RSA / Ed25519 / ML-DSA keygen + RSA-PSS salt/blinding and (transitively)
  `tls_native` nonces were **unusable** on Windows. **Severity: Medium**
  (fail-closed, Windows-only; Linux / macOS / aarch64 / AGNOS were
  unaffected — they have `/dev/urandom`). Fixed by routing **all** entropy
  through a single boundary, `_sigil_random_fill` (`src/random.cyr`), over the
  stdlib `random_bytes`, which dispatches per-target: getrandom(2) on
  Linux/AGNOS, getentropy on macOS, **ProcessPrng on Windows** (cyrius 6.2.12,
  `bcryptprimitives.dll` via the 0xF01A PE reroute). The fail-closed contract
  is preserved verbatim — `random_bytes` must return exactly `n` or the draw
  is a hard `-1` abort; **no weak fallback anywhere**, and `secret var` seed
  buffers still zeroize on every failure path. Issue:
  `docs/development/issues/archive/2026-06-15-sigil-windows-entropy-not-via-getrandom.md`.

  > Linux verified (full `.tcyr` suite + the new `random.tcyr`). The **Windows
  > ProcessPrng path is verified separately on `cass` (real Windows)** — that
  > acceptance step is pending and cannot run on the Linux dev host.

### Added

- **`src/random.cyr`** — sigil's single entropy boundary
  (`_sigil_random_fill`); every keygen / nonce / blinding draw funnels through
  it, so the CSPRNG source is per-target-correct and auditable in one place.
- **`tests/tcyr/random.tcyr`** (+9 assertions) — entropy-boundary regression:
  full-fill success, fresh entropy, two-draw uniqueness, the `n == 0` no-op
  edge, and the > 256-byte internal-loop / no-truncation path.

### Changed

- **cyrius pin `6.2.11` → `6.2.12`** — the release whose
  `lib/syscalls_windows.cyr` `sys_getrandom` composes
  `bcryptprimitives.dll!ProcessPrng`; the per-target CSPRNG primitive sigil now
  consumes (issue `2026-06-11-windows-entropy-primitive.md`, closed upstream).
- **New required opt-in stdlib include: `lib/random.cyr`** (provides
  `random_bytes`). Like the existing four (`ct` / `keccak` / `thread` /
  `thread_local`), `dist/sigil.cyr` does **not** carry it — a bundle-only
  consumer MUST `include "lib/random.cyr"` or hit the 3.7.8 `ud2` / SIGILL
  footgun. Documented in README "Usage" (now **five** required includes).
- The 18 per-module `.tcyr` tests that include a keygen-capable module
  (ed25519 / rsa / mldsa / trust) gained the `lib/random.cyr` + `src/random.cyr`
  includes so `_sigil_random_fill` resolves (no `undefined function` warnings).
- Verified green on 6.2.12: smoke build OK, full `.tcyr` suite exit-checked
  (0 failures, +9 new), bench healthy (P-256 verify 12.6 ms / P-384 26.4 ms —
  unchanged; the entropy change is keygen-path only, off every verify bench),
  `dist/sigil.cyr` regenerated self-contained (v3.7.15 header),
  `cyrius doc --check dist/sigil.cyr` 0 undocumented.

- **`src/tpm.cyr` `tpm_random` also converted** to `_sigil_random_fill` (a 6th
  site, beyond the 5 dist-bundled ones). It is **AGNOS-only** (`tpm.cyr` is one
  of the four agnosys-wrapping modules excluded from `dist/sigil.cyr`) so it was
  outside the issue's named Windows scope, but routing it through the single
  boundary keeps the "single entropy boundary" invariant whole and removes the
  last raw `/dev/urandom` open — **zero remain in `src/`**. ABI preserved
  (`count` on success / 0 on failure, fail-closed).

## [3.7.14] — 2026-06-15

**cyrius pin `6.2.1` → `6.2.11` + dependency refresh (ecosystem-wide
6.2.x maintenance-line sweep).**

### Changed

- **cyrius pin `6.2.1` → `6.2.11`**, tracking the 6.2.x maintenance line
  (bug-fix / optimization patches, no API surface change). The installed
  `cycc` was already 6.2.11; this aligns the manifest pin with the toolchain
  and clears the drift warning. Pure toolchain refresh — no `src/*.cyr` edits.
- **Dependencies bumped to current tags:**
  - **agnosys `1.3.2` → `1.4.3`** — absorbs the 1.4.x line (AGNOS build
    target, the v6.0.64 thread-safe allocator, and agnosys's own
    `6.2.1` → `6.2.11` pin at 1.4.3). Bundle form (`dist/agnosys.cyr`)
    consumed via `src/lib.cyr`; the dist excludes it (self-contained
    contract unchanged).
  - **sakshi `2.2.6` → `2.3.0`.**
- Verified green on 6.2.11: clean `rm -rf lib build && cyrius deps` resolves
  (35 deps locked), smoke build OK, full `.tcyr` suite **55/55**
  (exit-code-checked), bench suite healthy (no regression vs prior run),
  `dist/sigil.cyr` regenerated self-contained via `scripts/regen-dist.sh`
  (v3.7.14 header), `cyrius doc --check dist/sigil.cyr` 0 undocumented
  (75/75).

## [3.7.13] — 2026-06-12

**cyrius pin `6.1.20` → `6.2.1` + attestation cert-array daimon-class fix
(ecosystem-wide stdlib pin sweep).**

### Fixed

- **Attestation cert-pointer arrays were byte-undersized (daimon byte-vs-slot
  class).** `snp_report_verify_full_into` (`src/sev_snp.cyr`),
  `sgx_quote_verify_full_into` (`src/sgx.cyr`), and `tdx_quote_verify_full_into`
  (`src/tdx.cyr`) each declared their `parsed` / `inters` cert-pointer arrays as
  `var name[4]`. Cyrius `var[N]` is **byte-sized**, so `[4]` reserved 8 bytes
  (1 slot) — but the code stores 4 cert pointers via `store64(&name + i*8)` and
  `memset(&name, 0, 32)`, running 24 bytes past the buffer into adjacent stack
  locals. All 6 sites fixed to the canonical `var name: i64[4]` slot spelling
  (4 × i64 = 32 bytes) introduced for exactly this idiom in cyrius 6.2.1. Latent
  (layout-masked) until now; surfaced by the cyrius v6.2.1 address-taken-local
  -array audit.

### Changed

- **cyrius pin → 6.2.1.** The `i64[N]` element-typed-array spelling above
  requires 6.2.1.
- **`[deps]`: dropped `json`, replaced `bigint` with `bayan`.** Both standalone
  stdlib modules were carved into **bayan** at cyrius 6.1.25, so 6.2.x ships no
  `lib/json.cyr` / `lib/bigint.cyr`.
  - `json` was dead weight — sigil rolls its own `json_write_escaped`
    (`src/trust.cyr`) and calls no stdlib `json_*` symbols.
  - sigil's u256_* big-integer arithmetic (12 external symbols across ed25519 /
    ecdsa / x25519 / x509) now resolves through `bayan`, which re-exports the
    legacy `u256_*` names via its compat aliases. Added `result` + `fnptr` to
    `[deps]` (bayan's dist needs them) and to `src/lib.cyr` for sibling-checkout
    consumers. All 61 test/program `include "lib/{json,bigint}.cyr"` lines
    repointed to `lib/bayan.cyr`.
- Verified green on 6.2.1: `cyrius deps` resolves cleanly, full `.tcyr` suite
  55/55 (exit-code-checked), bench 5/5, `dist/sigil.cyr` regenerated
  self-contained via `scripts/regen-dist.sh`.

## [3.7.12] — 2026-06-11

### Added
- **x509 keyUsage + extendedKeyUsage are now parsed and stored** (for cyrius
  CYRIUS-2026-0002 TLS chain-verification hardening). `X509Cert` grew 256 → 272 bytes:
  `x509_cert_key_usage(c)` (`+256`) holds `0x100 | bits` where the low byte is
  the first keyUsage BIT STRING octet (digitalSignature=0x80, keyEncipherment=
  0x20, keyAgreement=0x08, keyCertSign=0x04, cRLSign=0x02); `x509_cert_eku(c)`
  (`+264`) holds `0x100 | serverAuth` (serverAuth set for id-kp-serverAuth or
  anyExtendedKeyUsage). `0` for either field means the extension is absent
  (RFC 5280: no restriction). The struct grows only via `x509_cert_alloc_into`
  (the single canonical allocator — attestation modules inherit it; their raw
  256-byte report/quote buffers are unrelated and unchanged).

### Fixed
- **`x509_verify_chain` now enforces pathLenConstraint** (RFC 5280 §4.2.1.9): a
  CA's pathLen bounds how many intermediates may appear below it toward the
  leaf (`-1` = unset). Previously parsed but never checked, so an intermediate
  with `pathlen:0` could over-issue. The serverAuth/leaf keyUsage checks are
  deliberately NOT in this general walker (it also verifies SEV-SNP/TDX/SGX
  attestation chains, which legitimately lack serverAuth) — those live in the
  consumer's TLS walker (cyrius `tls_native_client_verify_chain`).

## [3.7.11] — 2026-06-11

### Fixed
- **Dist inliner now resolves the bundle at the source — the 3.7.10 `#ifndef`
  guards are no longer what makes the fold self-contained.** `scripts/regen-dist.sh`
  was a dumb `cat` of the `[lib].modules` files: every module is concatenated
  once, but `sha256.cyr` / `aes_gcm.cyr` (and `lib.cyr`) *also* `include
  "src/sha_ni.cyr"` / `"src/aes_ni.cyr"` for the sibling-checkout path, and those
  directives were copied verbatim into `dist/sigil.cyr` as **un-inlined
  `include "src/*.cyr"`** — paths absent in the fold. 3.7.10 papered over this
  by guarding the re-includes so they self-skip in the bundle; the dist still
  *shipped* the include lines, and the fix was per-include + dependent on module
  ordering. Now `regen-dist.sh` **strips** `include "src/*.cyr"` directives
  during concatenation (every target is already a `[lib].modules` entry, so they
  are redundant in the bundle), and asserts a **self-contained invariant** —
  it `exit 1`s if any `include "src/"` survives into the bundle. The bundle went
  from 2 un-inlined includes to 0; it no longer depends on the guards for
  correctness. The `#ifndef _SIGIL_{SHA,AES}_NI_INCLUDED` guards **stay** — they
  remain the correct include-once mechanism for the sibling-checkout path (where
  `lib.cyr` and `sha256.cyr` both pull `sha_ni`), and `sha_ni`/`aes_ni` keep
  their internal `#ifdef CYRIUS_ARCH_X86` platform guards (an orthogonal
  concern — those modules are x86-only HW crypto with a software fallback).
  This is the systemic fix for the un-inlined-`src/`-include bug class that a
  strict-include consumer (cyrius ≥ 6.1.35, the fix for its silent broken-input bug) surfaces.

## [3.7.10] — 2026-06-11

### Fixed
- **Dist bundle is now self-contained — the redundant `include "src/sha_ni.cyr"` /
  `include "src/aes_ni.cyr"` directives no longer survive into `dist/sigil.cyr`.**
  Those HW-acceleration modules are already inlined into the bundle (they're in
  the `[lib].modules` list), but `sha256.cyr` / `aes_gcm.cyr` / `lib.cyr` also
  `include` them so single-file consumers (e.g. a harness that pulls only
  `src/sha256.cyr`) link cleanly. In the bundle those re-includes pointed at
  `src/sha_ni.cyr` / `src/aes_ni.cyr` — files absent from the fold — and only
  "worked" because older cyrius silently skipped an unopenable include. Cyrius
  v6.1.35 hard-errors on a missing include (the fix for cyrius's silent broken-input bug), so the bundle failed to
  compile downstream (cyrius tls tests, any sigil consumer). Fix: guard each
  re-include with `#ifndef _SIGIL_{SHA,AES}_NI_INCLUDED` and have
  `sha_ni.cyr` / `aes_ni.cyr` `#define` the marker. The guarded include
  self-skips once the module is present (bundle: inlined first; single-file:
  fires once), satisfying the dist's "must be self-contained" contract. No API
  or codegen change — software/HW dispatch and single-checkout builds via
  `src/lib.cyr` are unchanged.

## [3.7.9] — 2026-06-10

### Added
- **Ed25519 X.509 leaf certificates (RFC 8410).** `x509_parse` now accepts Ed25519
  certs, where it was ECDSA/RSA-only:
  - `_xp_parse_sig_algid` recognizes id-Ed25519 (OID 1.3.101.112 = `2b 65 70`),
    with no algorithm parameters → new `X509_SIG_ED25519`.
  - `_xp_parse_spki` extracts the raw 32-byte Ed25519 public key (no parameters, no
    `0x04` uncompressed-point prefix) → new `X509_CURVE_ED25519`; the P-256/P-384
    on-curve check is skipped (not applicable to Edwards keys).
  - `_x509_verify_link` verifies an Ed25519-signed cert with **PureEd25519**
    (`ed25519_verify` over the raw TBS — no pre-hash). The 64-byte raw signature
    rides the existing non-ECDSA storage path (no change there).
  - Fixes the cyrius `tls_native` Ed25519-**server-cert** handshake failure (filed
    from sit v0.8.8). The TLS CertVerify sign + verify paths already handled
    Ed25519; the **cert parser** was the gap — `load_creds` rejected the leaf before
    the handshake even ran. Purely additive (existing ECDSA/RSA paths untouched).
  - `tests/tcyr/x509_ed25519.tcyr`: real openssl Ed25519 cert — parse, curve /
    sig-algo / 32-byte pubkey, self-signature verify, **tampered-sig reject**
    (no false-accept), malformed-cert reject. Full suite **54/54**.

## [3.7.8] — 2026-06-09

### Fixed

- **cyrius-6.1.20 bundle-consumer SIGILL — the reported NI re-break was
  real but mis-diagnosed.** A downstream (cyrius-yeomans-descent, Ed25519
  player auth) hit **SIGILL / exit 132** on `sha256` and `ed25519_*` when
  building against `dist/sigil.cyr` under cycc 6.1.x, while software `sha1`
  ran fine. The report (and a 2026-05-10 predecessor) blamed the
  hand-emitted NI asm `[rbp-N]` parameter-load drift. **gdb showed the real
  cause:** the fault is a cyrius-emitted `ud2`, not an asm misexecution.
  Since 3.6 the banked crypto hot path runs `cbank()` → `thread_local_*` on
  **every** `sha256`/`ed25519`/`aes` call; every constant-time compare runs
  `ct_eq_bytes_lens`; ML-DSA-65 (default-on since 3.7.6) runs `shake256`.
  Cyrius stdlib is **opt-in (not auto-associated)** and the bundle carries
  no stdlib includes, so a consumer including only `dist/sigil.cyr` leaves
  those symbols **undefined** — cyrius 6.1.x only *warns* and compiles each
  unresolved call to a `ud2`, so the program builds then SIGILLs the moment
  a crypto path touches one. (The self-test in `sha_ni_available()` doesn't
  call `cbank()`, which is why it completed while the production `sha256`
  call faulted — proof the asm param loads were never at fault.)
  - **Fix: document the opt-in includes for consumers.** The README "Usage
    — stdlib include order" section now lists **all four** required opt-in
    stdlib includes before `lib/sigil.cyr` — `lib/ct.cyr`, `lib/keccak.cyr`,
    `lib/thread.cyr`, `lib/thread_local.cyr` — and states plainly that
    omission is a **runtime SIGILL, not a build error** under cyrius 6.1.x
    (previously only `thread` + `thread_local` were listed, and it wrongly
    claimed a build failure). The bundle stays clean — libs are the
    consumer's opt-in, never auto-injected.

### Changed

- **NI dispatch structural fix (belt-and-suspenders).** Migrated the
  hand-emitted NI dispatch sites in `src/sha_ni.cyr` and `src/aes_ni.cyr`
  (the CPUID probes plus `_sha_ni_compress_one` /
  `aes{256,128}_encrypt_block_ni`) off the hardcoded `mov r__, [rbp-8/16/24]`
  byte-literal parameter loads to the prologue-drift-proof
  **`param_load(reg, idx)`** pseudo (cyrius 6.0.67+, the asm pseudo this had
  been gated on). This closes the latent frame-layout fragility the
  2026-05-10 issue predicted — even though it was not the cause of *this*
  SIGILL, so it is **behaviorally a no-op** (the param loads already resolved
  correctly): pure belt-and-suspenders hardening, not a bug fix. The actual
  resolution was the README docs cleanup above. The runtime FIPS self-test
  gates remain as defence-in-depth against any future *wrong-output* asm
  regression.
- **Toolchain pin 6.0.87 → 6.1.20** (`cyrius.cyml`). Full suite verified
  green: 53 files / 1459 assertions, 0 failures; smoke clean; the bundle
  repro now exits 0 with correct digests (`sha256("abc")[0]==0xba`,
  Ed25519 sign→verify→tamper-reject) once the four documented includes are
  present.

### Performance

- **ECDSA verify scalar-mult speedup — ~2× on both curves.** The verify
  point arithmetic `R = u1·G + u2·Q` previously ran two constant-time
  Montgomery ladders (256/384 add+double each). Since **verify consumes
  only public data** (digest, signature, public key), it now uses faster
  non-constant-time methods: a **fixed-base 4-bit comb for `u1·G`** (G is a
  public constant — precomputed `64×16` / `96×16` point table, built once,
  zero doublings on the hot path) and a **4-bit windowed double-and-add for
  `u2·Q`** (Q varies per call). New `p256_scalarmul_base` /
  `p256_scalarmul_var` (+ P-384 mirrors); the public `ecdsa_p{256,384}_verify`
  entry points are unchanged.
  - **`ecdsa_p256_verify` 24.675 → 11.600 ms (2.13×)**
  - **`ecdsa_p384_verify` 54.6 → 26.263 ms (2.08×)**
  - (`benches/history.csv` row `v3.7.8-ec-comb-window`; baselines re-measured
    on cycc 6.1.20.) Transitively speeds every P-256/P-384 chain verify,
    incl. the SEV-SNP / TDX / SGX attestation paths.
  - **Security:** the comb/window are deliberately **verify-only**. The
    secret-nonce signing path (`ecdsa_sign.cyr`, `pt{,384}_scalarmul`) keeps
    the constant-time Montgomery ladder — the non-CT table index must never
    touch a secret scalar. Correctness covered by the existing
    OpenSSL/FIPS KAT suites (`ecdsa_p256` 61, `ecdsa_p384` 43, the x509
    on/off-diagonal chains, and the sgx/tdx/snp `*_verify_full` fixtures),
    all green; signing KATs (`ecdsa_sign` 20) byte-identical.
  - The roadmap's ≤ 10 ms P-256 target is **not yet reached** (11.6 ms); the
    remaining squeeze (inversion addition-chain, mixed Jacobian+affine
    addition, optional Karatsuba `u256_mul_full`) is tracked as an open
    roadmap item, not dropped.

See `docs/development/issues/archive/2026-06-09-cyrius-6120-rebreaks-ni-paths-sigill.md`
(resolution banner) and `2026-05-10-cyrius-510-asm-stack-frame-drift-breaks-ni-paths.md`.

## [3.7.7] — 2026-06-07

### Changed

- **Buried-deferral sweep — surfaced genuine work, marked shipped work.**
  Triaged all 19 deferral-vocabulary hits in `src/` (the recurring
  "scope cut buried in a source comment" failure mode). **Genuine pending
  work was promoted to the roadmap Backlog (not deleted):** ChaCha20 +
  X25519 on the parallel batch path, the TDX/SGX in-quote PCK X.509 chain
  walk, the scalar-inversion addition-chain optimization, and a
  `bn_modexp` dead-code decision (no call sites since 3.6.6 moved RSA
  verify+sign to `bn_mont_modexp`). **Stale comments were updated to
  reflect work that already shipped:** Solinas P-256/P-384 (3.7.0/.1), RSA
  signing + blinding (3.6.4), Montgomery modexp (3.6.6), the `_into`
  caller-scratch API resolving the SGX/TDX/PEM alloc-drift LOWs (3.7.3),
  and `pem_decode_privkey` (3.6.6). **False positives** were reduced to a
  documented `\uXXXX` allowlist (`src/policy.cyr`) for the future
  buried-deferral gate. Comment-only changes — no code, no behavior
  change; suite 53 files / 1459 assertions, 0 failures.

## [3.7.6] — 2026-06-07

### Changed

- **ML-DSA-65 (FIPS 204) post-quantum signing is now default-on.** Dropped
  the `#ifdef SIGIL_PQC` gate in `src/lib.cyr`, so the `src/lib.cyr` build
  path includes the mldsa surface unconditionally — matching the
  `dist/sigil.cyr` bundle, which already bundled mldsa (via
  `cyrius.cyml [lib].modules`, which does not honour the `#ifdef`). PQC was
  a `-D SIGIL_PQC` cmdline opt-in through 3.7.5 because the unconditional
  preprocessor expansion (~1,049,596 B on cc5) exceeded cyrius's 1 MB
  preprocessor-output cap; **cyrius 6.0.87 raised that cap**, so the full
  build now compiles clean. The `-D SIGIL_PQC` flag is retained as a
  back-compat no-op. Binary cost: **+~40 KB** on the smoke build (1103128 →
  1144536 bytes — the mldsa code + static NTT tables, which stay in `.bss`
  even under `CYRIUS_DCE=1`). `programs/smoke.cyr` gains an ML-DSA-65
  keygen → sign → verify round-trip proving the PQC surface is consumable
  in the default build. No mldsa *code* change; the 8 `tests/tcyr/mldsa*.tcyr`
  suites are unchanged and green (suite 53 files / 1459 assertions, 0
  failures). Closes the roadmap "PQC-default builds" item. Updates
  CLAUDE.md quirk #8 (preprocessor cap raised in 6.0.87).

## [3.7.5] — 2026-06-07

The off-diagonal ECDSA chain-link closer (P1), plus the 6.0.87 toolchain bump.

### Added

- **Off-diagonal ECDSA chain-link verification.** `_x509_verify_link`
  now picks the signature **hash** from the child's signature-algorithm
  OID and the **curve / verify primitive** from the issuer key
  *independently*, so all four `{P-256, P-384} × {SHA-256, SHA-384}`
  combos verify — including the off-diagonal links (a P-384 issuer
  signing a SHA-256 child, or a P-256 issuer signing a SHA-384 child)
  that real-world chains use. Closes the P1 follow-up to 3.7.4's
  parse-side fix (`docs/development/issues/archive/2026-06-06-x509-off-diagonal-ecdsa-verify.md`).
  New digest-taking cores `_ecdsa_p256_verify_digest` /
  `_ecdsa_p384_verify_digest` map the digest to the scalar via the
  FIPS 186-4 §6.4 leftmost-bits rule (P-256 + SHA-384 → leftmost 32 of
  the 48-byte digest; P-384 + SHA-256 → the 32-byte digest used whole,
  left-zero-padded). The public 4-arg `ecdsa_p256_verify` /
  `ecdsa_p384_verify` entries are preserved byte-for-byte as
  SHA-256/384-hashing wrappers (sgx/tdx/snp/dist callers unchanged).
  `x509_parse_into` now seeds the ECDSA signature field width at 32 for
  any hash and widens to 48 only on r,s overflow, so the stored
  `sig_len` tracks the **issuer** curve (P-256 → 64, P-384 → 96) rather
  than the hash — required for the P-256-issuer + SHA-384-child case
  (the old SHA-384-derived width would have stored 96 and false-rejected
  a 64-byte P-256 signature). The parse scratch is now allocated once at
  the 96-byte max and reused across the widen retry (no per-call drift).
  +28 assertions: off-diagonal primitive KATs in `ecdsa_p256.tcyr` (+4)
  and `ecdsa_p384.tcyr` (+4) from OpenSSL ground truth (each
  `openssl dgst -verify`-confirmed, including the leftmost-bits
  truncation semantics), and a new `x509_offdiag.tcyr` (+20) with two
  real off-diagonal OpenSSL cert chains (`openssl verify` OK) covering
  link-verify, full-chain verify, tamper-reject, and cross-issuer
  width rejection. Suite **53 files / 1459 assertions**, 0 failures.
  Reviewed via a 4-lens adversarial pass (digest mapping, parse width,
  algorithm/curve substitution, caller compatibility) — no false-accept,
  diagonal paths byte-identical.

### Changed

- **Cyrius toolchain pin `6.0.62` → `6.0.87`** (`cyrius.cyml [package].cyrius`).
  Re-synced the vendored `lib/` stdlib snapshot (90 files) and regenerated
  `cyrius.lock` to match. Eliminates the prior driver-vs-compiler drift (the
  6.0.62 pin was driving the installed `cycc` 6.0.87). Tracked footprint is
  `cyrius.cyml` + `cyrius.lock` only (`lib/` is gitignored, regenerated from
  the pin). No sigil source change from the bump itself.

## [3.7.4] — 2026-06-06

### Fixed

- **`x509_parse` rejected real-world ECDSA roots whose key curve is wider than their
  signature hash** — e.g. the **SSL.com Root Certification Authority ECC** (P-384 key,
  self-signed with ecdsa-with-SHA256) and ~12 other public roots in a typical OS trust
  store. The signature field width `ec_fw` was derived from the signature *hash* algorithm
  (SHA-256 → 32, SHA-384 → 48), but the r,s width is actually the **issuer key's curve**.
  A P-384 key signing with SHA-256 has 48-byte r,s, which `ec_fw = 32` could not hold, so
  `_ecdsa_der_int_w` failed and `x509_parse` returned 0 — silently dropping the root from
  any consumer's trust store and breaking otherwise-valid chains (e.g. Cloudflare's
  `one.one.one.one` chain, which roots at the SSL.com ECC CA). Fixed by **starting from the
  hash-derived width and retrying once at 48 if the r,s actually overflow** — discovering the
  issuer's curve from the signature itself, rather than guessing it from the cert's own key
  (which would mis-size a P-384 leaf signed by a P-256 issuer — the SEV-SNP VCEK — whose r,s
  are 32-byte and whose `verify_link` requires `sig_len == 64`). Verified: the full live
  Cloudflare → SSL.com chain validates through a real OS trust store, **and** the existing
  P-256/P-384 + SEV-SNP suites (`x509_p384`, `snp_verify_full`, `x509`) all pass.
  (`src/x509.cyr` `x509_parse_into`.) Reported by the cyrius native-TLS Mini-arc E real-peer
  dev-check.

  Note: `_x509_verify_link` still couples hash↔curve (ECDSA-SHA256 ⟹ P-256 issuer,
  ECDSA-SHA384 ⟹ P-384 issuer), so sigil cannot yet *verify* an off-diagonal chain link
  (a P-384 key signing a child with SHA-256). That is not needed for cloudflare-class
  chains, where the only off-diagonal cert is the trust anchor (never link-verified).
  Full off-diagonal ECDSA support is a follow-up.

## [3.7.3] — 2026-06-04

The v3.7 audit-floor closer: a **caller-scratch `_into` API** for the
TEE attestation + x509 verify paths, plus an honest reclassification of
the eight outstanding LOW findings. **Audit floor: 8 → 0.**

### Added

- **`_into` (caller-provided arena) variants** so a long-running
  consumer (e.g. kavach's attestation loop) reuses one scratch buffer
  across verifications instead of drifting the global bump heap:
  - `x509_parse_into` / `x509_cert_alloc_into` (`src/x509.cyr`) — the
    per-call cert struct, ECDSA `raw_sig`, and RSA SPKI side block draw
    from the caller's arena.
  - `sgx_quote_verify_full_into` (`src/sgx.cyr`),
    `tdx_quote_verify_full_into` (`src/tdx.cyr`),
    `snp_report_verify_full_into` (`src/sev_snp.cyr`) — thread the arena
    through `pem_decode_certs_into` + the x509 `_into` parsers.
  - Arenas use the stdlib allocator (`lib/alloc.cyr`:
    `arena_new` / `arena_alloc` / `arena_reset`); the `_x509_scratch`
    shim falls back to the global bump heap when `arena == 0`.
  - The original entries (`x509_parse`, `x509_cert_alloc`,
    `sgx`/`tdx`/`snp` `*_verify_full`) are unchanged `arena == 0`
    wrappers — **byte-for-byte behavior preserved, API-additive**.
- **Tests (+14)** — arena no-drift tests with a **global-heap witness**
  (`alloc_used()` delta == 0 across 50 `arena_reset`+verify/parse
  iterations, the decisive check `arena_used` alone can't make):
  `sgx_verify_full.tcyr` +6 (orchestrator `*_into` path),
  `x509_rsa.tcyr` +4 (RSA 544-byte block arena-routing), and
  `x509_p384.tcyr` +4 (P-384 raw_sig arena-routing) — empirically
  proving no residual global-bump alloc on the `_into` path. Plus
  exhausted-arena-fails-closed and bump-wrapper checks. Suite **52
  files / 1431 assertions**, 0 failures.

### Fixed

- **Audit floor cleared (8 LOW → 0):**
  - **4 genuine per-call-drift findings resolved** — the x509 `raw_sig`
    (3.2.2), the RSA SPKI block (3.6.5), and the SGX/TDX/SEV-SNP
    orchestrator drift (3.4.0, 3.4.1) now have a drift-free `_into`
    path. The one-shot bump wrappers remain (documented as suitable for
    one-shot use).
  - **4 reclassified as correct, not drift** — `_sgxv_init` (3.2.3),
    `_tdxv_init` (3.2.5), `_snp_v_init` (3.2.4), and `_pem_init`'s
    tables (3.4.0 LOW-2) are **init-once-guarded singletons**, exactly
    the "alloc() for init-once tables" pattern CLAUDE.md endorses — they
    were over-conservatively flagged and never actually drifted.

### Security

- 3.7.3 audit: `docs/audit/2026-06-04-3.7.3-into-api-audit.md`. The
  `_into` path is verified to contain **no residual global-bump
  `alloc()`** (every per-call allocation is arena-routed); the `arena ==
  0` wrappers are byte-for-byte identical to the prior behavior. **Zero
  outstanding findings of any severity** — the audit floor is empty for
  the first time since the 3.2.x TEE arc.

## [3.7.2] — 2026-06-04

A backlog-cleanup bite folded into the v3.7 arc: **AES-GCM
arbitrary-length IVs** (NIST SP 800-38D §7.1), closing a completeness
gap that had been buried in an `aes_gcm.cyr` comment (un-buried 3.6.5).
Toolchain pin 6.0.61 → 6.0.62.

### Added

- **Arbitrary-length GCM IVs** (`src/aes_gcm.cyr`) — new
  `_gcm_compute_j0` derives the pre-counter block J0 per SP 800-38D
  §7.1: the 96-bit fast path (`IV ‖ 0³¹ ‖ 1`) unchanged, and for any
  other length `J0 = GHASH_H(IV ‖ 0-pad ‖ (0⁶⁴ ‖ [len(IV)]₆₄))`. New
  public entries `aes_gcm_encrypt_iv` / `aes_gcm_decrypt_iv` /
  `aes_128_gcm_encrypt_iv` / `aes_128_gcm_decrypt_iv` take an `iv_len`
  (bytes, > 0). The 8-arg `aes_gcm_encrypt` / `_decrypt` /
  `aes_128_gcm_*` entries are unchanged 12-byte wrappers (API-additive).
- **Tests** — new `tests/tcyr/aes_gcm_iv.tcyr` (+24): OpenSSL-generated
  KATs for AES-256 and AES-128 at 60-/8-/1-byte IVs (the 60-byte cases
  also match the canonical McGrew-Viega GCM Test Cases 6 & 18), decrypt
  roundtrips, tamper-reject, the `encrypt_iv(…,12) == encrypt(…)`
  byte-for-byte consistency invariant, and `iv_len ≤ 0` rejection. Suite
  **52 files / 1417 assertions**, 0 failures.

### Changed

- Cyrius toolchain pin **6.0.61 → 6.0.62** (`cyrius.cyml`).

### Security

- 3.7.2 audit: `docs/audit/2026-06-04-3.7.2-gcm-arbitrary-iv-audit.md`.
  The 12-byte path is byte-for-byte unchanged (existing GCM KATs +
  consistency test); the arbitrary-IV J0 is interop-verified against
  OpenSSL. `_gcm_compute_j0`'s GHASH accumulator is `secret var`
  (subkey-derived, zeroized on exit). Audit floor unchanged at 8 LOW.

## [3.7.1] — 2026-06-04

Second v3.7 perf item: **Solinas fast reduction for P-384**, the
structural mirror of the 3.7.0 P-256 work.

### Added

- **Solinas reduction mod p384** (`src/ecdsa_p384.cyr`,
  `_p384_solinas_reduce`) — word-level reduction against
  `p384 = 2^384 − 2^128 − 2^96 + 2^32 − 1` (FIPS 186-4 App. D). The
  eleven-term layout (8 positive + 3 negative, one positive doubled for
  the coeff-2 columns) was derived from the prime's folding relation and
  verified 5000/5000 against `x mod p` before coding. `p384_reduce` now
  uses it; `_p384_reduce_longdiv` is retained as the differential-KAT
  reference.
- **Tests** — `ecdsa_p384.tcyr` +3: differential KAT (Solinas ==
  long-div byte-for-byte over 64 SHA-384-seeded random 768-bit inputs +
  edges `2^768−1` / high-half all-ones), on top of the existing reduce
  KATs + RFC 6979 P-384 verify suite. Suite **51 files / 1393
  assertions**, 0 failures.

### Performance

- **`ecdsa_p384_verify` 339.2 ms → 54.6 ms (6.21×)** on the dev host
  (cyrius 6.0.61), `benches/history.csv` row `v3.7.1-p384-solinas` (new
  `tests/bcyr/ecdsa_p384.bcyr`). Transitively speeds the SEV-SNP P-384
  attestation chain (`snp_verify_full`). As with P-256, the ≤ 10 ms
  target is gated on the separate EC scalar-mult speedup item (the
  scalar mult, not the reduction, now dominates).

### Security

- 3.7.1 audit: `docs/audit/2026-06-04-3.7.1-p384-solinas-audit.md`.
  CT posture unchanged (the long division it replaced was equally
  data-dependent; P-384 verify is public-data). Audit floor unchanged at
  8 LOW.

## [3.7.0] — 2026-06-04

Opens the **v3.7 performance cycle** (un-gated by maintainer decision).
First item: **Solinas fast reduction for P-256**, replacing the
bit-by-bit long division on the field-prime reduction. Toolchain pin
6.0.58 → 6.0.61.

### Added

- **Solinas reduction mod p256** (`src/ecdsa_p256.cyr`,
  `_p256_solinas_reduce`) — FIPS 186-4 App. D / GECC Alg. 2.29
  word-level reduction (nine 32-bit-word terms combined as
  `s1 + 2·s2 + 2·s3 + s4 + s5 − s6 − s7 − s8 − s9 mod p`) over the
  audited `fp_p256_add`/`fp_p256_sub`. `p256_reduce` now uses it; the
  long-division `_p256_reduce_longdiv` is retained as the differential
  -KAT reference.
- **Tests** — `ecdsa_p256.tcyr` +3: a differential KAT proving the
  Solinas path equals the long-division reference byte-for-byte over 64
  SHA-256-seeded random 512-bit inputs + edge cases (2^512−1, high-half
  all-ones), on top of the existing reduce KATs + full RFC 6979 verify
  suite. Suite **51 files / 1390 assertions**, 0 failures.

### Performance

- **`ecdsa_p256_verify` 147.5 ms → 26.1 ms (5.65×)** on the dev host
  (cyrius 6.0.61), `benches/history.csv` row `v3.7.0-p256-solinas`. The
  speedup transitively benefits every P-256 chain verification (x509,
  SGX/TDX/SEV-SNP `*_verify_full`).
- The roadmap's aspirational **≤ 10 ms** target is **not** met by the
  reduction alone — with reduction fast, the schoolbook `u256_mul_full`
  and the double-and-add scalar multiplication now dominate. That target
  carries to a new v3.7 **EC scalar-mult speedup** item (fixed-base comb
  + wNAF); see the roadmap. (Per the perf-claim rule, all numbers are
  backed by `history.csv`.)

### Changed

- Cyrius toolchain pin **6.0.58 → 6.0.61** (`cyrius.cyml`).

### Security

- 3.7.0 audit: `docs/audit/2026-06-04-3.7.0-p256-solinas-audit.md`. The
  Solinas reduction has data-dependent conditional subtracts, but so did
  the long division it replaces — **CT posture is unchanged** (the
  reduction was never constant-time; `ecdsa_p256_verify` is public-data;
  the sign path's secret-scalar exposure is pre-existing and mitigated
  by RFC 6979 determinism + AGNOS single-tenant deployment). Audit floor
  unchanged at 8 LOW.

## [3.6.8] — 2026-06-04

**cyrius-native-TLS arc closeout** — the last 3.6.x tag. A CLAUDE.md
Closeout Pass over the whole 3.6.0–3.6.7 delta: full suite green,
benchmark baseline re-captured (no regressions), dead-code audit (clean
— `bn_modexp` is still a tested primitive after the Montgomery swap),
security re-scan (clean), and a stale-comment/doc sweep. No functional
code changes — comment/doc honesty fixes only.

### Fixed

- **Stale `_into`-API comments** (`src/sgx.cyr`, `src/tdx.cyr`) — both
  claimed the unified `_into` API would land "in 3.6"; 3.6 is now
  closing without it (it's the gated v3.7 cycle). Corrected to point at
  v3.7 (gated on a latency forcing function), matching the roadmap +
  state.md audit floor. Resolves the un-buried deferral surfaced in
  3.6.5.
- **Stale benchmark path in CLAUDE.md** — the Quick Start showed
  `cyrius bench benches/sigil.bcyr`, but the harness lives at
  `tests/bcyr/sigil.bcyr` (`benches/` holds only `history.csv`).
  Corrected so the documented command runs.

### Notes

- **API-additive across 3.6.x**: every pre-3.6 public signature is
  preserved — `pem_decode_privkey` / `sgx_derive_seal_key` /
  `sgx_seal_key` / `sgx_unseal_key` kept their original arity (new `_n`
  variants added alongside), and `rsa_pkcs1v15_verify/sign`,
  `x509_verify_chain`, etc. are unchanged. The Montgomery-on-verify
  switch is internal. Consumers adopt 3.6.x by bumping their sigil pin
  with no source migration. (One nuance: `pem_decode_privkey` now
  returns `RSAK_SIZE` for RSA when `key_max >= RSAK_SIZE`; callers using
  the historical ≤48-byte scalar buffer still receive the sentinel.)
- **Downstream check**: of the eight consumers, `ark` deps the local
  sigil dist (`path=../sigil`) but does not build on this host (it pins
  cyrius 5.1.10; its vendored `lib/agnosys` is incompatible with the
  host cycc — a pre-existing ark-side toolchain-drift issue independent
  of sigil); `kavach`/`phylax` pin older released tags (3.5.9 / 3.1.1);
  the rest don't currently dep on sigil. The dist bundle self-compiles
  clean (the regen-dist compile-check), and sigil's own 51-file suite is
  green — the substantive guarantee given the API-additivity above.
- 3.6.8 audit: `docs/audit/2026-06-04-3.6.8-closeout-audit.md`.

## [3.6.7] — 2026-06-04

Two backlog items: **x509 P-384 chain-link verification** (P-384 EC
issuers, `ecdsa-with-SHA384`) and **AES-128 seal keys** (a 16-byte
option on the SGX seal KDF). Cut after a 29-agent adversarial review
whose one real finding — a latent DER-strictness bug on the shared
ECDSA signature-parse path (predating this release) — was fixed
in-cycle, hardening both the P-256 and P-384 paths.

### Added

- **x509 P-384 chain-link verify** (`src/x509.cyr`) — `x509_parse` now
  recognises the `ecdsa-with-SHA384` signature algorithm
  (`X509_SIG_ECDSA_SHA384`), and `_x509_verify_link` dispatches a P-384
  issuer to `ecdsa_p384_verify` (SHA-384 over the TBS, 96-byte raw
  `r‖s`). The ECDSA signature-value parse now selects field width 32/48
  by algorithm. ECDSA-P256 and RSA chain-link paths unchanged.
- **AES-128 seal keys** (`src/seal.cyr`) — `sgx_derive_seal_key_n(...,
  out_key_len)` and `sgx_seal_key_n`/`sgx_unseal_key_n` accept a 16- or
  32-byte key width (`SGX_SEAL_KEY_SIZE_128` / `_256`). The original
  7-arg `sgx_derive_seal_key`/`sgx_seal_key`/`sgx_unseal_key` are
  unchanged 256-bit wrappers (byte-for-byte back-compatible).
- **`_ecdsa_der_int_w`** (`src/ecdsa_p256.cyr`) — width-parameterized
  DER-INTEGER decoder (32 = P-256, 48 = P-384); `_ecdsa_der_int` is now
  a fw=32 wrapper.
- **Tests** — `x509_p384.tcyr` +9 (real P-384 CA→leaf SHA-384 chain,
  tamper reject, algo/curve-confusion regression); `seal.tcyr` +9
  (AES-128 derive/seal/unseal, width validation, back-compat). Suite
  **51 files / 1387 assertions**, 0 failures.

### Fixed

- **ECDSA cert DER strictness** (`src/x509.cyr`) — the ECDSA
  signature-value parse reused the BIT STRING's next-position out-param
  when walking the inner `SEQUENCE { r, s }`, so the trailing-data gate
  validated the inner SEQUENCE end rather than the BIT STRING end. A
  crafted cert could over-declare the signatureValue length and admit
  stray bytes inside the accepted buffer (not a forgery — `r`/`s` are
  still parsed from the genuine SEQUENCE and the signature verified). Now
  the inner SEQUENCE is walked into a distinct out-param and asserted to
  consume the whole BIT STRING content. Latent since the P-256 path
  (pre-3.6.7); the fix closes both curves.

### Security

- 3.6.7 audit:
  `docs/audit/2026-06-04-3.6.7-p384-chainlink-aes128-seal-audit.md`. 0
  outstanding. The AES-128 seal note: a 16- and 32-byte key from the
  same KDF context are HKDF-prefix-related (the length is not bound into
  the frozen info layout); use a distinct `key_id` per (purpose, width)
  if both are needed. Audit floor unchanged at 8 LOW.

## [3.6.6] — 2026-06-04

Verify-path **Montgomery** exponentiation (the public modexp), RSA
benchmarks, and `pem_decode_privkey` now emits the parsed **RSAK
struct** directly. No new primitives — a perf + ergonomics bite on the
RSA surface. Cut after a 24-agent adversarial review whose one confirmed
finding (an unenforced odd-modulus precondition) was fixed in-cycle.

### Added

- **RSA benchmarks** (`tests/bcyr/rsa.bcyr`, new — kept separate from
  `sigil.bcyr` to stay under the 1 MB preprocessor cap that mldsa
  already pushes). `benches/history.csv` rows `v3.6.6-rsa-montgomery`:
  verify 3.385 ms; sign (CRT) 74.82 ms; plus the schoolbook/Montgomery
  and full-width/CRT comparison rows.
- **Tests** — `rsa.tcyr` +1 (even-modulus reject), `privkey.tcyr` +4
  (PEM RSA → RSAK struct, modulus matches). Suite **51 files / 1369
  assertions**, 0 failures.

### Changed

- **Montgomery on the public-exponent modexp** (`src/rsa.cyr`) — the
  three public-exponent sites switched `bn_modexp` → `bn_mont_modexp`:
  `_rsa_recover_em` (RSAVP1 verify), and the `r^e` blinding + `s^e`
  verify-after-sign in `_rsa_raw_sign`. **Verify modexp 11.680 ms →
  3.401 ms (3.43×)**; operands are public, so this is a pure speed win
  (no change to the constant-time posture). `bn_modexp` stays as a
  tested general primitive. Signatures unchanged (still match the
  external byte-for-byte KATs).
- **`pem_decode_privkey` emits the RSAK struct** (`src/privkey.cyr`) —
  for RSA, when `key_max >= RSAK_SIZE` (2384) it base64-decodes + calls
  `rsa_privkey_from_der` into `key_out` and returns `RSAK_SIZE`; the
  `0-SIG_PRIVKEY_RSA` sentinel is now only the buffer-too-small signal.
  One auto-detecting entry point now loads any supported key type
  (EC/Ed25519 → scalar, RSA → struct). EC/Ed25519 contract unchanged.

### Security

- 3.6.6 audit: `docs/audit/2026-06-04-3.6.6-montgomery-pem-rsak-audit.md`.
  0 outstanding (CRITICAL/HIGH/MEDIUM/LOW). The adversarial review's one
  confirmed LOW — `_rsa_recover_em` fed `bn_mont_modexp` (odd-modulus
  precondition) an attacker-controlled modulus with no oddness check —
  was **fixed in this release**: an even/zero modulus is now rejected at
  the verify boundary before the Montgomery ladder (defense-in-depth; the
  EM compare already rejected it, so not exploitable). Audit floor
  unchanged at 8 LOW.

## [3.6.5] — 2026-06-04

RSASSA-**PSS** (the modern TLS 1.3 RSA signature scheme) and **x509 RSA
chain-link verification**, both on the existing bignum/RSA engine. Plus
a debt-clearing pass: the overdue **3.5.6 audit doc** is written, and
several deferrals that prior cycles had buried in source comments are
**surfaced into the roadmap** (none were tracked anywhere a planning doc
would catch them). Toolchain pin 6.0.53 → 6.0.58.

### Added

- **RSA-PSS** (`src/rsa.cyr`, RFC 8017 §8.1/§9.1) —
  `rsa_pss_verify_sha256` / `_sha384` and `rsa_pss_sign_sha256` /
  `_sha384`. MGF1 with the matching hash; sign uses a fresh
  `/dev/urandom` salt of length hLen (the TLS 1.3 `rsa_pss_rsae_*`
  convention); verify is salt-length-agnostic (EMSA-PSS-Verify recovers
  the salt, like OpenSSL `SALTLEN_AUTO`). Two cores were extracted so
  PSS reuses the audited v1.5 logic: `_rsa_recover_em` (RSAVP1) and
  `_rsa_raw_sign` (RSASP1 with base blinding + CRT + verify-after-sign).
- **x509 RSA chain-link verify** (`src/x509.cyr`) — `x509_parse` now
  recognises rsaEncryption SubjectPublicKeyInfo (new key-type
  `X509_CURVE_RSA`; the (n, e) live in a 544-byte side block referenced
  from the cert) and the `sha256WithRSAEncryption` /
  `sha384WithRSAEncryption` signature algorithms (`X509_SIG_RSA_SHA256`
  / `_SHA384`). `_x509_verify_link` dispatches RSA issuers to
  `rsa_pkcs1v15_verify_sha256/384`; inner/outer signature algorithms
  must match (RFC 5280 §4.1.1.2). Unblocks real AMD ARK/ASK chains
  (RSA-4096 + SHA-384). ECDSA-P256 chain-link path unchanged.
- **Tests** — `rsa.tcyr` +10 (external pure-Python PSS KAT verify for
  SHA-256/384, sign→verify roundtrips, and tamper / wrong-message /
  wrong-length / cross-hash / cross-scheme rejects). `x509_rsa.tcyr`
  +20 (new; OpenSSL-generated RSA-2048 CA signing SHA-256 and SHA-384
  leaves, green path + tamper / wrong-issuer-key / DN-mismatch rejects).
  Suite **51 files / 1364 assertions**, 0 failures.

### Fixed

- **Overdue 3.5.6 audit doc written** —
  `docs/audit/2026-06-04-3.5.6-hmac-hkdf-sha384-audit.md`. 3.5.6
  (HMAC-/HKDF-SHA384) had shipped with KAT tests but no per-bite
  security audit (the only 3.5.x/3.6.x bite missing one — a CLAUDE.md §
  Security violation that had been parked inside the roadmap's
  "closeout" line). Retrospective audit: 0 findings.
- **Buried deferrals surfaced** — three scope cuts that prior cycles
  hid in source comments are now tracked in the roadmap backlog:
  AES-GCM arbitrary-length IVs (`aes_gcm.cyr`), AES-128 seal keys
  (`seal.cyr`), and the stale "`_into` API lands in 3.6" promise in
  `sgx.cyr`/`tdx.cyr` (the work is v3.7). No behaviour change; honesty
  fix.

### Security

- 3.6.5 audit: `docs/audit/2026-06-04-3.6.5-pss-x509-rsa-audit.md`. 0
  CRITICAL/HIGH/MEDIUM; 1 LOW (the RSA SPKI side block is a per-parse
  bump `alloc`, same shape as the existing 3.2.2 LOW-1 — folds into the
  v3.7 `_into` cleanup, bringing the audit floor to 8 LOW). PSS verify
  is fully public (no CT requirement); PSS sign inherits the
  constant-time ladder + blinding + Bellcore guard from `_rsa_raw_sign`.

### Changed

- Cyrius toolchain pin **6.0.53 → 6.0.58** (`cyrius.cyml`).

## [3.6.4] — 2026-06-03

RSA sign-path hardening — **base blinding** + **CRT** — and a
consolidated **security audit pass** over the whole RSA surface. The
3.6.3 signer was already constant-time in the exponent and
fault-checked; this resolves the 3.6.3 LOW-1 (blinding) and adds the
~4× CRT speed-up. Signatures are unchanged (deterministic v1.5), so
they still match the external reference byte-for-byte.

### Added

- **Base blinding** (`src/rsa.cyr`) — `s = (m·r^e)^d·r^-1 mod n` with a
  fresh `/dev/urandom` factor `r` per signature, decorrelating the
  secret-exponent modexp's timing/power from the key. Fails closed if
  entropy is unavailable.
- **CRT signing** (`src/rsa.cyr`) — Garner recombination (sign mod p
  and mod q with the constant-time Montgomery ladder, then combine);
  ~4× over the full-width modexp. The existing verify-after-sign
  (Bellcore) guard covers the CRT fault surface; a full-width fallback
  remains for keys without CRT parameters.
- **`bn_modinv`** (`src/bignum.cyr`) — modular inverse via binary
  inversion (odd modulus), plus `bn_add_assign` / `bn_shr1` /
  `bn_is_one`. Used for the blinding factor's inverse and CRT recombine.
  Non-constant-time (only ever applied to the ephemeral random `r`).
- **Tests** — `tests/tcyr/bignum.tcyr` (+5: `bn_modinv` self-check
  `r·r^-1 ≡ 1 mod n` at 256/2048-bit + the non-coprime `-1` path).
  `rsa.tcyr` signing now exercises the blinded + CRT path (still
  matching the Python reference). Suite 50 files / 1334 assertions.

### Security

- Consolidated audit `docs/audit/2026-06-03-3.6.4-rsa-hardening-audit.md`
  over the full RSA surface (verify + keys + sign): secret-exponent
  modexps are CT Montgomery ladders, now blinded; verify-after-sign
  guards the CRT fault surface; `bn_modinv` non-CT only on the
  ephemeral `r`. **3.6.3 LOW-1 (base blinding) resolved.** A real bug
  was caught and fixed: `bn_modinv` looped forever on non-coprime input
  (`u→0`) — now guarded to return -1. 0 CRITICAL / HIGH / MEDIUM / LOW.

### Changed

- **Dist regenerated** — `dist/sigil.cyr` picks up the hardened signer
  + `bn_modinv`; `cyrius doc --check` 0 undocumented.

## [3.6.3] — 2026-06-03

RSA key parsing + PKCS#1 v1.5 **signing**. Second RSA bite of the
cyrius native-TLS arc. The sign-path **hardening (CRT + base blinding)
and a dedicated security audit pass are 3.6.4** — what ships here is a
correct, constant-time-in-the-exponent, fault-checked signer.

### Added

- **`rsa_pubkey_from_der`** (`src/rsa.cyr`) — parse an RSA public key
  from a bare PKCS#1 `RSAPublicKey` or an X.509 SubjectPublicKeyInfo
  (rsaEncryption). RSA verify now works straight off a cert/TLS key.
- **`rsa_privkey_from_der`** (`src/rsa.cyr`) — parse PKCS#1
  `RSAPrivateKey` (RFC 8017 §A.1.2) or PKCS#8 into an `RSAK` struct
  (n, e, d, p, q, dp, dq, qinv). Both parsers reuse the audited
  `der_walk` from `src/x509.cyr`.
- **`bn_mont_modexp`** (`src/bignum.cyr`) — constant-time Montgomery
  (CIOS) modular exponentiation for the secret exponent: square-and-
  multiply-always over a fixed bit width with a constant-time select,
  so timing/control-flow don't depend on the exponent bits. Odd
  modulus required (RSA n/p/q). KAT-validated equal to the schoolbook
  `bn_modexp` at 256-bit and 2048-bit.
- **`rsa_pkcs1v15_sign_sha256` / `_sha384`** (`src/rsa.cyr`) —
  RSASSA-PKCS1-v1.5 (RFC 8017 §8.2.1): `s = m^d mod n` via the CT
  ladder, with **verify-after-sign** (recompute `s^e mod n`, refuse to
  emit unless it equals `m` — the Bellcore fault guard). The
  EMSA-PKCS1-v1.5 encoder is now shared with verify.
- **Tests** — `tests/tcyr/rsa.tcyr` (+21: pubkey/privkey DER parse incl.
  `p·q == n`, deterministic sign matching an independent Python RSA
  reference byte-for-byte for SHA-256/384, sign→verify roundtrips) and
  `tests/tcyr/bignum.tcyr` (+3: Montgomery == schoolbook). Suite now 50
  files / 1329 assertions.

### Security

- Per-bite audit `docs/audit/2026-06-03-3.6.3-rsa-keys-sign-audit.md`:
  constant-time secret-exponent modexp; verify-after-sign; bounds-safe
  DER parsing (reused audited walker; magnitude over-length rejected);
  signatures match an external reference. **LOW-1: base blinding
  deferred to 3.6.4** (the signer is CT-in-exponent and fault-checked;
  blinding adds DPA/timing-correlation defense). 0 CRITICAL / HIGH /
  MEDIUM.

### Changed

- **Dist regenerated** — `dist/sigil.cyr` picks up the new RSA + bignum
  surface; `cyrius doc --check` 0 undocumented.
- `src/privkey.cyr` comments refreshed: the RSA DER parser referenced
  as "arrives in 3.5.10" is now `rsa_privkey_from_der` (3.6.3);
  `pem_decode_privkey` still returns the `SIG_PRIVKEY_RSA` sentinel
  (full RSAK-struct integration is a later follow-up).

## [3.6.2] — 2026-06-03

RSA PKCS#1 v1.5 signature **verification** (RFC 8017) — the
load-bearing interop path of the cyrius native-TLS arc's RSA item —
plus the general big-integer / modexp engine it required. Verify only;
RSA key DER parsing, PSS, and signing are subsequent 3.6.x bites.

### Added

- **`src/bignum.cyr`** — general variable-width big integers
  (little-endian i64 limbs, byte-buffer backed): `bn_from_be`/`bn_to_be`,
  `bn_cmp`/`bn_sub_assign`/`bn_shl1`/`bn_bitlen`, schoolbook `bn_mul`
  (reusing stdlib `_mul64`), binary long-division `bn_mod`, and
  left-to-right square-and-multiply `bn_modexp`. sigil's first
  arbitrary-width modular arithmetic (`lib/bigint.cyr` is fixed u256;
  `bigint_ext` is Curve25519-only). **Public-exponent / verify use
  only** — not constant-time, must not be reused for secret exponents
  (sign) without blinding + a CT ladder. Single-threaded (not on the
  batch path), so unbanked.
- **`src/rsa.cyr`** — `rsa_pkcs1v15_verify_sha256` /
  `rsa_pkcs1v15_verify_sha384` (RFC 8017 §8.2.2 / §9.2). Recovers
  `m = s^e mod n` via `bn_modexp`, then **reconstructs the full
  expected** `EM = 00 01 PS 00 DigestInfo H` and compares all `k`
  octets — the robust shape that rejects the PKCS#1 v1.5 forgery class
  (Bleichenbacher'06 / BERserk: garbage-after-hash, short `PS`,
  algorithm substitution). Range-checks `s < n`, exact signature
  length, and the 8-octet minimum `PS`.
- **Tests** — `tests/tcyr/bignum.tcyr` (+6: modexp KATs incl. a full
  RSA-2048-size `s^65537 mod n`, all cross-checked vs Python `pow`;
  serialize round-trip; `base^0`/`0^e` edges) and `tests/tcyr/rsa.tcyr`
  (+6: a real RSA-2048 key with valid SHA-256 / SHA-384 signatures
  accepted, and tamper / wrong-message / wrong-length / hash-mismatch
  all rejected). Suite now 50 files / 1305 assertions.

### Security

- Per-bite audit `docs/audit/2026-06-03-3.6.2-rsa-verify-audit.md`:
  verify operates only on public data (no CT/zeroization obligation);
  full-EM reconstruction defeats the RSA-verify forgery family;
  buffer bounds for RSA ≤ 4096. 0 CRITICAL / HIGH / MEDIUM / LOW.

### Changed

- **Dist regenerated** — `dist/sigil.cyr` now includes
  `src/bignum.cyr` + `src/rsa.cyr`; `cyrius doc --check` 0 undocumented.

## [3.6.1] — 2026-06-03

TLS 1.2 PRF (RFC 5246 §5) for the cyrius native-TLS arc, plus a
toolchain pin bump to cyrius 6.0.53.

### Added

- **`src/tls12_prf.cyr`** — `tls12_prf_sha256` / `tls12_prf_sha384`
  (RFC 5246 §5): `PRF(secret, label, seed) = P_hash(secret, label ||
  seed)` with `A(i) = HMAC(secret, A(i-1))`. Default `P_SHA256` plus
  the `P_SHA384` variant for the SHA-384 suites. Built on the existing
  `hmac_sha256` / `hmac_sha384`; no new hashing primitive. Arbitrary
  output length; `label || seed` capped at 256 bytes (over-cap returns
  0, no truncation). This resolves the "ship-or-decline" TLS 1.2 PRF
  item (cyrius native-TLS arc line item 5) on the **ship** side —
  cyrius can drop its inline PRF and call sigil's.
- **Tests** (`tests/tcyr/tls12_prf.tcyr`, +9 assertions) — the
  canonical IETF TLS 1.2 PRF vectors (P_SHA256 100-byte, P_SHA384
  148-byte), reproduced with a stdlib-only Python `hmac`/`hashlib`
  reference before embedding (SHA-256 matched the published vector
  byte-for-byte); plus truncation prefixes, determinism, and the
  over-cap guard. Suite now 48 files / 1293 assertions.

### Changed

- **Toolchain pin** cyrius 6.0.52 → **6.0.53**. `lib/` snapshot
  re-synced. Deps unchanged (agnosys 1.3.2, sakshi 2.2.6 — both
  already latest).
- **Dist regenerated** — `dist/sigil.cyr` now includes
  `src/tls12_prf.cyr`; `cyrius doc --check` 0 undocumented.

### Security

- Per-bite audit `docs/audit/2026-06-03-3.6.1-tls12-prf-audit.md`:
  buffer bounds (the 256-byte `label||seed` guard precedes both
  `memcpy`s — no OOB), `secret var` zeroization of the derived
  key stream, no secret-dependent control flow. 0 CRITICAL / HIGH /
  MEDIUM / LOW.

## [3.6.0] — 2026-06-03

Parallel batch verify — `sv_verify_batch` drops `_sigil_batch_mutex`
and runs the crypto truly concurrently across worker threads.
**3.42× speedup** at 64 artifacts / 4 workers (422.867 ms → 123.563 ms
vs the `v3.2.0-allocfree` baseline). Also a maintenance bump:
toolchain to cyrius 6.0.52, agnosys 1.3.2, sakshi 2.2.6.

The batch path was parallel since 3.0 but serialised every artifact
behind a mutex, because the crypto primitives' transient working
arrays are static function-scope globals (CLAUDE.md quirk #1), not
stack-locals, and so raced across workers. cyrius 6.0.52 shipped
thread-local storage (`lib/thread_local.cyr`), which unblocks giving
each worker its own private *bank* of every such array — dropping the
mutex with no signature churn.

### Added

- **`src/crypto_scratch.cyr`** — per-thread crypto-scratch bank
  selection over cyrius 6.0.52 TLS. `crypto_bank_set(bank)` assigns a
  worker its lane; `cbank()` returns it (0 on the main/serial path,
  self-installing the main TLS block as a backstop);
  `crypto_tls_main_init()` pre-warms the main thread. `SIGIL_CRYPTO_BANKS
  = 8` lanes (bank 0 = main, 1..workers = batch). Each racing
  `var X[N]` is widened to `[N*8]` and sliced by `cbank()*N`, so
  concurrent workers touch disjoint memory — no offset map, collisions
  impossible by construction.

### Changed

- **Mutex dropped from `sv_verify_batch` / `_batch_worker`** (`src/verify.cyr`).
  Workers are assigned banks 1..workers and the main thread pre-warms
  crypto inits + its TLS block before fan-out (clamped so the bank
  index can never exceed the scratch width).
- **Per-thread banking** of every transient working array on the
  verify call path: `sha256`/`sha512` message schedules, the SHA-NI
  block scratch (`src/sha_ni.cyr`), the Ed25519 field/group/verify
  temporaries (`src/ed25519.cyr`), the `fp_*` / `u512_mod_p` scratch
  (`src/bigint_ext.cyr`, incl. `fp_inv`'s addition chain), and the
  `hash_file_into` file-read buffer + digest (`src/trust.cyr`).
- **`ge_identity` is now alloc-free** — it built `0`/`1` via
  `u256_from` (each `alloc(32)`), which would race on the non-thread-
  safe bump allocator once the mutex is gone. Rewritten as
  `memset` + two stores (also faster).
- **Toolchain pin** cyrius 6.0.14 → **6.0.52**; deps **agnosys 1.2.7 →
  1.3.2**, **sakshi 2.2.5 → 2.2.6**. `lib/` snapshot re-synced.
- **Dist regenerated** — `dist/sigil.cyr` rebuilt (now includes
  `src/crypto_scratch.cyr`).

### Performance

- `sv_verify_batch_64`: **123.563 ms** (was 422.867 ms) — **3.42×** at
  4 workers. `batch_4` 3.50×, `batch_16` 3.39×. `batch_1` (serial)
  6.897 ms — no regression from the per-call `cbank()` read.
  `benches/history.csv` row `v3.6-parallel-crypto`.

### Security

- Race surface enumerated exhaustively and closed; verified by
  `tests/tcyr/batch_parallel.tcyr` mutex-off (35/35 clean runs — the
  first run failed and surfaced the un-banked `fp_inv` /
  `hash_file_into` buffers, both then banked). Constant-time and
  zeroization posture unchanged (banking shifts only data-independent
  base addresses; no secret-material buffer is banked). Audit:
  `docs/audit/2026-06-03-3.6.0-parallel-verify-audit.md`. 0 CRITICAL /
  HIGH / MEDIUM.

## [3.5.9] — 2026-05-28

ECDSA P-256/P-384 signing with RFC 6979 deterministic nonces — issue
line item 3 of the cyrius native-TLS arc. Pairs with the existing
verify path and consumes the private scalars `src/privkey.cyr` (3.5.8)
parses, so cyrius can now sign TLS 1.3 CertificateVerify with an EC
server/client cert. Pure additive surface.

### Added

- **`src/ecdsa_sign.cyr`** — new module:
  - `ecdsa_p256_sign(d, msg, msg_len, sig_out)` /
    `ecdsa_p384_sign(...)` — raw `r‖s` (64 / 96 bytes, big-endian).
    Hashes the message internally (SHA-256 / SHA-384), matching the
    verify entry points.
  - `ecdsa_p256_sign_der` / `ecdsa_p384_sign_der` — DER
    `SEQUENCE { INTEGER r, INTEGER s }` (the TLS 1.3
    CertificateVerify / RFC 8446 §4.2.3 form). Returns the DER byte
    length.
  - RFC 6979 §3.2 deterministic nonce via HMAC_DRBG keyed on the
    curve hash (`hmac_sha256` / `hmac_sha384`) — signing is a pure
    function of (key, message), eliminating the catastrophic
    per-signature RNG dependence. Reuses each curve's mod-n scalar
    arithmetic (`fn_p256_inv`/`fn_p256_mul`, etc.) and `pt_scalarmul`.
  - A carry-correct scalar add-mod-n (the lib `u256_addmod` drops the
    2^256 carry, which is wrong for the P-256/P-384 scalar field
    where `n ≈ 2^256`).
- **Tests** (`tests/tcyr/ecdsa_sign.tcyr`, +20 assertions) — exact
  `(r‖s)` for the RFC 6979 Appendix A.2.5 (P-256/SHA-256) and A.2.6
  (P-384/SHA-384) "sample"/"test" vectors (independently reproduced
  with a stdlib-only Python RFC 6979 implementation before
  embedding), determinism, sign→verify roundtrips (raw + DER), and
  DER structure.
- **Benches** — `ecdsa_p256_sign` (74 ms) + `ecdsa_p384_sign`
  (179 ms) in `tests/bcyr/sigil.bcyr` + `history.csv` row
  `v3.5.9-ecdsa-sign`. (Dominated by the textbook long-division
  reduction; the v3.7 Solinas work improves both.)

### Changed

- **Dist regenerated** — `dist/sigil.cyr` rebuilt;
  `cyrius doc --check` reports **0 undocumented**. Full suite (47
  files, 1284 assertions) green. Toolchain pin unchanged (cyrius
  6.0.14). Audit:
  `docs/audit/2026-05-28-3.5.9-ecdsa-sign-audit.md`.

## [3.5.8] — 2026-05-28

EC + Ed25519 private-key parsers (PEM + DER) — the first half of
issue line item 4
(`docs/development/issues/archive/2026-05-28-cyrius-tls-arc-full-audit.md`),
needed before any TLS server key can come online. Pure additive
surface; the RSA private-key parser is deferred to 3.5.10 (it needs
the bignum/key type that lands with the RSA engine — `pem_decode_privkey`
recognizes the RSA label and returns a dedicated unsupported sentinel
until then).

### Added

- **`src/privkey.cyr`** — new module:
  - `ed25519_privkey_from_der(der, der_len, seed_out)` — PKCS#8 /
    RFC 8410 → 32-byte seed.
  - `ecdsa_p256_privkey_from_der` / `ecdsa_p384_privkey_from_der` —
    SEC1 (RFC 5915) **or** PKCS#8 (RFC 5208) → the private scalar `d`
    as fixed-length big-endian (32 / 48 bytes), matching the byte
    order `ecdsa_p256_verify` / `ecdsa_p384_verify` and the 3.5.9
    sign path consume. The version INTEGER discriminates the
    containers; embedded curve OIDs are full-byte validated.
  - `pem_decode_privkey(pem, pem_len, key_out, key_max, out_algo)` —
    auto-detects the PEM label (`EC PRIVATE KEY` / `PRIVATE KEY` /
    `RSA PRIVATE KEY`) and, for PKCS#8, the algorithm from the algid
    OID. Returns the key byte count (32/48) + a `SIG_PRIVKEY_*` tag,
    or `0 - SIG_PRIVKEY_RSA` for the recognized-but-unsupported RSA
    case. Reuses the base64 decoder + marker search from
    `src/pem.cyr` (no duplication).
- **Tests** (`tests/tcyr/privkey.tcyr`, +33 assertions) — Ed25519
  PKCS#8 end-to-end (seed → derive public key → sign/verify), P-256
  /P-384 SEC1 + PKCS#8 scalar parse, curve/OID/truncation rejection,
  and the PEM layer for all five EC/Ed25519 forms + the RSA sentinel.
  PEM blocks are inlined in the test (the repo `.gitignore` excludes
  `*.pem`, so fixtures can't be committed); each base64 body is the
  same key as the matching DER vector, so the two layers cross-check
  the same keys.

### Changed

- **Dist regenerated** — `dist/sigil.cyr` rebuilt via
  `scripts/regen-dist.sh` with the new module;
  `cyrius doc --check dist/sigil.cyr` reports **0 undocumented**.
  Full suite (46 files, 1264 assertions) green. Toolchain pin
  unchanged (cyrius 6.0.14).

## [3.5.7] — 2026-05-28

AES-128-GCM — first of the five scheduled additions for the cyrius
native-TLS arc (issue
`docs/development/issues/archive/2026-05-28-cyrius-tls-arc-full-audit.md`,
line item 1). `TLS_AES_128_GCM_SHA256` (0x1301) is the RFC 8446 §9.1
**mandatory** TLS 1.3 ciphersuite; this also unblocks the four TLS
1.2 `*_WITH_AES_128_GCM_SHA256` suites. Pure additive public surface
— AES-256-GCM behaviour and signatures are unchanged. Toolchain pin
bumped to cyrius 6.0.14.

### Added

- **AES-128-GCM** (`src/aes_gcm.cyr`, FIPS 197 + NIST SP 800-38D) —
  `aes_128_key_expand(key, round_keys)` (16-byte key → 176-byte /
  11-key schedule, Nk=4 / Nr=10), `aes_128_gcm_encrypt` /
  `aes_128_gcm_decrypt` mirroring the AES-256 surface byte-for-byte.
  AES-128 differs from AES-256 only in the key schedule and round
  count; the block transform, GHASH, CTR mode, and GCM framing are
  shared and now parametrized on the round count.
- **AES-128 AES-NI path** (`src/aes_ni.cyr`) —
  `aes128_encrypt_block_ni` (10-round AESENC/AESENCLAST pipeline
  over the 11-key schedule). The boot self-test now validates
  **both** the AES-256 (FIPS 197 §C.3) and AES-128 (§C.1) NI vectors
  before going live; either diverging routes both key sizes to the
  software path.
- **Tests** (`tests/tcyr/aes128_gcm.tcyr`, +15 assertions) — the
  canonical GCM AES-128 known-answer vectors (McGrew & Viega / NIST
  Test Cases 1–4: empty, single-block, 4-block, and AAD +
  partial-final-block), plus a decrypt roundtrip, a one-bit
  tag-flip rejection with the AEAD no-plaintext-leak check, and an
  empty-message roundtrip.

### Changed

- **Block-encrypt + GCM driver parametrized on round count** — the
  software block transform (`_aes_encrypt_block_sw(…, nr)`), CTR
  helper, and GCM encrypt/decrypt drivers now take an `nr` parameter
  (14 = AES-256, 10 = AES-128); the public `aes_gcm_encrypt` /
  `aes_gcm_decrypt` are thin wrappers fixing `nr = 14`. No behaviour
  change to the AES-256 path (15-assertion `aes_gcm.tcyr` + 5-assertion
  `aes_ni.tcyr` suites unchanged and green).
- **Toolchain pin** — cyrius `6.0.12` → `6.0.14`
  (`cyrius.cyml [package].cyrius`). Full suite (45 files, 1231
  assertions) green; clean build clean.
- **Dist regenerated** — `dist/sigil.cyr` rebuilt via
  `scripts/regen-dist.sh`; `cyrius doc --check dist/sigil.cyr`
  reports **0 undocumented**.

## [3.5.6] — 2026-05-28

HMAC-SHA384 + HKDF-SHA384 — a forcing-function addition for the
cyrius native TLS 1.3 arc. Cyrius held its v6.0.13 (Mini-arc A.4,
TLS 1.3 key schedule) pending these primitives: the
`TLS_AES_256_GCM_SHA384` (0x1302) ciphersuite derives its RFC 8446
§7.1 key schedule off HKDF-SHA384, which sigil did not yet expose
(only the SHA-256 variants shipped). Pure additive public surface —
no breakage, no removal. Toolchain pin bumped to cyrius 6.0.12.

### Added

- **HMAC-SHA384** (`src/hmac_sha384.cyr`, FIPS 198-1 / RFC 4231 §3)
  — `hmac_sha384(key, key_len, msg, msg_len, out48)`. Standard
  ipad/opad construction over SHA-384's **128-byte block** and
  **48-byte digest** (NOT 64/32 — every size constant cascades from
  the larger block; keys > 128 bytes are SHA-384-hashed first).
  K′/ipad/opad scratch are `secret var`, zeroized on return.
- **HKDF-SHA384** (`src/hkdf_sha384.cyr`, RFC 5869 over HMAC-SHA384)
  — `hkdf_extract_sha384` / `hkdf_expand_sha384` / `hkdf_sha384`
  (combined one-shot). HashLen = 48, max OKM = 255×48 = **12240
  bytes**. Empty salt → 48 zero bytes (§2.2); PRK + every HMAC
  intermediate zeroized; loop count derived from public `out_len`
  (no branch on secret data). Mirrors `src/hkdf.cyr`'s structure
  and the global-scratch discipline.
- **Tests** (`tests/tcyr/hkdf_sha384.tcyr`, +19 assertions) — RFC
  4231 §4 HMAC-SHA384 Test Cases 1–4, 6, 7 (TC6/TC7 exercise the
  >128-byte key-hash path; TC5 truncation omitted as sigil emits
  the full tag), plus three HKDF-SHA384 vectors cross-verified
  against Python `hmac`/`hashlib` **and** `openssl kdf -kdfopt
  digest:SHA384 … HKDF`, plus the 255×48 cap and zero-length edges.

### Changed

- **Toolchain pin** — cyrius `6.0.3` → `6.0.12`
  (`cyrius.cyml [package].cyrius`). Full suite (44 files, 1216
  assertions) green; clean build clean.
- **Dist regenerated** — `dist/sigil.cyr` rebuilt via
  `scripts/regen-dist.sh` with the two new modules;
  `cyrius doc --check dist/sigil.cyr` reports **0 undocumented**.

## [3.5.5] — 2026-05-27

Documentation pass on the consumer-facing bundle API — a
prerequisite for upstreaming sigil into the main Cyrius language.
No source-logic changes; doc comments only.

### Changed

- **Doc-comment coverage** — `cyrius doc --check dist/sigil.cyr`
  went from **76 undocumented → 0** (88 public functions, all
  documented). Added concise doc comments immediately above every
  previously-undocumented public function the bundle doc-checker
  surfaces, across seven modules:
  - `src/types.cyr` (49) — enum-name helpers, `TrustPolicy` /
    `TrustCheck` / `TrustedArtifact` / `VerificationResult` /
    `SigilStats` constructors and field accessors.
  - `src/sha256.cyr` (14) — FIPS 180-4 round helpers (`rotr32`,
    `shr32`, `Ch`/`Maj`/`Σ`/`σ`), `sha256_global_init`, the
    streaming `init`/`transform`/`update`/`finalize`, and the
    one-shot `sha256`.
  - `src/error.cyr` (6) — `sigil_is_ok`/`is_err`, `sigil_err`
    constructor + accessors + free.
  - `src/hex.cyr` (3) — `hex_encode`, `sha256_hex`, `sha512_hex`.
  - `src/hkdf.cyr` (2) — `hkdf_extract`, `hkdf_expand` (rich
    RFC 5869 blocks already present; the blank line separating them
    from `fn` was bridged so the checker associates them).
  - `src/hmac.cyr` (1) — `hmac_sha256`.
  - `src/sha_ni.cyr` (1) — `sha_ni_available`.
- **Dist regenerated** — `dist/sigil.cyr` rebuilt via
  `scripts/regen-dist.sh` so the bundle carries the new doc
  comments and the `3.5.5` version header.

### Verification

Full suite **1197 assertions / 0 failures** (43 `.tcyr` files,
unchanged — no test surface touched); smoke build clean;
`cyrius doc --check dist/sigil.cyr` reports 0 undocumented (exit 0).

## [3.5.4] — 2026-05-27

Closeout of the **3.5 cycle** — the last patch before 3.6.0. No
source changes: a P(-1) Scaffold Hardening / Closeout pass per
CLAUDE.md.

### Changed

- **Audit consolidation** — the four per-bite audit docs
  (`2026-05-27-3.5.{0,1,2,3}-audit.md`) are merged into a single
  arc audit `docs/audit/2026-05-27-3.5-arc-audit.md`; references in
  `state.md` / `roadmap.md` repointed.
- **Benchmarks** — `tests/bcyr/sigil.bcyr` gained ChaCha20 /
  Poly1305 / AEAD / X25519 cases; `benches/history.csv` row
  `v3.5.4-modern-crypto` (chacha20_xor_1kb 43 µs, poly1305_mac_1kb
  3 µs, chacha20poly1305_encrypt_1kb 52 µs, x25519_base 2.965 ms).
  Notable: the AEAD is ~13× faster than AES-256-GCM at 1 KB on the
  dev host (AES-GCM's bit-by-bit GHASH dominates).
- **Docs** — `doc-health.md` refreshed for the arc; `sources.md`,
  `architecture/overview.md` module map, and ADR 0001/0003
  cycle-renumber amendments synced.

### Closeout verification

Full suite **1197 assertions / 0 failures**; clean-from-scratch
build OK; `cyrlint` gate green; security re-scan clean; the 3.5 arc
is purely additive so consumers stay API-compatible. Full checklist
in the arc audit.

## [3.5.3] — 2026-05-27

Closes the **3.5 cycle — modern AEAD + key agreement primitives**.
X25519 completes the pure-Cyrius TLS 1.3 `ChaCha20-Poly1305 +
X25519` suite — cipher (3.5.1), AEAD (3.5.2), MAC (3.5.0), and now
key agreement are all sigil-native.

### Added

- **X25519 key agreement (RFC 7748)** — `src/x25519.cyr`: `x25519`
  (scalar·u) + `x25519_base` (scalar·9 public-key derivation).
  Montgomery ladder reusing the Curve25519 field arithmetic in
  `src/bigint_ext.cyr` (`fp_*`, mod 2^255−19); constant-time
  `cswap`; RFC 7748 scalar clamp. All ladder state lives in one
  `secret var` scratch block, zeroized on return. Tests
  (`tests/tcyr/x25519.tcyr`, +6): §5.2 vectors 1-2 and §6.1
  Diffie-Hellman (public-key derivation + both-sides shared
  secret).

## [3.5.2] — 2026-05-27

The 3.5 cycle's third bite — the ChaCha20-Poly1305 AEAD, composing
the 3.5.1 cipher with the 3.5.0 MAC into TLS 1.3's
`TLS_CHACHA20_POLY1305_SHA256` construction.

### Added

- **ChaCha20-Poly1305 AEAD (RFC 8439 §2.8)** —
  `src/chacha20poly1305.cyr`: `chacha20poly1305_encrypt` +
  `chacha20poly1305_decrypt`. Poly1305 one-time key derived from
  the counter-0 ChaCha20 block; ciphertext from counter 1; tag over
  `aad || pad16 || ct || pad16 || le64(aad_len) || le64(ct_len)`.
  Decrypt verifies the tag in constant time (`ct_eq_bytes`) before
  releasing plaintext, returning `ERR_INTEGRITY_MISMATCH` on
  mismatch — same AEAD contract and return shape as
  `aes_gcm_decrypt`. Tests (`tests/tcyr/chacha20poly1305.tcyr`,
  +5): §2.8.2 vector (ciphertext + tag), round-trip, tamper-reject.

## [3.5.1] — 2026-05-27

The 3.5 cycle's second bite — the ChaCha20 stream cipher, the
prerequisite for the ChaCha20-Poly1305 AEAD. Validated against the
RFC 8439 block-function and encryption test vectors.

### Added

- **ChaCha20 stream cipher (RFC 8439 §2.3 / §2.4)** —
  `src/chacha20.cyr`: `chacha20_block` (one 64-byte keystream
  block) + `chacha20_xor` (encrypt/decrypt with per-block counter
  increment). 20-round ARX permutation in 32-bit-word arithmetic.
  RFC 8439 §2.4 usage cap documented in the module (≤ 256 GiB per
  key/nonce — the 32-bit counter wraps beyond that). Tests
  (`tests/tcyr/chacha20.tcyr`, +3): §2.3.2 keystream vector, §2.4.2
  "sunscreen" ciphertext, encrypt/decrypt round-trip.

## [3.5.0] — 2026-05-27

Opens the **3.5 cycle — modern AEAD + key agreement primitives**.
The cyrius v6.2.x native-TLS arc needs a pure-Cyrius TLS 1.3
`ChaCha20-Poly1305 + X25519` suite (a bare-metal AGNOS kernel has
no `libssl.so.3` to dlopen). Poly1305 is the MAC half and has no
dependency on ChaCha20 or TLS, so it ships first, standalone; the
ChaCha20 stream cipher, the AEAD composition, and X25519 stay
gated on the native-TLS slot (see `docs/development/roadmap.md`).

### Added

- **Poly1305 one-time MAC (RFC 8439 §2.5)** — `src/poly1305.cyr`:
  - `poly1305_mac(key, msg, msg_len, out)` — 16-byte tag over a
    message under a 32-byte one-time key.
  - `poly1305_verify(key, msg, msg_len, tag)` — recompute-and-
    compare in constant time via the stdlib `ct_eq_bytes`.
  - Implemented in the 26-bit-limb (`poly1305-donna`) form: every
    intermediate product stays below 2^59, so the whole reduction
    mod 2^130−5 runs in signed i64 with no 128-bit arithmetic
    path. The final freeze is **constant-time** (mask-select, no
    branch on the key-derived accumulator) per sigil's
    constant-time-on-secret-data rule.
  - **One-time-key contract** documented in the module header:
    unlike HMAC, a Poly1305 key must never authenticate two
    distinct messages (RFC 8439 §2.6). For the AEAD the one-time
    key is derived fresh from the ChaCha20 keystream per nonce.
  - Tests (`tests/tcyr/poly1305.tcyr`, +5 assertions): RFC 8439
    §2.5.2 canonical worked example (exercises full + partial
    blocks and the carry chain), RFC 8439 A.3 #1 all-zero vector,
    the r=0 → tag=s property, and verify accept/reject.

### Changed

- **Cyrius toolchain pin bumped `6.0.1` → `6.0.3`** across
  `cyrius.cyml` and CI (`.github/workflows/ci.yml`). Clears the
  cycc-6.0.3 vs pin-6.0.1 toolchain-drift warning. No source
  impact; full suite green.
- **Roadmap restructure** — the v3.5 slot is now the AEAD +
  key-agreement cycle (above); the prior parallel-verify cycle
  slid to v3.6 and the perf-tuning / Solinas cycle to v3.7. The
  earlier backlog note that claimed "Poly1305 already ships" was
  corrected — it did not; only a descriptive comment existed in
  `src/aes_gcm.cyr`.

## [3.4.3] — 2026-05-23

`secret var` adoption pass on the AES-GCM AEAD path. Twelve
stack-local secret buffers in `src/aes_gcm.cyr` (GHASH H subkey,
GHASH running state, AES-CTR keystream, encrypt/decrypt tag, and
the inner GHASH multiplication scratch) move from `var X[N];` +
explicit end-of-function `memset(&X, 0, N)` to `secret var X[N];`
(Cyrius 5.3.5+). The compiler now emits zeroization for every
return path including early errors — the prior shape only zeroed
on the happy path. No functional change; spec-tests unchanged at
1178/0.

This is the in-place "land when an adjacent edit touches the
module" backlog item from the 3.4.1 audit follow-up list. Closure
target was originally "land in-place"; bundled here as a focused
defense-in-depth patch ahead of the 3.5 / 3.6 cycles (still gated
on forcing functions per roadmap).

### Changed

- **`src/aes_gcm.cyr` — 12 stack-local conversions to `secret var`:**
  - `_ghash_mul`: `v[16]` (working copy of H subkey).
  - `_ghash_update`: `block[16]` (plaintext/ciphertext scratch),
    `scratch[16]`, `scratch2[16]` (GHASH multiplication output).
  - `_aes_gcm_ctr_xor`: `ks[16]` (AES-CTR keystream block —
    leakage recovers plaintext).
  - `aes_gcm_encrypt`: `h[16]` (GHASH subkey), `y[16]` (GHASH
    state), `s[16]` (AES_K(J0) for tag).
  - `aes_gcm_decrypt`: `h[16]`, `y[16]`, `s[16]`,
    `expected_tag[16]`.

  Heap-allocated `round_keys` (240 B `fl_alloc`) keeps its
  explicit `memset` + `fl_free` — `secret var` is stack-scope
  only. IV / counter / length / constant-zero blocks
  (`j0`, `counter`, `len_block`, `zero_block`) are not key
  material and keep their explicit end-`memset` calls as
  defense-in-depth — applying the `secret var` keyword to
  non-secret values would dilute its semantic.

### Security

- Closes the "secret var ambient adoption" backlog item from the
  3.4.1 roadmap. The prior end-of-function `memset` pattern
  zeroed buffers only on the happy-path return; with `secret
  var`, the compiler emits zeroization on every return including
  early-exit error paths (e.g. the `aad_len < 0` /
  `pt_len < 0` validation rejects in encrypt/decrypt — which
  previously left whatever stack content was already present).
- Audit pass at `docs/audit/2026-05-23-3.4.3-audit.md`. Zero
  CRITICAL / HIGH / MEDIUM / LOW findings; seven LOW findings
  from prior cycles (bump-allocator lifetime) carry forward to
  3.6 unchanged.

### Performance

- `aes_gcm_encrypt_1kb` 716 µs → 723 µs (+1.0%).
- `aes_gcm_decrypt_1kb_valid` 715 µs → 729 µs (+2.0%).
- `aes_gcm_decrypt_1kb_forged` 720 µs → 730 µs (+1.4%).

  Deltas are run-to-run noise plus a small real cost from the
  compiler-emitted zeroization on return. Within tolerance for
  the security gain. Numbers logged to `benches/history.csv` as
  `v3.4.3-secret-var-aesgcm`.

## [3.4.2] — 2026-05-22

Packaging-fix release. `dist/sigil.cyr` (sigil's bundled
single-file distribution) had drifted ten module additions
behind the source tree — frozen at 3.2.0-era content since the
upstream `cyrius distlib` subcommand was retired. This release
regenerates the bundle from the current `cyrius.cyml [lib].modules`
list and ships `scripts/regen-dist.sh` to replace the retired
cyrius subcommand going forward. Bundles the 2026-05-22 doc-tree
restructure as ride-along so the documentation ledger gets a
released-version timestamp.

### Fixed

- **`dist/sigil.cyr` — regenerated against current source tree.**
  The bundled distribution was missing every module added since
  3.2.0:
  - `ecdsa_p256.cyr` (3.2.1) — ECDSA P-256 verify
  - `x509.cyr` (3.2.2) — minimal X.509 cert parser + chain walker
  - `sgx.cyr` (3.2.3) — Intel SGX DCAP v3 quote verify
  - `sha384.cyr`, `ecdsa_p384.cyr`, `sev_snp.cyr` (3.2.4)
  - `tdx.cyr` (3.2.5) — Intel TDX v4 TD-quote verify
  - `seal.cyr` (3.2.6) — SGX sealing-key derivation
  - `pem.cyr` (3.4.0) — RFC 4648 base64 + PEM block decoder
  - And by composition all three of the 3.4 cycle's
    `*_verify_full` end-to-end orchestrators (which depend on
    `pem.cyr` + `x509.cyr` + `ecdsa_*.cyr`).

  Bundle grew from 9,457 → 14,086 lines. Consumers building
  against `dist/sigil.cyr` rather than including `src/lib.cyr`
  against a sibling checkout now see the full 3.4.x public API
  surface. First-party AGNOS consumers (daimon, kavach, ark,
  …) build against `src/lib.cyr` directly and were unaffected.

### Added

- **`scripts/regen-dist.sh`** — replaces the retired `cyrius
  distlib` subcommand. Concatenates `cyrius.cyml [lib].modules`
  in source-include order into `dist/sigil.cyr` with the prior
  bundle's header + section-separator format preserved. Re-run
  whenever `[lib].modules` changes or a listed module needs
  its update to land in the dist bundle.

### Changed

- **`cyrius.cyml [lib].modules`** — added `src/pem.cyr` (was
  missing from the list, which was the proximate cause of the
  3.4.x portion of the dist drift). Added a test-layout
  comment block documenting sigil's per-module `.tcyr` pattern
  vs. the agnosticos-standard single `src/test.cyr` shape.

### Documentation

The 2026-05-22 doc-tree sweep moves under this release rather
than waiting for the next 3.x minor. Per Keep a Changelog,
patch releases can carry documentation changes; bundling here
gives `docs/doc-health.md` a released-version timestamp.

- **Tree restructured** to match agnosticos
  [first-party-documentation](https://github.com/MacCracken/agnosticos/blob/main/docs/development/planning/first-party-documentation.md)
  conventions:
  - **New**: `docs/development/state.md` — live state snapshot
    (version, test counts, consumers, audit floor); refreshed
    every release. Replaces the volatile content previously
    inlined in `CLAUDE.md`.
  - **New**: `docs/adr/` — architecture decision records.
    Seeded with `README.md`, `template.md`, and three ADRs
    documenting the `_sigil_batch_mutex` retention (0001),
    the ML-DSA cmdline gate (0002), and the bump-alloc-drift
    deferral to 3.6 (0003).
  - **New**: `docs/architecture/README.md` — ADR-sibling
    index for non-obvious code invariants. Numbered notes
    deferred to first grep-from-the-wild promotion.
  - **New**: `docs/sources.md` — consolidated RFC / FIPS /
    NIST / Intel SGX / AMD SEV-SNP citation index for every
    crypto primitive. Required for domain crates per
    first-party-standards.
  - **New**: `docs/doc-health.md` — fresh / stale / archive
    ledger across the doc tree. Refreshed in place when docs
    are touched.
- `CLAUDE.md` restructured to match agnosticos
  `example_claude.md` template (durable rules only; volatile
  state moved to `state.md`; fixed planning-doc link from
  `applications/` → `planning/`).
- `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and
  `docs/architecture/overview.md` rewritten against the
  current 3.4.x surface (added ECDSA P-256/P-384, AES-GCM,
  HKDF, SHA-384, ML-DSA, X.509, PEM, SGX/TDX/SEV-SNP, seal).
- `docs/development/roadmap.md` — trimmed renumber breadcrumbs
  from the 3.4 ship; bumped LOW-finding count to 7 across the
  3.2.x and 3.4.x cycles.

### Security

- Audit pass at `docs/audit/2026-05-22-3.4.2-audit.md`. Zero
  CRITICAL / HIGH / MEDIUM / LOW findings on the source tree
  (unchanged from 3.4.1). Two INFO findings document the
  packaging-flow gap that allowed the dist drift to accumulate
  (root cause: retired `cyrius distlib` subcommand) and the
  candidate programmatic gate (module-list drift check at
  closeout) that would have caught it earlier.

## [3.4.1] — 2026-05-22

SEV-SNP attestation completion. Closes the explicit gap deferred
from 3.4.0: the AMD VCEK leaf in a SEV-SNP cert chain holds a
P-384 pubkey that sigil's prior x509 parser (P-256-only) could
not extract. 3.4.1 extends x509 SPKI parsing to dispatch on the
curve OID (prime256v1 OR secp384r1), tracks per-cert curve and
pubkey width, and ships `snp_report_verify_full` to match the
`*_verify_full` shape that SGX and TDX got in 3.4.0.

### Added

- **x509 P-384 SPKI extraction.** `src/x509.cyr` accepts
  either `id-ecPublicKey + prime256v1` (existing, 64-byte
  pubkey) or `id-ecPublicKey + secp384r1` (NEW, 96-byte
  pubkey). On-curve validation dispatches to the matching
  curve primitive (`pt_is_on_curve` for P-256,
  `pt_p384_is_on_curve` for P-384). New `secp384r1` OID
  constant (1.3.132.0.34 → DER `06 05 2B 81 04 00 22`). New
  accessors `x509_cert_curve(c)` and `x509_cert_pubkey_len(c)`.
  New constants `X509_CURVE_P256` (= 1) and `X509_CURVE_P384`
  (= 2).
- **`snp_report_verify_full(report, vcek_chain_pem,
  vcek_chain_pem_len, ark_root_der, ark_root_der_len,
  now_unix)`.** End-to-end SEV-SNP verify. Composes
  `pem_decode_certs` → `x509_parse` (per cert + ARK root) →
  drop self-issued top → `x509_verify_chain` anchored on
  caller's root → curve gate (leaf must be P-384, pubkey_len
  must be 96) → `snp_report_verify` against the 96-byte VCEK
  pubkey. 11-assertion test surface
  (`tests/tcyr/snp_verify_full.tcyr`) covers happy path,
  wrong-root rejection, malformed inputs, tamper rejection,
  and the wrong-curve-leaf guard.
- **P-384 cert parsing tests.** New
  `tests/tcyr/x509_p384.tcyr` (12 assertions) covers SPKI
  extraction against a real P-384 cert, chain walk under a
  P-256 root, and the mixed-curve guard that rejects P-384
  issuers.

### Changed

- **`X509Cert` struct layout.** The pubkey slot at offset +96
  expanded from 64 to 96 bytes. Subsequent fields shifted +32:
  `sig_algo` +160 → +192, `sig_off` +168 → +200, `sig_len`
  +176 → +208, `is_ca` +184 → +216, `path_len` +192 → +224.
  New fields: `curve` at +232, `pubkey_len` at +240. The
  reserved tail shrinks from 56 to 8 bytes. All accessors and
  setters updated; no public-API behavior change for P-256
  consumers.
- **`_x509_verify_link` curve gate.** Issuer cert must have
  `curve == X509_CURVE_P256` — chain-link signatures remain
  ECDSA-SHA256, and `ecdsa_p256_verify` only understands
  64-byte pubkeys. A P-384 issuer is rejected explicitly
  (would otherwise silently consume the lower 64 bytes of the
  96-byte pubkey slot and produce a wrong verify result). The
  LEAF may still be P-384; this restriction applies only to
  certs that sign a subsequent link.
- **`tests/tcyr/sev_snp.tcyr` includes.** Added `src/x509.cyr`
  and `src/pem.cyr` to the test's include list — required by
  the new `snp_report_verify_full` surface in `sev_snp.cyr`.

### Scope cuts (documented, not deferred)

- **Chain-link signature verify remains ECDSA-SHA256 only.**
  P-384 chain links (P-384 issuer signing a child) are
  rejected. Real AMD VCEK chains use RSA at the ARK/ASK links
  and ECDSA-P-384-SHA256 at the VCEK level — neither is
  walkable by sigil's x509 today. Real-deployment consumers
  must pre-walk ARK → ASK externally and hand sigil only the
  ASK → VCEK fragment (or skip the chain walk entirely and
  use `snp_report_verify` against a caller-validated VCEK
  pubkey).

### Security

- Audit pass at `docs/audit/2026-05-22-3.4.1-audit.md`. Zero
  CRITICAL / HIGH / MEDIUM findings. One NEW LOW
  (`_snp_v_init` joins the existing six bump-alloc LOWs;
  closure at 3.6 with the unified `_into` API). Three INFO
  findings document the mixed-curve restriction, in-quote ARK
  treatment, and the X509Cert struct footprint approaching
  saturation (~248 of 256 bytes used).

## [3.4.0] — 2026-05-22

TEE attestation completion. Closes the per-piece API gap from
the 3.2.x arc: a downstream consumer (kavach attestation backend,
ark publisher) can now call a single `*_verify_full` entry point
on an SGX or TDX quote, pass in the Intel SGX Root CA, and get an
end-to-end yes/no answer that walks the embedded PEM PCK chain,
verifies it against the trust anchor, extracts the leaf pubkey,
and chains into the three internal attestation signature checks.

### Added

- **`src/pem.cyr` — minimal PEM cert decoder.** New module
  (~245 LoC) exposing `pem_decode_certs(pem, pem_len, out_chain,
  max_certs)` and an `_into` variant
  `pem_decode_certs_into(pem, pem_len, out_chain, max_certs,
  der_pool, der_pool_size)` for caller-provided scratch. Decodes
  one or more `-----BEGIN CERTIFICATE----- ... -----END
  CERTIFICATE-----` PEM blocks (RFC 4648 §4 base64, whitespace
  skipped, padding-as-end-marker only). Output is a contiguous
  array of `(der_ptr, der_len)` 16-byte entries pointing into
  the DER pool. All bounds checked at every step — attacker-
  controlled input. 39-assertion test surface
  (`tests/tcyr/pem.tcyr`) covers happy paths, padding variants,
  multi-cert chains, whitespace tolerance, malformed input
  rejection, and round-trip through `x509_verify_chain` against
  the existing x509 test root+leaf fixtures.
- **`sgx_quote_verify_full(quote, root_ca_der, root_ca_der_len,
  now_unix)`.** End-to-end SGX DCAP v3 quote verify. Pipeline:
  validates `cert_data_type == 5` (PCK PEM); decodes the PEM
  chain via `pem_decode_certs`; parses each cert + the caller's
  root anchor via `x509_parse`; drops the self-issued top-of-
  chain if present (the embedded Intel SGX Root copy — trust is
  anchored on the CALLER's `root_ca_der`); walks the chain via
  `x509_verify_chain`; extracts the PCK pubkey from the leaf;
  chains into `sgx_quote_verify_with_pck` for the three internal
  sig checks (PCK→QE-report, AK binding, AK→quote-body). 11-
  assertion test surface (`tests/tcyr/sgx_verify_full.tcyr`)
  covers happy path, cert_data_type mismatch, time-window
  rejection, wrong-root rejection, malformed-root rejection,
  and quote-body tamper.
- **`tdx_quote_verify_full(quote, root_ca_der, root_ca_der_len,
  now_unix)`.** Structurally identical to SGX (TDX shares the
  Intel PCK cert chain). Dispatches internally on `att_key_type`
  for the P-256 vs P-384 AK verification path. 16-assertion
  test surface (`tests/tcyr/tdx_verify_full.tcyr`) covers both
  att_key_type variants happy path + the cross-cutting failure
  modes.
- **TDX `att_key_type = 3` (ECDSA P-384 / SHA-384) support.**
  Parser dispatches per-variant on field widths
  (`tdx_quote_ak_size` and `tdx_quote_ecdsa_sig_size`
  accessors): AK and ECDSA sig grow from 64 B to 96 B each for
  type=3; the QE report's own signature stays 64 B (Intel PCK
  is P-256 across all variants). Verify orchestrator dispatches
  on `att_key_type`:
  - AK binding hash: `sha256` for type=2 (full 32 B digest),
    `sha384` for type=3 (lower 32 B of the 48 B digest, per
    Intel TDX 1.5 spec — the report_data slot is 64 B with
    upper 32 B required-zero).
  - AK→quote-body signature: `ecdsa_p256_verify` for type=2,
    `ecdsa_p384_verify` for type=3.
  P-256 fixture path remains byte-identical to 3.2.5; the new
  P-384 fixture exercises the new path end-to-end.

### Changed

- **`src/tdx.cyr` — verify scratch enlargement.**
  `_tdxv_binding_input` from 65600 → 65632 bytes (holds the
  larger P-384 AK plus max-len qe_auth_data);
  `_tdxv_binding_hash` from 32 → 48 bytes (full SHA-384 digest
  buffer; only the lower 32 B are compared against
  `qe_report.report_data[0:32]`).
- **`src/lib.cyr` — include `src/pem.cyr`** between `x509.cyr`
  and `sgx.cyr` (the consumer modules).

### Deferred

- **`snp_report_verify_full`** carries forward to a future
  cycle. AMD's real VCEK leaf cert holds a 96-byte P-384
  pubkey, which sigil's x509 parser (P-256-only SPKI today)
  cannot extract. Closure depends on extending `x509.cyr` to
  parse `secp384r1` `id-ecPublicKey` SPKIs and tracking
  per-cert pubkey-width; that's its own scope item. Sigil's
  per-piece API (`snp_report_parse` +
  `snp_report_verify(report, vcek_pk)`) remains the supported
  integration shape — callers handle their own X.509 chain
  walk via whatever PKI surface fits AMD's chain (real chains
  use RSA at the ARK/ASK links, also out of sigil's current
  x509 scope).

### Security

- Audit pass at `docs/audit/2026-05-22-3.4.0-audit.md`. Zero
  CRITICAL / HIGH / MEDIUM findings across ~485 lines of new
  code in `pem.cyr` + the wrappers + the TDX P-384 dispatch.
- Two LOW findings: bump-allocator lifetime in `*_verify_full`
  (LOW-1) and `_pem_init` (LOW-2) — the same shape as the
  3.2.x arc's four LOWs; all four close together at 3.6 with
  the unified `_into` API.
- Four INFO findings document scope cuts (SEV-SNP deferred,
  in-quote root cert treatment, P-384 binding hash truncation,
  chain-order assumption).

### Roadmap renumber

The original 3.4 cycle (parallel verify scratch refactor) and
3.5 cycle (TEE completion) were swap-sequenced because:
- 3.4-parallel had a "sequencing decision: open when forcing
  function arrives" caveat and no consumer has surfaced.
- 3.5-TEE had a similar caveat but the kavach integration
  pressure has been present in spirit (closes the per-piece
  API gap from the 3.2.x arc). Opened in this session.

Post-renumber: 3.4 ships TEE completion (this entry); the
parallel-verify work moves to roadmap "Road to v3.5" with its
existing sequencing caveat. 3.6 perf tuning unchanged.

## [3.3.0] — 2026-05-22

Cleanup / refactor cycle. The original 3.3 goal — drop
`_sigil_batch_mutex` by moving crypto-module working state to
per-call scratch — was investigated, refactored, and **deferred
to 3.4** when a load-bearing cyrius semantic surfaced. The
refactor itself shipped (net **−190 LOC across 7 modules**) and
captures the discovery so 3.4 can be designed correctly.

### Changed

- **`src/sha256.cyr`, `src/sha512.cyr`, `src/ed25519.cyr`,
  `src/aes_gcm.cyr`, `src/bigint_ext.cyr`, `src/sha_ni.cyr` —
  per-call working state.** Explicit named module globals
  (`_sha_a..h`, `_sha_t1/t2`, `_sha_i`, `_sha256_W`, `_sha512_W`,
  `_s5_*`, `_ga_*`, `_gd_*`, `_gsm_*`, `_gts_*`, `_gsb_*`,
  `_bt_*`, `_gcomp_*`, `_gdc_*`, `_scma_*`, `_kp_*`, `_sign_*`,
  `_ver_*`, `_mod_*`, `_mf_*`, `_fp_pow_*`, `_fpi_*`, `_aes_state`,
  `_aes_tmp`) replaced with in-function `var X[N]` array
  declarations. Read-only init tables (`_ed_d`, `_ed_2d`,
  `_ed_B`, `_ed_B_table`, `_ed_L`, `_ed_sqrtm1`, `_ed_p`,
  `_mod_38`, `_sha256_K`, `_sha512_K`, `_aes_sbox`, `_aes_rcon`,
  `_sha_ni_K`) retained as proper globals — init-once,
  read-only, shared-safe.
- **`src/ed25519.cyr` — alloc-free hot path.** `ed25519_verify`
  no longer calls `ge_alloc()` × 4 + `alloc(32)` per call;
  point and scalar buffers live in the function frame.
  `ed25519_keypair` / `ed25519_sign` adopted `secret var` for
  secret material with compiler-guaranteed zeroization on
  scope exit (replaces pre-3.3 manual `memset(_kp_*, 0, ...)`).
- **`src/sha512.cyr` — alloc-free init variant.** New
  `sha512_init_into(ctx)` mirrors the 3.2.0 `sha256_init_into`
  pattern; lets `ed25519_verify` run a streaming SHA-512 hash
  without touching the freelist allocator. `sha512_init()`
  retained as a heap-allocating convenience wrapper.
- **`src/bigint_ext.cyr` — `_mul64_full` inlined.** Returning
  two values via `_m64_lo` / `_m64_hi` globals had no clean
  local equivalent; inlining into the sole caller
  `u256_mul_full` eliminates the issue and removes a function
  call from the inner multiplication loop.
- **`src/sha_ni.cyr` — bswap mask split from working buffer.**
  The pre-3.3 `_sha_ni_buf` (80 bytes) packed working state +
  ABEF/CDGH saves + bswap mask. Mask split to its own
  read-only `_sha_ni_bswap_src` global (16 bytes); working
  area becomes a function-frame array memcpy'd from the
  template per call. Sets up the 3.4 caller-scratch path for
  the same module.
- **`src/verify.cyr` — main-thread crypto pre-warm.**
  `sv_verify_batch` now warms `ed25519_init()`,
  `sha256_global_init()`, `sha512_global_init()`, and
  `sha_ni_available()` on the main thread before fan-out.
  Defence-in-depth alongside the (retained) batch mutex —
  workers never hit a cold lazy-init guard.
- **Init-guard simplification.** `_ga_inited`, `_gd_inited`,
  `_gdc_inited`, `_kp_*` first-call-alloc guards,
  `_fp_pow_inited`, `_fpi_inited`, `_aes_state_inited`,
  `_scma_prod` first-call guard, `_ver_*` first-call guards
  all removed — no longer needed once the heap allocations
  they gated moved into function frames. `_ed_decomp_exp`
  and `_scr_r256` lifted into `ed25519_init()` so the
  main-thread pre-warm covers their initialisation.

### Documented

- **CLAUDE.md quirk #1 — rewritten.** Confirmed via
  `cyrius/src/frontend/parse_fn.cyr:2886` ("DON'T restore VCNT
  — arrays inside functions are globals that persist") and
  `tests/tcyr/var_array_semantics.tcyr` that **`var X[N]`
  inside a function is a static function-scope global, not a
  stack array**. Scalar `var x = expr` locals ARE per-call
  stack-frame slots. The cc3-era promote-to-global workaround
  for scalar clobbering is no longer needed under cc6 (removed
  in this cycle); the array-static behaviour persists and
  blocks the parallel mutex-drop until 3.4's caller-scratch
  refactor.
- **`tests/tcyr/var_array_semantics.tcyr`** — minimal probe
  that proves the array-static semantics from cyrius
  user-space. Kept in-tree as both regression sentinel
  (any future cyrius change to local-array storage trips
  it) and as the load-bearing documentation for why 3.4's
  architecture is the way it is.
- **`tests/tcyr/sha256_locals_probe.tcyr`** — single-thread
  FIPS-vector correctness probe of a locals-only
  `sha256_transform_local`. Confirms the digest output
  matches the production path even when the working state is
  written before being read each call (same-thread reuse is
  safe; the cross-thread story is the array-static issue).

### Deferred

- **`_sigil_batch_mutex` stays.** Dropping it requires
  threading a caller-provided scratch buffer through every
  `sha256_transform`, `sha512_transform`, `ge_*`, `fp_*`,
  `u256_mul_full`, `u512_mod_p`, `sc_reduce`, `sc_muladd`,
  `ed25519_verify`, `hash_file_into` signature. Per-worker
  scratch pool (~3 KB / worker) pre-allocated by the main
  thread before fan-out. Mechanical but invasive — re-scoped
  as 3.4 with a clear architecture (see
  `docs/development/roadmap.md` § "Road to v3.4").

### Threading semantics (unchanged from 3.2.x)

`batch_parallel.tcyr` continues to pass 228/228 with the
mutex on. Mutex-off behaviour was characterised
experimentally: ~12% of artifacts in the count=32 mixed
batch fail signature verify, with R_check varying
non-deterministically across runs from identical inputs —
exactly the symptom an in-function array-static would
produce. The new probe in `tests/tcyr/var_array_semantics.tcyr`
ties this directly to the cyrius semantic.

## [3.2.6] — 2026-05-26

Sixth and final bite of the 3.2.x TEE attestation arc
([`docs/development/3.2-tee-arc.md`](docs/development/3.2-tee-arc.md)):
**SGX sealing key derivation**. The smallest bite of the arc
(~115 lines) — pure composition over the existing HKDF-SHA256
surface (audited at 2.9.x). **Closes out the 3.2.x TEE
attestation arc.**

### Added

- **`src/seal.cyr` — SGX sealing KDF (~115 lines).**
  - `sgx_derive_seal_key(sealing_root, policy, measurement,
    isvsvn, key_id, key_id_len, out_key)` — core derivation.
    Builds an info string `policy(1B) || isvsvn_BE(2B) ||
    measurement(32B) || key_id(var)` and runs HKDF-SHA256 over
    it with the domain-separation salt `"sigil-sgx-seal-v1"`.
    Output: a 32-byte derived key suitable for AES-256-GCM.
  - `sgx_seal_key(...)` and `sgx_unseal_key(...)` — pure aliases
    that delegate to `sgx_derive_seal_key`. A deterministic KDF
    needs no inverse; "seal" and "unseal" are semantic labels
    for the caller's surrounding AEAD encrypt / decrypt step
    (composed against `aes_gcm.cyr`).
  - Input validation: policy ∈ {0, 1}, isvsvn ∈ [0, 2^16),
    key_id_len ∈ [0, 256]. Out-of-range values rejected.
  - **Sigil cannot call SGX's `EGETKEY` directly** — the
    sealing root is caller-provided (obtained via the runtime's
    enclave-side bridge: Gramine / Occlum / TDX TDG_MR_REPORT).
    This is a deliberate scope cut documented in the source
    header and the audit (INFO-1).
- **`tests/tcyr/seal.tcyr`** — 17 assertions across 4 groups:
  cross-reference against direct HKDF (key bytes match), seal /
  unseal symmetry, divergence on each of the 6 input fields
  (policy / isvsvn / measurement / key_id bytes / key_id length
  / sealing_root), and input-validation rejection cases including
  boundary tests for zero-length and max-length key_id.

### Security

- Audit: `docs/audit/2026-05-26-audit.md`. **0 findings at any
  severity** on the new surface. Two INFO items document
  deliberate scope cuts (sealing-root provenance is the
  caller's responsibility; AEAD wrapping is caller-driven via
  `aes_gcm.cyr`).
- CVE patterns checked: HKDF salt confusion (defended by fixed
  domain-separation salt), cross-policy collision (defended by
  policy-byte-first info layout), truncation collision (HKDF-
  SHA256 not vulnerable on unambiguously-encoded info).

### TEE attestation arc — closed

The 3.2.x arc spans six tags (3.2.1 → 3.2.6) shipped 2026-05-21
through 2026-05-26. Summary in `docs/audit/2026-05-26-audit.md`:
**~3200 new lines of cryptographic and parsing code across the
arc; zero CRITICAL / HIGH / MEDIUM audit findings**.

Arc surface delivered:
- `src/ecdsa_p256.cyr` — ECDSA P-256 verify
- `src/ecdsa_p384.cyr` — ECDSA P-384 verify
- `src/sha384.cyr` — SHA-384
- `src/x509.cyr` — minimal X.509 v3 cert-chain walker (ECDSA-
  with-SHA256, prime256v1 only)
- `src/sgx.cyr` — Intel SGX DCAP v3 quote parser + verify
  orchestrator
- `src/sev_snp.cyr` — AMD SEV-SNP attestation report parser +
  verify orchestrator
- `src/tdx.cyr` — Intel TDX v4 TD-quote parser + verify
  orchestrator
- `src/seal.cyr` — SGX sealing key derivation

Plus `pt_is_on_curve` (P-256) / `pt_p384_is_on_curve` (P-384)
helpers that close the prior audit's Q-on-curve gap for
externally-sourced public keys.

### Open follow-ups tracked across the arc

1. PEM decoder + integrated chain-walk wrappers for SGX /
   SEV-SNP / TDX (currently caller-driven via the `x509_*`
   surface). Single shared follow-up patch when an integration
   surfaces a forcing function.
2. ECDSA P-384 / SHA-384 variant of the TDX parser
   (att_key_type = 3). Small delta now that the P-384 primitive
   is in tree.
3. Solinas word-level field reduction for both P-256 and P-384.
   Bench tuning — the long-division reduction is correct but
   slow (~136 ms / verify for P-256, ~3× that for P-384).
4. Unified `_into`-shape API for parsers / verifiers that
   currently allocate scratch on first call. Closes the four
   LOW findings across the arc.

None of these block any current downstream consumer.

### Module wiring

- `src/lib.cyr` includes `src/seal.cyr` after `src/tdx.cyr`.
- `cyrius.cyml [lib].modules` lists the new module.

## [3.2.5] — 2026-05-25

Fifth bite of the 3.2.x TEE attestation arc
([`docs/development/3.2-tee-arc.md`](docs/development/3.2-tee-arc.md)):
**Intel TDX v4 TD-quote parser + verify orchestrator**. Composes
against the SGX-shape signature section (TDX quotes are signed by
the SGX QE on the same host) and adds the TDX-specific 584-byte
TD report body parsing. The smallest bite of the arc since
3.2.3 — most of the structural work was already in tree.

### Added

- **`src/tdx.cyr` — TDX v4 quote parser + verify orchestrator
  (~290 lines).**
  - `tdx_quote_parse(buf, buf_len, out)` — bounds-checked
    linear walk of the v4 layout: 48-B header (version=4,
    tee_type=0x81, att_key_type=2), 584-B TD_QUOTE_BODY
    (MRTD/MRSEAM/MRSEAMSIGNER/RTMR0..3/TD_ATTRIBUTES/XFAM/
    REPORT_DATA per Intel TDX 1.0 spec), then the SGX-shape
    signature section. Three independent header invariants
    enforced — version, tee_type, att_key_type — so SGX quotes
    won't be mis-parsed as TDX (audit Step 9).
  - `tdx_quote_verify_with_pck(quote, pck_pk)` — same three-
    step shape as `sgx_quote_verify_with_pck`:
      1. PCK signs the QE report (384-B SGX enclave-report
         shape).
      2. AK is bound to the QE via SHA-256(AK || qe_auth_data)
         in `qe_report.report_data[0:32]`; upper 32 bytes
         required zero.
      3. AK signs the quote body — but the body is **632 bytes**
         (header + TD report) instead of SGX's 432.
  - Field accessors for everything a kavach TDX backend
    populates: `tdx_quote_mrtd_ptr`, `mrseam_ptr`, `rtmr0..3_ptr`,
    `report_data_ptr`, `td_attributes_ptr`, `xfam_ptr`,
    `ak_ptr`, `qe_report_ptr`, `cert_data_ptr/_len/_type`.
- **`tests/tcyr/tdx.tcyr`** — 32 assertions across 5 groups:
  parser happy path + 14 field-accessor checks, 5 malformed
  rejection cases (truncated/empty + 4 header invariant
  violations + sig_data_len overflow), verify orchestrator
  green path, 4 tamper cases (wrong PCK / qe_report_sig / AK /
  body ecdsa_sig / MRTD). Test vector generated offline
  (openssl + Python helper, same pattern as 3.2.3 SGX). Tests
  use the helper-split pattern recommended by the 3.2.4 audit
  INFO-3.

### Scope decision

- `att_key_type = 2` (ECDSA P-256 / SHA-256) supported.
  `att_key_type = 3` (P-384 / SHA-384) deferred — the 3.2.4
  P-384 primitive is available so the delta is small when an
  integration surfaces. Audit doc INFO-1.
- PCK chain walk stays caller-driven — TDX shares the SGX
  Intel Root → PCK chain, so the same external-x509-walk
  pattern from 3.2.3 applies. PEM decoding rolls into the
  existing 3.2.3 follow-up.

### Security

- Audit: `docs/audit/2026-05-25-audit.md`. **0 findings at any
  severity** on the new ~290-line surface. Two new INFO items
  document the P-384 deferral and the chain-walk scope split
  (both consistent with prior bites' patterns).
- The quote-format-confusion defense (SGX vs TDX) is the
  load-bearing audit item — three independent header invariants
  enforced; an SGX quote cannot be mis-parsed as TDX or vice
  versa.

### Module wiring

- `src/lib.cyr` includes `src/tdx.cyr` after `src/sev_snp.cyr`.
- `cyrius.cyml [lib].modules` lists the new module.

## [3.2.4] — 2026-05-24

Fourth bite of the 3.2.x TEE attestation arc
([`docs/development/3.2-tee-arc.md`](docs/development/3.2-tee-arc.md)):
**AMD SEV-SNP attestation report verifier**. The largest bite of
the arc — SEV-SNP signs with ECDSA P-384 / SHA-384, neither of
which sigil had yet, so 3.2.4 lands the foundation for both
SEV-SNP (this bite) and TDX (3.2.5 — TDX's QE-signing path may
also use P-384).

The arc doc's tentative "slot P-384 between 3.2.5 and 3.2.6" note
is superseded: P-384 lands here as a proper foundation primitive.

### Added

- **`src/sha384.cyr` — FIPS 180-4 SHA-384 wrapper (~60 lines).**
  Reuses `sha512_transform` (already audited at 2.x); only the
  IV (FIPS 180-4 §5.3.4) and the output truncation to 48 bytes
  differ. Tested against FIPS 180-4 App. B.1 vectors (empty,
  "abc", 112-char) plus a streaming-update parity check.
- **`src/ecdsa_p384.cyr` — ECDSA verify on NIST P-384
  (~700 lines).** Structural mirror of `src/ecdsa_p256.cyr`
  at 384 bits — same shape (constants → BE codec → reduction
  → field arithmetic → scalar field → Jacobian point ops →
  Montgomery-ladder scalar mul → verify), 6-limb u384
  buffers replacing 4-limb u256. Includes a public
  `pt_p384_is_on_curve` helper that `ecdsa_p384_verify` calls
  unconditionally — same Bos-et-al-2014 invalid-curve defense
  as P-256. Long-division reduction; Solinas word-level
  optimisation rolls into the existing 3.2.1 bench-tuning
  follow-up.
- **`src/sev_snp.cyr` — AMD SEV-SNP attestation report parser +
  verify orchestrator (~280 lines).** Per AMD's SEV-SNP
  Firmware ABI Spec §7.3: fixed-1184-byte report with a 672-
  byte signed body + the signature section. `snp_report_parse`
  validates version=2 + signature_algo=1 (ECDSA P-384/SHA-384)
  + exact size. `snp_report_verify(report, vcek_pk)` reverses
  AMD's little-endian r/s padded-72-byte format into the
  big-endian r||s shape `ecdsa_p384_verify` expects, verifies
  the high 24 bytes of each are zero (defense in depth), then
  composes against `ecdsa_p384_verify` to validate the body
  signature. Field accessors for measurement (SHA-384 of guest
  launch state), mr_enclave equivalents, report_data, chip_id,
  etc. — everything kavach's `SnpAttestationReport` populates.
- **`tests/tcyr/sha384.tcyr`** — 4 FIPS 180-4 vectors green.
- **`tests/tcyr/ecdsa_p384.tcyr`** — 36 assertions across 8
  groups: field arithmetic, curve-equation self-check on G,
  2G against published SEC 2 reference, RFC 6979 §A.2.6
  vectors (`sample` and `test`), 8 negative cases (modified
  msg, flipped r/s bits, r/s=0, r/s=n, off-curve pk).
- **`tests/tcyr/sev_snp.tcyr`** — 29 assertions across 5 groups:
  parser happy path + 11 field-accessor checks, 6 malformed
  rejection cases, verify orchestrator green path, 6 tamper
  cases (VCEK / measurement / report_data / sig.r / sig.s /
  non-zero pad). Synthesized vector generated offline via the
  same openssl+Python helper pattern as 3.2.3.

### Scope decision

The ARK → ASK → VCEK X.509 chain walk stays caller-driven for
3.2.4, mirroring 3.2.3's "parser-only + per-piece verify"
choice. The caller fetches the VCEK chain from AMD KDS (typically
PEM-encoded) and walks it via the existing `x509_*` surface
before handing the validated VCEK pubkey to `snp_report_verify`.
PEM decoding + an integrated `snp_report_verify_full(report,
ark_root)` wrapper land in a future patch when a real-deployment
shape surfaces. See audit doc INFO-1.

### Security

- Audit: `docs/audit/2026-05-24-audit.md`. **0 CRITICAL / HIGH /
  MEDIUM** findings across ~1200 new lines (sha384 + ecdsa_p384
  + sev_snp). One new LOW (perm-lifetime allocation in
  `_snp_v_init` — consistent with 3.2.2's LOW-1 pattern, not
  exploitable). Four new INFO items documenting deferred scope,
  a Cyrius long-`main()` quirk hit during test development
  (worked around by splitting test helpers — see audit INFO-3),
  and field-reduction speed.
- CVE-2022-21449 (zero r/s), invalid-curve attack (Bos et al.),
  CVE-2020-0601 (curve param spoofing), and algorithm-confusion
  attacks all defended. See audit Step 9.

### Cyrius compiler note

Sigil tests with very long `main()` bodies (~150 lines of locals)
can trigger a Cyrius single-pass-compiler segfault at the first
nested-call site. Workaround: split test logic into helper
functions, keep `main()` short. Documented in audit INFO-3;
filed as a Cyrius-side issue for follow-up. Future sigil tests
should adopt the helper-split pattern from the start.

### Module wiring

- `src/lib.cyr` includes (in order): `sha384.cyr` after
  `sha512.cyr`, `ecdsa_p384.cyr` after `ecdsa_p256.cyr`,
  `sev_snp.cyr` after `sgx.cyr`.
- `cyrius.cyml [lib].modules` lists all three new modules.

## [3.2.3] — 2026-05-23

Third bite of the 3.2.x TEE attestation arc
([`docs/development/3.2-tee-arc.md`](docs/development/3.2-tee-arc.md)):
**Intel SGX DCAP v3 quote parser + verify orchestrator**. Composes
against the X.509 walker (3.2.2), the ECDSA P-256 verify (3.2.1),
and the existing SHA-256 surface to give kavach a parsed
`SgxQuote` struct + the three internal signature checks Intel's
attestation scheme defines.

### Scope decision

End-to-end signature verification against a real Intel-signed
quote is **deferred**. Intel's hardware-rooted signing chain
isn't reproducible locally, and a known-good redistributable
sample wasn't available in the repos at tag time. Sigil 3.2.3
ships:

- The full **parser** with field accessors — tested against a
  synthesized DCAP v3 quote.
- The verify **orchestrator** as a thin composition of
  `ecdsa_p256_verify` + `sha256` — tested against the
  synthesized quote with stand-in PCK and AK keypairs generated
  via openssl. Every internal signature check works against the
  synthesized chain; the *logic* is in tree and exercised.

The X.509 chain walk that ties the in-quote PCK cert to Intel's
SGX Root CA is the caller's responsibility for 3.2.3 — sigil
exposes `cert_data_ptr` / `cert_data_len` / `cert_data_type`
accessors. PEM decoding of the in-quote PCK chain lands in a
future patch when a real integration (kavach) surfaces the
forcing function. See audit doc INFO-1.

### Added

- **`src/sgx.cyr` — DCAP v3 quote parser + verify orchestrator
  (~370 lines).**
  - `sgx_quote_parse(buf, buf_len, out)` — single-pass linear
    walk of the Intel DCAP v3 binary format: 48-B header, 384-B
    enclave report, u32 signature_data_len, fixed-position
    signature section (ecdsa_sig 64 B / AK 64 B / qe_report
    384 B / qe_report_sig 64 B), u16-prefixed qe_auth_data,
    u16-type + u32-size qe_cert_data. Every length field
    bounds-checked against `buf_len` before any dereference.
    Rejects non-v3 versions, non-ECDSA-P256 attestation key
    types, trailing bytes inside the signature section, and any
    inner length that overflows the buffer.
  - `sgx_quote_verify_with_pck(quote, pck_pk)` — the three
    internal signature checks Intel's scheme defines:
      1. PCK signs the QE report (`ecdsa_p256_verify` against
         the raw 384-B qe_report under `pck_pk`).
      2. AK is bound to the QE: `qe_report.report_data[0:32]`
         == `SHA-256(AK_qx || AK_qy || qe_auth_data)`;
         `report_data[32:64]` strictly zero (defense in depth —
         see audit INFO-2).
      3. AK signs the quote body
         (`ecdsa_p256_verify` against `header || enclave_report`
         under the AK extracted from the quote).
  - Field accessors covering everything kavach's
    `SgxAttestationReport` populates: `mr_enclave_ptr`,
    `mr_signer_ptr`, `isv_prod_id`, `isv_svn`, `report_data_ptr`,
    `ak_ptr`, `qe_report_ptr`, `cert_data_ptr/_len/_type`.
- **`tests/tcyr/sgx.tcyr`** — 32 assertions across 5 groups:
  parser happy path + field accessors, 5 malformed-input
  rejection cases (truncated, empty, wrong version, wrong
  att_key_type, overflowing sig_data_len, overflowing
  auth_data_len), verify orchestrator green path, and 5 tamper
  cases (each of the three internal sig checks fails in turn
  plus mr_enclave and AK mutation). Vector generated offline
  via the openssl CLI from a Python helper kept out of tree
  (synthesized — the AK and PCK keypairs are test-only).

### Security

- Audit: `docs/audit/2026-05-23-audit.md`. **0 findings at any
  severity** on the new ~370-line surface. Two new INFO items
  document deliberate scope boundaries: the deferred PEM
  decode + full chain walk (INFO-1), and the strict zero-pad
  requirement on `report_data[32:64]` (INFO-2).
- The three sig-check chain in `sgx_quote_verify_with_pck`
  defends against the standard quote forgery scenarios — see
  audit Step 9. An attacker forging a quote needs to break
  either ECDSA P-256 or SHA-256.

### Module wiring

- `src/lib.cyr` includes `src/sgx.cyr` after `src/x509.cyr`.
- `cyrius.cyml [lib].modules` lists the new module so
  `cyrius distlib` bundles it into `dist/sigil.cyr`.

## [3.2.2] — 2026-05-22

Second bite of the 3.2.x TEE attestation arc
([`docs/development/3.2-tee-arc.md`](docs/development/3.2-tee-arc.md)):
**minimal X.509 cert-chain walker**. The DER parsing substrate
SGX (3.2.3), SEV-SNP (3.2.4), and TDX (3.2.5) need. This is the
highest-risk parser yet added to sigil — it consumes attacker-
controlled DER from remote quoting enclaves and firmware — so
the audit (`docs/audit/2026-05-22-audit.md`) is the load-bearing
artifact of this tag.

### Added

- **`src/x509.cyr` — minimal X.509 parser + chain walker
  (~720 lines).** Just enough X.509 to walk SGX / SEV-SNP
  attestation chains:
  - `x509_parse(der, der_len, out_cert)` — single-pass walk of
    `Certificate ::= SEQUENCE { TBSCertificate,
    signatureAlgorithm, signature }`. Validates v3, ecdsa-with-
    SHA256 (both the inner TBS.signature and outer
    signatureAlgorithm), id-ecPublicKey + prime256v1
    parameters, on-curve subject public key (calls
    `pt_is_on_curve` — closes audit 2026-05-21 LOW-1),
    basicConstraints, and the SHA-256-of-TBS / r||s signature
    layout. Returns `1` on success, `0` on any malformed or
    unsupported input.
  - `x509_verify_chain(leaf, intermediates, intermediates_len,
    root, now_unix)` — walks root → intermediates → leaf. For
    each non-root link: re-hashes the child's TBS bytes and
    verifies the signature against the issuer's pubkey via
    `ecdsa_p256_verify`; checks issuer/subject DN byte-equality;
    checks the child's validity window against `now_unix`
    (passing `now_unix == 0` disables the time check for hosts
    with untrusted wall-clocks). Intermediates must have the
    CA basicConstraints bit set.
  - `der_walk(buf, buf_len, pos, tag, &content_pos, &next_pos)`
    — bounds-checked TLV cursor that every higher-level parse
    step goes through. Long-form lengths capped at 4 bytes,
    indefinite-length form (`0x80`) rejected, content offset
    + length bounds-checked against the buffer before any
    dereference.
  - ASN.1 time decoders (`_x509_parse_utctime`,
    `_x509_parse_gentime`) — UTCTime year-window per RFC 5280
    (`00..49` → 20xx, `50..99` → 19xx, but pre-1970 rejected
    since epoch math starts there), strict 13/15-byte format,
    trailing `Z` required, day-in-month validated against the
    year's leap status.
- **`pt_is_on_curve(x, y)` in `src/ecdsa_p256.cyr`** — affine
  curve-equation check `y² ≡ x³ - 3x + b (mod p)` plus
  in-field-range and not-(0,0) gates. Now invoked
  unconditionally by `ecdsa_p256_verify` (3.2.1's verify path
  was internally consistent for trusted keys; 3.2.2 closes the
  external-pubkey gap before the X.509 surface ships).
- **`tests/tcyr/x509.tcyr`** — 35 assertions across 8 groups:
  DER primitive walker (tag/length/bounds), ASN.1 time decode
  (UTCTime + GeneralizedTime + 4 rejection cases), parse of
  openssl-generated root + leaf certs, full chain verify green
  path, 6 negative cases (now < notBefore, now > notAfter,
  flipped TBS byte, DN mismatch, empty input, truncated input,
  wrong outer tag).

### Security

- Audit: `docs/audit/2026-05-22-audit.md`. **0 CRITICAL / HIGH /
  MEDIUM** on the new ~720-line surface. **LOW-1 from
  2026-05-21 is closed** by the on-curve check landing in
  `pt_is_on_curve` and being called from both
  `ecdsa_p256_verify` and `_xp_parse_spki`. One new LOW
  (perm-lifetime allocation in `x509_parse` — bump-allocator
  shape, not exploitable, deferred to a `_into` variant when
  the kavach backend surfaces a forcing function). Two new
  INFO items: deliberate minimum-length-encoding laxity, and
  byte-equality DN matching (correct for SGX/SEV/TDX chains,
  flagged for any future interop with human-administered CAs).
- CVE pattern check: CVE-2008-5077 (ASN.1 length confusion),
  CVE-2014-1568 (BER padding forgery), CVE-2009-2409
  (algorithm confusion via MD2), CVE-2022-3602/3786 (name-
  constraint overflow), Frankencerts-style algorithm
  substitution, and invalid-curve attack (Bos et al. 2014) all
  covered. See audit Step 9.

### Module wiring

- `src/lib.cyr` includes `src/x509.cyr` after `src/ecdsa_p256.cyr`.
- `cyrius.cyml [lib].modules` lists the new module so
  `cyrius distlib` bundles it into `dist/sigil.cyr`.

## [3.2.1] — 2026-05-21

First bite of the 3.2.x TEE attestation arc
([`docs/development/3.2-tee-arc.md`](docs/development/3.2-tee-arc.md)):
**ECDSA verify on NIST P-256**. The foundation primitive for the
SGX (3.2.3), SEV-SNP (3.2.4), and TDX (3.2.5) quote verifiers
that follow.

### Added

- **`src/ecdsa_p256.cyr` — ECDSA P-256 verify
  (`ecdsa_p256_verify(pk, msg, msg_len, sig)`).** ~680 lines
  implementing the full SEC 1 v2.0 §4.1.4 / FIPS 186-5 §6.4.2
  verify pipeline:
  - P-256 field arithmetic mod
    `p = 2^256 − 2^224 + 2^192 + 2^96 − 1` (`fp_p256_add`,
    `fp_p256_sub`, `fp_p256_neg`, `fp_p256_mul`, `fp_p256_sq`,
    `fp_p256_inv`).
  - Scalar arithmetic mod the group order `n` (`fn_p256_mul`,
    `fn_p256_inv`).
  - Jacobian point operations on `y² = x³ − 3x + b`
    (`pt_double`, `pt_add`, `pt_from_affine`, `pt_to_affine`)
    using the EFD `dbl-2001-b` and `add-2007-bl` formulas
    (4M+4S double, 12M+4S add).
  - Constant-time scalar multiplication via Montgomery ladder
    (`pt_scalarmul`) with `pt_cswap` for branchless point
    swap. Ladder lives even though verify takes only public
    inputs — defense in depth for any future sign / DH caller
    composing against the same primitive.
  - Field reduction via textbook long-division (256 iterations
    of shl1 + conditional subtract). Slow but easy to audit;
    Solinas word-level reduction queued as a bench-tuning
    follow-up (see `docs/audit/2026-05-21-audit.md` INFO-2).
- **`ecdsa_p256_verify_der(pk, msg, msg_len, sig_der, sig_der_len)`
  — DER-wrapped signature decoder.** Strict-enough X.509 /
  RFC 5480 shape: outer `SEQUENCE`, two `INTEGER`s, short-form
  length only, optional 33-byte leading-`0x00` sign byte
  tolerated. Every offset/length is bounds-checked against
  `sig_der_len` before dereference.
- **Big-endian byte ⇄ u256 codec (`u256_load_be` / `u256_store_be`).**
  SEC 1 §2.3.5 encodes integers MSB-first; ed25519's
  little-endian helpers were not reusable.
- **`tests/tcyr/ecdsa_p256.tcyr`** — 49 assertions across 9
  groups: BE codec roundtrip, `p256_reduce` corner cases,
  field arithmetic, the curve-equation self-check
  (`gy² ≡ gx³ − 3gx + b`), point arithmetic vs. published 2G
  vector, ECDSA verify against both RFC 6979 §A.2.5 vectors
  (`sample` / `test` messages), six negative-case rejections
  (modified msg, flipped r/s bits, r=0, s=0, r=n, s=n), and
  the DER wrapper.
- **`tests/bcyr/ecdsa_p256.bcyr`** — verify bench (single row
  `ecdsa_p256_verify`).

### Perf

- `ecdsa_p256_verify` measured at **136.283 ms** on the dev host
  (RFC 6979 sample-msg, 15 iters, cyrius 6.0.1). Recorded in
  `benches/history.csv` as `v3.2.1,ecdsa_p256_verify`. Slower
  than `ed25519_verify` (~6.4 ms) — the gap is the bit-by-bit
  field reduction. Solinas word-level reduction is the obvious
  follow-up; tracked in `docs/development/roadmap.md` "Backlog
  — unscheduled" until a downstream surfaces a forcing
  function.

### Security

- Security audit: `docs/audit/2026-05-21-audit.md`. Zero
  CRITICAL / HIGH / MEDIUM findings on the new surface. Two
  LOW findings tracked:
  - **LOW-1** — Q-on-curve check deferred to the TEE bites
    that consume external-channel public keys (3.2.3–3.2.5).
  - **LOW-2** — DER decoder tolerates non-strict 33-byte int
    encodings; defense-in-depth, no exploitable consequence
    in sigil's API surface.
- Constant-time discipline maintained for the scalar-mul
  primitive even though verify inputs are public — preserves
  the "no timing side-channels on any future secret-data
  caller" invariant.

### Module wiring

- `src/lib.cyr` includes `src/ecdsa_p256.cyr` after
  `src/ed25519.cyr`.
- `cyrius.cyml [lib].modules` lists the new module so
  `cyrius distlib` bundles it into `dist/sigil.cyr`.

## [3.2.0] — 2026-05-21

The 3.2.0 batch tracker lives in
[`docs/development/3.2-scope.md`](docs/development/3.2-scope.md).
All four batch items landed: NI self-test gate, alloc-free
verify hot path, `cyrlint` cleanup + CI gate, and the downstream
re-test sweep. `secret var` ambient adoption stays as a
ship-when-touched item, not blocking the tag.

### Added

- **Alloc-free verify hot path
  (`sv_verify_artifact_into(sv, path, type, scratch)` +
  `VerifyScratch`).** The 3.0 batch-verify path serialised the
  full `sv_verify_artifact` call inside `_sigil_batch_mutex`
  because the body hit `alloc` / `fl_alloc` / `vec_new` /
  `vec_push`-grow ~10× per artifact — none thread-safe under
  cyrius (CLAUDE.md quirk #7). Measured under cyrius 5.7.48:
  0.96x–1.04x vs serial (no win).

  3.2.0 introduces a 768-byte `VerifyScratch` block that holds
  every per-artifact intermediate inline: hash hex buffer (72 B),
  decoded Ed25519 public-key bytes (40 B), `TrustedArtifact`
  (48 B), `VerificationResult` (32 B), 8-slot `TrustCheck` pool
  (192 B), pre-allocated cap-16 vec header + data (152 B), and
  a SHA-256 streaming context (144 B). Workers receive a
  per-artifact slot; the entire orchestrator (`hash_file_into`,
  `hex_decode_into`, `_vresult_add_check_scratch`,
  `sha256_init_into`) writes into the scratch without touching
  any global allocator. `sv_verify_batch` pre-allocates one
  contiguous `count * 768`-byte pool on the main thread before
  spawn; per-batch allocator activity drops from ~`10 * count`
  fl_allocs to **one** alloc.

  Public API preserved: `sv_verify_artifact(sv, path, type)`
  still allocates an internal scratch and returns the vr
  pointer with the same accessor surface (`vresult_passed`,
  `vresult_checks`, `vresult_artifact`, `vec_len(checks)`,
  `check_name/passed/detail`). New helpers added alongside the
  existing fns: `hex_decode_into`, `hash_file_into`,
  `sha256_init_into`, `verify_scratch_new`.

  **The mutex stays — and here is the honest part.** While the
  alloc-free worker body removes the allocator-race surface,
  the crypto modules themselves use **module-level globals**
  for working state (`_sha_ctx`, `_sha_a..h`, `_sha_t1/t2`,
  `_sha_i`, `_sha256_W` in `sha256.cyr`; equivalent globals in
  `ed25519.cyr`, `aes_gcm.cyr`). This is the cyrius local-
  clobbering workaround documented in CLAUDE.md quirk #1.
  Concurrent workers running `sha256_transform` race on those
  globals and produce corrupted digests, which fail signature
  verify and surface as wrong-trust-level results. Verified
  experimentally during 3.2.0 dev: dropping the mutex made
  30/228 `batch_parallel.tcyr` assertions fail (parallel
  results diverged from serial). Mutex-on → 228/228 pass.

  Bench on the dev host (cyrius 6.0.1, 4-worker pool):
  `sv_verify_batch_64` 423 ms = ~6.6 ms/artifact, essentially
  identical to the per-artifact `sv_verify_batch_1` 6.7 ms.
  Same throughput as 3.0's mutex-wrap. Recorded in
  `benches/history.csv` under label `v3.2.0-allocfree`.

  **What 3.2.0 actually delivers:** ~10× lower allocator
  churn per batch, ~768-byte amortised per-artifact memory
  footprint vs the 3.0 path's scattered fl_allocs, and a
  cleaner foundation. Parallel-throughput target slips to
  **3.3** pending the crypto-modules-as-per-call-scratch
  rewrite (see `docs/development/roadmap.md` § "Towards
  v3.3"). The honest reframing of the original 3.1 "Option 1"
  scope: half the work landed in 3.2.0; the other half
  (per-worker crypto state) requires moving working state out
  of module globals in `sha256.cyr` / `ed25519.cyr` /
  `aes_gcm.cyr` plus a cyrius local-clobbering audit at every
  call site that currently relies on globals.

  **Deprecation note (4.0 target):** the heap-allocating
  `verification_result_new` / `trusted_artifact_new` /
  `trust_check_new` constructors stay in tree for backward
  compatibility but are no longer the canonical
  construction path. 4.0 removes them in favour of inline
  scratch-slot writes.

- **`cyrlint` cleanup + CI gate.** Cyrlint baseline against
  `src/*.cyr` under cyrius 6.0.1 surfaced 11 warnings (down
  from 35 under 2.9.5's 5.7.x cyrlint). Closed 9 of them in
  the 3.2.0 ship: 7 box-drawing-character lines in
  `src/sha_ni.cyr` replaced with ASCII separators (the unicode
  chars were 3 bytes each — visually 69 chars but physically
  159 bytes, tripping the >120-char rule); 2
  multiple-consecutive-blank-line warnings in `src/trust.cyr`
  and `src/verify.cyr` trimmed. The 2 surviving warnings
  (`src/aes_gcm.cyr` `_aes_sbox_hex` 512-char FIPS 197 S-box;
  `src/mldsa_ntt.cyr` `_mldsa_zetas_hex` 2048-char NTT zetas)
  are indivisible data-table literals — exempted via a narrow
  rule in the CI workflow's `lint:` job that allows line-
  length warnings from those two files only; any other
  warning class still fails the gate.

  Added the `lint:` job to `.github/workflows/ci.yml`,
  matching the agnosys / yukti `cyrlint` gate pattern.

- **NI self-test gate (`aes_ni_self_test` /
  `sha_ni_self_test`).** `aes_ni_available()` and
  `sha_ni_available()` now require BOTH a positive CPUID probe
  AND a known-vector self-test pass before the cache pins to 1.
  On mismatch the cache pins to 0 and sigil silently falls
  through to the software path. Catches the class of bug
  documented in [`docs/development/issues/archive/2026-05-10-cyrius-510-asm-stack-frame-drift-breaks-ni-paths.md`](docs/development/issues/archive/2026-05-10-cyrius-510-asm-stack-frame-drift-breaks-ni-paths.md)
  — hardcoded `[rbp-N]` parameter loads in the NI asm blocks
  coupling to a cyrius prologue layout that drifts across
  toolchain versions. Production traffic never goes live on a
  broken NI dispatcher; the worst case is a silent perf regression
  to the software path. Vectors used:
  - AES-NI: FIPS 197 §C.3 — key `00..1F`, plaintext
    `00112233445566778899AABBCCDDEEFF` →
    `8EA2B7CA516745BFEAFC49904B496089`.
  - SHA-NI: FIPS 180-4 §B.1 — `"abc"` →
    `BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD`.

  Constant-time OR-accumulating compare (no early exit) on both
  vectors. Self-test runs ONCE per process at first
  `aes_ni_available()` / `sha_ni_available()` call; subsequent
  calls return the cached result with zero overhead.

  Coverage: `tests/tcyr/aes_ni.tcyr` 5/5 (was 4/4) and
  `tests/tcyr/sha_ni.tcyr` 13/13 (was 12/12) — each gains a
  `<module> self-test gate` group that asserts the direct self-
  test fn returns 0 on AES-NI / SHA-NI hosts.

  Benchmark on the dev host (Intel x86_64, cyrius 6.0.1):
  `aes256_encrypt_block` 20 ns avg, `sha256_1kb_ni` 2 µs avg,
  `sha256_64kb_ni` 164 µs avg, `aes_gcm_encrypt_1kb` 731 µs avg —
  all within noise vs the 3.1.2 numbers. Self-test cost is one-
  time at startup; per-call hot path is unchanged. Recorded in
  `benches/history.csv` under label `v3.2.0-ni-selftest`.

  **What this does NOT catch:** the SIGILL failure mode (asm
  reads an unmapped pointer from a mis-spilled `[rbp-N]` slot).
  Catching SIGILL needs cyrius signal-handling, which doesn't
  exist. The structural fix — migrating the NI asm blocks off
  hardcoded `[rbp-N]` byte literals entirely — is blocked on
  cyrius shipping an asm-block global-symbol pseudo, requested
  upstream in
  [`cyrius/docs/development/issues/2026-05-21-asm-block-global-symbol-pseudo.md`](https://github.com/MacCracken/cyrius/blob/main/docs/development/issues/2026-05-21-asm-block-global-symbol-pseudo.md).
  See the issue file for the migration plan once that pseudo
  lands.

## [3.1.2] — 2026-05-21

### Changed

- **Cyrius toolchain bumped 5.11.4 → 6.0.1.** Picks up cycc 6.x
  (UEFI fn-call UD2 emit fix, two stdlib-resolution path bugs
  resolved). `cyrius.cyml` `cyrius` pin and CI's
  `CYRIUS_VERSION` env both moved together so build and CI
  agree on a single toolchain.
- **`sakshi` pin 2.2.3 → 2.2.5.** Picks up sakshi's own
  cyrius-6.0.1 toolchain bump and CI/release repairs. No
  sakshi surface change consumed by sigil.
- **`agnosys` pin 1.0.4 → 1.2.7.** Picks up agnosys's
  multi-profile distlib (core / security / storage / trust /
  system) plus the cycc 6.0.1 language-annotation pass. Sigil
  continues to consume the full `dist/agnosys.cyr` bundle —
  the multi-profile split is forward-compatible.

### Added

- `slice` added to `[deps] stdlib` in `cyrius.cyml`, and
  `include "lib/slice.cyr"` added to `src/lib.cyr`. Required
  because agnosys 1.2.7's bundled dist now uses first-class
  `slice<T>` / `[T]` subscripts (cycc 5.8.10+), which expand
  to `_slice_idx_get_W` helpers defined only in
  `lib/slice.cyr`. Without it the smoke build fails with
  `slice subscript requires include "lib/slice.cyr" : undef`
  at `lib/agnosys.cyr:5434`.

### Notes

- `cyrius.lock` is maintained by hand for the two non-stdlib
  bundles (`lib/sakshi.cyr`, `lib/agnosys.cyr`). Cyrius 6.0.1
  inherits the v5.11.8 file-copy-not-symlink dep strategy but
  `cmd_deps_lock` in `cbt/deps.cyr` still gates on `readlink`,
  so `cyrius deps` writes an empty lockfile on every run.
  Same workaround used by yukti; agnosys side-steps it by
  `.gitignore`-ing `lib/` entirely (sigil already does too —
  the lockfile is the only on-disk record of resolved dep
  hashes here). Treat as a known cyrius bug, not a sigil
  regression.
- `dist/sigil.cyr` regenerated via `cyrius distlib` at v3.1.2
  (8893 lines, unchanged).

## [3.1.1] — 2026-05-11

### Changed

- **Stdlib annotation pass**: every public fn in `src/*.cyr`
  carries a `: i64` return-type annotation. Mechanical pass
  matching cyrius's v5.11.x annotation arc; parse-only, zero
  runtime / codegen change.
- `cyrius` pin bumped 5.9.20 → 5.11.4 — required for `: i64`
  return-type syntax (v5.10.x REAL TYPE SYSTEM).
- `dist/sigil.cyr` regenerated via `cyrius distlib` at v3.1.1
  (8893 lines). Ready for next cyrius-side fold-in slot.

## [3.1.0] — 2026-05-06

**Version-label correction for the 3.0.2 surface change.** 3.0.2
removed `src/ct.cyr` and with it the public symbols `ct_eq` and
`ct_eq_32` from `dist/sigil.cyr`, and was tagged as a patch. That
was the wrong label — removing public symbols is a minor bump,
not a patch. 3.1.0 retags the same content with the correct
SemVer level. No code change relative to 3.0.2.

### Changed

- VERSION 3.0.2 → 3.1.0.
- `cyrius.cyml` `version` 3.0.2 → 3.1.0.

## [3.0.2] — 2026-05-06

**ct_eq retired in favor of cyrius stdlib `ct_eq_bytes_lens`**.
Paired with cyrius v5.9.20's lift of the canonical XOR-accumulate
into `lib/ct.cyr`. Patch release — no sigil API change; internal
refactor only.

### Changed

- `cyrius` pin bumped 5.8.64 → 5.9.20 (required for the new
  `ct_eq_bytes_lens` symbol).
- All five internal `ct_eq` call sites migrated to
  `ct_eq_bytes_lens` (one identifier rename, identical semantics):
  `src/integrity.cyr` (×2 — file hash compares), `src/aes_gcm.cyr`
  (poly1305 tag verify), `src/ed25519.cyr` (signature R-component
  compare), `src/verify.cyr` (artifact hash compare).
- `src/aes_gcm.cyr` doc comment refreshed to name the upstream
  helper.

### Removed

- **`src/ct.cyr`**: the file that defined sigil's hand-rolled
  `ct_eq(a, a_len, b, b_len)` and `ct_eq_32(a, b)`. Both are gone.
  `ct_eq_32` had zero internal call sites; consumers wanting a
  32-byte fixed compare can write `ct_eq_bytes(a, b, 32)` against
  the upstream stdlib (cyrius v5.9.18+).
- `cyrius.cyml [lib].modules`: dropped `"src/ct.cyr"`.
- `src/lib.cyr`: dropped `include "src/ct.cyr"`. Replaced with a
  comment crumb pointing at the migration.

### Verified

- All sigil tcyr tests touching the migrated paths still pass:
  `aes_gcm.tcyr` (15/15), `ed25519.tcyr` (20/20),
  `verify.tcyr` (48/48).
- `cyrius distlib` rebuilds `dist/sigil.cyr` cleanly (8893 lines,
  316 KB; pre-3.0.2 dist excluded the now-deleted `src/ct.cyr`'s
  ~30 LOC). No `ct_eq` symbol present in the bundle.

### Upstream context

agnosys 1.1.2 filed the gap at cyrius v5.9.14 ship
(`agnosys/docs/development/issues/2026-05-06-cyrius-ct-eq-bytes-stdlib.md`).
cyrius v5.9.18 added the single-length `ct_eq_bytes(a, b, n)`
core; cyrius v5.9.20 added the dual-length companion + this
sigil patch retires the duplication. Three downstream sites
collapse to one stdlib helper.

## [3.0.1] — 2026-05-05

### Changed

- `cyrius` pin bumped 5.7.48 → 5.8.64 ahead of the cyrius v5.8.65
  stdlib foldin. Sigil is on the foldin manifest; this patch is
  the prerequisite for cyrius's `[deps].sigil.tag` to point at
  3.0.1 in the foldin slot.
- `[deps.sakshi].tag` bumped 2.0.0 → 2.2.3 (latest).
  `[deps.agnosys]` stays at 1.0.4 (transitive via mabda which
  holds at 2.5.0; not on the v5.8.65 foldin manifest).
- No source changes — pure pin + version bump.

### Verified

- `cyrius test`: **76 + 24 = 100** asserts pass against cyrius
  5.8.64 with sakshi 2.2.3 resolved.
- `cyrius fmt --check`: clean across all source.
- `dist/sigil.cyr` rebuilt at 8916 lines.

## [3.0.0] — 2026-05-01

**The 3.0 line lands.** Closes the 2.x cycle's accumulated
breaking-change cleanups and ships parallel batch verify
infrastructure as the foundation for the 3.1 throughput rewrite.
The 2.9.2..2.9.5 work that landed on `main` during the 3.0 branch's
development (SHA-NI hot path, AES-NI activation, agnosys 1.0.4
aarch64 portability, the `[lib].modules` manifest fix) is folded
into this release via the 2026-05-01 merge.

Migration notes for downstream consumers (daimon, kavach, ark,
aegis, phylax, mela, stiva, argonaut, takumi):

- **`TRUST_COMMUNITY` enum variant removed.** Numeric slot 2 is
  intentionally unassigned so any persisted state keyed on values
  3/4 round-trips identically pre/post-3.0. Consumers who were
  using `TRUST_COMMUNITY` (audit found one inactive reference, an
  argonaut vendored bundle frozen at sigil v2.0.1) should pick
  `TRUST_VERIFIED` or define their own enum value outside sigil's
  type.
- **`alog_append_to_file` → `alog_save`** and
  **`alog_load_from_file` → `alog_load`.** Pure rename to align
  with the `rl_save` / `crl_save` / `sv_save_trust_store`
  vocabulary. No behaviour change. Module-header migration notes
  retained in `src/audit.cyr` for one cycle.
- **`-D SIGIL_BATCH_PARALLEL` cmdline flag removed.** The parallel
  path is now the default behaviour at
  `count >= _SIGIL_BATCH_PARALLEL_THRESHOLD` (= 4). Consumers who
  were passing the flag should remove it; the build will still
  succeed but the flag is a no-op.
- **Cyrius minimum pin: 5.7.48.** The 5.5.x and 5.6.x lines are
  no longer supported. Consumers tracking sigil HEAD should bump
  their own toolchain pins to match.

Security: a fresh internal audit
(`docs/audit/2026-05-01-audit.md`) re-verified all 12 findings
from the 2026-04-13 v2.0.1 audit as fixed and surveyed every
crypto module added during the 2.x → 3.0 cycle. Zero
CRITICAL/HIGH findings; one MEDIUM (thread-safety on module-global
crypto scratch — currently mitigated by the parallel-batch mutex,
slated for the 3.1 alloc-free rewrite); two LOW; three INFO.

### Added

- **Parallel `sv_verify_batch`**, default-on at
  `count >= _SIGIL_BATCH_PARALLEL_THRESHOLD` (= 4). Ships the
  worker-pool spawn/join/shard machinery, a 4-worker default pool,
  the threshold-gated serial fast path for small counts, and a
  shared `_sigil_batch_mutex` that serialises `sv_verify_artifact`
  calls across workers. Correctness is identical to the serial
  path (228/228 tests in `tests/tcyr/batch_parallel.tcyr`, sizes
  0/1/4/32, mixed signed/unknown/revoked, determinism across
  repeat runs). **No throughput win in 3.0** — measured
  0.96×–1.04× vs serial because the mutex wraps the full
  `sv_verify_artifact` call, including the dominant `ed25519_verify`
  (~6.4 ms/artifact under SHA-NI). Actual speedup defers to 3.1's
  alloc-free verify-hot-path rewrite (tracked in
  `docs/development/roadmap.md` § Road to v3.1).
- **`tests/tcyr/batch_parallel.tcyr`** (228 assertions) —
  correctness guard for `sv_verify_batch` asserting the batch
  result matches a serial reference run per-artifact (passed,
  trust_level, content hash) across mixed-archetype inputs; plus
  determinism across repeat calls.
- **`tests/bcyr/batch_parallel.bcyr`** — scaling-curve benchmark
  for `sv_verify_batch` at counts 1/4/16/64. Separate from
  `tests/bcyr/sigil.bcyr` because the full sigil+mldsa+verify
  include set hits the 1 MB preprocessor cap (CLAUDE.md quirk #8).

### Changed

- **`src/lib.cyr`** unconditionally `include`s `lib/thread.cyr`.
  The 5.5.x-era `#ifdef SIGIL_BATCH_PARALLEL` gate around the
  threading include is gone; the cyrius 16384 fixup-table cap
  was raised in 5.5.37 (per
  `docs/development/issues/archive/2026-04-22-cyrius-fixup-cap-raises.md`,
  now resolved) and 5.7.48 builds clean with the threading
  primitives always pulled in. The `-D SIGIL_BATCH_PARALLEL`
  cmdline opt-in is removed in this release — the parallel path
  is the default behaviour.
- **`src/verify.cyr`** parallel-fan-out body and `_batch_worker`
  fn / `_sigil_batch_mutex` globals are no longer wrapped in
  `#ifdef SIGIL_BATCH_PARALLEL`.
- **Cyrius pin** → `5.7.48` (was `5.5.30` on `main` pre-merge,
  through 5.5.32 / 5.5.35 during 3.0 bring-up). Pin is the
  minimum-compatible floor; active toolchain dispatches to whatever
  `cyriusly current` reports.
- **Sub-3.0 breaking changes:** `TRUST_COMMUNITY` enum variant
  removed (numeric slot 2 intentionally unassigned for
  persisted-state compatibility); `alog_append_to_file` →
  `alog_save`, `alog_load_from_file` → `alog_load` (vocabulary
  alignment with `rl_save` / `crl_save` / `sv_save_trust_store`).

### Known limitations

- **Parallel batch verify is correctness-only in 3.0.** Workers
  serialise on the full-call mutex because `sv_verify_artifact`'s
  downstream chain hits cyrius's non-thread-safe `alloc` /
  `vec_push` / `map_get` (CLAUDE.md quirk #7). The infrastructure
  is in place; throughput wins land in 3.1 once
  `sv_verify_artifact` is rewritten to accept caller-provided
  scratch.

### Merged from `main` (2026-05-01)

- 2.9.2 → 2.9.5 picked up via `git merge main`. SHA-NI probe +
  compress (2.9.2/2.9.3), build-output rename (2.9.4), cyrius
  5.7.48 + agnosys 1.0.4 toolchain bump (2.9.5). Cyrius pin on
  the 3.0 branch advances `5.5.35` → `5.7.48`. Conflicts: cyrius
  pin in `cyrius.cyml`, CI `CYRIUS_VERSION`, and CHANGELOG
  Unreleased section — all resolved in favour of main's modern
  toolchain. The 3.0 scope tracker's "cyrius pin" note is now
  superseded; current dispatch is 5.7.48.
- **Material code merges, no conflict:** SHA-NI module
  (`src/sha_ni.cyr`) added to 3.0 from main; `[lib].modules`
  manifest header fix; per-arch agnosys 1.0.4 syscall wrappers;
  18 src/test files reformatted for 5.7.x continuation-indent
  rule; `src/sha256.cyr` now `include`s `src/sha_ni.cyr`
  directly per the dispatch contract.

## [2.9.5] — 2026-04-30

**Toolchain + dep refresh: cyrius 5.6.42 → 5.7.48, agnosys
1.0.3 → 1.0.4, plus a structural fix to `cyrius.cyml` that
unblocks 5.7.x's auto-deps prepend.** The agnosys bump pulls
in the aarch64 portability sweep landed in agnosys 1.0.4
(per-arch `src/syscall_*_linux.cyr` peer files; raw-syscall
migration to `sys_*` wrappers). Sigil itself remains a
crypto + trust library; no API change.

### Fixed

- **`[lib].modules` section header** added to `cyrius.cyml`.
  Pre-fix the `modules = [...]` table sat directly under
  `[build]` (whose preceding line was `defines = [...]`), so
  TOML scoped it as `[build].modules`. Cyrius 5.7.x treats
  `[build].modules` as an auto-prepend list — every src/ file
  was inlined into the temp before the entry source, then
  `src/lib.cyr`'s explicit `include` directives pulled them
  in a second time. Result on 5.7.48: 374 `duplicate fn`
  warnings on every `cyrius build` (374 = total fn count
  across the library, since every fn was redefined). The
  byte-identical fix is a one-line `[lib]` section header
  before `modules = [...]`. This is the same lesson agnosys
  learned at 1.0.1 ("76% binary size reduction"); sigil's
  manifest layout pre-dates it. With the fix, the duplicate
  count drops to **0**.
- **`src/sha256.cyr` now `include "src/sha_ni.cyr"`.**
  `sha256_transform()` dispatches via `sha_ni_available()`
  / `sha256_transform_ni()` (the SHA-NI hardware path landed
  in 2.9.3); previously the dispatch infrastructure came in
  via `src/lib.cyr`'s explicit list OR via the pre-fix
  auto-prepend. With auto-prepend disabled and individual
  test files pulling in only `src/sha256.cyr` (not the full
  `src/lib.cyr`), the dispatch-target functions resolved as
  `error: undefined function 'sha_ni_available' (will crash
  at runtime)` and the hash_data tests aborted partway.
  Pulling sha_ni in directly from sha256.cyr matches the
  module's documented dispatch contract and restores the
  individual test harnesses.

### Changed

- **`cyrius.cyml [package].cyrius`** pinned `5.6.42` →
  `5.7.48`. Catches up across the 5.7.x cycle's syscall
  portability narrative (per-arch table dispatch, `sys_*`
  wrappers, `_SC_ARITY` arity checks) and the late
  refactor-pass / advanced-TS work.
- **`cyrius.cyml [deps.agnosys]`** tag `1.0.3` → `1.0.4`.
  agnosys 1.0.4 ships per-arch peer files self-gated with
  `#ifdef CYRIUS_ARCH_X86 / AARCH64` so the sigil-bundled
  `lib/agnosys.cyr` carries both arch's syscall surfaces;
  sigil consumers (phylax 1.1.x next) pick the arch-correct
  path from their own predefines.
- **`.github/workflows/ci.yml`** env `CYRIUS_VERSION` bumped
  `5.6.42` → `5.7.48` so CI installs the matching toolchain.
- **`VERSION`** + **`cyrius.cyml [package].version`** bumped
  `2.9.4` → `2.9.5`.
- **18 src/* and tests/tcyr/* files reformatted** for the
  cyrius 5.7.x continuation-line indent rule. No semantic
  change; `cyrius fmt --check` was a no-op against the 5.6.42
  rule and would have diff'd against the new rule on first
  5.7.48 run.

### Verified

- `CYRIUS_DCE=1 cyrius build programs/smoke.cyr build/sigil`
  (x86_64) — clean, **0 duplicate-fn warnings** (was 374
  pre-fix).
- `cyrius build --aarch64 programs/smoke.cyr build/sigil-aarch64`
  — produces a well-formed `ELF 64-bit LSB executable, ARM
  aarch64`. 11 `syscall arity mismatch` warnings remain; 9
  are pre-existing cc5_aarch64 false-positives in
  `lib/syscalls_aarch64_linux.cyr`'s at-family wrappers
  (reproducible against a 4-line empty cyrius program; see
  cyrius CHANGELOG `_SC_ARITY` entries for prior fixes in
  the same family). The remaining 2 are likely the same
  class hitting sigil-side calls; tracked as a cyrius-side
  hygiene item, does not block this release.
- **23 test files / 617 assertions pass** (was a pre-fix
  state of 5 files crashing partway after the auto-prepend
  was disabled — `crypto.tcyr`, `hkdf.tcyr`, `security.tcyr`,
  `sigil.tcyr`, `verify.tcyr` aborted at the first
  `hash_data()` call site). All restored once
  `src/sha256.cyr` started pulling in the SHA-NI dispatch.
- `cyrius bench tests/bcyr/*.bcyr` — all benches run; no
  regressions vs 2.9.4 baseline (mldsa65_sign 4.91ms,
  mldsa65_verify 2.23ms, hkdf_extract 1µs).
- `cyrius distlib` — `dist/sigil.cyr` regenerated at
  **8781 lines (v2.9.5)**.
- 3 fuzz harnesses build + survive 100-iteration runs:
  `fuzz_ed25519`, `fuzz_integrity`, `fuzz_revocation`.
- Security scan: clean.

### Notes — pre-existing lint warnings surface on 5.7.x

Cyrius 5.7.x's `cyrlint` adds checks for line length (>120
chars), forward-referencing global var initializers, and
fn naming conventions in test harnesses; the existing 2.9.4
tree has 35 such warnings (long-line style + a benign
`var jsonl` / `var buf` / `var c` conflation in
`src/policy.cyr` where `cyrlint` mistakes function-local
vars for globals because two `fn`s in the same file share
local-var names). Sigil's CI does not gate on `cyrlint` (the
workflow has no Lint step), so these don't block the release.
Will be batched into a follow-up cleanup pass that also
considers wiring fmt/lint gates into the workflow to match
agnosys's pattern.

## [2.9.4] — 2026-04-27

### Changed — Build output renamed to align with package convention

- **`[build].output`**: `build/sigil-smoke` → `build/sigil`. The
  smoke-test program (still defined with `SIGIL_SMOKE`, still entry-pointed
  at `programs/smoke.cyr`) is now produced at the canonical
  `build/<package>` path that the genesis boot pipeline's
  `--iso-check` expects. Unblocks ISO assembly (sigil was the lone
  miss in an otherwise 25-of-26-ready boot chain).
- **`dist/sigil.cyr`** regenerated to carry the bumped version.

### Notes — roadmap left in the manifest

A `[build]` comment block in `cyrius.cyml` documents the next two
steps for sigil's boot-side artifact: a future patch will replace the
smoke-test build with a real library probe (no `SIGIL_SMOKE` define);
later still, the boot's `--iso-check` will look at `dist/sigil.cyr`
directly once that path has been hardened in test. The eventual
endgame is sigil folded into the Cyrius stdlib, like sandhi (5.7.0)
and mabda (3.4.19).

No source / behavior changes in 2.9.4. Crypto code, dispatcher
routing, and SHA-NI hot path are byte-identical to 2.9.3.

## [2.9.3] — 2026-04-25

Lands the byte-encoded SHA-NI compress that 2.9.2 staged the probe
for. `sha256_transform_ni` is now a real one-block compress derived
verbatim from the Linux kernel's `arch/x86/crypto/sha256_ni_asm.S`
(BSD/GPLv2 → GPL leg under sigil's GPL-3.0). On SHA-NI-capable
x86_64 hosts, sigil's SHA-256 dispatcher routes through the hardware
path; on hosts without the extension, the software FIPS 180-4 path
remains the implementation.

Bench numbers on the dev host (Cyrius 5.6.41) — software vs NI:

| input | software | SHA-NI | speedup |
| ----- | -------- | ------ | ------- |
| 64 B  | 10 µs    | 470 ns | ~21×    |
| 1 KB  | 88 µs    |  2 µs  | ~44×    |
| 64 KB | 5.32 ms  | 157 µs | ~34×    |

This closes out the SHA-256 hot-path entry from the roadmap. sit's
`status-100files` and `add-1MB` paths (the ones that motivated the
work) pick up the win automatically through the dispatcher.

### Added

- **Real `sha256_transform_ni` body in `src/sha_ni.cyr`.** Replaces
  the 2.9.2 `-1` stub with a SHA-NI single-block compress. The
  function packs sigil's 8-byte-per-h_i ctx layout into a contiguous
  packed-dword state buffer at module-global scratch, runs the
  kernel's 16-iteration ping-pong loop (PSHUFB byte-swap, SHA256RNDS2
  pairs interleaved with SHA256MSG1/MSG2 schedule updates), then
  unpacks back to ctx with zero-extending 64-bit stores so the
  software path's `store64` invariant survives. State, K table, and
  PSHUFFLE_BYTE_FLIP_MASK live in module-global aligned scratch
  initialized lazily on first call (`_sha_ni_init`). The K constants
  are embedded directly rather than read from `sha256.cyr`'s table
  so this module has no init-order dependency.
- **`_sha_ni_align16` helper.** `alloc()` is 8-byte-aligned but
  PSHUFB and PADDD with m128 operands raise #GP on misaligned
  addresses. The helper rounds an alloc'd pointer up to a 16-byte
  boundary; init over-allocates each scratch buffer by 16 bytes and
  uses the aligned slot.
- **Cross-path test ring in `tests/tcyr/sha_ni.tcyr`.** FIPS 180-4
  vectors (empty, "abc", 56-byte two-block, 1KB, 64KB) routed
  through the dispatcher with `_sha_ni_cache` forced to 0 (software)
  pin the software path's correctness. Cross-path equality at 56B /
  1KB / 64KB hashes each input twice (once with `_sha_ni_cache=0`,
  once with `_sha_ni_cache=1`) and asserts byte-equal digests —
  catches any opcode-encoding regression deterministically. Test
  also includes `lib/ct.cyr` and `lib/keccak.cyr` so the stdlib
  symbols sigil's chain references are resolved (was an oversight).
- **`tests/bcyr/sigil.bcyr` SHA-256 throughput rows** at 64B / 1KB
  / 64KB for both software and NI paths. Captured in
  `benches/history.csv` under the `v2.9.3` label.
- **`docs/development/issues/archive/2026-04-25-sha-ni-compress-design.md`.**
  Pre-implementation design doc covering instruction semantics, the
  state-layout impedance between sigil's ctx and SHA-NI's XMM
  registers, the kernel-derived 16-iteration loop structure, and
  the encoding plan. Lives under `docs/development/issues/` per the
  project convention for in-flight design notes.

### Changed

- **`sha256_transform_ni` return contract.** Was `-1` (no-op
  fall-through to software) in 2.9.2; now `0` (hashed in hardware).
  The dispatcher in `sha256_transform` already handled both return
  values, so callers see no surface change — only behavior change
  is faster digests on SHA-NI hosts.

### Removed

- **SHA-256 hot-path roadmap entry.** Shipped, moves to this entry.

## [2.9.2] — 2026-04-25

Lays the SHA-NI hardware-acceleration foundation surfaced by sit
v0.6.4's perf review (2026-04-25). Sigil's current SHA-256 tops out
at ~12 MB/s on 64KB inputs versus ~1 GB/s on x86_64 SHA-NI hardware
— ~80x headroom — and is the dominant cost in sit's `status-100files`
and `add-1MB` flows. This release ships the CPUID probe + dispatch
wire-point so the byte-encoded SHA-NI compress can land in 2.9.3 as
a drop-in replacement for the stubbed `sha256_transform_ni` body
without touching the dispatcher or the public surface.

The split (foundation in 2.9.2, compress in 2.9.3) keeps the
risky-encoding step contained: a wrong opcode in a SHA-256 transform
produces silent wrong-hash digests, exactly the failure mode the
"Sigil IS the trust boundary" constraint forbids. Shipping the probe
ahead of the compress lets consumers (sit, daimon, kavach) pick up
the dispatch infrastructure now and the throughput win on the next
patch without a second wave of integration churn.

### Added

- **`src/sha_ni.cyr` — SHA-NI CPUID probe + dispatch entry point.**
  `sha_ni_available()` runs CPUID leaf 7 sub-leaf 0 and returns 1
  when EBX bit 29 (SHA extensions) is set, 0 otherwise. The probe
  result is cached in `_sha_ni_cache` (sentinel = 2 means uncached),
  matching `_aes_ni_cache` discipline so the CPUID instruction is
  paid exactly once per process. `sha256_transform_ni(ctx)` is a
  sentinel stub in 2.9.2: it returns `-1` to signal "not implemented"
  so the dispatcher in `sha256_transform` falls through to the
  software FIPS 180-4 path on every host. 2.9.3 replaces the stub
  body with the byte-encoded Intel SHA-NI sequence (load ABEF/CDGH
  state, byte-swap message dwords via PSHUFB, 16 message-schedule
  iterations × 4 rounds via SHA256RNDS2/MSG1/MSG2, store result).
- **`tests/tcyr/sha_ni.tcyr` — probe contract + dispatcher
  regression test.** Confirms `sha_ni_available()` returns 0 or 1
  (not the uncached sentinel 2) and is stable across calls; locks
  in the 2.9.2 stub contract that `sha256_transform_ni` returns -1;
  cross-checks `sha256("abc", 3, ...)` through the dispatcher
  matches the FIPS 180-4 `ba7816bf...f20015ad` vector to verify the
  new wire-point in `sha256_transform` doesn't regress the software
  path.

### Changed

- **`src/sha256.cyr:172` — `sha256_transform` dispatch wire-point.**
  Adds an `if (sha_ni_available() == 1) { if (sha256_transform_ni(ctx) == 0) { return 0; } }`
  prelude. With the 2.9.2 stub returning -1 unconditionally, the
  software path runs on every host — measured no regression
  (existing 605 → 609 tests, all passing). When 2.9.3 replaces the
  stub body, the dispatcher needs no change to pick up the
  hardware path.
- **`src/lib.cyr` and `cyrius.cyml` modules list — `src/sha_ni.cyr`
  added before `src/sha256.cyr`.** Same dependency-order pattern as
  `src/aes_ni.cyr` → `src/aes_gcm.cyr`. The dist bundle stays
  self-contained.
- **`docs/development/roadmap.md` — SHA-256 hot-path entry added
  under Road to v3.0 / Sigil-internal.** Records the sit v0.6.4
  source attribution, the 12 MB/s → 1 GB/s headroom, the
  cyrius 5.5.22+ inline-asm gate now being clear, and the staged
  delivery plan (foundation 2.9.2 / compress 2.9.3).
- **`VERSION` and `cyrius.cyml` 2.9.1 → 2.9.2.**
- **`cyrius.cyml` cyrius pin 5.5.30 → 5.6.40.** The pin had drifted
  out of sync with the actively-installed toolchain (`cyrius --version`
  reports 5.6.40); refreshing `lib/` via `cyrius deps` confirmed all
  17 vendored stdlib modules now match the 5.6.40 install file-by-
  file. `lib/alloc.cyr` picks up the v5.6.34 heap-grow rounding fix
  (round to next 1MB boundary instead of stepping by exactly
  0x100000) that prevents SIGSEGV on `alloc(>1MB)` near the brk
  grow-point. The pin bump is documentation: `cyrius deps` already
  uses whatever toolchain is on PATH, but the pin advertises what
  the codebase has been validated against. 5.6.40 supersedes 5.5.30
  with the cumulative 5.5.31..5.6.40 stdlib + frontend deltas.
- **`cyrius.cyml` `[deps] stdlib` adds `"bench"`.** Previously
  `lib/bench.cyr` was tracked in git but missing from the deps list,
  so `cyrius deps` wouldn't repopulate it after a clean. The bench
  harness (`tests/bcyr/sigil.bcyr`) includes it directly. Adding to
  the deps list keeps `lib/` rebuildable from a clean state.

### Notes for consumers

- **No public-surface change.** Existing `sha256()`, `hash_data()`,
  `hash_file()` calls continue to behave identically; the probe is
  internal. Consumers don't need to update import sites.
- **No throughput delta in 2.9.2.** sit's `status-100files` and
  `add-1MB` flows are still software-bound until 2.9.3 lands the
  compress. The release surfaces the foundation early so 2.9.3 is
  a focused crypto-correctness patch with the integration already
  exercised.
- **3.0 compatibility.** The 3.0 branch will pick this up via a
  main → 3.0 merge. The dispatch wire-point is orthogonal to the
  3.0 PQC + parallel-batch-verify scope, so no merge conflicts
  expected.

## [2.9.1] — 2026-04-21

Activates the AES-NI hardware dispatch staged in 2.9.0, now that
Cyrius 5.5.21's 16-byte array-global alignment fix has shipped.
`aes256_encrypt_block` delegates to the NI path at runtime on
AES-NI hosts and falls back to the FIPS 197 §5.1 software path
otherwise. Also bumps the Cyrius toolchain pin to 5.5.30 and
closes out a latent stdlib-include gap in the ML-DSA sampling
test.

### Changed

- **`src/aes_gcm.cyr` — AES-NI dispatch live.** `aes256_encrypt_block`
  calls `aes_ni_available()` on entry; when AES-NI is reported
  AND the `round_keys` pointer is 16-byte aligned, it delegates
  to `aes256_encrypt_block_ni`. Otherwise it falls through to the
  software FIPS 197 §5.1 path below. The 16-alignment guard is
  load-bearing: the NI path's PXOR / AESENC memory-operand forms
  #GP on unaligned round-key pointers, and while Cyrius 5.5.21
  guarantees 16-alignment for array globals and `fl_alloc` returns
  16-aligned blocks, bump-`alloc(240)` is only 8-aligned.
  Upstream callers that already followed CLAUDE.md's
  "fl_alloc-for-round-keys" discipline now get the NI speedup
  transparently; any caller using `alloc(240)` keeps running the
  software path without crashing. The security guarantees
  (constant-time tag compare, round-key zeroization, no branches
  on secret data) are unchanged.
- **`src/aes_gcm.cyr` now `include`s `src/aes_ni.cyr`** at the
  top. Prior arrangement required every consumer to list both
  files; omitting the NI include let cc5 silently stub
  `aes_ni_available` / `aes256_encrypt_block_ni` and crash at
  first call. Folding the dependency in makes `src/aes_gcm.cyr`
  self-contained.
- **`src/aes_ni.cyr` — probe caches CPUID result, dispatch live.**
  Replaces the 2.9.0 pin of `_aes_ni_cache = 0`. First call to
  `aes_ni_available()` runs the CPUID leaf-1 probe and caches
  0 or 1 in the global; later calls return the cached answer.
  Module header rewritten to drop the "deferred pending Cyrius
  fix" narrative — 5.5.21 closed out the failure mode.
- **`cyrius.cyml` cyrius pin 5.5.11 → 5.5.30.** Picks up the
  array-global alignment fix (5.5.21) that unblocked AES-NI, the
  `cyrfmt --write` flag (5.5.22), the per-arch `sys_*` routing
  in `lib/io.cyr` (5.5.18), the macOS `lib/alloc_macos.cyr`
  delegation (5.5.16), the u64-keyed `lib/hashmap.cyr` variant
  (5.5.20), and the expanded reserved-keyword diagnostic (5.5.26).
  NSS/PAM/fdlopen stdlib work (5.5.23–5.5.30) is irrelevant to
  sigil's single-threaded crypto core.
- **`CLAUDE.md` quirks section refreshed to 5.5.30.** Quirk #4
  updated to list the full reserved-keyword set cc5 5.5.26
  diagnoses (`match`, `in`, `default`, `shared`, `object`,
  `case`, `else`). New quirk #6 documents the 16-byte alignment
  guarantee for `var x[N]` with `N > 8` since 5.5.21.

### Fixed

- **`tests/tcyr/mldsa_sample.tcyr` — add missing
  `src/mldsa_encode.cyr` include.** `src/mldsa_sample.cyr:242`
  calls `_mldsa_polyz_unpack` which is defined in
  `src/mldsa_encode.cyr`. The test was pulling sample without
  encode, so cc5 stubbed the symbol and the run looped through
  the first three `test_group()` headers forever (undefined-
  function crash-back-to-main). With the include added, the
  test completes cleanly with 16 passed, 0 failed. Found via
  the CLAUDE.md "main restart loop" quirk.
- **`fuzz/fuzz_ed25519.fcyr` — add missing `lib/ct.cyr`
  include.** Same class of defect as the mldsa_sample fix:
  `lib/ct.cyr` defines `ct_select`, which `src/ed25519.cyr`
  uses during scalar multiplication (`_ge_table_select` for the
  constant-time fixed-base lookup). The fuzz harness included
  `src/ct.cyr` (`ct_eq` / `ct_eq_32`) but not `lib/ct.cyr`, so
  cc5 stubbed `ct_select` and the first `ed25519_sign` or
  `_ed_B_table` build at runtime SEGV'd. With `lib/ct.cyr`
  added, all 11 fuzz assertions pass — canonical-S reject,
  single-byte corruption rejection, multi-byte corruption
  rejection, point-decoding edge cases. Same include
  hardening applied to `fuzz_integrity.fcyr` and
  `fuzz_revocation.fcyr` defensively (they didn't trip on
  5.5.30 but they include `src/ed25519.cyr` and could regress
  on future ed25519 changes that pull ct_select into an
  earlier code path).
- **`.github/workflows/ci.yml` cyrius pin 5.2.1 → 5.5.30.**
  CI was running six minors behind the sigil source; the
  `lib/hashmap.cyr` u64-key branch added in 5.5.20 and the
  macOS `lib/alloc.cyr` selector added in 5.5.16 were
  unparseable under 5.2.1, producing the `expected '=', got var`
  error at line 808 of the preprocessed include stream on
  `cyrius build programs/smoke.cyr`. Matches the new pin in
  `cyrius.cyml`.

### Performance

Single-threaded, Linux x86_64 with AES-NI, `cyrius bench` via
`scripts/check.sh`:

| benchmark                       | 2.9.0 (software) | 2.9.1 (AES-NI)  | delta       |
|---------------------------------|------------------|-----------------|-------------|
| aes256_encrypt_block            | 4 µs             | **11 ns**       | **363×**    |
| aes_gcm_encrypt_1kb             | 1.223 ms         | **900 µs**      | 26% faster  |
| aes_gcm_decrypt_1kb_valid       | 1.230 ms         | **901 µs**      | 27% faster  |
| aes_gcm_decrypt_1kb_forged      | 1.228 ms         | **904 µs**      | 26% faster  |

`aes256_key_expansion` stays on the software path (no NI
counterpart used) at ~1 µs. GCM gains are modest compared to the
raw block-encrypt win because GHASH (bit-by-bit GF(2^128)
multiply) dominates 1 KB runs — a future NI/CLMUL-assisted GHASH
would close that gap.

### Verified

- FIPS 197 §C.3 AES-256 single-block vector matches on both the
  hardware path (via `aes256_encrypt_block_ni` directly) and the
  dispatcher. `tests/tcyr/aes_ni.tcyr` — 4 passed, 0 failed.
- Full test suite on cc5 5.5.30: aes_gcm 15, aes_ni 4, agnosys
  26, bigint 13, crypto 25, ed25519 20, ed25519_bug 3, field 18,
  hkdf 13, mldsa_encode 20, mldsa_ntt 10, mldsa_params 39,
  mldsa_poly 32, mldsa_reduce 42, mldsa_rounding 28,
  mldsa_sample 16, mldsa 17, security 39, sha512 3, sigil 96,
  types 78, verify 48. All green.

## [2.9.0] — 2026-04-20

Ships **HKDF** (RFC 5869) on top of the existing HMAC-SHA256
primitive — the key-derivation building block majra's planned
QUIC transport needs. Stages the AES-NI hardware-acceleration
scaffold (CPUID probe + AESENC opcode sequences) but defers the
live dispatch into `aes_gcm_encrypt` to a follow-up release; see
the Deferred section below.

### Added — HKDF-SHA256 (`src/hkdf.cyr`)

- **`hkdf_extract(salt, salt_len, ikm, ikm_len, prk_out)`** — RFC
  5869 §2.2 extract step. One HMAC-SHA256 call; 32-byte PRK
  output. Empty salt is handled per spec (HashLen zero bytes
  substituted), so callers can pass `(0, 0)` cleanly.
- **`hkdf_expand(prk, prk_len, info, info_len, out, out_len)`** —
  RFC 5869 §2.3 expand step. Iterative HMAC over
  `T(i-1) || info || i`; emits up to `out_len` bytes of OKM. The
  RFC cap of `255 * HashLen = 8160` bytes is enforced (returns
  `-2` on overflow). Scratch buffer holding `T(i-1) || info || i`
  and every `T(i)` intermediate is zeroized before free.
- **`hkdf(salt, salt_len, ikm, ikm_len, info, info_len, out, out_len)`** —
  extract+expand one-shot convenience wrapper. The intermediate
  PRK lives on the stack, is consumed by the expand step, and is
  zeroized before return — callers never see it.
- **Globals for cross-call state** — the expand loop's scratch
  pointer, info pointer, output pointer, counter, and produced
  count live in `_hkdf_*` globals. The deeply nested HMAC→SHA-256
  call chain clobbers locals on cc5 across module boundaries
  (we hit this during TC2 bring-up); globals are the sigil-wide
  standard workaround for this exact pattern (see sha256.cyr,
  ed25519.cyr, aes_gcm.cyr for the same treatment).

### Verified against RFC 5869 Appendix A

- **TC1** (standard IKM + salt + info, 42-byte OKM): PRK + OKM
  match.
- **TC2** (80-byte IKM + 80-byte salt + 80-byte info, 82-byte OKM
  across three expand rounds): PRK + OKM match.
- **TC3** (no salt, no info, 42-byte OKM): PRK + OKM match.
- Edge: `out_len > 8160` returns `-2`. Edge: `out_len == 0`
  returns 0 and writes nothing.

Total assertions in `tests/tcyr/hkdf.tcyr`: **13/13 pass**.

### Added — benchmarks

Added to `tests/bcyr/sigil.bcyr`; raw numbers from a single host
on 5.4.12-1:

| Bench              | Mean     | Notes                                  |
| ------------------ | -------- | -------------------------------------- |
| `hkdf_extract`     | 21us     | 64B IKM + 32B salt, one HMAC-SHA256    |
| `hkdf_expand_4kb`  | 2.807ms  | Derive 4096B of OKM (128 HMAC rounds)  |

The `hkdf_extract` number tracks the 10-20µs band for HMAC-SHA256
over a single short message. `hkdf_expand_4kb` is an HMAC-per-32B
loop (128 rounds to fill 4 KB); the ~22µs per round matches the
extract cost. Both are entirely limited by SHA-256 throughput.

### Deferred — AES-NI hardware acceleration

The AES-NI bring-up staged but did not wire in fully. The
scaffold lives in `src/aes_ni.cyr`:

- `aes_ni_available()` — CPUID leaf 1 ECX bit 25 feature probe.
- `aes256_encrypt_block_ni(round_keys, in, out)` — byte-accurate
  `AESENC`/`AESENCLAST` sequence over the 14 round keys.
- Round-key layout-compatible with the software encryptor, so
  the dispatch is a one-line switch once the blocker clears.

**Why it didn't ship live:** cc5-5.4.12 has a codegen anomaly
where an inline-asm store into a caller-supplied output pointer
observably works when the emitting function is in the same
compilation unit as the caller, but does NOT observable-write
when the function is pulled in via `include` from a separate
source module. The byte sequence emitted is byte-for-byte
identical (verified via `objdump`); the disassembly shows the
`mov [rdi], rcx` and `movq [rdi], 0x12345678` instructions at
the expected offsets; the caller's post-call reload from its
local slot reads the pre-call zero. Reproduced on three minimal
programs — module-scope does not write, inline does. Filed as a
cyrius bug.

Until the bug clears, `aes_ni_available()` is pinned to 0 and
the GCM dispatch stays on the well-tested software path. The
scaffold asm is stable and ships in `dist/sigil.cyr` so the
2.9.1 activation is a one-line change. Software GCM numbers
(~1.2ms/KB encrypt) are unchanged from 2.8.4.

### Changed

- **`cyrius.cyml` [package] description** — adds "HKDF" to the
  primitive list: Ed25519, SHA-256/512, HMAC, **HKDF**,
  AES-256-GCM, integrity, audit.
- **`src/lib.cyr` and `cyrius.cyml` [lib] modules** — add
  `src/hkdf.cyr` after `src/hmac.cyr` and `src/aes_ni.cyr` after
  that. Dist bundle now ships 17 modules (15 + HKDF + AES-NI).

### Verified

- `cyrius build programs/smoke.cyr build/sigil-smoke` — clean.
- All 14 `.tcyr` suites pass (hkdf new + aes_ni stub new + 12
  existing): **396 assertions, 0 failures** (up from 381 in
  2.8.4).
- `cyrius build tests/bcyr/sigil.bcyr build/bench && ./build/bench`
  runs clean; HKDF rows captured alongside the existing 17.
- `cyrius distlib` emits `dist/sigil.cyr` with `v2.9.0` header;
  bundle includes hkdf.cyr and aes_ni.cyr.

## [2.8.4] — 2026-04-19

Two bundled changes: a **toolchain refresh** to bring sigil onto
the current Cyrius pin, and a new **AES-256-GCM** AEAD primitive
that completes sigil's symmetric-crypto surface for the AGNOS
ecosystem. The symmetric primitive is the AEAD that majra's
`ipc_encrypted.cyr` consumes; before 2.8.4 majra hand-rolled a
stub.

### Added — AES-256-GCM AEAD (`src/aes_gcm.cyr`)

- **AES-256 block cipher** — FIPS 197, forward direction only (GCM
  never invokes the inverse). Full 256-byte Rijndael S-box, 14-round
  Nk=8 key schedule producing 240 bytes of round keys. The S-box
  and Rcon tables ship as hex string literals decoded once into an
  `alloc`-backed buffer at first use, keeping the fixup cost off
  the hot path.
- **GHASH** — bit-by-bit GF(2^128) multiplication under the GCM
  reduction polynomial `x^128 + x^7 + x^2 + x + 1`. Constant-time
  by construction (exactly 128 shift+xor per block, no data-
  dependent branches). Table-based acceleration is deferred as a
  perf-only follow-up.
- **`aes_gcm_encrypt(key, iv, aad, aad_len, pt, pt_len, ct_out, tag_out)`**
  and **`aes_gcm_decrypt(...) -> ERR_NONE | ERR_INTEGRITY_MISMATCH`**.
  12-byte IV (96-bit RFC fast path). 16-byte authentication tag.
  Arbitrary-length IV is a deferred follow-up.
- **AEAD contract honoured** — decrypt computes the expected tag
  first, compares in constant time via `ct_eq`, and zeroes
  `pt_out` on tag failure so plaintext never escapes. The
  CTR-mode pass runs unconditionally to keep the valid-tag and
  forged-tag decrypt paths within ~1% of each other (see
  benchmark numbers below).
- **Key material zeroization** — the 240-byte round-key schedule
  and every intermediate scratch (`H`, `Y`, `S`, `J0`, counter,
  zero block, length block) is overwritten with zeros before free
  on every call. Matches sigil's existing Ed25519 / HMAC hygiene.
- **Software-only.** No inline asm / no AES-NI — Cyrius doesn't
  support inline asm today. A hardware path is a future patch
  once the toolchain exposes the intrinsics.

### Verified against NIST SP 800-38D

- **TC1** (empty PT + empty AAD, zero key + zero IV):
  tag = `530f8afbc74536b9a963b4f1c4cb738b`.
- **TC2** (single zero block PT, zero key + IV):
  CT = `cea7403d4d606b6e074ec5d3baf39d18`,
  tag = `d0d1c8a799996bf0265b98b5d48ab919`.
- **TC14** (64-byte PT, no AAD, NIST AES-256 vector):
  CT + tag match the published fixture.
- **TC15** (20-byte AAD + 60-byte PT, partial final block):
  CT + tag = `...76fc6ece0f4e1768cddf8853bb2d551b`.
- Decrypt roundtrip passes; single-bit tag flip returns
  `ERR_INTEGRITY_MISMATCH` and the plaintext output buffer is
  zero at the head, middle, and tail (no leak).

Total assertions in `tests/tcyr/aes_gcm.tcyr`: **15/15 pass**.
Total sigil assertion count across all suites: **381** (up from
366 in 2.8.3).

### Added — benchmarks

Added to `tests/bcyr/sigil.bcyr`; raw numbers from a single
host under 2.8.4:

| Bench                          | Mean     | Notes                                 |
| ------------------------------ | -------- | ------------------------------------- |
| `aes256_key_expansion`         | 1us      | 32-byte key → 240-byte schedule       |
| `aes256_encrypt_block`         | 4us      | 16-byte single-block encrypt          |
| `aes_gcm_encrypt_1kb`          | 1.216ms  | 64-block CTR + GHASH                  |
| `aes_gcm_decrypt_1kb_valid`    | 1.220ms  | Valid tag; full decrypt               |
| `aes_gcm_decrypt_1kb_forged`   | 1.229ms  | Flipped-bit tag; full CT pass still runs |

The valid-vs-forged gap is **<1%**. That's the empirical proof
that the tag verification is constant-time and there is no
early-exit on the auth path. If a future edit drops this below
1% or drifts it above 10%, treat as a regression.

### Changed — toolchain refresh

- **`cyrius` pin: 5.2.1 → 5.4.8** in `cyrius.cyml`. Picks up the
  larger fixup table (16384 up from 8192), reliable compound
  assignment, negative-literal support, and the stdlib evolution
  of the past two minor versions. The `CLAUDE.md` compiler-quirks
  section has been rewritten to reflect cc5 reality — most of
  the cc3-era workarounds (hand-emitted byte 13 for `\r`, `(0 - N)`
  for negative literals, the 256 initialized-global cap, the 8192
  fixup cap) are no longer needed. Still genuinely present:
  occasional local clobbering across deeply nested call chains,
  and `fl_alloc` vs `alloc` discipline.
- **Vendored stdlib refreshed.** `lib/json.cyr` and `lib/string.cyr`
  had drifted under 5.4.8 — copied fresh from `~/.cyrius/lib/` via
  the established sync-if-different pattern. `lib/agnosys.cyr`
  stays unique to sigil (it wraps the AGNOS kernel interface
  layer; not vendored upstream).

### Verified

- `cyrius build programs/smoke.cyr build/sigil-smoke` — clean,
  smoke run exits 0.
- All 12 `.tcyr` suites pass (aes_gcm new + 11 existing):
  **381 assertions, 0 failures.**
- `cyrius distlib` emits `dist/sigil.cyr` with `v2.8.4` header,
  15 bundled modules (includes aes_gcm), 5780 lines.

## [2.8.3] — 2026-04-17

### Fixed — dist bundle was referencing un-bundled agnosys symbols

Cyrius 5.2.1 added a compile-check to `cyrius distlib`: after
concatenating the declared modules, it compiles the resulting bundle
standalone to catch undefined-symbol references. The first run
against sigil 2.8.2 flagged the bundle as NOT self-contained.

The 2.8.2 bundle (from 2.8.2's manifest) included all 18 src modules,
four of which wrap agnosys (`tpm.cyr`, `ima.cyr`, `secureboot.cyr`,
`certpin.cyr`) and reference enums like `TPM_SHA256`, `SB_ENABLED`,
`CERTPIN_VALID` plus functions like `tpm_seal`, `secureboot_detect_state`
that come from `lib/agnosys.cyr`. Those includes are stripped by
`distlib`, so a consumer pulling only `dist/sigil.cyr` could not
compile — the bundle silently referenced symbols a consumer had
no way to provide unless they also pulled agnosys and included
its bundle first in the right order.

This was a real regression introduced in 2.5.0 when the agnosys
wrappers landed (the hand-maintained `scripts/bundle.sh` happened
not to list them, which — by accident — kept the bundle self-
contained through 2.8.0. 2.8.2's manifest-driven `distlib` adopted
every module including the wrappers, exposing the issue.)

Cyrius' CHANGELOG 5.2.1 entry called this out and held their stdlib
fold-in at sigil 2.1.2 pending a fix. This release is that fix.

### Changed — bundle scope narrowed

- **`[build] modules`** in `cyrius.cyml` now explicitly excludes
  the four agnosys-wrapping modules. The bundle ships as the
  self-contained core: crypto (SHA-256/512, HMAC, Ed25519),
  constant-time compare, bigint, trust engine, integrity verifier,
  revocation list + CRL, audit log, verification engine. 14
  modules / 5118 lines.
- **Consumers who want the AGNOS kernel-interface layer** (TPM
  seal/unseal, IMA status, Secure-Boot detection, certificate
  pinning) should include sigil via `src/lib.cyr` against a git-
  pinned checkout — that pulls agnosys as a proper dep and gets
  all 18 modules in the correct order. The `dist/sigil.cyr` path
  is now documented as "core library only".
- The manifest comment on `modules = [...]` makes the exclusion
  explicit so a future maintainer doesn't re-add the wrappers and
  break the bundle again.

### Changed — toolchain bump

- **`cyrius` pin: 5.2.0 → 5.2.1** (`cyrius.cyml` +
  `.github/workflows/ci.yml`). Picks up the `distlib` compile-check
  that caught this issue, plus `cyrius deps --lock` / `--verify`
  and `cyrius publish`.

### Verified

- `cyrius distlib` → clean exit (no self-containment warning),
  `dist/sigil.cyr: 5118 lines (v2.8.3)`.
- 11/11 `.tcyr` pass, 3/3 fuzz OK, 12/12 benches run, smoke
  exit 0 (library behaviour is unchanged — agnosys wrappers are
  still built and tested via `src/lib.cyr`).

## [2.8.2] — 2026-04-17

### Fixed — distribution bundle was missing 3 modules

`scripts/bundle.sh` hand-listed the src modules to concatenate
into `dist/sigil.cyr`. The list hadn't been updated since 2.5.0,
so the last three shipped bundles (2.5.0 – 2.8.1) silently
omitted `src/ima.cyr`, `src/secureboot.cyr`, and `src/certpin.cyr`
— the entire agnosys-wrapper layer. Consumers pulling the bundle
got sigil's crypto + trust core but none of the TPM / IMA /
Secure-Boot / certpin sigil_* wrappers.

No runtime impact on sigil's own `cyrius build` / `cyrius test`
paths (those use `src/lib.cyr` directly), and no reported
downstream incident — the bundle consumers are the other AGNOS
crates and they've been pulling via `[deps.sigil]` modules that
end up resolving through `src/lib.cyr` on their side. But any
consumer that copied `dist/sigil.cyr` verbatim would be missing
the wrappers.

### Changed — `scripts/bundle.sh` → `cyrius distlib`

Cyrius 5.2.0 shipped `cyrius distlib` as the official library-
distribution command, reading `[build] modules` (or `[lib] modules`)
from `cyrius.cyml`. Removes the per-repo hand-maintained bundle
script — the module list now lives in one place, is the same
list the language tooling uses for dep resolution, and can't
drift away from `src/lib.cyr` silently.

- Added `[build] modules = [...]` to `cyrius.cyml` listing all
  18 src/ modules in dependency order (same order as
  `src/lib.cyr`'s includes). Comment in the manifest makes the
  "keep both files in sync" invariant explicit.
- Removed `scripts/bundle.sh`. The canonical regen path is now
  `cyrius distlib`.
- Regenerated `dist/sigil.cyr` — went from 5296 lines / 15
  modules (2.8.1) to 5420 lines / 18 modules (this release).

### Verified

- `cyrius distlib` → `dist/sigil.cyr: 5420 lines (v2.8.2)`.
- Bundle now contains all 18 src/ modules (was 15) — verified via
  `grep -c '^# --- '`.
- No remaining references to `scripts/bundle.sh` outside
  historical CHANGELOG entries.
- 11/11 `.tcyr` pass, 3/3 fuzz OK, smoke exit 0 (library
  behavior unchanged — only the packaging path moved).

## [2.8.1] — 2026-04-17

### Security — HIGH

- **`ed25519_generate_keypair` silent entropy failure.** The
  pre-2.8.1 implementation had two unchecked paths in the
  `/dev/urandom` read:
  - `file_open("/dev/urandom", 0, 0)` — no check of the returned
    `fd`. On failure (`fd = -1`), the subsequent `file_read(-1, …)`
    returned an error code, and `seed[32]` stayed with whatever
    bytes were on the stack at that frame's location.
  - `file_read(fd, &seed, 32)` — single unchecked call. A short
    read (e.g. 16 bytes actually delivered) left the upper half
    of the seed uninitialised.
  Either path would silently derive an Ed25519 key from
  partial / stale entropy. `trust.cyr`'s own `generate_keypair`
  already had the correct short-read loop (2.1.x); this one had
  been missed because it was reached only through
  `programs/smoke.cyr` and `tests/tcyr/ed25519.tcyr`'s
  "random keypair" block, which always ran on a host with a
  functional `/dev/urandom`.

  **Fix**: mirror the loop pattern from `trust.cyr:generate_keypair`.
  Bail on open failure (zero sk_out/pk_out, return 0). Accumulate
  reads in a `got < 32` loop. On any short or failing read, close
  the fd, zeroise the seed and outputs, return 0. Success returns
  1 (new return-value contract; prior caller convention of
  "always 0" is upheld for null-output scenarios by explicit
  zeroisation so the failure is deterministic rather than silent).

  **Impact assessment**: no evidence this bit any shipped key —
  `ed25519_generate_keypair` is the only path affected, and every
  CI host plus the reference dev machine has a live `/dev/urandom`.
  Keys issued in practice came through a successful 32-byte read.
  The fix removes the trap without requiring key rotation on
  existing deployments.

  **Regression guard**: `tests/tcyr/ed25519.tcyr` now asserts the
  success return value is `1`. A refactor that silently drops the
  contract fails the gate.

### Changed

- **Roadmap restructured as "road to 3.0".** The 2.x milestones
  are done; `docs/development/roadmap.md` now explicitly splits
  v3.0 scope into (a) items blocked on Cyrius 5.2.x / 5.3.x
  (SHAKE for ML-DSA-65, `ct_select`, `secret var`), (b) items
  blocked on Cyrius 5.3.x threading (parallel batch verify), and
  (c) sigil-internal cleanups that batch into a single 3.0
  breaking bump. Cross-reference: the mirror items in
  `cyrius/docs/development/roadmap.md` under `v5.2.x / v5.3.x —
  Sigil 3.0 enablers`.

### Documentation

- `SECURITY.md` supported-versions table refreshed (was stuck at
  2.0.x/2.1.x, now 2.6.x – 2.8.x).
- `CLAUDE.md` status block: stale "2.0.0 → 2.7.1" range replaced
  with "2.0.0 → current".

### Verified

- 11/11 `.tcyr` pass (20 asserts in `ed25519.tcyr`, was 19 —
  adds the return-value contract).
- 3/3 fuzz harnesses OK.
- 12/12 benches run; numbers stable (ed25519_keypair ~990 µs,
  sign ~1.1 ms, verify ~6.9 ms — within noise of 2.8.0).
- Clean-build sweep from `rm -rf build`.
- Security grep (`sys_system`, `memcmp`, `strcpy`, `strcat`,
  unchecked short-read in crypto paths, path traversal, TODO/
  FIXME/XXX) → clean after the entropy fix. Only matches were
  doc comments referencing `\uXXXX`.

## [2.8.0] — 2026-04-17

### Added — certificate pinning (via agnosys)

Sigil now ships a thin certpin facade over agnosys 1.0.0. The
agnosys README had listed sigil as a consumer of
`agnosys[tpm, ima, certpin]` since 0.98; TPM / IMA / Secure-Boot
landed in 2.5.0 and certpin closes the remaining module.

Same wrapper pattern as `src/tpm.cyr` / `src/ima.cyr` /
`src/secureboot.cyr`: agnosys owns the wire format and the
constant-time byte compare, sigil exposes a narrow Result-free
surface that's safe to call on the hot path.

- **`src/certpin.cyr`** — new module, 4 public functions:
  - `sigil_cert_pin_status(host, actual_pin, pin_set, at)` — raw
    `CERTPIN_*` enum (VALID / MISMATCH / EXPIRED / NO_PIN_CONFIGURED).
    `at = 0` skips the expiry window check.
  - `sigil_cert_pin_check(host, actual_pin, pin_set)` — fast
    predicate. 1 iff VALID at `clock_epoch_secs()`. Collapses the
    no-pin and mismatch cases to 0; use the raw status function
    when the caller needs to distinguish them for first-use-trust
    policy.
  - `sigil_cert_pin_status_name(status)` — static C-string
    ("valid" / "mismatch" / "expired" / "no_pin" / "unknown") for
    logs and audit-event details. Names are advisory and must NOT
    be parsed back.
  - `sigil_cert_pin_compute(cert_path)` — wraps
    `certpin_compute_spki_pin`, unwraps the agnosys Result to a
    C-string or 0. Shells out to `openssl` via agnosys; intended
    for pin-set construction at config time, not per-connection
    use.
- **`src/lib.cyr`** now includes `src/certpin.cyr` after the
  other agnosys wrappers and before `src/verify.cyr`.

### Test coverage

- **`tests/tcyr/agnosys.tcyr`** adds 14 new certpin assertions
  (26 total, was 12). Purely in-memory pin-set fixtures — no
  network, no files, no openssl required on the CI host:
  - Status-enum name mappings for all 4 CERTPIN_* codes plus
    unknown-fallback.
  - VALID path: active entry, correct pin, deterministic `now`
    timestamp.
  - MISMATCH path: active entry, wrong pin.
  - NO_PIN_CONFIGURED path: unknown host.
  - EXPIRED path: entry with `expires=1`, `now=1 000 000`.
  - `sigil_cert_pin_compute` on a missing file returns 0
    without propagating an agnosys `Err`.

### Verified

- 11/11 `.tcyr` pass (`agnosys.tcyr`: 26 assertions, was 12).
- 3/3 fuzz harnesses OK.
- 12/12 benches run; no regressions.
- `./build/sigil-smoke` exit 0.

### Note

This closes the originally-planned 2.x roadmap. Remaining items in
`docs/development/roadmap.md` (PQC, hybrid signatures, parallel
batch verify, scatter-store for the fixed-base comb) are all
"Future" — they depend on Cyrius or AGNOS work that hasn't landed.

## [2.7.0] — 2026-04-17

### Added — JSON load paths (round-trip support)

Both persistence paths in sigil used to be write-only: you could
save a trust store or append to an audit log, but reloading either
after a restart meant starting from scratch. This release completes
the round-trip for both.

- **`sv_load_trust_store(sv, path)`** in `src/verify.cyr`. Parses
  the JSON array emitted by `sv_save_trust_store`, rebuilding
  `{content_hash, path, artifact_type, trust_level}` records into
  the verifier's trust-store map. Returns the number of artifacts
  loaded, or 0 on IO / parse failure. Signatures and
  `signer_key_id` are NOT restored (the save path never wrote
  them) — loaded artifacts come back as present-but-unsigned,
  matching the existing serialized form. A subsequent
  `sv_verify_artifact` will report them as "not in trust store"
  until re-signed.
- **`alog_load_from_file(log, path)`** in `src/audit.cyr`. Reads
  the JSON Lines stream from `alog_append_to_file` back into an
  `AuditLog`. Each line is parsed as a flat JSON object with
  fields `type`, `timestamp`, `path?`, `key_id?`, `content_hash?`,
  `passed?`. Lines whose `type` is an unknown event name are
  skipped rather than aborting — a newer writer must not take
  down an older reader doing forensic replay. Returns the number
  of events loaded, or `-1` on IO failure.
- **`audit_event_type_from_name(name)`** — inverse of
  `audit_event_name(t)`, used by the loader and exposed for
  consumers that want to match on named events.
- Both loaders reuse `_rj_parse_string` from `src/policy.cyr`
  (the escape-aware reader written for `rl_from_jsonl` in 2.5.0)
  — unified handling for `\"`, `\\`, `\n`, `\r`, `\t`, `\b`, `\f`,
  and `\u00XX` matches what `json_write_escaped` emits.

### Test coverage

- **`sigil.tcyr`** adds `audit jsonl load` (5 assertions + a
  missing-file guard): write 3 events, reload them, deep-check
  the first and last, then verify a nonexistent file returns -1
  without crashing. Assertion count 82 → 92.
- **`verify.tcyr`** adds `trust-store save+load` (5 assertions):
  save two artifacts at different trust levels, load into a fresh
  `SigilVerifier`, assert both trust levels survive. Plus a JSON
  escape round-trip (path containing `"` and `\`) and a
  missing-file check. Assertion count 37 → 43.

### Added — final parity closeout

One last `rust-old/` sweep before removal surfaced two remaining
missing surfaces. Both landed in this release so the rust-old
reference can be deleted with no outstanding parity debt.

- **`hash_file_with(path, algorithm)`** in `src/trust.cyr`. Mirror
  of `hash_data_with` but for on-disk content — dispatches to
  SHA-256 or SHA-512 by `HASH_ALG_*`. Unknown algorithm falls
  back to SHA-256 (same policy as `hash_data_with`). Uses
  streaming 4 KB reads, same as `hash_file`.
- **`sv_verify_package(sv, path, expected_hash)`** in
  `src/verify.cyr`. Package install-time verification path:
  wraps `sv_verify_artifact(sv, path, ARTIFACT_PACKAGE)` and —
  when `expected_hash` is non-zero — layers a constant-time
  content-hash match. Mismatch adds a failing `"expected_hash"`
  trust-check and fails the whole result. Pass `0` as
  `expected_hash` to verify without a known hash.
  - Note vs. Rust: the Rust `verify_package` had an early-exit
    when `policy.verify_on_install` was false. That gate is
    dropped here — `verify_on_install` has been a user-set
    policy knob for several releases and consumers enforce it
    themselves before calling in.

### Removed — `rust-old/` reference tree

6 552 lines of Rust across 13 files (audit / chain / error /
integrity / lib / policy / tests / tpm / trust / types / verify
plus Cargo manifests). Preserved through the 2.x series for
cross-port audits; the last gap surfaced by this 2.7.0 sweep is
closed above. Removal clears the repo root of Rust artifacts and
takes `rust-old/target/` off the `.gitignore`. The
cross-implementation benchmark baseline in
`benchmarks-rust-v-cyrius.md` stays as archival reference — it
is never rebuilt per release.

- `CLAUDE.md` — dropped the "Rust source preserved in `rust-old/`"
  TDD discipline line and the "Ported from: Rust v1.0.0" status
  block now reads "removed in 2.7.0 after parity closeout".
- `SECURITY.md` — `rust-old/` pointer replaced with the same
  closeout reference.
- `.gitignore` — `/rust-old/target/` entry removed.

### Test coverage

- **`sigil.tcyr`** adds `hash_file_with` (4 assertions: SHA-256,
  SHA-512, unknown-algo fallback, missing-file). Assertion count
  92 → 96.
- **`verify.tcyr`** adds `verify_package` (3 groups × ~2 checks:
  no expected hash → no `expected_hash` check surfaced; matching
  hash → check passes; mismatched hash → check fails + whole
  result fails). Assertion count 43 → 48.

### Verified

- 11/11 `.tcyr` pass. 3/3 fuzz. 12/12 benches. Smoke exit 0.
- `./build/sigil-smoke` unchanged (loaders + new parity fns are
  opt-in — not on the hot path).

## [2.6.0] — 2026-04-17

### Changed — agnosys 1.0.0

- **`[deps.agnosys]` bumped `0.98.0` → `1.0.0`**. Agnosys 1.0 froze
  its public API and landed 139 module-prefix renames pre-freeze
  (see agnosys `CHANGELOG`). The renames affected `certinfo_*`,
  `security_*`, `journal_*`, `verity_*`, `boot_*`, `fw_*`, `nft_*`,
  and `checked_syscall`. **Sigil is unaffected**: the modules we
  wrap (`tpm_*`, `ima_*`, `secureboot_*`) were listed in agnosys'
  "already clean" set, and we don't wrap `certpin` yet (queued for
  2.7.0+). All 11 `.tcyr` files still pass against the new tag, no
  sigil source changed for this bump.

### Breaking — Tier 2 dead-field cleanup

Completes the dead-code sweep started in 2.5.0. These fields had
no read path (setter/getter defined, no caller) but their backing
storage was still allocated on every instance. A downstream audit
across 8 AGNOS consumer repos found zero real callers for any of
the removed names (argonaut's vendored `lib/sigil.cyr` copies the
bundle — those definitions regenerate with the new layout).

- **`TrustedArtifact`: 80 → 48 bytes.** Dropped:
  - `signature_len` field + getter — Ed25519 signatures are always
    exactly 64 bytes; the param was hard-coded `64` at the one
    call site.
  - `signature_algorithm` field + `artifact_sig_alg` /
    `artifact_set_sig_alg` — always `SIG_ALG_ED25519`. Re-introduce
    when hybrid/PQC dual signatures land.
  - `verified_at` field + `artifact_verified_at` /
    `artifact_set_verified_at` — written by `sv_sign_artifact`,
    never read.
  - `metadata` field + `artifact_metadata` / `artifact_set_metadata`
    — never populated.
  - **API change**: `artifact_set_signature(a, sig, sig_len)` →
    `artifact_set_signature(a, sig)`. One caller (internal).
- **`IntegrityMeasurement`: 48 → 24 bytes.** Dropped `actual_hash`,
  `measured_at`, `error_msg` fields + `meas_actual` / `meas_at` /
  `meas_error` getters. `iv_verify_all` no longer writes them.
  Measurement state is now just `(path, expected, status)`.
- **`IntegrityReport`: 40 → 32 bytes.** Dropped `checked_at` field
  + `ireport_checked_at`. Callers can stamp their own `clock_epoch_secs()`
  at report time if needed.
- **`IntegritySnapshot`: 16 → 8 bytes.** Dropped `exported_at` field
  + `isnap_exported_at`. Same rationale.
- **`AttestationResult`: 24 → 16 bytes.** Dropped `quote_signature`
  field + `attest_quote_sig` / `attest_set_quote_sig`. No `tpm_quote`
  wrapper exists yet; re-introduce with one.
- **Integrity policy / verification-result / etc. (getters only,
  no struct change)**: removed `ipolicy_count` (use `vec_len(load64(p))`
  — there was no semantic difference), `ipolicy_measurements`,
  `attest_passed`, `vresult_verified_at`, `pcr_index`,
  `key_id_from_public_hex` (duplicate of `generate_keypair` key-id
  logic).
- **`ireport_summary`** function removed — 35-line formatter nobody
  was calling. Consumers can build the summary string from
  `ireport_total` / `ireport_verified` / vec lengths in three lines.

### Verified

- 11/11 `.tcyr` files pass (unchanged from 2.5.0 — no semantic changes).
- 3/3 fuzz harnesses OK under 30 s CI budget.
- 12/12 benches run; numbers stable.
- `./build/sigil-smoke` exit 0 against agnosys 1.0.0.

### Source stats (vs 2.5.0)

- Functions in `src/`: 372 → **352** (-20 dead getters/setters/fns).
- Struct-layout savings per `SigilVerifier` instance: ~104 bytes
  less heap per stored artifact (`TrustedArtifact` -32 B, and each
  `IntegrityMeasurement` -24 B). Not huge in absolute terms, but
  the API surface is now honest about what sigil actually persists.

## [2.5.0] — 2026-04-16

### Added — AGNOS kernel integration

Sigil now consumes `agnosys 0.98.0` for the AGNOS-native TPM / IMA /
Secure-Boot surface. This replaces the placeholder stubs that shipped
through the 2.x line and makes sigil a real trust-verification node
on AGNOS hosts rather than a paper spec.

- **Cyrius toolchain bumped** 5.1.13 → 5.2.0 (sigil's `cyrius.cyml`
  and `.github/workflows/ci.yml` in lock-step; agnosys requires
  5.2.0).
- **`[deps.agnosys]`** added to `cyrius.cyml`, pinned to tag
  `0.98.0`, consuming `dist/agnosys.cyr` (20 modules, 9769 lines,
  includes stripped so the bundle composes cleanly with sigil's
  stdlib graph). New stdlib deps pulled in to support agnosys:
  `string`, `tagged`, `process`, `fs`.
- **`src/tpm.cyr`** rewritten as a thin wrapper:
  - `tpm_available()` → `tpm_detect()` (SYS_ACCESS on
    `/dev/tpmrm0` then `/dev/tpm0`).
  - `tpm_seal_data(data, len, pcr_indices, output_dir)` →
    `tpm_seal(TPM_SHA256, ...)`. Result unwrapped to a pointer/0.
  - `tpm_unseal_data(sealed, buf, buflen)` → `tpm_unseal`.
    Same pattern.
  - Both refuse cleanly (`return 0`) when `tpm_available() == 0`
    so tests/dev hosts without a TPM don't crash.
  - `tpm_random` stays on `/dev/urandom`. We deliberately do NOT
    route through `tpm_get_random` — that shells out to
    `/usr/bin/tpm2_getrandom` and adds a fork/exec per key gen.
    Linux `getrandom(2)` is cryptographically adequate for Ed25519
    scalar generation.
- **`src/ima.cyr`** — new. Thin wrapper over agnosys
  `ima_get_status`. Public API:
  - `sigil_ima_snapshot()` → 24-byte struct with `active`,
    `measurement_count`, `policy_loaded`.
  - `sigil_ima_available()` / `sigil_ima_measurement_count()` /
    `sigil_ima_policy_loaded()` convenience predicates.
- **`src/secureboot.cyr`** — new. Thin wrapper over agnosys
  `secureboot_detect_state`:
  - `sigil_sb_state()` returns an agnosys `SB_*` enum
    (`SB_ENABLED` / `SB_DISABLED` / `SB_SETUP_MODE` /
    `SB_NOT_SUPPORTED`).
  - `sigil_sb_enforcing()` → 1 iff `SB_ENABLED`. Policy code can
    require this for the `TRUST_SYSTEM_CORE` admit path.
  - `sigil_sb_state_name()` → static C-string for logs.
- **`src/lib.cyr`** now includes `lib/agnosys.cyr`, `src/ima.cyr`,
  `src/secureboot.cyr` in dependency order.

### Test coverage

- **`tests/tcyr/agnosys.tcyr`** — new. 12 assertions across TPM /
  IMA / Secure-Boot wrappers. Every assertion targets the
  *unavailable* path so the suite passes on CI hosts without
  hardware (no /dev/tpm, no /sys/kernel/security/ima, no EFI).
  Hosts WITH these facilities still satisfy the assertions and
  additionally exercise the agnosys shell-outs.
- 11/11 `.tcyr` files pass (was 10). Fuzz 3/3 OK. 12/12 benches
  still run.

### Performance

No change — 2.5.0 is an integration release, not a crypto release.
Numbers (single-run on the same host as 2.4.2):

| op | 2.4.2 | 2.5.0 | Δ |
|---|---|---|---|
| `ed25519_keypair` | 1.33 ms | 0.99 ms | (noise, −25%) |
| `ed25519_sign` | 1.14 ms | 1.11 ms | ~flat |
| `ed25519_verify` | 7.18 ms | 6.68 ms | (noise) |
| `fp_inv` | 273 us | 258 us | ~flat |
| `sha256_4kb` | 257 us | 248 us | ~flat |

### Breaking

- **`tpm_seal_data` takes a fourth parameter**: `output_dir`
  (directory for tpm2_create output files — `sealed.ctx`,
  `sealed.pub`, `sealed.priv`). The previous stub was 3-arg.
  Consumer repos must update call sites. No public consumer is
  currently calling this (stub era), so impact should be nil.
- **`TrustStoreDiff` vecs now carry `ArtifactChange` records**
  instead of raw `TrustedArtifact` pointers (see "Added — Rust
  parity" below). Consumers iterating `tsdiff_added/removed/
  changed` must switch to `ac_content_hash` / `ac_path` /
  `ac_old_trust_level` / `ac_new_trust_level` accessors. No
  downstream repo uses these yet — verified by audit.
- **`sv_snapshot_trust_store` returns a map of `SnapshotEntry`
  records** (trust-level + path captured by value) rather than a
  map of live artifact pointers. Previous snapshots silently
  aliased the live store, so trust-level changes on an artifact
  pointer were invisible to a subsequent `sv_diff_trust_store`.
  New layout makes diffs meaningful.

### Added — Rust parity (fold-ins of audit-flagged gaps)

Pulled forward before 2.5.0 tag cut. A `rust-old/` sweep revealed
six Rust surfaces that had not been ported. Three are security-
relevant and are now landed here; three are ergonomic and also
landed since they're small.

- **`Crl::to_json` / `from_json` → `crl_to_jsonl` /
  `crl_from_jsonl`** (`src/policy.cyr`). JSON Lines format: first
  line is the header object, subsequent lines are entries in the
  same format as `rl_to_jsonl`. Includes `crl_save(path)` and
  `crl_load(path)` convenience wrappers. Deliberate JSONL (not JSON
  array) because `lib/json.cyr` parses one object at a time — JSONL
  matches the existing `alog_append_to_file` convention, converts
  to/from standard JSON via `jq -s`.
- **`RevocationList::to_json` / `from_json` → `rl_to_jsonl` /
  `rl_from_jsonl`** (`src/policy.cyr`). Rebuilds the
  `revoked_keys` / `revoked_hashes` indexes on load. Malformed
  lines are skipped and counted via `rl_load_bad_count()` rather
  than aborting an import — a single bad line must not take down
  a CRL refresh. `rl_save(path)` / `rl_load(path)` wrappers
  included. **MEDIUM severity fix**: without this, a revocation
  list could not survive a process restart or travel between
  hosts, defeating the "revoke key/artifact" trust control.
- **`KeyMetadata.allowed_artifact_types`** (`src/trust.cyr`,
  `src/verify.cyr`). New field on `KeyVersion` (grows 88 → 96
  bytes) with `kv_add_allowed_type` / `kv_clear_allowed_types` /
  `kv_is_type_allowed`. Surfaced in `sv_verify_artifact` as a
  dedicated `"allowed_type"` trust-check independent of signature
  validity. Unset list = unrestricted (Rust `Default` behavior).
  **MEDIUM severity fix**: constrains the blast radius of a
  compromised publisher key — a key scoped to `ARTIFACT_PACKAGE`
  cannot be abused to sign a kernel image.
- **`ArtifactChange` records in `TrustStoreDiff`**
  (`src/verify.cyr`). `tsdiff_added/removed/changed` now hold
  32-byte `ArtifactChange` records with both `old_trust_level`
  and `new_trust_level` (`-1` for "n/a" — added artifacts have
  `old = -1`, removed artifacts have `new = -1`). Required
  companion change: snapshots now capture trust levels by value
  (see Breaking above) so diffs can actually compare them.
- **`MeasurementStatus` display names** (`src/integrity.cyr`).
  The enum + per-entry status field already existed from the
  original port; this release just adds coverage for the
  `Pending` / `FileNotFound` / `Error` name strings and a direct
  `FILE_NOT_FOUND` path test against a missing file.
- **`hash_data_with(data, len, algorithm)`** (`src/trust.cyr`,
  `src/hex.cyr`). Dispatches to `sha256_hex` or `sha512_hex` by
  `HASH_ALG_*`; unknown algorithm falls back to SHA-256 rather
  than returning 0 (a trust engine must never silently skip
  hashing). Added `sha512_hex` helper in `hex.cyr`. The SHA-512
  path is rarely used today but the `HashAlgorithm` enum always
  offered it as a policy option.

### Removed — dead-code sweep

`rust-old/` parity landed the full public API; a `cyrius build`-DCE
audit plus a source-level cross-reference then showed 26 functions
with zero callers anywhere in `src/`, `tests/`, `programs/`, `fuzz/`,
or `benches/`. All removed in this release. Downstream consumer
repos (`daimon`, `kavach`, `ark`, `aegis`, `phylax`, `mela`) checked
clean for every one of these names.

- **Orphaned internal helpers (4)**: `_uadd_overflow` (inlined into
  `u256_mul_full` in 2.2.0 but the body was left behind);
  `compute_file_hash` (shim over `hash_file`); `measure_system_component`
  and `verify_pcr_measurements` in `src/tpm.cyr` (orphaned by the
  2.5.0 rewrite over agnosys).
- **Unused error constructors (9)**: `err_crypto`, `err_integrity`,
  `err_invalid_input`, `err_io`, `err_key_not_found`, `err_revocation`,
  `err_serialization`, `err_sig_invalid`, and `sigil_err_name`.
  Callers always used `sigil_err(code, msg)` directly.
- **Cosignature feature (6)**: `cosignature_new`, `cosig_key_id`,
  `cosig_signature`, `artifact_add_cosigner`, `artifact_cosigners`,
  `artifact_cosigner_count`. The Rust port left the hooks in place
  but nothing ever signed or verified with multiple keys.
  `TrustedArtifact` shrinks from 96 → 80 bytes (drops `+80
  cosigners` and `+88 cosigner_count`).
- **Free-helper stubs (2)**: `trust_policy_free`, `trust_check_free`.
  The bump allocator doesn't support individual free, so these
  were lying.
- **HMAC convenience wrappers (2)**: `hmac_sign`, `hmac_verify`.
  `hmac_sha256` stays (still used by `tests/tcyr/crypto.tcyr` and
  `security.tcyr` as its own test surface).
- **Misc (3)**: `ct_eq_64` (no 64-byte constant-time compare site;
  signatures already compared as 32-byte halves or by full verify);
  `trust_level_gt` (only `trust_level_ge` was used); `stats_counts`.

### Changed — duplication cleanup

- **`u256_load_le` / `u256_store_le`** added to `src/bigint_ext.cyr`.
  Seven inline copies of the little-endian byte ↔ u256 loop
  removed from `src/ed25519.cyr` (~80 lines out).
  Sites: `ge_from_bytes`, `ge_to_bytes`, `sc_reduce` (×2 — lo+hi),
  `ed25519_sign` (×2 — load `a`, store `S`), `ed25519_verify`
  (load `S`). RFC 8032 vectors still pass.

### Fixed — JSON escape in 2.5.0 serialization

- **`_json_escape_cstr` helper** in `src/policy.cyr`. Earlier in
  2.5.0 I landed `rl_to_jsonl` / `crl_to_jsonl` writing string
  fields (`reason`, `revoked_by`, `issuer`, `key_id`,
  `content_hash`) raw — an embedded `"` or `\` produced invalid
  JSON that the parser silently truncated. Fixed before the
  release ships. Writer escapes `"`, `\`, `\n`, `\r`, `\t`, `\b`,
  `\f`, and control chars below 0x20 as `\u00XX`. Parser decodes
  the same set, including `\uNNNN`. Added a round-trip test
  exercising embedded quotes + backslash + newline.

### Test coverage

- **`tests/tcyr/sigil.tcyr`**: 55 → 78 assertions → 82 assertions
  (added JSONL escape round-trip). Added
  `hash_data_with` vectors (incl. SHA-512 FIPS 180-4
  "hello world" vector), RL/CRL JSONL round-trips (in-memory +
  file), `MeasurementStatus` name coverage, and the
  `FILE_NOT_FOUND` status path.
- **`tests/tcyr/verify.tcyr`**: 20 → 37 assertions. Added
  `allowed_type` unrestricted / restricted paths (with the full
  `sv_verify_artifact` pipeline) and `ArtifactChange` diff records
  for both added and changed artifacts.
- **Total new assertions in 2.5.0**: ~45 across six files
  (Rust-parity fold-ins + JSON escape round-trip).
- **Source stats**: 395 → 372 functions in `src/` (net -23 after
  adding `u256_load_le`, `u256_store_le`, `_json_escape_cstr`);
  dead source removed is ~120 lines, dedup saves another ~80.
- Smoke exits 0, fuzz 3/3 OK, bench 12/12 run, benchmark numbers
  stable (no perf impact from the cleanup).

## [2.4.2] — 2026-04-16

### Test coverage

Closes the two remaining 2.4.x items from `docs/development/roadmap.md`:
RFC 8032 TEST 1024 and the fuzz-corpus expansion.

- **RFC 8032 §7.1 TEST 1024** — 1023-byte message vector. Message
  bytes live in `tests/data/rfc8032/test_1024.hex` (2046 hex chars,
  no newline, extracted directly from the RFC text with byte-exact
  `sed` range). Loaded at runtime via `file_read_all`, decoded with
  `hex_decode`, then the test asserts the derived public key
  (`278117fc…d426e`), the signature bytes
  (`0aab4c90…a188a03`), and positive verify. Exercises the full
  sign/verify path on a multi-block SHA-512 input (16 transform
  blocks just for the message, plus framing).
- **`fuzz_ed25519` corpus expanded** from 3 assertions to 11:
  - **Multi-byte mutations** — 500 rounds of 5 simultaneous
    random-byte flips across `(sig, msg, pk)`. Asserts zero false
    accepts; a single false accept here would indicate a
    catastrophic algebraic break.
  - **Canonical-S reject path** (RFC 8032 §5.1.7 / §8.4) — three
    crafted signatures with `S = L`, `S = L + 1`, and
    `S = 2^256 − 1` replacing the `S` half of a valid signature.
    All must be rejected to prevent signature malleability.
  - **Point-decoding edge cases** — verify is called with an
    all-zero `pk`, an all-ones `pk`, and a pk with only the
    x-parity bit flipped. The first two must return 0 or 1 (no
    crash) and the parity-flipped pk must fail verification.
- Test-count deltas: `ed25519.tcyr` 15 → 19 assertions;
  `fuzz_ed25519` 3 → 11 assertions.
- 10/10 `.tcyr` files still pass; 3/3 fuzz harnesses OK under the
  30 s CI budget.

### Added

- `tests/data/rfc8032/` — first bundled test-data directory. Future
  large-input vectors (e.g. Ed25519ctx, SHAKE-based vectors if they
  ever land) follow the same pattern: hex file under `tests/data/`,
  loaded via `file_read_all` at test start.

## [2.4.1] — 2026-04-16

### Infrastructure

CI workflow brought forward to Cyrius 5.1.13 and the native `cyrius`
toolchain. No library/code changes — tests, benches, and fuzz
results are identical to 2.4.0.

- **`.github/workflows/ci.yml`** rewritten:
  - `CYRIUS_VERSION` bumped `3.3.4` → `5.1.13`.
  - Install path switched from `git clone MacCracken/cyrius` + raw
    `cc3` binary copy to the official `install.sh`
    (`curl … /scripts/install.sh | CYRIUS_VERSION=… sh`), which
    populates `~/.cyrius/bin/cyrius` matching local dev.
  - Every job now runs `cyrius deps` before building so the
    git-pinned sakshi 2.0.0 declared in `[deps.sakshi]` is resolved
    into `lib/sakshi.cyr`. Previously the CI would fail to locate
    that include.
  - Build job compiles the 2.2.0 smoke entry
    (`cyrius build -D SIGIL_SMOKE programs/smoke.cyr`) and runs the
    resulting binary; exit 0 is the gate.
  - Test / bench / fuzz jobs call `cyrius test`, `cyrius bench`,
    and `cyrius build` directly — no more manual
    `cat file | cc3 > out` plumbing.
  - Fuzz time budget raised from 10 s → 30 s per harness to give
    the 2000-round `fuzz_ed25519` xorshift sweep realistic headroom
    on cold runners.
  - Security scan regex tightened: previously matched the phrase
    "private key" in comments. Now requires `(private_key|secret_key|
    SECRET)` **plus** an assignment to a ≥32-char hex literal, and
    skips `test` / `example` / `rfc8032` files so RFC test vectors
    don't trip the scan.
- **`.github/workflows/release.yml`** is unchanged. It already
  consumes `ci.yml` via `workflow_call`, so it inherits the
  toolchain refresh automatically. The version-sync check
  (introduced post-2.2.0) already reads `cyrius.cyml`.

### Verified locally

- `cyrius build -D SIGIL_SMOKE programs/smoke.cyr build/sigil-smoke`
  → exit 0.
- `cyrius test` over `tests/tcyr/*.tcyr` → 10/10 pass, same as 2.4.0.
- `CYRIUS_DCE=1 cyrius bench tests/bcyr/sigil.bcyr` → 12 benches,
  numbers consistent with 2.4.0.
- `cyrius build fuzz/*.fcyr` + run with 30 s cap → 3/3 OK.

## [2.4.0] — 2026-04-16

### Breaking

- **Removed `sv_set_cache_enabled` and `sv_clear_cache`** from the
  SigilVerifier API. These were stubs: they wrote to fields at `+48`
  (`cache_enabled`) and `+64` (`cache`) but no read path consulted
  them. No in-tree or downstream consumer uses either function
  (verified across the 6 local AGNOS app repos). A verification
  cache inside a trust-boundary module without strict invalidation
  on revocation / policy change / key rotation is a CVE shape — if
  a caller ever needs caching, it belongs at a layer above sigil
  with domain-specific invalidation semantics. Deferred as a
  breaking change in the 2.1.2 CHANGELOG; now done.
- **`SigilVerifier` struct: 72 → 56 bytes.** The `cache_enabled` and
  `cache` slots are gone and `audit_log` moved from `+56` to `+48`.
  Consumers that hold raw offsets into the struct must recompile;
  anyone using the accessor functions (`sv_audit_log` etc.) is
  unaffected.

### Test coverage

- **RFC 8032 §7.1 TEST 2** (1-byte message `0x72`) and **TEST 3**
  (2-byte message `0xaf82`) added to `tests/tcyr/ed25519.tcyr`. Each
  vector verifies the derived public key, the signature bytes (not
  just verify-accepts), and the positive verify path. Signature
  bytes of TEST 1 are now also asserted (previously just printed).
- **`fp_inv` property tests** in `tests/tcyr/field.tcyr`: direct
  `fp_inv(a) · a ≡ 1 (mod p)` over a spread of inputs (1, 2, 7,
  `0xdeadbeef`, a 256-bit pseudo-random value, `p−1` self-inverse).
  Regression guard for the 2.2.0 Bernstein addition chain.
- **`fuzz/fuzz_ed25519.fcyr`**: new harness. Generates a valid
  (pk, msg, sig) triple, then 2000 rounds of deterministic
  single-byte corruption across sig/msg/pk via xorshift64 PRNG.
  Asserts every corrupted verify returns 0 or 1 (no crash, no OOB)
  and that ≥95% of corruptions are rejected.
- Test count: `ed25519.tcyr` 8 → 15 assertions; `field.tcyr` 10 →
  18 assertions. 10/10 test files still pass.
- **TEST 1024** (1023-byte message) deferred — requires bundled
  test-data file rather than an inline 2046-char hex literal.
  **TEST SHA(abc)** is ed25519ph (prehash variant); sigil only
  implements pure Ed25519, so it is out of scope.

### Added

- **`ed25519_verify` benchmark** in `tests/bcyr/sigil.bcyr`.
  Baseline ~7.2 ms: the fast `[S]B` (fixed-base table, ~1.1 ms) plus
  the CT variable-base `[h]A` (~5.4 ms) plus `ge_from_bytes` and
  SHA-512 framing. 12 benchmarks total (was 11).

### Backlog

- **CI is on Cyrius 3.3.4** (`.github/workflows/ci.yml` env var).
  The project targets 5.1.13. The workflow also uses `cc3` directly
  and bypasses `cyrius deps`, so it would not resolve sakshi 2.0.0.
  Noted for a dedicated 2.4.x infrastructure patch — too broad to
  bundle into a coverage release.

## [2.3.0] — 2026-04-16

### Performance

Fixed-base scalar multiplication for the Ed25519 base point `_ed_B`.
`ed25519_keypair` and `ed25519_sign` drop roughly **4–5×** with no
loss of constant-time discipline.

- **`_ed_B_table`** (128 KB): 64 windows × 16 precomputed points ×
  128 bytes each. Built at `ed25519_init` by repeatedly doubling and
  adding `_ed_B` — one-time init cost (~8 ms on this host), cached for
  process lifetime. Layout: `table[i][k] = k · 16^i · B`.
- **`ge_scalarmult_base(r, s)`**: 4-bit windowed comb. 64 iterations;
  each iteration does one constant-time `_ge_table_select` over all
  16 entries of row `i` and one `ge_add`. No doublings on the hot
  path.
- **`_ge_table_select`**: iterates all 16 entries unconditionally and
  uses `ge_cmov` with a branchless `eq = 1 iff k == digit` test
  (`((diff | -diff) >> 63) ^ 1`). Memory-access pattern is independent
  of the secret nibble.
- **Call sites rewired**: `ed25519_keypair` (L516), `ed25519_sign`
  (L599), `ed25519_verify` (L718). `ge_scalarmult` (variable base) is
  still used by verify for `[h]A` where `A` is the public key — that
  path retains the 2.2.1 CT loop.

| op | 2.2.1 | 2.3.0 | Δ |
|---|---|---|---|
| `ed25519_keypair` | 5.57 ms | 1.33 ms | **−76%** |
| `ed25519_sign` | 5.73 ms | 1.14 ms | **−80%** |
| `ge_scalarmult` (var-base) | 5.25 ms | 5.17 ms | ~flat |
| `fp_inv` | 265 us | 267 us | ~flat |
| `sha256_4kb` | 256 us | 255 us | ~flat |
| `ct_eq_32b` | 87 ns | 89 ns | ~flat |

### Test coverage

- Added three `ge_cmov` regression assertions to `tests/tcyr/ed25519.tcyr`
  (bit=0 unchanged, bit=1 copies, bit=1 same-value stable) so the CT
  primitive is exercised directly and not only transitively via RFC
  8032 vector 1.
- 8 assertions pass across `ed25519.tcyr` (was 5 before).
- All 10 `.tcyr` files pass.

### Memory

Process heap grows by ~128 KB after first `ed25519_*` call. This is
a one-shot bump-allocator reservation; the binary is unchanged in
size. Consumers that never call Ed25519 (e.g. pure SHA-256 users) do
not pay this cost — `_build_ed_B_table` is called from
`ed25519_init`, which is called from `ed25519_keypair`, `_sign`, and
`_verify` only.

### Trade-offs

The fixed-base table is not scatter-stored across cache lines, so a
cache-timing attacker on the same host could in principle recover
which 128-byte block was selected per window. In a hardened
multi-tenant scenario this would matter; for AGNOS's single-tenant
trust-verification role it does not. Adding scatter-load protection
is listed on the 2.4.x+ backlog (see `docs/development/roadmap.md`).

## [2.2.1] — 2026-04-16

### Security

Closes the secret-data branch in `ge_scalarmult` (`src/ed25519.cyr`).
The previous loop read bit `i` of the secret scalar `s` and took a
different code path depending on its value (`if (bit == 1)` → one
extra `ge_add`). On a shared host this yields a timing side-channel
that can reveal the Hamming weight of `s` and, with enough samples,
the scalar itself. Listed on the roadmap as v0.2.0 "Constant-time
scalar multiplication" — now done.

- **`ge_cmov(dst, src, bit)`**: branchless conditional move over a
  128-byte extended point using `mask = -bit` and bitwise XOR-select.
  No branches on `bit`; `dst` receives `src` iff `bit == 1`.
- **`ge_scalarmult`**: every iteration unconditionally computes
  `ge_add(tmp, r, q)` then `ge_cmov(r, tmp, bit_i)`. Doubling of `q`
  is likewise unconditional. No branch or memory-access pattern
  depends on any bit of `s`.

### Performance

The constant-time loop replaces ~128 conditional adds with 256
unconditional adds + 256 `ge_cmov` calls. This is the expected price
of closing the side-channel — recorded here, not treated as a
regression:

| op | 2.2.0 | 2.2.1 | Δ |
|---|---|---|---|
| `ge_scalarmult` | 3.46ms | 5.25ms | +51% |
| `ed25519_keypair` | 3.87ms | 5.57ms | +44% |
| `ed25519_sign` | ~4.0ms | 5.73ms | +43% |
| `fp_inv` | 252us | 265us | ~flat |
| `sha256_4kb` | 251us | 256us | ~flat |

`ed25519_verify` also goes through the constant-time path; verify
takes public data so constant-time is not required but harmless. The
planned 2.3.0 fixed-base precomputed table for `_ed_B` will claw back
the scalarmult cost (and then some) for keypair/sign specifically.

### Verified

- 10/10 `.tcyr` files pass, including RFC 8032 Ed25519 test vector 1
  (which exercises a mix of `bit=0` / `bit=1` iterations — a buggy
  `ge_cmov` would corrupt the public key).
- `./build/sigil-smoke` → exit 0.
- `tests/bcyr/sigil.bcyr`: all 11 benchmarks run.

## [2.2.0] — 2026-04-16

### Changed

Scaffold refactor aligning sigil with the shared AGNOS application layout
(sakshi 2.0.0, patra), plus two purely computational crypto-hot-path
optimizations. 245 assertions across 10 `.tcyr` files pass (including
RFC 8032 Ed25519 test vector 1); 11 benchmarks run.

### Performance

Two non-algorithmic wins in `src/bigint_ext.cyr`:

- **`fp_inv` via Bernstein addition chain** (254 squarings + 11 multiplies
  = 265 `fp_mul` calls) replaces the generic `fp_pow(a, p-2)` chain
  (~512 `fp_mul` calls). `fp_inv` 601 → 252us (**−58%**).
- **`_uadd_overflow` inlined** inside the `u256_mul_full` 4×4 inner
  loop (32 function calls eliminated per `fp_mul`). Amplifies into every
  downstream op.

Cumulative bench deltas (vs 2.1.2 baseline):

| op | 2.1.2 | 2.2.0 | Δ |
|---|---|---|---|
| `fp_inv` | 601us | 252us | **−58%** |
| `sc_reduce` | 36us | 29us | −19% |
| `ge_double` | 9us | 7us | −22% |
| `ge_scalarmult` | 3.99ms | 3.46ms | −13% |
| `ed25519_keypair` | 4.67ms | 3.87ms | **−17%** |
| `ed25519_sign` | ~5.0ms | ~4.0ms | **~−20%** |
| `sha256_4kb` | 254us | 251us | ~flat |
| `ct_eq_32b` | 88ns | 85ns | ~flat |

Deferred (documented for 2.3.0):

- **Fixed-base scalar-mult table** for `_ed_B` (16–64KB precomputed
  multiples) — would roughly halve keypair/sign cost at a binary-size
  tradeoff.
- **Montgomery ladder / always-add** constant-time `ge_scalarmult` —
  security fix, not a perf win. The current implementation branches on
  the secret scalar bit (`src/ed25519.cyr` L191). Listed on the roadmap
  (v0.2.0 carried forward).

- **`cyrius.cyml` replaces `cyrius.toml`**. Declares `[build] entry =
  "programs/smoke.cyr"` with `defines = ["SIGIL_SMOKE"]`, the stdlib
  surface via `[deps] stdlib = [...]`, and sakshi via `[deps.sakshi]
  git = ...`.
- **`cyrius = "5.1.13"`** — pinned from 4.5.0. The vendored `lib/*.cyr`
  stdlib files have been refreshed from `~/.cyrius/versions/5.1.13/lib/`.
- **`programs/smoke.cyr`** — new CI/smoke entry point exercising
  SHA-256, constant-time compare, Ed25519 keypair/sign/verify, and
  error-object plumbing. Guarded by `#ifdef SIGIL_SMOKE`. Exits 0 on
  success.
- **Sakshi dep is git-pinned to `2.0.0`** (previously a vendored copy
  of 0.9.0). Resolved via `cyrius deps` into
  `~/.cyrius/deps/sakshi/2.0.0/dist/sakshi.cyr`; `lib/sakshi.cyr` is
  now a managed symlink and is gitignored. Tag 2.0.0 is not yet
  folded into the Cyrius stdlib distribution — remove this block once
  it is.

### Infrastructure

- **`.gitignore`**: `/lib/sakshi.cyr` added (dep-cache symlink).
- **Build flow**: `cyrius deps && cyrius build -D SIGIL_SMOKE
  programs/smoke.cyr build/sigil-smoke`. `scripts/bundle.sh` unchanged
  and still produces `dist/sigil.cyr` with the current VERSION.

### Verified

- `./build/sigil-smoke` → exit 0.
- 10/10 `.tcyr` files pass (unchanged from 2.1.2).
- `tests/bcyr/sigil.bcyr` runs all 11 benchmarks; numbers comparable
  to pre-refactor baseline (sha256_4kb ≈ 260us, ed25519_sign ≈ 5.1ms).

## [2.1.2] — 2026-04-13

### Security

Closeout pass for the 2.1.x series. Shipped as the last patch before
2.2.0 per the CLAUDE.md closeout checklist. Addresses LOW findings
from `docs/audit/2026-04-13-audit.md` and finishes the stale-doc
sweep.

- **LOW (L11) — `ireport_summary` buffer headroom**: `src/integrity.cyr`
  enlarges the output buffer from 128 to 192 bytes. Worst-case write
  (4 × 19-digit i64 + fixed text) is ~120 bytes; new size gives safe
  headroom for any future format change.
- **LOW (L12) — `_sv_key_authorized` OOB memeq**: `src/verify.cyr`
  now bounds-checks `strlen(path) >= plen2` before calling
  `memeq(path, prefix, plen2)`. Previously, a path shorter than the
  pin prefix could read past its allocation. Bounded by the next
  heap object but still undefined behavior.

### Documentation

- **`SECURITY.md` Cryptographic Implementations**: replaced the stale
  Rust crate list (`ed25519-dalek`, `sha2`, `subtle`, `rand`) with
  the current self-hosted implementations per file, referencing the
  standards (RFC 8032, FIPS 180-4, RFC 2104). Rust `rust-old/` noted
  as reference-only.
- **`SECURITY.md` Supported Versions**: 0.2.x → 2.0.x / 2.1.x.
- **`CLAUDE.md` Status**: "Porting from Rust — TDD-first" is no
  longer accurate post-2.0 release. Updated to
  "Released (2.x), security hardening active" and retitled the TDD
  section to match (porting-specific language removed).

### Fixed

- **`src/verify.cyr` cache stubs marked**: `sv_set_cache_enabled` and
  `sv_clear_cache` write to SigilVerifier fields at +48 and +64 but
  no read path consults them. Identified during dead-code audit.
  Removal is a breaking change — documented as a stub and deferred
  to 2.2.0. No behavior change in 2.1.2.
- **`src/sha512.cyr` inner-loop line length**: the 80-round SHA-512
  inner loop's `t1` update was a single ~200-char line. Split into
  two additions against the same global (safe — no local-variable
  involvement, so the Cyrius local-clobber constraint does not
  apply). No measurable performance change.

### Chore

- **`cyrius fmt`** applied to `src/audit.cyr`, `src/trust.cyr`,
  `src/verify.cyr`. Re-indent of existing blocks; no behavioral
  diffs.
- **`cyrius lint`** clean across all `src/*.cyr`. Two residual
  warnings in `tests/tcyr/sha512.tcyr` (128-char NIST test-vector
  strings that can't be meaningfully wrapped) are accepted as
  advisory.
- **Clean build verified**: `rm -rf build && cyrius build` passes
  from scratch.

### Test coverage

- **245 assertions** across 10 `.tcyr` files (unchanged from 2.1.1;
  L11/L12 covered by existing buffer/length regression tests).
- CI `Security Scan` grep: clean.
- Fuzz harnesses: exit 0.

### Remaining / deferred to 2.2.0
- SigilVerifier cache fields removal (breaking) or wire-up.
- CI security-scan regex is coarse (matches "private key" as a
  comment phrase); tighten to require an assignment + hex literal.

## [2.1.1] — 2026-04-13

### Security

Second security hardening pass — MEDIUM findings from
`docs/audit/2026-04-13-audit.md`. Defense-in-depth against memory
disclosure and log injection.

- **MEDIUM (M6) — HMAC stack buffers zeroed on return**: `hmac_sha256`
  (`src/hmac.cyr`) now `memset`s `kprime`, `ipad`, `opad`, and
  `inner_hash` to zero before returning. Previously the derived-key
  material `K'`, `K' ⊕ 0x36`, `K' ⊕ 0x5c` could be recovered from
  stack frames via later process memory reads.
- **MEDIUM (M7) — Ed25519 secret scalars zeroed on return**:
  `ed25519_keypair` and `ed25519_sign` (`src/ed25519.cyr`) now zero
  `_kp_hash`, `_kp_scalar`, `_sign_az`, `_sign_nhash`, `_sign_r_scalar`,
  and `_sign_a_scalar` after use. These globals held the private
  scalar `a`, the per-signature nonce `r`, and the full `H(sk)`
  expansion — leaking any one recovers the private key.
- **MEDIUM (M9) — JSON injection in persistence paths**: new
  `json_write_escaped` helper in `src/trust.cyr` escapes `"`, `\`,
  and control bytes (`\b`, `\t`, `\n`, `\f`, `\r`, `\u00XX`) when
  writing user-controlled strings. `keyring_save` and
  `sv_save_trust_store` route all `key_id`, `public_key_hex`,
  `content_hash`, and `artifact_path` writes through it. Previously,
  a `"` or newline in any field corrupted the JSON and could forge
  adjacent records when re-parsed.

### Fixed

- **`sv_save_trust_store` wrote literal `"0"` for numeric fields**:
  discovered during M9 review — the function called `fmt_int(n)`
  (which prints to stdout and returns 0, not a C-string) and then
  wrote the returned `0` pointer into the JSON. Type and trust level
  fields were therefore always truncated/incorrect, and numbers leaked
  to process stdout at save time. Switched to `fmt_int_buf`. Same
  class of bug that caused the 2.1.0 fuzz harness SIGSEGV (H5).

### Added

- **`json_write_escaped(fd, s, slen)`**: public helper in
  `src/trust.cyr` for any persistence path that serializes
  user-controlled strings.
- **`tests/tcyr/security.tcyr`** extended: 18 new assertions covering
  HMAC/Ed25519 zeroization determinism and JSON escape output bytes
  for each problematic input.

### Test coverage

- **245 assertions** across 10 `.tcyr` files (was 227 in 2.1.0).
- Benchmarks within 2% of 2.1.0 (zeroization adds ~200ns per call,
  below `ed25519_sign` resolution).

### Remaining
- LOW findings (L11, L12) deferred to 2.1.2 closeout pass.

## [2.1.0] — 2026-04-13

### Security

Dedicated security hardening pass against the CLAUDE.md Security
Hardening checklist. Full audit: `docs/audit/2026-04-13-audit.md`.
This release fixes all CRITICAL and HIGH findings.

- **CRITICAL (C1) — silent weak keys on entropy failure**: `generate_keypair`
  (`src/trust.cyr`) and `tpm_random` (`src/tpm.cyr`) now check the
  `/dev/urandom` fd and `file_read` return values. Previously, if the
  fd open or read failed or returned a short count, keys were derived
  from uninitialized stack memory with no error signal. Both functions
  now loop until the requested byte count is filled and return 0 on
  any failure.
- **CRITICAL (C2) — silent fallback to zero public key**: `hex_decode`
  (`src/hex.cyr`) now rejects odd-length input and non-hex characters
  (returns 0 sentinel). Previously, `_hex_nibble` silently mapped
  invalid chars to 0, and `sv_verify_artifact` blindly consumed the
  result as a 32-byte public key. A tampered or truncated `public_key_hex`
  would decode to all zeros, opening a path to small-subgroup / zero-pk
  verification. `sv_verify_artifact` (`src/verify.cyr`) also validates
  `strlen(pk) == 64` and decode success before calling verify.
- **HIGH (H3) — Ed25519 signature malleability**: `ed25519_verify`
  (`src/ed25519.cyr`) now rejects signatures whose S scalar is
  outside `[0, L)`, per RFC 8032 §5.1.7 / §8.4. Without this check,
  an attacker could produce `(R, S+L)` as a second valid signature
  for the same `(pk, msg)` tuple.
- **HIGH (H4) — path traversal + buffer overflow in `keyring_save`**:
  `keyring_save` (`src/trust.cyr`) now validates key IDs via
  `_is_safe_key_id` (ASCII alnum, `_`, `-`, max 64 chars) and rejects
  any path whose total length exceeds the 256-byte buffer. Previously,
  a `key_id` of `../etc/passwd` or a name longer than 245 chars could
  escape `keys_dir` or overflow the heap path buffer.
- **HIGH (H5) — fuzz harness SIGSEGV masked as OK**: `scripts/check.sh`
  removed `|| true` that was swallowing crash exits. `fuzz/fuzz_integrity.fcyr`
  and `fuzz/fuzz_revocation.fcyr` rewritten — previous versions called
  `fmt_int(i)` (which prints to stdout and returns 0, not a C-string)
  and then dereferenced the result. Fuzz keys all collapsed to the same
  string and the trailing `strlen(0)` read eventually crashed on exit.
  Now use `fmt_int_buf` into a local buffer; fuzz binaries exit 0.

### Added
- **`docs/audit/2026-04-13-audit.md`**: full security audit report
  with severity, file, line, and fix plan for all 12 findings.
- **`tests/tcyr/security.tcyr`**: 21 regression tests covering each
  2.1.0 fix — hex decode validation, `hex_is_valid` predicate, Ed25519
  S ≥ L rejection (malleability), and `_is_safe_key_id` boundary cases.
- **`hex_is_valid(hex_str, hex_len)`**: new public predicate in
  `src/hex.cyr` for callers that want to validate before decoding.

### Changed
- `hex_decode` is now fallible and returns `0` on invalid input.
  **Breaking** for callers that assumed success — re-check call sites
  if you consume `hex_decode` outside sigil. Consumers inside sigil
  (`verify.cyr`) updated.
- `generate_keypair` now returns `0` on entropy failure. Callers MUST
  null-check the returned key_id before proceeding.

### Performance

No regressions vs 2.0.1 baseline (all within 3%):

| Benchmark         | 2.0.1     | 2.1.0     |
|-------------------|-----------|-----------|
| sha256_4kb        | 296us     | 286us     |
| sha512_4kb        | 156us     | 154us     |
| sc_reduce         | 52us      | 49us      |
| ge_scalarmult     | 5.773ms   | 5.457ms   |
| ed25519_keypair   | 6.923ms   | 6.405ms   |
| ed25519_sign      | 6.968ms   | 6.663ms   |
| ed25519 verify    | (S<L check: ~1us overhead, below benchmark resolution) |

### Test coverage
- **227 assertions** across 10 `.tcyr` files (was 206 in 2.0.1). New
  file: `security.tcyr` (21 assertions).
- Both fuzz binaries now exit cleanly; previously exited 139 (SIGSEGV).

## [2.0.1] — 2026-04-10

### Added
- **`dist/sigil.cyr`**: Bundled single-file distribution (4,259 lines). All 15 source
  modules concatenated with include lines stripped. Self-contained — no relative path
  resolution needed. Used by `cyrius deps` for stdlib integration.
- **`scripts/bundle.sh`**: Generates `dist/sigil.cyr` from source. Run before tagging
  a release.

## [2.0.0] — 2026-04-10

### Changed — Ed25519 Trust Layer
- **Trust signing switched from HMAC-SHA256 to Ed25519** — `sign_data` and `verify_data`
  now use real asymmetric cryptography. Verification uses the public key (not secret key).
  `generate_keypair` produces 64-byte Ed25519 sk + 32-byte pk via `ed25519_keypair`.
- **`verify_signature` renamed to `verify_data`** — takes `(data, len, sig, public_key)`
  instead of `(data, len, sig, secret_key)`. All callers updated.
- **`sv_verify_artifact` uses public key** — fetches `kv_public_key_hex` from keyring,
  decodes to 32-byte pk, verifies with `ed25519_verify`.
- **Signature size**: 64 bytes (Ed25519) instead of 32 bytes (HMAC-SHA256).

### Fixed
- **`sc_reduce` constant off-by-one**: `r256modL` ended in `951c`, correct value is `951d`.
  Caused wrong nonce/hash scalar reduction for every Ed25519 signature.
- **`sc_reduce` truncated reduction**: only did 2 levels of `hi * R` reduction (comment said
  "third level small enough to ignore" — wrong). Rewrote as iterative loop that converges
  fully (~64 iterations for 512-bit input). Carry from `u256_add` now propagated into hi.
- **`sc_muladd` allocation churn**: pre-allocated 64-byte product buffer as global.
- **`u256_sub` borrow propagation**: when `b_limb = 0xFFFFFFFFFFFFFFFF` and `borrow_in = 1`,
  the overflow to 0 silently lost the borrow. Fixed with `_sub_limb` helper that handles
  the `bl == (0-1)` case. Critical for Ed25519 since p's limbs 1,2 are all-F.
- **`u256_add` unrolled**: replaced loop with `_add_limb` helpers to avoid nested while loop
  codegen bug (Known Gotcha #6).
- **`u512_mod_p` allocation churn**: pre-allocated all temporaries (aH, aL, 38, lowp, r,
  extra, prod) as globals. Eliminates ~80KB heap churn per `fp_pow` call.
- **`fp_pow`/`fp_inv` pre-allocated**: result, base, tmp buffers allocated once.
- **Benchmark suite rewritten**: old suite called nonexistent `sha256_hex`, missing all
  crypto benchmarks. New suite: 11 benchmarks (SHA-256/512, fp_mul, fp_inv, sc_reduce,
  ge_double, ge_scalarmult, ed25519_keypair, ed25519_sign, ct_eq, hex_encode).
- **`ed25519_bug.tcyr` expected value corrected**: wrong pk for RFC 8032 test vector 1.

### Added
- **CI workflow** (`.github/workflows/ci.yml`): 5 jobs — build, test, bench, fuzz, security.
  Installs cc3 from cyrius repo tag.
- **Audit script** (`scripts/check.sh`): test suite + benchmarks + fuzz in one command.
- **Fuzz harnesses updated**: added bigint/ed25519 includes and `ed25519_init()`.
- **`rust-old/` restored**: 6,552 lines of Rust reference code recovered from git history.

### Stats
- **9 test suites, 206 assertions, 0 failures**
- **11 benchmarks**: ed25519_sign 5.7ms, ed25519_keypair 5.4ms, fp_mul 1us, sha256 300us
- **Requires Cyrius >= 3.3.4**

## [0.1.0] — 2026-04-10

### Added — Cyrius Port
- **Full port from Rust to Cyrius** — all 10 modules ported with 206 passing tests
- **Ed25519 (RFC 8032)**: keypair generation, signing, verification — byte-exact match with RFC test vectors. Built on `bigint.cyr` (4-limb u256) with custom field arithmetic over p = 2^255 - 19
- **SHA-256 (FIPS 180-4)**: streaming hash, one-shot convenience, file hashing
- **SHA-512**: required by Ed25519 for key expansion and nonce generation
- **HMAC-SHA256 (RFC 2104)**: proper ipad/opad construction, sign/verify convenience
- **Constant-time comparison**: bitwise OR accumulation, no early exit on data
- **Hex encode/decode**: for hash and key serialization
- **TrustLevel ordering**: SystemCore > Verified > Community > Unverified > Revoked with rank-based comparison
- **TrustPolicy**: builder pattern with enforcement mode, minimum trust level, hash algorithm, verification flags
- **TrustedArtifact**: path, type, hash, signature, signer, trust level, cosigners, metadata
- **VerificationResult**: artifact + checks vector + passed flag
- **SigilError**: 8 error codes (KeyNotFound, SignatureInvalid, Revocation, IntegrityMismatch, InvalidInput, IO, Serialization, Crypto)
- **PublisherKeyring**: key storage, lookup by ID/role/publisher, key rotation with overlap, chain validation, JSON persistence
- **IntegrityVerifier**: file hash measurement, verify single/all, baseline add/remove, snapshot export/import
- **RevocationList**: key and hash revocation with temporal `revoked_after` semantics, merge, O(1) lookups via hashmap index
- **CRL**: distributable certificate revocation list with version/issuer/freshness
- **AuditLog**: structured events (ArtifactVerified, ArtifactSigned, RevocationAdded, KeyRotated), JSON lines file output
- **SigilVerifier**: main trust engine — artifact verification (hash + signature + revocation + key pin + policy), signing, batch verification, compliance report, trust store snapshot/diff/persistence, boot chain verification
- **TPM module**: PcrMeasurement, AttestationResult, runtime TPM detection, system component measurement, PCR verification, seal/unseal stubs, TPM RNG with urandom fallback
- **Key zeroization**: secret key buffers zeroed after use
- Zero external dependencies (Cyrius stdlib + sakshi only)

### Removed
- Rust v1.0.0 source (was in `rust-old/`)
- Rust CI workflows, fuzz targets, cargo config, deny.toml, codecov.yml
- Rust benchmark baselines preserved in `benchmarks-rust-v-cyrius.md` for comparison
