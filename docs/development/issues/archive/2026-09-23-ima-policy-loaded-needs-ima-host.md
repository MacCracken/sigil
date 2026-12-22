# `ima_get_status`'s `policy_loaded` may read backwards on default kernels

**Filed:** 2026-09-23 (3.13.1, from LOW L23 of the 3.13.0 list) · **Severity:** LOW · **Status:** ✅ **RESOLVED in 3.14.11** (see "Resolution" at the end; the text above it is the issue as filed)

**Where:** `src/ima_core.cyr`, `ima_get_status` — `policy_loaded` is "the file
`/sys/kernel/security/ima/policy` exists".

On kernels built without `CONFIG_IMA_WRITE_POLICY`, the kernel removes that securityfs file once a
custom policy has been written, so on those kernels "exists" means *no* custom policy yet — the
flag reads backwards. With `CONFIG_IMA_WRITE_POLICY` / `CONFIG_IMA_READ_POLICY` the file stays.

**Needs:** a host with IMA enabled, to confirm the behaviour on each config before changing the
logic. It cannot be checked on a dev host without `/sys/kernel/security/ima`.

## Resolution (3.14.11)

The kernel answers it in its source (`security/integrity/ima/ima_fs.c`, `ima_release_policy` and `POLICY_FILE_FLAGS`).
What a finished policy load does to the file depends on two options:

| `CONFIG_IMA_WRITE_POLICY` | `CONFIG_IMA_READ_POLICY` | Before a load | After it | Kernels read |
|---|---|---|---|---|
| no | no | `0200` | **removed** | Debian; Ubuntu 7.0.0-1024-raspi |
| no | yes | `0600` | **`0400`** | openSUSE 7.3.9 |
| yes | no | `0200` | `0200` | |
| yes | yes | `0600` | `0600` | Fedora 44 (6.19.10) |

So "the file exists" was backwards on the first row, and always 1 on the other three. `policy_loaded` is now 1 only when
the kernel shows a load: the file is gone, or its owner can no longer write it. Otherwise it is 0, which means **not known
to be loaded**: with `CONFIG_IMA_WRITE_POLICY` a load leaves no trace, so no answer from this file can say more. The
maintainer chose this over a third value, which would have changed the field's range for its readers.

**Checked:** `tests/tcyr/ima_status.tcyr` (files of each mode, a missing file, a path that cannot be read), and a
host with IMA running (Ubuntu 7.0.0-1024-raspi, aarch64, no custom policy): 3.14.10 answers 1, 3.14.11 answers 0.
**Found on that host, and also changed in 3.14.11 (the maintainer's choice):** the measurement count is a root-only file, and
`ima_get_status` told every other user Ok with a count of 0. It is an Err now.

**Not checked on a running kernel:** the state after a load. No policy was loaded on any host, so the "After it" column
is from the source.
