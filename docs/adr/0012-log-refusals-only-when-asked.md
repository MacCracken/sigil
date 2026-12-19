# 0012 — Sigil logs why it refused, once, and only when asked

**Status**: Accepted
**Date**: 2026-12-19

> The maintainer's two decisions (2026-12-19, cyrius 6.7.23's open, on cyrius's issue
> 2026-10-12-sigil-has-no-runtime-logging): sigil is silent until the program turns its log on
> with one call, and there are two levels, WARN for a refusal and ERROR for a failure of the
> machine.

## Context

Sigil verifies signatures, certificate chains, quotes, trust stores and boot components, and
answered every refusal with a 0, a -1 or an `Err`. The checks of a `VerificationResult` say more,
and an `Err` carries a constant message, but a refused X.509 chain, a revocation list with a torn
line or a `veritysetup` that was never installed left nothing a person could read. The sibling
stdlib folds (vani, mabda, patra, yukti, sandhi, yantra) log through sakshi.

Three things make it a decision. sakshi prints WARN and ERROR to stderr by default, so a plain
`sakshi_warn` would have put new lines into every program that links sigil. Verifiers judge
candidates: a CMS path search refuses up to seven paths and then finds the right one, and a line
for each would be noise about a verification that succeeded. And sigil holds keys: a log is one
more place for one to end up.

## Decision

**`src/log.cyr`, off by default.** `sigil_observability_enable()`,
`sigil_observability_disable()` and `sigil_observability_is_enabled()`, the names vani and mabda
use. Until the first is called no sigil function reaches sakshi.

- **One event per refusal, at the outermost public verdict.** A verifier that others call to judge
  candidates has an inner form that stores its reason in a cell (`_x509_chain_ok` under
  `x509_verify_chain`, `_sgx_quote_pck_ok`, `_tdx_quote_pck_ok`, `_snp_report_sig_ok`,
  `_keyring_key_chain_ok`, `_sv_verify_quiet`, `_agnosys_run_*_st`), and the public function logs
  it. Primitives never log.
- **WARN** is a refusal: a signature, chain, key, pin, trust file, measured file or boot component
  turned down, and a tool that exited non-zero. A permissive or audit-only policy that lets a
  failed artifact through is a WARN that says so, since showing that is what the mode is for.
  **ERROR** is the machine: no random bytes, no memory, a tool that could not be started, was
  killed or ran out of time.
- **An ordinary answer is not logged**: a host with no pin, a file with no baseline or no
  `security.ima`, an inactive dm-verity volume, a probe for a tool that is not installed. A
  question put to a tool (`dmverity_status`, the Secure Boot state) is answered by any exit status;
  one that never ran or was killed gave no answer, and that is an ERROR.
- **No secret, ever.** A line is constant text, a path, host or key ID the caller named, a tool's
  `argv[0]`, and small numbers. The AEADs, hashes, MACs, KDFs, curves, signers, key parsers and
  sealing code do not call the log at all, whatever they refuse, and no call's execution depends
  on a secret. Where a tool's output is a secret (TPM unseal and random), a failed run wipes the
  buffer before its event, since an event runs the program's own hook.
- **A message is at most 220 bytes**, so sakshi's 256-byte text line never cuts it; a long path
  loses its beginning, never the reason.

## Consequences

- **Positive** — one call tells a consumer why a chain, a store or a boot component was refused,
  in the log it already has. A program that does not call it is unchanged.
- **Negative** — `lib/sakshi.cyr` is a required leaf of the full bundle and of seven profiles
  (ed25519, mldsa, x509, cms, authenticode, secureboot, tpm), with its global names. Every new
  refusal in a public verifier now owes a reason string and a row in the runtime_log tests.
- **Neutral** — cyrius's native TLS walks its chain with sigil's link primitives and reports its
  own error codes, so a refused native handshake logs nothing here. Functions whose `Err` already
  reaches the caller with its message (TPM seal and unseal, LUKS close and mount, dm-verity open)
  log only the failure of their tool.

## Alternatives considered

- **Log by default** — every program that links sigil through `lib/tls.cyr` would print on
  inputs it handles today.
- **A callback instead of sakshi** — a second logging interface for one library; sakshi already
  has the hook, the level and the outputs.
- **Reasons through new return values** — right for a caller that acts on the reason, and CMS and
  Authenticode have them (`CMS_VERR_*`, `AC_VERR_*`); it changes every signature for a need that
  is mostly a person reading a log.
