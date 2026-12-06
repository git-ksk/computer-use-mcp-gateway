# Unknown Shell outcome: continuation design disposition

Tracking: #426, #415, #419, #422. The maintainer requested implementation-team
self-review. The recorded NO-GO retains the existing policy and is not an
independent sign-off. See [release scope](V2_090_RELEASE_SCOPE.md).

## Problem and invariant

A dispatched arbitrary Shell request may have affected local files, credentials,
other processes or external systems before losing its result. Neither a healthy
current device, elapsed time, a newer session, nor successful process cleanup
establishes whether that historical effect occurred. A local Human signature
authenticates a decision; it does not manufacture evidence of execution.

Preserve the exact old operation's non-replayable identity, historical
Indeterminate outcome and default device quarantine whenever authoritative
settlement evidence is unavailable. Do not rewrite the checkpoint or widen
the existing low-impact retirement allowlist for Shell.

## Alternatives

| Alternative | Assessment |
| --- | --- |
| Automatically clear after reconnect or timeout | NO-GO: duplicate or conflicting effects remain possible. |
| Clear on user-presence alone, without historical evidence | NO-GO for arbitrary Shell: identity proof is not effect verification. |
| Process fencing and verified termination | Necessary for some bounded execution policies, insufficient alone: external effects and escaped descendants may remain. |
| Preserve terminal proof and authoritative non-delivery proof | GO as existing reconciliation semantics, improved durability under #415. |
| Typed bounded observation while quarantined | GO subject to existing capability authorization, fixed scope, privacy and no mutation; #415 owns storage diagnostics. |
| Separately isolated, narrowly typed future operation | Research only: prove independence from unknown effects, scope and credentials before admission; no implicit fallback or generic shell access. |
| Clean isolated reprovisioning | Research only: cannot erase history or external effects; existing device authority and replay barriers must remain valid. |

## Threat cases and decision requirements

- External non-idempotent effects, privilege changes, credential rotation and
  descendants surviving process-group cleanup defeat generic current-state checks.
- Caller intent, HMAC request matching and operator summaries are audit metadata,
  never evidence of completion or non-execution.
- A hypothetical limited continuation policy needs a separate, versioned scope
  with independently verifiable effect isolation, explicit user presence, fresh
  operation identities, durable decisions, principal/device/generation fencing,
  stale challenge rejection and failure-atomic persistence.
- No change to existing historical settlement, recovery evidence reads,
  replay-denial retention, cancellation, or reboot/restart behavior.
- If any required evidence is absent or ambiguous, refuse the proposed path.

## Disposition for v0.9.0

NO-GO for blanket unknown-outcome Shell clearance. Prioritize #415 and #419 to
prevent and diagnose evidence loss. Do not implement a new admission or
retirement transition in v0.9.0. A narrower policy requires an explicit
separate design and independent approval, including external-effect analysis.
#426 records the NO-GO disposition and the review method; #422 retains the
final publication gate. No independent review is claimed.

## Review and validation

Existing regressions for dispatch/result binding, missing proof, cross-principal
access, stale recovery challenge, durable failure, restart, and replay denial
remain mandatory. #415 adds storage-pressure fault injection. No new physical
acceptance or production policy change is claimed by this document.
