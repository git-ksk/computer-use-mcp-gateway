# V2 v0.9.0 release scope and acceptance

> English is canonical. [日本語版](V2_090_RELEASE_SCOPE.ja.md)

## Scope and identity

Source-only pre-release. #419 typed operation purpose and HMAC comparison, #415
bounded evidence reserve and typed storage observation, #426 NO-GO for blanket
unknown Shell continuation. Package 0.9.0; live control/capability/registry/
Hub-Agent 13/9/8/6; durable execution-safety 16; Agent M1 persistence 6.
No default raw commands, no replay, no heuristic settlement, no widened recovery
authority. Hosted support is deferred to v0.11.0, V1 retirement to v0.10.0,
encrypted raw history #420 remains separate research.

## Acceptance record

[PR #431](https://github.com/git-ksk/computer-use-mcp-gateway/pull/431)
records the tested source, physical fault evidence, fixes and final CI.
The tested 953d972 candidate passed 15/15 CI, 726 library tests, 15 selected
integration tests and strict Clippy. Actual disposable APFS/HFS+ ENOSPC
checkpoint retries and HFS+ result loss / Agent restart / exact signed
reconciliation passed without replay. Hub persistence failure injection keeps
quarantine. HTTP MCP purpose/fingerprint persistence and unavailable-key cases
passed. The prior exact-tree ARM64 CI artifact passed checksum and smoke.
The installed v0.5.0 -> v0.9.0 candidate upgrade completed; authenticated
status, live audit key, storage capacity, GUI geometry, Shell with purpose,
get_operation and legacy Shell passed. Legacy status roots were absent; the
installer-only fix f92e604 added migration without rotating keys, 52 Python
tests passed and corrected settings were applied on the installed profile.
Only the existing exact principal/device received the new storage grant.
Old paired rollback artifact hashes and archived checkpoint reader passed.

Actual v0.8.0 source generated v15 Hub/Agent state; v0.9.0 restored quarantine
and replay denial, appended v16 without altering old bytes, and the v0.8
reader rejected new state while accepting the original copy. This is isolated
migration and rollback compatibility, not a live v0.8 deployment or a live
rollback. Never restore old state over operations admitted by a new version.
Complete state-volume exhaustion can block remote storage observation; use
the local no-checkpoint diagnostic. Reserve is best-effort, not a guarantee
for arbitrary filesystem failures. Missing authoritative proof may leave
permanent quarantine. These are explicit limits, not authority to bypass safety.

## Review and publication boundary

The maintainer requested implementation-team review instead of independent
review. The design/privacy/safety disposition is a self-review under the
maintainer-led governance model, not independent sign-off. The #426 NO-GO
retains all existing historical settlement and replay fences. Final exact
source CI and artifact evidence must be recorded on PR #431 before publication.
No official binary assets, SBOM/provenance or notarization claim; Linux and
Windows remain candidate/source evidence, not new physical support claims.
No hosted defaults enabled or hosted support advertised. No production
rollback is claimed. Prior rollback assets and new evidence remain intact.
