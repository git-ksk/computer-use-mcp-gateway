# V2 GUI semantic capabilities

> English is the canonical documentation. [日本語版 / Japanese translation](V2_GUI_SEMANTIC_CAPABILITIES.ja.md)

## Purpose

V2 does not make a configured Computer Use backend's MCP tool names part of the CUMG product
contract. The stable boundary is a backend-neutral semantic vocabulary:

```text
northbound MCP tool
  -> exact DeviceCapability
  -> typed DeviceCommand / DeviceResult
  -> ComputerUseBackendAdapter
  -> backend-specific operation
```

Cua is the first GUI backend, but Cua tool names, AX roles, session helpers, and provider payloads
terminate at `CuaMcpAdapter`. Another backend may implement the same CUMG semantics without copying
Cua's API.

This is **not** a portable minimum-common-denominator rule. CUMG may define a semantic capability
that only some backends implement. The Agent advertises its exact live `DeviceCapability` set, and
northbound discovery exposes only the intersection of that advertisement and the authenticated
principal's exact device-capability policy.

## Desktop semantic surface

The V2 desktop surface now includes the existing runtime capabilities plus the desktop parity
extension:

| Northbound tool | `DeviceCapability` | Contract |
|---|---|---|
| `list_apps` | `ListApplications` | bounded application observation |
| `get_screen_size` | `ScreenGeometry` | physical/logical display geometry |
| `screenshot` | `Screenshot` | bounded desktop PNG; contextual desktop use requires explicit scope expansion |
| `click` | `PointerClick` | typed coordinate clicks or same-context element refs with bounded semantic actions |
| `drag` | `PointerDrag` | typed endpoints, button/modifiers, bounded duration/steps |
| `type_text` | `TypeText` | bounded text, including same-context element-ref targeting, with explicit delivery |
| `list_windows` | `ListWindows` | bounded backend-neutral top-level window records |
| `launch_application` | `LaunchApplication` | launch by opaque identifier/name with bounded targets |
| `inspect_window` | `InspectWindow` | bounded normalized UI snapshot; mints CUMG scoped refs |
| `verify_ui_state` | `VerifyUiState` | bounded predicates; `unknown` is never success |
| `terminate_application` | `TerminateApplication` | exact process termination; dangerous capability; v0.7 northbound requires bounded `application` recovery identity alongside PID while the Agent command remains PID-only |
| `activate_window` | `ActivateWindow` | activate a process or exact window with verification evidence |
| `set_window_frame` | `SetWindowFrame` | set and verify exact top-level window geometry |
| `invoke_menu` | `InvokeMenu` | invoke a bounded semantic menu path without raw backend selectors |
| `keyboard_input` | `KeyboardInput` | bounded semantic key/modifiers, including same-context element-ref targeting |
| `scroll` | `Scroll` | bounded direction/granularity/amount against an explicit target |
| `clipboard_read` | `ClipboardRead` | bounded types and optional privacy-sensitive text |
| `clipboard_write` | `ClipboardWrite` | bounded plain-text replacement |
| `get_pointer_position` | `PointerPosition` | real desktop pointer observation |
| `move_pointer` | `MovePointer` | real pointer movement in typed desktop coordinates |
| `set_ui_value` | `SetUiValue` | set a bounded value through a CUMG-minted element ref |
| `capture_region` | `CaptureRegion` | bounded window-local capture without hidden zoom state |
| `expand_interaction_scope` | `DesktopScope` | explicit monotonic window-to-desktop scope expansion |

`open_interaction_context` and `close_interaction_context` are workflow controls rather than device
capabilities. They create or invalidate bounded CUMG workflow state; possession of a context ID does
not authorize any device operation.

Process, shell, and bounded filesystem tools remain separate non-GUI V2 capabilities. Browser and
file-transfer parity are deliberately excluded from this desktop phase.

Process/shell policy failures cross the Hub/Agent boundary only as stable coarse codes. In addition to
`environment_key_denied`, `invalid_environment`, and `too_many_environment_entries`, callers may
receive `working_directory_denied`, `working_directory_invalid`, `invalid_timeout`, `invalid_program`,
`program_denied`, `too_many_arguments`, or `process_spawn_failed`. Shell preserves the safe category
of its wrapped process error. No path, program/argv, environment key/value, or raw OS error is returned;
unknown/internal executor failures remain coarse and fail closed. This reviewed wire-contract addition
is why the live control schema is version 9; persisted registry and grant-ledger schemas remain
independently versioned.

## Capability advertisement and discovery

`CapabilityAdvertisement` is the backend portability boundary. `tools/list` is the exact intersection
of:

```text
principal/device policy allow
AND
current live Agent CapabilityAdvertisement
```

If the Agent is offline, there is no live advertisement and no semantic device tool is exposed. A
reconnect may produce a new device generation or capability revision; stateful requests are fenced
against both, so a discovery/dispatch race fails closed.

The control schema is version 9 and the capability-advertisement schema is version 5. Capability schema v5 coordinates the signed payload-free reconciliation-report frame used after a fresh authenticated generation. Hub and
Agent control-schema mismatches fail closed; capability advertisements with another schema version are
also rejected rather than interpreted as an ambiguous rolling-upgrade compatibility mode.

## Interaction context and backend lifecycle

An `InteractionContext` is CUMG workflow state, independent of HTTP or MCP transport sessions. It is
bound to authenticated principal, stable device, Agent generation, and capability revision. The
context ID is opaque state identity, not a bearer credential or authorization token.

For Cua, the adapter uses the CUMG context ID as the backend session identifier. Cua 0.19.3's
default backend-session idle TTL (300 seconds) is shorter than the CUMG InteractionContext idle
lifetime, so an otherwise-valid context can outlive Cua session state during Human Handoff. A
contextual `verify_ui_state` therefore idempotently ensures `start_session(capture_scope=auto)` after
ordinary context/Handoff admission and before `verify_state`; refresh failure stops verification
fail-closed. This only restores window-scoped backend lifecycle state and cannot revive a stale CUMG
context or grant desktop scope. Desktop expansion separately ensures `start_session(capture_scope=auto)`
and then invokes `escalate_session`. There is no automatic escalation after a narrower route fails.

Cua's `start_session` and `end_session` remain backend lifecycle, not raw northbound capabilities.
Context close, expiry, generation fencing, and capability-revision fencing invalidate CUMG refs and
request backend-session cleanup through a signed Hub-to-Agent lifecycle control. That control does
not create a `DeviceCommand`, grant, `OperationOwner`, replay identity, or quarantine transition.

Scope is monotonic. A `window_scoped` context may be explicitly expanded to `desktop_scoped`, but it
cannot return to window scope in place. After expansion, window-only commands fail at the CUMG
boundary; the caller must close the context and open a fresh one. This matches the Cua 0.19.3 session
contract instead of bypassing its refusal behavior.

### Opt-in context creation during window inspection

For a known exact top-level window, call `inspect_window` once with
`open_context: true` and omit `context_id`. The normal bounded snapshot
response additionally contains `context_id`, `scope: "window_scoped"`,
`device_generation`, and `capability_revision`. Use the returned CUMG refs
only in that context, and explicitly close it when done.

Example arguments:

```json
{"process_id":101,"window_id":77,"open_context":true,"include_screenshot":false}
```

This replaces the two northbound calls (open context, inspect window) with one.
It does not perform discovery, input, focus changes or automatic scope expansion.
The request still requires the exact live InspectWindow capability and ordinary
semantic/Handoff admission. The command is generation/revision fenced before
dispatch, and the new context is checked again before refs are published.
On a normally returned failure the newly created context is closed, without
replaying the inspection. A context whose response is lost is bounded by the
existing owner quota and expiry, just like explicit open. A client must not
blindly retry an unknown request.

Existing calls with an explicit context or without a context retain their
previous arguments, defaults and response shape. The new flag is optional and
mutually exclusive with an existing context ID. Older clients can continue to
use the original two-call workflow. This is not evidence of a 50% reduction
across an entire GUI task; matched task-level and real-Mac measurements remain
part of #433 acceptance.

### Shared interaction-state consistency

The live session read and context prune/fence/validation/publication use one
northbound state transaction, with backend cleanup outside the state lock
even when the update fails. Both native inspection paths require an exact
target and atomically allocate the whole native snapshot ref batch; invalid
or over-quota batches publish nothing. Reference-bearing Browser results
and staged upload refs use the same live context guard. If a post-execution
Browser projection fails, the existing operation ID is preserved for recovery;
an effect is never replayed to obtain a replacement result.

Refs can become stale after publication because the device can change at
any time. Every later use still requires the existing validation, exact
capability and session fences. Dropped transports remain subject to the
existing bounded context lifetime. One lazy-start, registry-owned maintenance
loop advances lifecycle cleanup independently of callers, without replaying semantic work. Explicit cancellation is checked before
dispatch and during execution. An isolated TLS Hub/Agent integration test now drops the HTTP response after
a completed inspection, forces an Agent reconnect, concurrently requests an
old and a new context, and verifies the entire new-generation owner quota
is available without desktop quarantine. An isolated Desktop boundary test also races Agent stream loss with owner cancellation after the mock backend has received a drag, then checks durable Indeterminate/quarantine, blocked subsequent mutation and no replay after reconnect. Real-Mac regression remains an acceptance test.

### Opt-in post-action verification

Existing `click` and `type_text` accept an optional `post_verify` object:
`expect` (1–8 existing UI predicates), `timeout_ms` (0–10,000, default
5,000), and `stable_samples` (1–5, default 2). For example:

```json
{
  "context_id": "<current opaque context>",
  "process_id": 101,
  "window_id": 77,
  "x": 20,
  "y": 30,
  "post_verify": {
    "expect": [{"type": "window_exists", "exists": true}],
    "stable_samples": 2
  }
}
```

The observation inherits the exact process/window and window-scoped context
of the action. Desktop/application-only targets, alternate targets and
screenshots are not supported in this opt-in contract. Both capabilities and
semantic constraints are checked before mutation; the live binding and
verification authorization are checked again after the action. Both commands
use ordinary admission, generation/revision fences, Handoff and durable
operation evidence. No general batch/workflow executor or replay is added.

Without `post_verify`, the existing action arguments and result are unchanged.
With it, a completed action returns `action_with_post_verification` with
`operation_id`, `action`, `action_completed: true`, `verified`,
`verification_attempted`, `verification_operation_id` (null if not attempted),
`verification`, and `retry_safe: false`. An attempted verification ID is
not a guarantee of dispatch. The completed action remains completed even
if verification is unavailable, unknown or unsatisfied. Only a satisfied,
stable result with sufficient samples and all requested predicates satisfied
sets `verified: true`. A contradictory apparent success is unknown.
An unsuccessful/indeterminate action stops the sequence and retains the
ordinary operation recovery ID. If the response is lost, recover the original
action via `get_operation`; a fresh read-only verification is a separate
request, never a replay of the mutation.

This is a convenience composition, not a transaction or exclusive workflow
lane: other authorized actions or human activity can intervene, and an
observed state does not prove the action caused it. No new focus escalation,
implicit retry or durability relaxation is introduced. The opt-in path
reduces two MCP calls to one while retaining two separately admitted device
operations. Physical-device latency and regression acceptance remain open.

### Opt-in compact inspection deltas

For text-only, unfiltered, exact-window contextual inspection, set
`"include_screenshot": false, "delta": {}` to start a compact baseline.
This also works with `open_context: true`. Keep the returned ordered element
array, context ID, and snapshot ref. On the next inspection of the same
window and bounds, send `"delta": {"base_snapshot_ref": "<last snapshot ref>"}`
with the existing context ID. Omit the base (empty delta object) for a full
resynchronization. Delta mode is not supported with a query or screenshot.

The response is either an ordinary complete/partial `window_snapshot`
(with `delta_status: "full"` and context metadata) or
`window_snapshot_delta`. A patch names its exact base and new snapshot refs,
has ordered `element_refs` and `parent_indices` arrays for **all** elements,
and `changes` entries of `{index, element}` for changed rows. To reconstruct:
check the base/context/target, replace the indexed rows, then replace every
element's ref with the corresponding new ref and set its parent ref from
the new ref array using the parent index (null means no visible parent).
Indices are positions for reconstruction, never action authority.

No patch is emitted for mismatched, missing, stale or foreign bases, changed
window/bounds/count, incomplete snapshots, or when the encoded patch is not
smaller than the full response. Use the full response as the new baseline.
Every native contextual inspection, ordinary or compact, retires the
previous native snapshot/element refs in that context when it is accepted
into the live Hub session inbox. This is conservative even if the inspection
later fails; provider tokens may already have changed. Only the latest
accepted inspection may publish a new batch. All rows receive fresh refs
and the allocation is all-or-nothing. A lost response or a superseded
inspection can be recovered by full read-only resync. Use the newest
response; do not assume refs remain valid across provider state changes.

The cache holds at most one baseline per context and 128 baselines per
northbound service, with at most 512 keyed HMAC digests and one opaque
snapshot comparison ID per baseline. Prior element refs are not retained
in the cache. No raw UI text, images or provider tokens are added to it,
and it is never persisted. It is removed on context close, expiry,
generation/revision invalidation or scope expansion. At the cache limit,
an additional baseline is refused; ordinary inspection is still available.
The backend still performs a full inspection; compacting only reduces
the northbound JSON payload.

Isolated 12-element mock fixture evidence (UTF-8 JSON text, not HTTP/TLS
wire bytes): full 2,972 bytes, unchanged 883 bytes (-70.3%), one changed row
1,127 bytes (-62.1%). These are fixture-specific, not real-desktop
performance or whole-workflow latency acceptance evidence.

### Shared native reference target boundary

Ordinary and compact native snapshot/element refs use the same existing
ScopedBackendRefRegistry and are bound to the exact inspected PID/window,
in addition to context/device/generation/capability revision/kind.
Click, type_text, keyboard_input and set_ui_value all resolve native
element refs against that target before provider dispatch. Generic unbound
mint/resolve/consume cannot grant native UI authority. Desktop scope
expansion retires all native refs, not only the last compact baseline.
Browser carrier refs and browser document lifecycle retain their specialized
constraints within the same contextual inbox boundary. The original public identity is retained until the final inbox check;
a token resolved earlier is not sufficient authority if the ref has
subsequently been retired.

### Contextual inbox ordering

After exact authorization and Handoff admission, contextual requests
revalidate the original binding (owner, scope, lifetime) under the
existing interaction-state guard. Native element commands additionally
revalidate their original exact-window ref against the finalized command.
Session generation/revision and the nonblocking inbox insertion are
checked together under the Hub live-session lock. A full inbox or
contended live-session lock returns busy, not an unbounded wait while
holding interaction state. Neither provider I/O nor durable operation
settlement is performed under that guard. Ordinary Hub admission, grants,
execution queues, cancellation and quarantine remain authoritative.

Native inspection enqueue retires previous native refs and records the
latest inspection identity before releasing the guard; only that identity
may publish a batch. This includes older V2 ordinary inspection calls;
their wire shape is unchanged but stale ref acceptance is stricter.
Concurrent inspection callers may receive a superseded error and must
resync rather than use an older batch. If inbox insertion fails, the
previous refs are not retired. A subsequent durable admission rejection
does not resurrect them. Scope expansion fences new contextual requests
at inbox acceptance and only publishes desktop scope on a confirmed
matching result in the live context. If it fails or the response is lost,
close the context and open a fresh one; do not blindly replay expansion.

This is an inbox linearization boundary, not a transaction over physical
UI state. Closing a context revokes new northbound authority immediately;
close is not cancellation. The existing Hub inbox handles the cleanup
control after preceding Execute requests. It defers backend-session end
until no pending durable command for that context remains, including
queued native commands, browser commands and upload staging. The existing
Agent lane and signed cleanup acknowledgement still govern cleanup.
The Hub sends one eligible cleanup at an idle execution boundary, alternating
with eligible semantic dispatch when both are available; unrelated queued
operations need not all drain first. A promoted semantic operation remains
durably ActiveNotDispatched until the cleanup ACK, so cancellation remains
pre-dispatch and no extra semantic queue or grant is created. The Agent runs
one joined cleanup worker, including blocking staging I/O, while its signed
heartbeat/control loop continues; it refuses overlapping semantic dispatch
and idle-required Handoff control. On stream exit it joins the existing worker
before reconnect or shutdown, never fabricating an ACK for a dead session.
Paired Hub/Agent upgrade and rollback are required; a mixed-version sender
that violates the single-lane ordering can be refused rather than execute
concurrently. Reauthentication and checkpoint
rollover drain outstanding cleanup waiters, subject to the existing
session lifetime and transport failure boundaries. Outstanding controls
are capped at 128 per live session. Overload, a lost request or transport
failure is not proof of backend cleanup; only the acknowledged result
sets backend_session_ended. No semantic command is retried.
The same context identity accessor serves admission and cleanup ordering.
Handoff observed selection is published under the existing northbound context
guard before remote admission, and admitted selection only after rechecking
the same live generation, capability revision, ownership, lifetime and scope
under that guard. Close, expiry and generation/revision fences invalidate both
selections; scope expansion invalidates window selections before inbox
insertion, conservatively requiring a new selection even if admission fails.
A late allow response cannot recreate a retired selection or overwrite a fresh
unrelated selection. No lock is held across remote admission.
For the production Agent-owned operator-control route, after asynchronous Hub
preflight and inbox-capacity waits, the existing selection mutex protects
revalidation of the exact selected authority, opaque handle and expiry through
synchronous inbox insertion. The live session generation/revision must still
match. Close/replacement before this boundary refuses insertion without
advancing the observation epoch; a request already inserted retains ordinary
execution and final Agent authority checks. Retirement is not cancellation or
quarantine resolution. The legacy acceptance-only managed-runtime bridge is
not evidence for this distributed ordering guarantee.

Retired contexts now retain cleanup intent in the existing northbound
registry independently of the originating HTTP request. Pending control
insertion is nonblocking; explicit close waits at most 30 seconds and
otherwise reports backend_session_ended=false. Lazy expiry does not
await backend I/O. A cloned watch receiver lets explicit close await
signed acknowledgement without holding the registry lock. Context activity and the bounded registry maintenance loop harvest the
authoritative receiver and retry proven pre-dispatch capacity refusal. Lost delivery or a failed ACK
remains unconfirmed in the original generation. A later authenticated
generation may resubmit the exact retired context's idempotent end
control; the Hub checks the generation fence at inbox insertion.
The Cua adapter also requires the returned exact session identity and
`active: false` before reporting success. Missing, malformed, active, or
wrong-session results remain unconfirmed even if MCP reports no tool error.
Stateful adapters must implement idempotent end without creating or
reviving authority. The pinned Cua 0.19.3 core explicitly deduplicates
end hooks and its end tool returns inactive for the requested label:
[session implementation](https://github.com/trycua/cua/blob/a1672e7b11951275ecfba3384264d4530185d0db/libs/cua-driver/rust/crates/cua-driver-core/src/session.rs#L554-L595)
and [end tool](https://github.com/trycua/cua/blob/a1672e7b11951275ecfba3384264d4530185d0db/libs/cua-driver/rust/crates/cua-driver-core/src/session_tools.rs#L246-L273).
The Agent's existing generation staging cleanup still runs before
processing commands. Neither generation change alone nor retry insertion
is proof of successful cleanup; a positive signed ACK releases capacity.
No semantic operation is replayed and quarantine is unchanged.
Active and retired contexts share a 128-entry service bound; exhaustion
rejects new contexts and allocation refuses retired-ID collisions.
This is an in-memory, fail-closed bound, not durable recovery. One maintenance
loop starts on first context allocation, checks once per second while contexts
or retired obligations exist, and stops when empty or the registry is dropped.
It skips contended registry and persistent-state locks, prunes expiry and
fences observed generations, submits only existing bounded lifecycle controls,
and harvests ACKs without a subsequent MCP request. No per-context task,
new queue, persistence, forced reconnect, or semantic replay is introduced.
If cleanup stays unconfirmed, inspect the local cleanup warning and provider/
staging health; after admitted work is settled and Handoff is idle, use the
existing reviewed Agent service-manager recovery to obtain a fresh authenticated
generation. Do not restart the Hub simply to discard obligations or clear
quarantine. If recovery fails, keep the refusal and investigate the provider.
A process restart still relies on the existing provider TTL and staging startup
reclamation. The default authenticated Agent session lifetime is one hour,
so ordinary reauthentication also provides a new-generation retry opportunity.

Acceptance evidence: the offline close future is cancelled after local retirement
and before inbox insertion; idle expiry and ACK harvesting proceed without a
client. Isolated HTTP/TLS Hub/Agent E2E drops an HTTP close caller while provider
cleanup is blocked and verifies independent admission, retired-ref refusal and
recovery after reconnect with no intervening northbound requests. A blocked
provider cleanup exceeds the fixture's five-second heartbeat timeout by
at least 500 ms while the same Agent generation remains live, unrelated
semantic work is durably waiting, pre-dispatch cancellation succeeds, and its
successor executes only after cleanup. A delayed Handoff allow response after
context close cannot publish either retired selection or replace the new
context's opaque handles; scope expansion clears both selections. Stream loss
while cleanup is in-flight waits for that worker before reconnect, then
resubmits the exact retired identity in the new generation after a lost ACK.
A full-inbox regression polls production operator-control into a capacity wait,
then closes/replaces/expires the selection or changes generation/revision.
Both admitted and observed selection paths refuse without insertion or epoch
advance; a fresh selection is the positive control. This is an inbox test,
not a real Human intervention. The 128-entry registry saturation fixture releases capacity only after positive ACKs, and
100 upload/download staging cycles return record counts and private directories
to zero. A physical Mac Cua 0.19.3 lifecycle-only probe through its existing
MCP socket confirmed 32/32 exact inactive ends, ended-label refusal, idempotent
re-end and an unaffected separate session. No desktop action or production
Gateway update was made. A separate, short isolated direct-mode Cua 0.19.3
probe (32 warmups, 512 and 2048 measured cycles in separate processes)
verified exact end, inactive-label refusal, idempotent re-end and a live
independent sentinel. The 2048-cycle run took 8.77s, median 1.62ms and p95
15.01ms per four-call cycle; process RSS was 30,448 KiB after warmup,
499,888 at 256, 528,672 at 1024 and 532,240 at 2048 (532,256 after 2s idle).
The 512-cycle run reached 404,832 KiB. Large startup/churn growth, then
slower growth, is not proof of bounded long-duration daemon RSS or of a
particular leak. No production daemon restart, GUI action or privilege
change occurred. Follow #412 for provider-specific compatibility and
memory diagnosis. Additional #437 acceptance uses the real staging brokers in a child
process, creates one upload, one partial download and one finalized
download, then kills that child without running destructors. Fresh broker
startup removes all three private records/directories, refuses the old
upload/pending handles, preserves an unrelated sentinel, and accepts new
generation staging. The measured startup reclamation was 2.8085 ms for
these small fixture files (one observation, not a service latency bound).
An isolated Cua 0.19.3 direct-mode process with
CUA_DRIVER_RS_SESSION_IDLE_TTL_SECS=3 (default 300; 30-second lifecycle
maintenance sweep in SDK runtime.rs) refused an abandoned label after
34.05s without touching it during the wait, while a separate sentinel
remained active through 31 state queries. This verifies the actual idle
timer under a shortened configuration, not the default daemon TTL or
provider cleanup after a full Agent/daemon crash.
The HTTP/TLS Desktop E2E alternates baseline/mixed ordering in 36 rounds,
each with a disposable context inspection, an unrelated inspection and a
confirmed close; four warmup rounds are excluded. 16 samples each:
baseline observation median 134.809 ms/max 145.327 ms; concurrent close
median 140.691 ms/max 154.327 ms; 36/36 positive cleanup ACKs, no generation
change or quarantine. These are descriptive mock-provider measurements
on the same candidate, not a pre-change comparison or physical p95/p99.
Further #437 acceptance used only new, randomly named lifecycle labels
on the installed Cua 0.19.3 daemon (no GUI action or daemon restart).
After SIGKILL of the owning MCP proxy, its explicit context label remained
active after 1s; another proxy ended precisely that label, verified its
subsequent refusal and idempotent re-end, and preserved a separate live
label. A second SIGKILL probe did not touch the abandoned label during
335.077s of wall time; it was then refused while a separate live label
passed 66 state queries. The probe did not change TTL configuration
(no override found in the accessible daemon process listing); this
establishes reclamation by the observation point under the deployed
configuration, not an exact expiry timestamp or every provider resource's
release after a complete daemon/Hub/Agent crash.

A separate isolated direct-mode paced run (32 warmups, 512 four-call
cycles, minimum 250ms spacing, 171.939s wall time) measured RSS KiB
30,592 after warmup, 117,680 at 64, 121,872 at 128, 122,016 at 512
and 122,016 after 5s idle. All exact end/inactive refusal/re-end checks
and the independent sentinel passed; median 3.598ms/p95 7.977ms per
cycle, excluding pacing. This is slower paced churn than the earlier
burst probes, not a controlled attribution of RSS growth or a multi-day
daemon soak. Do not infer a universal memory bound from either workload.

The HTTP/TLS Desktop E2E now uses real northbound browser bind/inspect,
upload staging, download finalization and signed close with a Cua-shaped
fixture. It proves that close removes the retired upload and completed
download directories, refuses old context and scoped upload refs, and
preserves a separate context's staged file for successful assignment.
No physical browser is used. Integrated physical browser transfer
(console locked), complete process-crash/provider resource acceptance,
long-duration daemon RSS and matched physical throughput remain open;
coordinate these with #412/#432/#436 and final gate #357.


### Shared device observation retirement

The Hub owns a process-local, monotonically advancing observation epoch.
Every semantic inbox producer, including direct Hub and specialized
managed-job/Playwright command submissions, shares the epoch. The
existing read-only classification determines which commands retire
observations; scope expansion and private upload staging retain local
lifecycle rules. Agent-owned Handoff control requests other than
status/admission also retire observations. These are conservative
acceptance fences, not assertions that a device mutation occurred.

Ordinary producers reserve inbox capacity before taking the live-session
lock. Contextual producers use a nonblocking reserve under the existing
interaction guard. The session, expected observation epoch (guarded
commands), epoch advance and insertion are ordered under the same
live-session lock; full inbox and stale fences refuse without advancing.
No provider I/O, persistence or execution lane is added. An accepted
request may still fail durable admission or execution; the epoch is not
rolled back. Northbound registries synchronize lazily before observation
publication and final guarded admission, using the actual epoch returned
by successful insertion for the originating request. A concurrent
publication may expose refs invalidated immediately afterward, but
they cannot pass a subsequent guarded inbox epoch check.

Native element/snapshot and browser page/dialog/continuation authority
and unpublished observation identities are retired across services
sharing this Hub. Contexts, target/tab locators subject to exact provider
validation, unrelated file carriers and comparison-only delta digests
survive. New element authority requires fresh observation. Reinspect
counts and registry/lock costs are #432 measurement requirements.

This is not a physical UI transaction, nor does it monitor asynchronous
effects of already-running managed processes or outside applications.
External Human changes and the acceptance-only legacy Handoff bridge
outside the Hub inbox still require provider validation and existing
authority fences; actual Agent-owned Handoff phase transitions,
cancellation/reconnect and mixed-version behavior need integration
acceptance. Cleanup request loss and real-browser/transfer regression
remain open. No wire or persistent state schema change.

### Shared UI verification contract

Ordinary verification, post-action verification, and Agent-/Hub-side Handoff
decisions use the same command-derived `UiVerificationContract`. It checks
predicate count, required stable sample count, and screenshot presence.
Aggregate satisfied with instability, insufficient samples or a non-satisfied
individual predicate is normalized to unknown. A mismatched result shape is
refused, not used to report successful Handoff verification. The common Agent
adapter execution boundary applies the contract before evidence/reporting;
the Hub also applies it before projection and Hub-side reporting to handle
older result shapes. A new Hub cannot retroactively fix an old Agent's own
Handoff decision; paired upgrade/rollback acceptance remains mandatory.
This never undoes or replays a completed mutation.

## Scoped backend references

Raw backend snapshot/element handles never become northbound action authority. `inspect_window`
normalizes observations and mints CUMG opaque refs such as `ref_...`. Each mapping is held in memory
and is bound to:

```text
InteractionContext ID
device generation
capability revision
ref kind
```

`set_ui_value`, `click`, `type_text`, and `keyboard_input` can consume a CUMG element ref from the
same live context. The Hub resolves that opaque ref only after context/device/generation/revision/kind
checks; the command still carries the exact process/window target to the backend, whose element token
must agree with that window. Unknown, stale, cross-context, wrong-generation, wrong-revision,
wrong-kind, or provider-rejected window/token combinations fail closed. CUMG does not auto-refresh
and replay a mutation.

The context and scoped ref registries do not replace `OperationOwner`. Quarantine ownership and
indeterminate resolution remain bound to the authenticated principal.

## Backend-neutral UI and coordinate model

`InspectWindow` does not forward an AX/UIA/AT-SPI tree verbatim. The adapter reduces backend fields
into bounded CUMG data such as `UiRect`, `WindowInfo`, `UiElement`, and semantic `UiRole` values.
Unknown provider-specific roles normalize to `other` rather than escaping backend vocabulary.
`ListWindows` validates every provider record but omits zero-area helper/agent windows because they
cannot be targeted by the V2 window contract. Exact window targets and snapshots continue to require
strictly positive geometry; malformed non-geometry fields still fail closed.

Desktop actions use typed coordinates/targets such as `DesktopPhysical`, `WindowPhysical`, scoped
native element targets, `InputTarget`, and `ScrollTarget`. Element targets never expose Cua
`element_token`, `element_index`, or `snapshot_id` northbound. CUMG also does not expose Cua's hidden
`from_zoom` coordinate state.
`CaptureRegion` is window-local; desktop observation after explicit expansion is performed through the
contextual desktop screenshot path.

Background delivery remains the first rung where the semantic command permits it. Backend safety
refusals remain authoritative. For example, Cua may reject a process-scoped background key when one
PID owns multiple eligible windows and exact delivery cannot be proven; CUMG does not silently turn
that into a foreground action.

For execution-safety classification, the semantic command itself defines whether it is read-only. After dispatch of a mutating command, a generic backend error, response loss, or malformed/unprovable completion is not terminal failure evidence. The adapter/Agent classifies that uncertainty as `BackendOutcomeIndeterminate`; the Hub persists durable `Indeterminate` with reason `BackendOutcomeUnproven`, cancels queued work for the affected desktop, and quarantines the device until explicit persistence-gated resolution. The corresponding event on an explicitly read-only command may remain a definite backend error. Reviewed semantic refusals keep their typed refusal codes. No ambiguous mutating operation is automatically retried or replayed.

## Bounded carrier and privacy

Ordinary signed Hub/Agent application messages remain bounded to 64 KiB. Explicitly bounded large
observation results use the reviewed large-result carrier allowance: screenshots, UI snapshots,
clipboard observations, and region captures. Image payloads, UI element counts, dimensions, labels,
queries, menu paths, modifiers, text, and other arguments/results retain explicit limits.

Clipboard plain text is capped at 1 MiB. Clipboard contents are user data, not telemetry; operators
should prefer type-only observation when the text itself is unnecessary.

## Browser and data-transfer boundary

Browser semantic parity is implemented separately through backend-neutral inspect/bind, navigate,
click, type, dialog, upload, download, and pointer contracts without exposing raw Cua/CDP methods.

Upload is a local-data exfiltration boundary and must use a CUMG-issued file ref rather than an
arbitrary local path. Download is a local-write boundary and must independently bind destination,
size, and overwrite behavior. These capabilities are intentionally absent from this desktop PR.

Operator configuration, diagnostics, update checks, recording, and test/replay controls remain on an
operator plane rather than the ordinary user-facing northbound MCP surface.

## Security invariants unchanged

The semantic extension preserves the authoritative V2 safety model:

- authentication reduces to `AuthenticatedClientPrincipal` before capability authorization;
- authorization remains exact `principal -> stable device -> DeviceCapability`;
- generation and capability-revision fencing remain authoritative;
- southbound execution still uses short-lived exact grants rather than forwarding bearer/proxy
  credentials;
- mutating cancellation/timeout with unproven effect remains indeterminate and quarantines the
  device;
- no ambiguous operation is automatically replayed;
- desktop escalation is explicit only;
- raw Cua passthrough remains forbidden;
- backend-specific credentials, tool names, refs, and payload contracts terminate at the adapter.

The complete Cua 0.19.3 disposition is tracked in
[`V2_CUA_PARITY_MATRIX.md`](V2_CUA_PARITY_MATRIX.md). Stateful workflow rules are defined in
[`V2_INTERACTION_CONTEXT.md`](V2_INTERACTION_CONTEXT.md).
