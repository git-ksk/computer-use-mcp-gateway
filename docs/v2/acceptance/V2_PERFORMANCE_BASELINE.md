# V2 performance baseline (#432)

[日本語版](V2_PERFORMANCE_BASELINE.ja.md)

## Method

Use the existing approved MCP route, an independent client, and read-only observations.
Never run a request against the same device's MCP endpoint from inside its supervised
Shell/Process lane. Do not bypass the proxy, use another principal to evade a rate limit,
or alter production authorization, persistence, or overload controls for a benchmark.

Example for the reviewed single-Mac local proxy (run from an independent local terminal):

```sh
python3 scripts/v2_perf_benchmark.py --url http://127.0.0.1:8103/mcp \
  --profile proxy --tool get_screen_size --samples 30 --warmup 5
```

Use the same release, hardware, profile, interval, tool, workload and connection policy
for before/after comparisons. The default 1.1-second idle interval is intended to stay
below the default 60/min shared proxy peer limit in isolation; concurrent legitimate
traffic can still consume that budget. Stop on the first refusal or failure, including
HTTP 429; do not automatically retry. For remote measurements use the approved TLS
endpoint and existing authorization. The optional Authorization header is supplied by
the operator through the environment; never enter it in a command line or publish it.
The script does not retrieve deployment credentials or follow redirects.

The measured boundary is client HTTP request through full response-body receipt.
Body bytes are not wire bytes. The connection mode is requested policy; the current
harness counts actual connect attempts separately. HTTP timeout is a socket timeout,
not a distributed operation deadline. Percentiles use nearest rank over successful
responses; p95 requires >=30 successes and p99 >=100. Failed or stopped samples and
warmup failures are distinct from a complete successful profile. A benchmark tool
success is not evidence of a GUI workflow's intended result.

### Hardened measurement contract

New reports identify `validation: typed-observation-v2`. The benchmark
validates the JSON-RPC envelope, matching numeric ID, a single text result,
and the typed observation (positive screen dimensions/scale; bounded
nonnegative storage values with at least one available measurement).
Empty or wrong-type success responses stop the run as invalid observations.
The initial historical reports below predate this stricter validation;
they are exploratory, not accepted before/after evidence. A smoke check
against the installed v0.9.0 loopback proxy accepted one real response
of each type with the stricter validator; this is not a percentile run.

## Initial real Mac observations (2026-12-06 JST)

Installed release v0.9.0; release source dca63baa9a1d4a24fbfd7b47d3727bcde01ab546.
MacOSMCP independent local invocation; existing Caddy loopback route (port 8103).
Sequential requests, 5 warmup attempts per run, requested connection reuse.

| Observation | Measured successes/attempts | p50 ms | p95 ms | p99 | Request/response body bytes |
|---|---:|---:|---:|---|---:|
| Screen geometry, initial unpaced | 30/30 | 157.840 | 169.919 | not measured | 8696 / 6506 |
| Storage capacity, initial unpaced | 18/30 | 127.905 | insufficient | not measured | 8726 / 3956 |
| Storage capacity, paced 1.1 s idle | 30/30 | 145.951 | 838.056 | not measured | 8726 / 6596 |

The initial harness continued after failures. Hub logs at 08:36:45 UTC contained
12 trusted-proxy peer rate-limit rejections, matching the failed storage run.
This is consistent with the shared default 60/min peer budget, not proof of a
storage backend fault. The harness now stops on the first failure and paces requests;
the production rate limiter was not modified. The paced storage run succeeded,
but tail latency remains above the provisional 200 ms goal.
The [paced sample report](performance/v090-proxy-storage-capacity.json) predates
the later connect-attempt counter, so actual connection reuse in that run is unknown.

These are baseline observations only. Unpaced and paced samples are not matched
before/after evidence. The earlier external ChatGPT samples in #432 were exploratory
and do not isolate Tunnel overhead. No claim of 30% improvement is made.

## Paced, typed screen-geometry baseline (2026-12-07 JST)

Independent MacOSMCP client, installed v0.9.0, existing loopback Caddy proxy.
Both runs use the strict typed-observation-v2 validator, five warmups, 30
measured calls, and 1.1 seconds minimum idle time. Reuse was run first.

| Connection policy | Successes | p50 ms | p95 ms | Measured connect attempts | Request/response body bytes |
|---|---:|---:|---:|---:|---:|
| [Reuse](performance/v090-proxy-geometry-reuse-typed.json) | 30/30 | 210.320 | 1325.525 | 0 | 8696 / 6506 |
| [New](performance/v090-proxy-geometry-new-typed.json) | 30/30 | 161.298 | 233.816 | 30 | 8696 / 6506 |

No failures or rate-limit refusals were observed. Neither p95 meets the
provisional 200 ms target, and p99 is not supported by the sample count.
These are sequential connection-policy profiles on the same installed
release, not a release comparison or proof that reuse causes worse
latency. Concurrent legitimate traffic and changing host load were not
controlled. Repeat in alternating order in an isolated workload before
deciding a connection policy. Storage profiles, actual candidate
comparison, stage attribution, CPU/RSS and Tunnel/client overhead remain
open. No production configuration or live binaries were changed.

### Candidate lock-scope reduction

Native snapshot projection now computes the raw-ref uniqueness map and
keyed element digests before acquiring the interaction-state guard.
The guarded transaction still checks live context/session/observation,
compares the bounded prior digest set, atomically mints refs and commits
the baseline. Public-ref remapping, full/patch JSON construction and
exact encoded-size comparison occur after releasing the guard. The HMAC
key remains immutable and shared only by clones of the northbound service.
A subsequent observation/epoch retirement still invalidates any returned
refs before their next guarded admission. No change to payload format,
ref authority, bounds or fallback rules. This removes known work from
the critical section; the lock-hold improvement and end-to-end speed
benefit are not yet measured. Browser projection remains a separate
measurement/optimization target.

## Open measurement work

- Repeat paced screen profiles and capture storage profiles for both connection policies.
- Separate approved authenticated direct Hub/fixture, proxy, and external MCP paths;
  distinguish HTTP client timing from model orchestration.
- Extend the existing payload-free OpenTelemetry instrumentation for bounded per-stage
  timing of admission/grants, queue/transport, durable evidence, backend and encoding.
  Do not subtract timestamps from different clocks. Report unobservable tunnel/client
  internals as unavailable.
- Record resource usage and durable-state writes/checkpoint growth without exposing
  contents or counting unrelated processes as Gateway work.
- Compare disposable native click, input+verify and browser tasks with exact target
  and action-result checks; report calls, bytes, success, latency, and refusal behavior.
- Keep this issue open until the full matched candidate evaluation and regression gate.

## Candidate instrumentation (wire contract verified; workload not yet measured)

The existing opt-in OpenTelemetry metrics provider now initializes nine closed
`cumg.v2.latency.*` histograms (milliseconds) once at process startup.
When metrics are disabled, the request path does not read a clock or create an
instrument. Measurements are aggregate, include failures/cancellation, and carry
no labels, IDs or payload. Enable only on the isolated evaluation candidate via
the standard OTLP metrics configuration; no production configuration change.

Boundaries: northbound handler (not HTTP wire encoding), semantic execution
(including admission and result wait), Hub dispatch, grant signer invocation,
Hub persistence (capture/commit/promotion), Hub encode+enqueue (not gRPC wire time),
Agent persistence, Agent Computer Use (including staging/recovery), and Cua call
(including lock wait/reconnect). They overlap and must not be summed or subtracted
as mutually exclusive stage timings. Per-operation correlation, precise network
and queue attribution and measured overhead remain open. Histogram estimates are not exact sample quantiles. Explicit millisecond
buckets now span 0.1–60,000 ms, including 125/150/175/200/225/250 ms to
resolve the provisional 200 ms goal more closely. The loopback OTLP gRPC receiver test now verifies all nine exported histogram
names, ms units, explicit buckets (including the 200 ms boundary), sample counts
and absence of point attributes using the production instrument builder. It
uses synthetic values in an isolated test provider, not the production Hub/
Agent workload. Actual stage distributions and instrumentation overhead on an
isolated candidate still require measurement.


## Compact inspection fixture evidence

The isolated Desktop boundary E2E for `inspect_window.delta` measured the
serialized JSON text of a 12-element deterministic mock snapshot. Full:
2,972 bytes; unchanged: 883 bytes (70.3% smaller); one changed row: 1,127
bytes (62.1% smaller). The test reconstructs the ordered full semantic
elements, rotates every public ref, rejects stale refs and verifies a
fresh patch ref can be used. It falls back to full when the base is stale,
the bounds/count differ, or a snapshot is incomplete. This is not a
measurement of carrier bytes, physical UI, or backend work. Real-workload
measurement and instrumentation overhead remain open.
