#!/usr/bin/env python3
"""Sequential, read-only V2 MCP benchmark against an operator-approved endpoint.

Never invoke this from a Shell tool on the Agent being measured. No retries,
request/response bodies, credentials or endpoint URLs in reports.
"""
from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import time
from urllib.parse import urlsplit

TOOLS = ("get_screen_size", "storage_capacity")
PROTOCOL = "2026-07-28"


def percentile(values, percent):
    return sorted(values)[max(0, math.ceil(len(values) * percent / 100) - 1)]


def summarize(samples):
    successful = [s for s in samples if s["outcome"] == "ok"]
    times = [s["ms"] for s in successful]
    return {
        "attempts": len(samples), "successes": len(times),
        "failures": len(samples) - len(times),
        "p50_ms": percentile(times, 50) if times else None,
        "p95_ms": percentile(times, 95) if len(times) >= 30 else None,
        "p99_ms": percentile(times, 99) if len(times) >= 100 else None,
        "request_body_bytes": sum(s["sent"] for s in samples),
        "response_body_bytes": sum(s["received"] for s in samples),
        "connect_attempts": sum(s.get("connect_attempts", 0) for s in samples),
        "samples": samples,
    }


def valid_observation(result, tool):
    # The typed DeviceResult is carried in one text block. Count only a real,
    # expected observation; an empty MCP success is not a successful measurement.
    content = result.get("content")
    if not isinstance(content, list) or len(content) != 1:
        return False
    block = content[0]
    if not isinstance(block, dict) or block.get("type") != "text" or not isinstance(block.get("text"), str):
        return False
    payload = json.loads(block["text"])
    if not isinstance(payload, dict):
        return False
    if tool == "get_screen_size":
        return payload.get("type") == "screen_geometry" and all(
            type(payload.get(key)) is int and 0 < payload[key] <= 2**32 - 1
            for key in ("width_points", "height_points", "scale_factor_milli")
        )
    if tool == "storage_capacity":
        keys = ("state_available_bytes", "temp_available_bytes")
        return payload.get("type") == "storage_capacity" and all(
            key in payload and (payload[key] is None or
            (type(payload[key]) is int and 0 <= payload[key] <= 2**64 - 1))
            for key in keys
        ) and any(payload[key] is not None for key in keys)
    return False


def response_outcome(body, content_type, request_id, tool):
    try:
        if "application/json" in content_type:
            messages = [json.loads(body)]
        elif "text/event-stream" in content_type:
            # MCP servers may send notifications before the matching response.
            messages = []
            event = []
            for line in body.decode("utf-8").splitlines() + [""]:
                if not line:
                    if event:
                        messages.append(json.loads("\n".join(event)))
                        event = []
                elif line.startswith("data:"):
                    event.append(line[5:].lstrip(" "))
        else:
            return "invalid_response"
        matches = [m for m in messages if isinstance(m, dict) and m.get("id") == request_id]
        if len(matches) != 1:
            return "invalid_response"
        message = matches[0]
        if message.get("jsonrpc") != "2.0" or type(message.get("id")) is not int:
            return "invalid_response"
        if "error" in message:
            return "rpc_error"
        result = message.get("result")
        if not isinstance(result, dict):
            return "invalid_response"
        if result.get("isError") is True:
            return "tool_error"
        if "isError" in result and type(result["isError"]) is not bool:
            return "invalid_response"
        return "ok" if valid_observation(result, tool) else "invalid_observation"
    except (ValueError, UnicodeError, TypeError):
        return "invalid_response"


class ConnectionCounter:
    """Count actual connect attempts, not just requested reuse policy."""
    connect_attempts = 0

    def connect(self):
        self.connect_attempts += 1
        super().connect()


class CountingHTTPConnection(ConnectionCounter, http.client.HTTPConnection):
    pass


class CountingHTTPSConnection(ConnectionCounter, http.client.HTTPSConnection):
    pass


def connection(url, timeout):
    cls = CountingHTTPSConnection if url.scheme == "https" else CountingHTTPConnection
    return cls(url.hostname, url.port, timeout=timeout)


def measure(conn, path, tool, request_id, auth):
    payload = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
        "params": {"name": tool, "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL,
            "io.modelcontextprotocol/clientInfo": {"name": "cumg-v2-perf", "version": "1.0.0"},
            "io.modelcontextprotocol/clientCapabilities": {}}}}, separators=(",", ":")).encode()
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
               "MCP-Protocol-Version": PROTOCOL, "Mcp-Method": "tools/call", "Mcp-Name": tool}
    if auth:
        headers["Authorization"] = auth
    start = time.perf_counter_ns()
    received = 0
    connect_before = conn.connect_attempts
    try:
        conn.request("POST", path, payload, headers)
        response = conn.getresponse()
        body = response.read(4 * 1024 * 1024 + 1)
        received = len(body)
        if len(body) > 4 * 1024 * 1024:
            outcome = "oversize_response"
            conn.close()
        elif response.status != 200:
            outcome = f"http_{response.status}"
        else:
            outcome = response_outcome(body, response.getheader("Content-Type", ""), request_id, tool)
    except (OSError, http.client.HTTPException):
        outcome = "transport_error"
        conn.close()
    return {"ms": round((time.perf_counter_ns() - start) / 1e6, 3),
            "sent": len(payload), "received": received, "outcome": outcome,
            "connect_attempts": conn.connect_attempts - connect_before}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Approved MCP endpoint including /mcp")
    parser.add_argument("--profile", required=True, choices=["authenticated-loopback", "proxy", "external", "fixture"])
    parser.add_argument("--tool", choices=TOOLS, default=TOOLS[0])
    parser.add_argument("--samples", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--interval", type=float, default=1.1, help="Minimum idle seconds between attempts; respect shared rate limits")
    parser.add_argument("--connection", choices=["reuse", "new"], default="reuse")
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (url.scheme not in ("http", "https") or not url.hostname or url.username or url.password
            or url.query or url.fragment or url.path != "/mcp"):
        parser.error("expected an HTTP(S) MCP endpoint without credentials or query")
    if url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("non-loopback endpoints require TLS")
    if args.samples < 30 or args.warmup < 0 or not 0 < args.timeout <= 60:
        parser.error("require >=30 samples, nonnegative warmup and timeout in (0,60]")
    if not math.isfinite(args.interval) or args.interval < 0:
        parser.error("interval must be finite and nonnegative")
    auth = os.environ.get("CUMG_BENCH_AUTHORIZATION")
    if auth and ("\r" in auth or "\n" in auth):
        parser.error("invalid authorization header")
    if auth and url.scheme != "https" and args.profile != "authenticated-loopback":
        parser.error("credentials require TLS except approved authenticated loopback")
    conn = connection(url, args.timeout)
    samples = []
    warmup = []
    stop_reason = None
    try:
        for i in range(args.warmup + args.samples):
            if i:
                time.sleep(args.interval)
            if args.connection == "new":
                conn.close()
                conn = connection(url, args.timeout)
            sample = measure(conn, url.path, args.tool, i + 1, auth)
            (warmup if i < args.warmup else samples).append(sample)
            if sample["outcome"] != "ok":
                stop_reason = sample["outcome"]
                break
    finally:
        conn.close()
    report = {"profile": args.profile, "tool": args.tool, "connection": args.connection,
              "protocol": PROTOCOL, "validation": "typed-observation-v2", "requested_samples": args.samples,
              "warmup_connect_attempts": sum(s["connect_attempts"] for s in warmup),
              "interval_seconds": args.interval, "stop_reason": stop_reason, "warmup_failures": sum(s["outcome"] != "ok" for s in warmup),
              "timing_boundary": "client HTTP request through full response body",
              "unmeasured": ["client model orchestration", "individual server stages", "wire bytes",
                             "CPU/RSS", "state writes"], **summarize(samples)}
    print(json.dumps(report, indent=2))
    return int(stop_reason is not None or len(samples) != args.samples)


if __name__ == "__main__":
    raise SystemExit(main())
