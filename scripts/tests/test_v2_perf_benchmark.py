import json
import unittest

from scripts.v2_perf_benchmark import response_outcome, summarize


class BenchmarkTests(unittest.TestCase):
    def test_percentiles_and_failures(self):
        samples = [{"ms": i, "sent": 5, "received": 10, "outcome": "ok"} for i in range(1, 101)]
        samples.append({"ms": 999, "sent": 5, "received": 0, "outcome": "transport_error"})
        report = summarize(samples)
        self.assertEqual((report["p50_ms"], report["p95_ms"], report["p99_ms"]), (50, 95, 99))
        self.assertEqual((report["failures"], report["request_body_bytes"]), (1, 505))
        self.assertIsNone(summarize(samples[:30])["p99_ms"])
        self.assertIsNone(summarize(samples[:29])["p95_ms"])
        self.assertIsNone(summarize(samples[-1:])["p50_ms"])

    def test_mcp_results(self):
        def outcome(message, tool="get_screen_size"):
            return response_outcome(json.dumps({"jsonrpc": "2.0", **message}).encode(), "application/json", 1, tool)
        good = {"type": "screen_geometry", "width_points": 100, "height_points": 100, "scale_factor_milli": 1000}
        def result(payload):
            return {"content": [{"type": "text", "text": json.dumps(payload)}]}
        self.assertEqual(outcome({"id": 1, "result": result(good)}), "ok")
        self.assertEqual(outcome({"id": 1, "result": {"content": [], "isError": True}}), "tool_error")
        self.assertEqual(outcome({"id": 1, "error": {}}), "rpc_error")
        self.assertEqual(outcome({"id": 2, "result": result(good)}), "invalid_response")
        self.assertEqual(outcome({"id": 1, "result": {}}), "invalid_observation")
        self.assertEqual(outcome({"id": 1, "result": {"content": []}}), "invalid_observation")
        for bad in [{"width_points": 0}, {"width_points": True}, {"type": "storage_capacity"}, {"height_points": None}]:
            self.assertEqual(outcome({"id": 1, "result": result({**good, **bad})}), "invalid_observation")
        storage = {"type": "storage_capacity", "state_available_bytes": 0, "temp_available_bytes": None}
        self.assertEqual(outcome({"id": 1, "result": result(storage)}, "storage_capacity"), "ok")
        self.assertEqual(outcome({"id": 1, "result": result({**storage, "state_available_bytes": None})}, "storage_capacity"), "invalid_observation")
        self.assertEqual(outcome({"id": 1, "result": result({**storage, "state_available_bytes": -1})}, "storage_capacity"), "invalid_observation")
        self.assertEqual(outcome({"id": True, "result": result(good)}), "invalid_response")
        self.assertEqual(outcome({"id": 1, "result": {**result(good), "isError": "false"}}), "invalid_response")

    def test_sse_matching_response(self):
        payload = {"type": "screen_geometry", "width_points": 1, "height_points": 1, "scale_factor_milli": 1000}
        response = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}}
        body = b'data: {"method":"notifications/progress"}\n\ndata: ' + json.dumps(response).encode() + b'\n\n'
        self.assertEqual(response_outcome(body, "text/event-stream", 1, "get_screen_size"), "ok")
        self.assertEqual(response_outcome(body, "text/event-stream", 2, "get_screen_size"), "invalid_response")
        self.assertEqual(response_outcome(body + body, "text/event-stream", 1, "get_screen_size"), "invalid_response")

class HttpBenchmarkTests(unittest.TestCase):
    def test_actual_connection_reuse_and_error(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from urllib.parse import urlsplit
        from scripts.v2_perf_benchmark import connection, measure

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                status = 429 if request["id"] == 3 else 200
                payload = {"type": "screen_geometry", "width_points": 100, "height_points": 100, "scale_factor_milli": 1000}
                body = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": {"content": [{"type": "text", "text": json.dumps(payload)}]}}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        conn = connection(urlsplit(f"http://127.0.0.1:{server.server_port}/mcp"), 3)
        try:
            first = measure(conn, "/mcp", "get_screen_size", 1, None)
            second = measure(conn, "/mcp", "get_screen_size", 2, None)
            third = measure(conn, "/mcp", "get_screen_size", 3, None)
            self.assertEqual([first["connect_attempts"], second["connect_attempts"]], [1, 0])
            self.assertEqual([first["outcome"], second["outcome"], third["outcome"]],
                             ["ok", "ok", "http_429"])
        finally:
            conn.close()
            server.shutdown()
            worker.join()
            server.server_close()


class RunPolicyTests(unittest.TestCase):
    def test_stops_on_rate_limit_without_replay(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest.mock import MagicMock, patch
        from scripts.v2_perf_benchmark import main

        sample = {"ms": 12, "sent": 10, "received": 0, "outcome": "http_429",
                  "connect_attempts": 1}
        output = StringIO()
        args = ["benchmark", "--url", "http://127.0.0.1:8103/mcp",
                "--profile", "proxy", "--warmup", "0", "--samples", "30",
                "--interval", "0"]
        with patch("sys.argv", args), patch.dict("os.environ", {}, clear=True), \
             patch("scripts.v2_perf_benchmark.connection", return_value=MagicMock()), \
             patch("scripts.v2_perf_benchmark.measure", return_value=sample) as measure, \
             redirect_stdout(output):
            self.assertEqual(main(), 1)
        self.assertEqual(measure.call_count, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["stop_reason"], "http_429")
        self.assertEqual(report["attempts"], 1)
        self.assertEqual(report["requested_samples"], 30)


if __name__ == "__main__":
    unittest.main()
