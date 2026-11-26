import json
import tempfile
import unittest
from pathlib import Path

from sim_proxy.recording import (
    MAXIMUM_RECORDED_BODY_BYTES,
    body_text,
    build_exchange,
    classify_failure,
    redact_headers,
    summarize_exchange,
)
from sim_proxy.responses import materialize_response
from sim_proxy.rules import parse_rule


def exchange_fields(**overrides):
    fields = dict(
        flow_id="flow-1",
        method="GET",
        url="https://api.example.com/cart?page=2",
        path="/cart",
        started_at=1700000000.5,
        ended_at=1700000000.75,
        request_header_pairs=[("Authorization", "Bearer secret"), ("Accept", "*/*")],
        request_content=None,
        response_status=200,
        response_header_pairs=[("Content-Type", "application/json"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
        response_content=b'{"ok":true}',
        failure_message=None,
        is_mock_served=True,
        is_replay=False,
        simulator={"mode": "mock", "generation": 3, "rule": "cart", "script": "home", "step": 1},
    )
    fields.update(overrides)
    return fields


class ExchangeFormatTests(unittest.TestCase):
    def test_exchange_has_the_shape_the_tester_reads(self):
        exchange = build_exchange(**exchange_fields())
        self.assertEqual(exchange["kind"], "exchange")
        self.assertEqual(exchange["endpointKey"], "GET /cart")
        self.assertEqual((exchange["id"], exchange["flowId"]), ("flow-1", "flow-1"))
        self.assertEqual((exchange["endedAt"], exchange["durationMs"], exchange["isReplay"]), (1700000000.75, 250.0, False))
        self.assertEqual(exchange["startedAt"], 1700000000.5)
        self.assertTrue(exchange["isMockServed"])
        self.assertEqual(exchange["sim"], {"mode": "mock", "generation": 3, "rule": "cart", "script": "home", "step": 1})
        self.assertEqual(exchange["request"]["url"], "https://api.example.com/cart?page=2")
        self.assertEqual(exchange["response"]["status"], 200)
        self.assertEqual(exchange["response"]["bodyText"], '{"ok":true}')
        self.assertNotIn("failure", exchange)

    def test_secrets_are_redacted_and_repeated_headers_joined(self):
        exchange = build_exchange(**exchange_fields())
        self.assertEqual(exchange["request"]["headers"]["Authorization"], "<redacted>")
        self.assertEqual(exchange["request"]["headers"]["Accept"], "*/*")
        self.assertEqual(exchange["response"]["headers"]["Set-Cookie"], "<redacted>, <redacted>")

    def test_failed_flow_has_failure_and_no_response(self):
        exchange = build_exchange(
            **exchange_fields(response_status=None, response_header_pairs=(), response_content=None, failure_message="Connection killed.", is_mock_served=False)
        )
        self.assertNotIn("response", exchange)
        self.assertEqual(exchange["failure"], {"kind": "killed", "message": "Connection killed."})

    def test_failure_kinds(self):
        self.assertEqual(classify_failure("Connection killed."), "killed")
        self.assertEqual(classify_failure("Client disconnected."), "clientDisconnected")
        self.assertEqual(classify_failure("Server connection to x failed"), "error")

    def test_body_text_rules(self):
        self.assertEqual(body_text(None), (None, False))
        self.assertEqual(body_text(b""), (None, False))
        self.assertEqual(body_text("héllo".encode()), ("héllo", False))
        self.assertEqual(body_text(b"\xff\xfe"), (None, False))
        text, truncated = body_text(b"a" * (MAXIMUM_RECORDED_BODY_BYTES + 10))
        self.assertTrue(truncated)
        self.assertEqual(len(text), MAXIMUM_RECORDED_BODY_BYTES)

    def test_redact_headers_is_case_insensitive(self):
        self.assertEqual(redact_headers([("COOKIE", "x")]), {"COOKIE": "<redacted>"})


class ExchangeSummaryTests(unittest.TestCase):
    def test_the_summary_drops_headers_and_bodies_and_keeps_the_rest(self):
        exchange = build_exchange(**exchange_fields(request_content=b"payload"))
        self.assertEqual(exchange["request"]["bodyText"], "payload")
        summary = summarize_exchange(exchange)
        self.assertEqual(summary["request"], {"method": "GET", "url": "https://api.example.com/cart?page=2"})
        self.assertEqual(summary["response"], {"status": 200})
        self.assertEqual({key: value for key, value in summary.items() if key not in ("request", "response")},
                         {key: value for key, value in exchange.items() if key not in ("request", "response")})
        self.assertIn("headers", exchange["request"])  # the original is not modified

    def test_a_failed_exchange_summarizes_without_a_response(self):
        summary = summarize_exchange(build_exchange(**exchange_fields(response_status=None, response_content=None, failure_message="Connection killed.")))
        self.assertNotIn("response", summary)
        self.assertEqual(summary["failure"]["kind"], "killed")

    def test_the_end_time_is_optional(self):
        exchange = build_exchange(**exchange_fields(ended_at=None))
        self.assertNotIn("endedAt", exchange)
        self.assertNotIn("durationMs", exchange)

    def test_non_ascii_bodies_survive(self):
        exchange = build_exchange(**exchange_fields(response_content="halo ✓\n".encode()))
        self.assertEqual(json.loads(json.dumps(exchange, ensure_ascii=False))["response"]["bodyText"], "halo ✓\n")


class MaterializeResponseTests(unittest.TestCase):
    def response(self, body=None, **response_fields):
        raw = {"endpoint": {"path": "/x"}, "response": {"status": 201, **response_fields}}
        if body is not None:
            raw["response"]["body"] = body
        return parse_rule(raw, "rule", "r", None).response

    def test_json_body_gets_a_default_content_type(self):
        status, headers, body = materialize_response(self.response({"json": {"items": [], "n": "é"}}))
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(body), {"items": [], "n": "é"})
        self.assertIn(("Content-Type", "application/json"), headers)

    def test_explicit_content_type_wins_case_insensitively(self):
        _, headers, _ = materialize_response(self.response({"text": "x"}, headers={"content-type": "text/csv"}))
        self.assertEqual([value for name, value in headers if name.lower() == "content-type"], ["text/csv"])

    def test_text_and_empty_bodies(self):
        self.assertEqual(materialize_response(self.response({"text": "hi"}))[2], b"hi")
        status, headers, body = materialize_response(self.response())
        self.assertEqual((body, headers), (b"", []))

    def test_file_body_is_read_from_disk(self):
        with tempfile.TemporaryDirectory() as directory:
            bodies_root = Path(directory)
            (bodies_root / "page.json").write_bytes(b'{"from":"file"}')
            raw = {"endpoint": {"path": "/x"}, "response": {"body": {"file": "page.json"}}}
            spec = parse_rule(raw, "rule", "r", bodies_root).response
            status, headers, body = materialize_response(spec)
            self.assertEqual(body, b'{"from":"file"}')
            self.assertIn(("Content-Type", "application/json"), headers)


if __name__ == "__main__":
    unittest.main()
