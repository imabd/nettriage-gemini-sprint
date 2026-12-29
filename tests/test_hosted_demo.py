"""Hosted security and quota tests. No real API requests."""
import json
import os
import unittest
from unittest.mock import patch
from pathlib import Path
from backend.gemini_client import GeminiClientError
from backend.schema import validate_triage_input
from server import create_server

ROOT = Path(__file__).resolve().parents[1]
def demo(identifier="dataset_a"):
    return validate_triage_input(json.loads((ROOT / "data" / (identifier + ".json")).read_text()))

class TestHostedDemo(unittest.TestCase):
    def make(self, runner):
        server = create_server(host="127.0.0.1", port=0, triage_runner=runner, hosted=True)
        self.addCleanup(server.server_close)
        return server

    def test_only_built_in_payload_and_success_cache(self):
        calls = []
        def fake_runner(data, requested_model=None):
            calls.append((data["dataset_id"], requested_model))
            return {"dataset": data["dataset_id"]}
        server = self.make(fake_runner)
        first = server.hosted_triage(demo())
        self.assertEqual(first, server.hosted_triage(demo()))
        self.assertEqual(calls, [("dataset_a", None)])
        altered = demo()
        altered["alerts"][0]["message"] = "Not the official demo payload"
        with self.assertRaises(GeminiClientError) as err:
            server.hosted_triage(altered)
        self.assertEqual(err.exception.error_code, "HOSTED_BUILT_IN_ONLY")
        self.assertEqual(len(calls), 1)
        self.assertEqual(server.hosted_triage(demo("dataset_b")), {"dataset":"dataset_b"})
        self.assertEqual(calls[-1], ("dataset_b", None))

    def test_generation_attempts_are_bounded(self):
        def failed(data, requested_model=None):
            raise GeminiClientError("TEST_ERROR", "Offline test error")
        with patch.dict(os.environ, {"NETTRIAGE_HOSTED_LIMIT": "3"}):
            server = self.make(failed)
        for _ in range(3):
            with self.assertRaises(GeminiClientError) as err:
                server.hosted_triage(demo())
            self.assertEqual(err.exception.error_code, "TEST_ERROR")
        with self.assertRaises(GeminiClientError) as err:
            server.hosted_triage(demo())
        self.assertEqual(err.exception.error_code, "HOSTED_DEMO_LIMIT")
        self.assertEqual(server.hosted_attempts, 3)

    def test_public_binding_opt_in_only(self):
        with self.assertRaises(ValueError):
            create_server(host="0.0.0.0", port=0)
        server = create_server(host="0.0.0.0", port=0, hosted=True)
        self.addCleanup(server.server_close)
        self.assertTrue(server.hosted)
