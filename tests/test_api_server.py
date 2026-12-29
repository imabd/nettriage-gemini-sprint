"""HTTP server, API failure honesty, credential isolation, and local-only acceptance tests (AT-03, AT-07, AT-08)."""

import json
import os
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from backend.gemini_client import GeminiClientError, _model_cache, run_gemini_triage
from server import create_server

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _http_request(url: str, method: str = "GET", body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url=url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8"), dict(exc.headers)


class TestNetTriageServer(unittest.TestCase):
    def setUp(self):
        self._orig_env = {
            k: os.environ.get(k) for k in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_MODEL")
        }
        _model_cache["timestamp"] = 0.0
        _model_cache["models"] = []
        _model_cache["error"] = None

    def tearDown(self):
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _start_server(self, triage_runner=None):
        server = create_server(host="127.0.0.1", port=0, triage_runner=triage_runner)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return f"http://127.0.0.1:{port}"

    def test_at08_rejects_non_loopback_binding(self):
        with self.assertRaises(ValueError):
            create_server(host="0.0.0.0", port=0)

    def test_at08_static_assets_and_codebase_have_no_external_cdns_or_live_device_libs(self):
        html = (PROJECT_ROOT / "static" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html)

        for py_file in (PROJECT_ROOT / "backend").glob("*.py"):
            content = py_file.read_text(encoding="utf-8")
            for forbidden_lib in ("subprocess", "paramiko", "netmiko", "pysnmp", "napalm"):
                self.assertNotIn(forbidden_lib, content, f"Forbidden production/shell library '{forbidden_lib}' in {py_file}")

    def test_at03_serves_dashboard_and_demo_datasets(self):
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("GOOGLE_API_KEY", None)
        base = self._start_server()

        status, html, headers = _http_request(f"{base}/")
        self.assertEqual(status, 200)
        self.assertIn("NetTriage", html)
        self.assertIn("topologySvg", html)
        self.assertIn("timelineList", html)
        self.assertIn("X-Content-Type-Options", headers)

        status, ds_raw, _ = _http_request(f"{base}/api/datasets")
        self.assertEqual(status, 200)
        datasets = json.loads(ds_raw)["datasets"]
        ids = [d["id"] for d in datasets]
        self.assertIn("dataset_a", ids)
        self.assertIn("dataset_b", ids)

    def test_at07_missing_api_key_returns_honest_503_without_fake_triage(self):
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("GOOGLE_API_KEY", None)
        base = self._start_server()

        status, health_raw, _ = _http_request(f"{base}/api/health")
        self.assertEqual(status, 200)
        health = json.loads(health_raw)
        self.assertFalse(health["api_key_configured"])
        self.assertTrue(health["local_only"])
        self.assertTrue(health["synthetic_only"])

        ds_a = json.loads((PROJECT_ROOT / "data" / "dataset_a.json").read_text(encoding="utf-8"))
        status, err_raw, _ = _http_request(f"{base}/api/triage", method="POST", body=ds_a)
        self.assertEqual(status, 503)
        err = json.loads(err_raw)
        self.assertEqual(err["error_code"], "API_KEY_MISSING")
        self.assertNotIn("incidents", err)

    def test_at07_api_key_never_exposed_in_responses_or_errors(self):
        secret = "EVENT-SECRET-KEY-NEVER-LEAK-777"
        os.environ["GEMINI_API_KEY"] = secret
        os.environ["GEMINI_MODEL"] = "gemini-4-carbon"

        def failing_runner(payload, requested_model=None):
            raise GeminiClientError(
                "UPSTREAM_AUTH_ERROR",
                "Gemini API rejected credentials.",
                http_status=502,
                retryable=False,
                details="Permission denied for caller",
            )

        base = self._start_server(triage_runner=failing_runner)

        for route in ("/", "/static/app.js", "/api/health", "/api/datasets"):
            _, text, _ = _http_request(f"{base}{route}")
            self.assertNotIn(secret, text)

        health = json.loads(_http_request(f"{base}/api/health")[1])
        self.assertTrue(health["api_key_configured"])
        self.assertEqual(health["active_model"], "gemini-4-carbon")

        ds_a = json.loads((PROJECT_ROOT / "data" / "dataset_a.json").read_text(encoding="utf-8"))
        status, err_raw, _ = _http_request(f"{base}/api/triage", method="POST", body=ds_a)
        self.assertEqual(status, 502)
        self.assertNotIn(secret, err_raw)
        self.assertEqual(json.loads(err_raw)["error_code"], "UPSTREAM_AUTH_ERROR")

    def test_configurable_model_override_and_mocked_triage_end_to_end(self):
        os.environ["GEMINI_API_KEY"] = "DUMMY-KEY-FOR-MOCK"
        os.environ["GEMINI_MODEL"] = "gemini-4-neon"
        seen_models = []

        def mock_transport(api_key, model, user_prompt):
            seen_models.append(model)
            return (
                json.dumps(
                    {
                        "triage_overview": "1 incident correlated from 3 alerts.",
                        "incidents": [
                            {
                                "incident_id": "INC-01",
                                "title": "WAN Uplink Down on wan-edge-01",
                                "severity": "critical",
                                "correlated_alert_ids": ["ALT-101", "ALT-102", "ALT-103"],
                                "affected_devices": ["wan-edge-01", "core-rtr-01", "dist-sw-01", "app-gw-01"],
                                "root_cause": {
                                    "hypothesis": "Physical carrier loss on TenGigE0/0/0.",
                                    "root_device": "wan-edge-01",
                                    "confidence_score": 0.91,
                                    "confidence_label": "high",
                                    "evidence": [{"source_id": "ALT-101", "detail": "Rx LOS detected."}],
                                    "missing_evidence": ["Optical DOM Rx dBm readings."],
                                },
                                "recommended_first_action": {
                                    "action": "Check TenGigE0/0/0 status on wan-edge-01.",
                                    "target_device": "wan-edge-01",
                                    "rationale": "Confirms L1 failure.",
                                },
                                "safe_commands": [
                                    {
                                        "device": "wan-edge-01",
                                        "command": "show interfaces TenGigE0/0/0",
                                        "purpose": "Inspect interface state.",
                                    }
                                ],
                                "timeline": [],
                                "incident_summary_markdown": "### INC-01 Summary",
                            }
                        ],
                        "uncorrelated_notes": "",
                    }
                ),
                {"promptTokenCount": 500, "candidatesTokenCount": 250, "totalTokenCount": 750},
            )

        base = self._start_server(
            triage_runner=lambda payload, requested_model=None: run_gemini_triage(
                payload, requested_model=requested_model, transport_fn=mock_transport
            )
        )
        ds_a = json.loads((PROJECT_ROOT / "data" / "dataset_a.json").read_text(encoding="utf-8"))
        ds_a["model"] = "gemini-4-carbon"
        status, body_raw, _ = _http_request(f"{base}/api/triage", method="POST", body=ds_a)
        self.assertEqual(status, 200)
        res = json.loads(body_raw)
        self.assertEqual(res["incident_count"], 1)
        self.assertEqual(res["metadata"]["model"], "gemini-4-carbon")
        self.assertEqual(seen_models, ["gemini-4-carbon"])


if __name__ == "__main__":
    unittest.main()
