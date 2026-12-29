"""Optional live Gemini 4 acceptance tests (executed automatically when GEMINI_API_KEY is configured)."""

import json
import unittest
from pathlib import Path

from backend.gemini_client import get_api_key, load_local_dotenv, run_gemini_triage
from backend.schema import validate_triage_input

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
load_local_dotenv(PROJECT_ROOT)


@unittest.skipUnless(get_api_key(), "GEMINI_API_KEY not set in server environment; skipping live Gemini 4 API checks.")
class TestLiveGemini4Acceptance(unittest.TestCase):
    def _run_dataset(self, filename: str):
        raw = json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))
        validated = validate_triage_input(raw)
        return run_gemini_triage(validated)

    def test_live_at01_dataset_a_single_incident(self):
        result = self._run_dataset("dataset_a.json")
        self.assertEqual(result["incident_count"], 1, f"Expected 1 incident for Dataset A, got {result['incident_count']}")
        inc = result["incidents"][0]
        self.assertEqual(set(inc["correlated_alert_ids"]), {"ALT-101", "ALT-102", "ALT-103"})
        self.assertEqual(inc["root_cause"]["root_device"], "wan-edge-01")
        self.assertGreaterEqual(len(inc["safe_commands"]), 1)

    def test_live_at02_dataset_b_two_independent_incidents(self):
        result = self._run_dataset("dataset_b.json")
        self.assertEqual(result["incident_count"], 2, f"Expected 2 incidents for Dataset B, got {result['incident_count']}")
        alert_groups = [set(inc["correlated_alert_ids"]) for inc in result["incidents"]]
        self.assertIn({"ALT-101", "ALT-102", "ALT-103"}, alert_groups)
        self.assertIn({"ALT-204"}, alert_groups)

    def test_live_at06_sparse_dataset_honest_missing_evidence(self):
        result = self._run_dataset("dataset_sparse.json")
        inc = result["incidents"][0]
        self.assertGreaterEqual(len(inc["root_cause"]["missing_evidence"]), 1)
        self.assertLessEqual(inc["root_cause"]["confidence_score"], 0.65)


if __name__ == "__main__":
    unittest.main()
