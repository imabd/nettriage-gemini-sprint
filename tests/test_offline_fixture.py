"""Verify the explicit offline demonstration never calls the live runner."""
import json, os, unittest
from pathlib import Path
from unittest.mock import patch
from backend.schema import validate_triage_input
from backend.gemini_client import GeminiClientError
from server import create_server
ROOT=Path(__file__).resolve().parents[1]
def demo(name):
    return validate_triage_input(json.loads((ROOT/"data"/(name+".json")).read_text()))

class OfflineFixtureTests(unittest.TestCase):
    def test_offline_results_no_live_calls_and_altered_input_rejected(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("Offline fixture must never call Gemini")
        with patch.dict(os.environ, {"NETTRIAGE_OFFLINE_FIXTURES":"1"}):
            server=create_server(port=0,hosted=True,triage_runner=forbidden)
        self.addCleanup(server.server_close)
        for name,count in (("dataset_a",1),("dataset_b",2),("dataset_sparse",1)):
            res=server.hosted_triage(demo(name))
            self.assertEqual(res["incident_count"],count)
            self.assertFalse(res["metadata"]["live_inference"])
            self.assertIn("OFFLINE TEST FIXTURE",res["triage_overview"])
            self.assertTrue(all("OFFLINE TEST FIXTURE" in inc["incident_summary_markdown"] for inc in res["incidents"]))
            if name=="dataset_sparse":
                rc=res["incidents"][0]["root_cause"]
                self.assertLessEqual(rc["confidence_score"],.45)
                self.assertTrue(rc["missing_evidence"])
        self.assertEqual(server.hosted_attempts,0)
        altered=demo("dataset_a"); altered["alerts"][0]["message"]="altered"
        with self.assertRaises(GeminiClientError) as e:
            server.hosted_triage(altered)
        self.assertEqual(e.exception.error_code,"HOSTED_BUILT_IN_ONLY")

    def test_local_mode_does_not_enable_fixtures(self):
        with patch.dict(os.environ,{"NETTRIAGE_OFFLINE_FIXTURES":"1"}):
            server=create_server(port=0,hosted=False)
        self.addCleanup(server.server_close)
        self.assertFalse(server.offline_fixtures)
