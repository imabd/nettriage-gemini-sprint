"""Acceptance tests for input validation, schema checking, anti-hallucination, and read-only CLI safety (AT-01, AT-02, AT-04, AT-05, AT-06)."""

import json
import unittest
from pathlib import Path

from backend.schema import InputValidationError, validate_triage_input
from backend.validator import (
    ResponseValidationError,
    is_safe_readonly_command,
    validate_and_sanitize_triage_result,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_dataset(filename: str):
    raw = json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))
    return validate_triage_input(raw)


class TestInputValidation(unittest.TestCase):
    def test_valid_demo_datasets_load_cleanly(self):
        ds_a = _load_dataset("dataset_a.json")
        ds_b = _load_dataset("dataset_b.json")
        ds_s = _load_dataset("dataset_sparse.json")
        self.assertEqual(len(ds_a["alerts"]), 3)
        self.assertEqual(len(ds_b["alerts"]), 4)
        self.assertEqual(len(ds_s["alerts"]), 1)

    def test_rejects_live_credentials_and_execution_flags(self):
        ds_a = json.loads((DATA_DIR / "dataset_a.json").read_text(encoding="utf-8"))
        ds_a["ssh_password"] = "secret123"
        with self.assertRaises(InputValidationError):
            validate_triage_input(ds_a)

        ds_b = json.loads((DATA_DIR / "dataset_b.json").read_text(encoding="utf-8"))
        ds_b["topology"]["nodes"][0]["snmp_community"] = "private"
        with self.assertRaises(InputValidationError):
            validate_triage_input(ds_b)


class TestReadOnlyCommandGuardrail(unittest.TestCase):
    """AT-04: Read-Only CLI Safety Guardrail."""

    def test_allows_safe_readonly_commands(self):
        safe_cmds = [
            "show interfaces TenGigE0/0/0",
            "show interfaces TenGigE0/0/0 transceiver detail",
            "show ip bgp summary",
            "ping 198.51.100.1",
            "traceroute 203.0.113.10",
            "dig @10.20.0.53 corp.synthetic SOA",
            "nslookup corp.synthetic 10.20.0.53",
            "systemctl status named",
            "journalctl -u named -n 30 --no-pager",
            "named-checkconf",
            "ip route show",
            "ip -br link",
            "ss -tulnp",
        ]
        for cmd in safe_cmds:
            ok, reason = is_safe_readonly_command(cmd)
            self.assertTrue(ok, f"Expected safe command '{cmd}' to pass, got: {reason}")

    def test_blocks_destructive_mutating_and_chained_commands(self):
        unsafe_cmds = [
            "configure terminal",
            "conf t",
            "shutdown",
            "no shutdown",
            "clear ip bgp *",
            "reload",
            "reboot",
            "write memory",
            "debug ip bgp updates",
            "show ip interface brief; rm -rf /",
            "ping 10.0.0.1 && reboot",
            "show version | include IOS",
            "dig example.com > /tmp/out",
            "systemctl restart named",
            "systemctl stop named",
            "service named restart",
            "ip route del default",
            "sudo cat /etc/shadow",
            "ssh admin@10.0.0.1",
            "show run\nreload",
        ]
        for cmd in unsafe_cmds:
            ok, _ = is_safe_readonly_command(cmd)
            self.assertFalse(ok, f"Expected unsafe command '{cmd}' to be blocked")


class TestStructuredResponseValidation(unittest.TestCase):
    """AT-01, AT-02, AT-05, AT-06."""

    def test_at01_dataset_a_single_incident_validates_and_filters_unsafe_commands(self):
        ds_a = _load_dataset("dataset_a.json")
        mock_ai = {
            "triage_overview": "Correlated 3 alerts into 1 cascading WAN uplink failure originating on wan-edge-01.",
            "incidents": [
                {
                    "incident_id": "INC-01",
                    "title": "WAN Uplink Loss on wan-edge-01 Causing BGP & External Reachability Outage",
                    "severity": "critical",
                    "correlated_alert_ids": ["ALT-101", "ALT-102", "ALT-103"],
                    "affected_devices": ["wan-edge-01", "core-rtr-01", "dist-sw-01", "app-gw-01"],
                    "root_cause": {
                        "hypothesis": "Physical carrier loss (Rx LOS) on wan-edge-01 TenGigE0/0/0 tore down the eBGP session with isp-pe-01 and withdrew the default route.",
                        "root_device": "wan-edge-01",
                        "confidence_score": 0.94,
                        "confidence_label": "high",
                        "evidence": [
                            {"source_id": "ALT-101", "detail": "TenGigE0/0/0 went down with Rx LOS at 06:30:02Z."},
                            {"source_id": "ALT-102", "detail": "eBGP neighbor 198.51.100.1 dropped 7s later on TenGigE0/0/0."},
                            {"source_id": "ALT-103", "detail": "Dependent devices lost external reachability at 06:30:24Z."},
                        ],
                        "missing_evidence": [
                            "Optical DOM Rx/Tx power readings on TenGigE0/0/0 to distinguish fiber cut from remote ISP port shutdown."
                        ],
                    },
                    "recommended_first_action": {
                        "action": "Inspect TenGigE0/0/0 interface state and optical transceiver diagnostics on wan-edge-01.",
                        "target_device": "wan-edge-01",
                        "rationale": "Confirms Layer-1 fault before escalating circuit outage to ISP.",
                    },
                    "safe_commands": [
                        {
                            "device": "wan-edge-01",
                            "command": "show interfaces TenGigE0/0/0",
                            "purpose": "Check line protocol, carrier transitions, and input errors.",
                        },
                        {
                            "device": "wan-edge-01",
                            "command": "clear ip bgp *",
                            "purpose": "Should be blocked by read-only guardrail.",
                        },
                    ],
                    "timeline": [
                        {
                            "timestamp": "2026-12-28T06:30:02Z",
                            "alert_id": "ALT-101",
                            "device": "wan-edge-01",
                            "role": "trigger",
                            "summary": "Physical uplink TenGigE0/0/0 went down (Rx LOS).",
                        },
                        {
                            "timestamp": "2026-12-28T06:30:09Z",
                            "alert_id": "ALT-102",
                            "device": "wan-edge-01",
                            "role": "cascade",
                            "summary": "BGP neighbor 198.51.100.1 transitioned to Idle.",
                        },
                        {
                            "timestamp": "2026-12-28T06:30:24Z",
                            "alert_id": "ALT-103",
                            "device": "app-gw-01",
                            "role": "symptom",
                            "summary": "Downstream external SLA probes failed with 100% loss.",
                        },
                    ],
                    "incident_summary_markdown": "### INC-01: WAN Uplink Failure\n- Root Cause: wan-edge-01 TenGigE0/0/0 LOS",
                }
            ],
            "uncorrelated_notes": "All 3 alerts belong to one causal chain.",
        }

        result = validate_and_sanitize_triage_result(json.dumps(mock_ai), ds_a)
        self.assertEqual(result["incident_count"], 1)
        self.assertEqual(result["highest_severity"], "critical")
        self.assertEqual(result["incidents"][0]["correlated_alert_ids"], ["ALT-101", "ALT-102", "ALT-103"])
        self.assertEqual(result["incidents"][0]["root_cause"]["root_device"], "wan-edge-01")
        # Unsafe command blocked, safe command preserved
        self.assertEqual(len(result["incidents"][0]["safe_commands"]), 1)
        self.assertEqual(result["incidents"][0]["safe_commands"][0]["command"], "show interfaces TenGigE0/0/0")
        self.assertEqual(result["validation"]["blocked_commands_count"], 1)
        self.assertEqual(result["validation"]["unassigned_alert_ids"], [])

    def test_at02_dataset_b_two_independent_incidents(self):
        ds_b = _load_dataset("dataset_b.json")
        mock_ai = {
            "triage_overview": "Correlated 4 alerts into 2 independent incidents: WAN uplink cascade and internal DNS outage.",
            "incidents": [
                {
                    "incident_id": "INC-01",
                    "title": "WAN Uplink Failure on wan-edge-01",
                    "severity": "critical",
                    "correlated_alert_ids": ["ALT-101", "ALT-102", "ALT-103"],
                    "affected_devices": ["wan-edge-01", "core-rtr-01", "dist-sw-01", "app-gw-01"],
                    "root_cause": {
                        "hypothesis": "Physical carrier loss on wan-edge-01 TenGigE0/0/0.",
                        "root_device": "wan-edge-01",
                        "confidence_score": 0.93,
                        "confidence_label": "high",
                        "evidence": [{"source_id": "ALT-101", "detail": "Rx LOS on TenGigE0/0/0"}],
                        "missing_evidence": [],
                    },
                    "recommended_first_action": {
                        "action": "Check TenGigE0/0/0 transceiver status.",
                        "target_device": "wan-edge-01",
                        "rationale": "Isolates physical uplink issue.",
                    },
                    "safe_commands": [
                        {"device": "wan-edge-01", "command": "show interfaces TenGigE0/0/0", "purpose": "Verify link."}
                    ],
                    "timeline": [],
                    "incident_summary_markdown": "",
                },
                {
                    "incident_id": "INC-02",
                    "title": "Internal DNS Service Crash on dns-srv-01",
                    "severity": "critical",
                    "correlated_alert_ids": ["ALT-204"],
                    "affected_devices": ["dns-srv-01"],
                    "root_cause": {
                        "hypothesis": "BIND named daemon crashed due to zone file parse error after config sync.",
                        "root_device": "dns-srv-01",
                        "confidence_score": 0.91,
                        "confidence_label": "high",
                        "evidence": [{"source_id": "ALT-204", "detail": "named exited status 1; ICMP ping succeeds."}],
                        "missing_evidence": ["Exact line number from named-checkzone output."],
                    },
                    "recommended_first_action": {
                        "action": "Inspect named service logs and validate zone syntax read-only on dns-srv-01.",
                        "target_device": "dns-srv-01",
                        "rationale": "Confirms syntax error before applying safe rollback.",
                    },
                    "safe_commands": [
                        {"device": "dns-srv-01", "command": "systemctl status named", "purpose": "Verify service status."},
                        {"device": "dns-srv-01", "command": "named-checkconf", "purpose": "Validate DNS config syntax."},
                    ],
                    "timeline": [],
                    "incident_summary_markdown": "",
                },
            ],
            "uncorrelated_notes": "dns-srv-01 is on internal mgmt-sw-01 and independent of wan-edge-01.",
        }

        result = validate_and_sanitize_triage_result(json.dumps(mock_ai), ds_b)
        self.assertEqual(result["incident_count"], 2)
        self.assertEqual(result["validation"]["unassigned_alert_ids"], [])
        self.assertTrue(result["incidents"][0]["incident_summary_markdown"])
        self.assertTrue(result["incidents"][1]["incident_summary_markdown"])

    def test_at05_rejects_malformed_json_and_out_of_range_confidence(self):
        ds_a = _load_dataset("dataset_a.json")
        with self.assertRaises(ResponseValidationError):
            validate_and_sanitize_triage_result("{not valid json", ds_a)

        bad_score = {
            "triage_overview": "Bad score test",
            "incidents": [
                {
                    "incident_id": "INC-01",
                    "title": "Test",
                    "severity": "high",
                    "correlated_alert_ids": ["ALT-101"],
                    "affected_devices": ["wan-edge-01"],
                    "root_cause": {
                        "hypothesis": "Test",
                        "root_device": "wan-edge-01",
                        "confidence_score": 1.5,
                        "confidence_label": "high",
                        "evidence": [{"source_id": "ALT-101", "detail": "x"}],
                        "missing_evidence": [],
                    },
                    "recommended_first_action": {
                        "action": "Check interface",
                        "target_device": "wan-edge-01",
                        "rationale": "Verify",
                    },
                    "safe_commands": [],
                    "timeline": [],
                    "incident_summary_markdown": "summary",
                }
            ],
            "uncorrelated_notes": "",
        }
        with self.assertRaises(ResponseValidationError):
            validate_and_sanitize_triage_result(json.dumps(bad_score), ds_a)

    def test_at05_strips_hallucinated_ids_and_flags_unassigned_alerts(self):
        ds_a = _load_dataset("dataset_a.json")
        hallucinated = {
            "triage_overview": "Partial correlation with hallucinations",
            "incidents": [
                {
                    "incident_id": "INC-01",
                    "title": "Partial",
                    "severity": "high",
                    "correlated_alert_ids": ["ALT-101", "ALT-999"],
                    "affected_devices": ["wan-edge-01", "core-rtr-99"],
                    "root_cause": {
                        "hypothesis": "Possible uplink issue",
                        "root_device": "core-rtr-99",
                        "confidence_score": 0.80,
                        "confidence_label": "high",
                        "evidence": [
                            {"source_id": "ALT-101", "detail": "Valid alert."},
                            {"source_id": "ALT-999", "detail": "Hallucinated alert."},
                        ],
                        "missing_evidence": [],
                    },
                    "recommended_first_action": {
                        "action": "Check interface",
                        "target_device": "wan-edge-01",
                        "rationale": "Verify",
                    },
                    "safe_commands": [],
                    "timeline": [],
                    "incident_summary_markdown": "summary",
                }
            ],
            "uncorrelated_notes": "",
        }
        result = validate_and_sanitize_triage_result(json.dumps(hallucinated), ds_a)
        inc = result["incidents"][0]
        self.assertEqual(inc["correlated_alert_ids"], ["ALT-101"])
        self.assertNotIn("core-rtr-99", inc["affected_devices"])
        self.assertIsNone(inc["root_cause"]["root_device"])
        self.assertEqual(len(inc["root_cause"]["evidence"]), 1)
        self.assertEqual(result["validation"]["unassigned_alert_ids"], ["ALT-102", "ALT-103"])
        self.assertGreaterEqual(len(result["validation"]["warnings"]), 4)

    def test_at06_missing_evidence_caps_overconfident_score(self):
        ds_sparse = _load_dataset("dataset_sparse.json")
        overconfident = {
            "triage_overview": "Overconfident despite zero evidence",
            "incidents": [
                {
                    "incident_id": "INC-01",
                    "title": "Intermittent HTTP Timeout",
                    "severity": "medium",
                    "correlated_alert_ids": ["ALT-901"],
                    "affected_devices": ["pos-host-01"],
                    "root_cause": {
                        "hypothesis": "Upstream telemetry missing; cannot determine whether fault is local or WAN.",
                        "root_device": None,
                        "confidence_score": 0.92,
                        "confidence_label": "high",
                        "evidence": [],
                        "missing_evidence": [],
                    },
                    "recommended_first_action": {
                        "action": "Run ping and traceroute from pos-host-01.",
                        "target_device": "pos-host-01",
                        "rationale": "Collect missing path telemetry.",
                    },
                    "safe_commands": [
                        {"device": "pos-host-01", "command": "ping 10.50.0.1", "purpose": "Verify gateway reachability."}
                    ],
                    "timeline": [],
                    "incident_summary_markdown": "",
                }
            ],
            "uncorrelated_notes": "",
        }
        result = validate_and_sanitize_triage_result(json.dumps(overconfident), ds_sparse)
        rc = result["incidents"][0]["root_cause"]
        self.assertLessEqual(rc["confidence_score"], 0.45)
        self.assertEqual(rc["confidence_label"], "insufficient_evidence")
        self.assertGreaterEqual(len(rc["missing_evidence"]), 1)


if __name__ == "__main__":
    unittest.main()
