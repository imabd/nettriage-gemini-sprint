"""Input payload validation, topology context helpers, and Gemini 4 response schema."""

from typing import Any, Dict, List, Set, Tuple

ALLOWED_SEVERITIES = ("critical", "high", "medium", "low", "unknown")
ALLOWED_CONFIDENCE_LABELS = ("high", "medium", "low", "insufficient_evidence")
ALLOWED_TIMELINE_ROLES = ("trigger", "cascade", "symptom")

# Keys explicitly forbidden to ensure NetTriage never accepts live credentials or execution requests.
FORBIDDEN_INPUT_KEYS = {
    "ssh_password",
    "password",
    "private_key",
    "snmp_community",
    "enable_secret",
    "api_key",
    "gemini_api_key",
    "execute_commands",
    "live_target",
}


class InputValidationError(ValueError):
    """Raised when the submitted synthetic alerts or topology payload is invalid."""


def _find_forbidden_keys(obj: Any, path: str = "") -> List[str]:
    found: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_lower = str(k).lower()
            curr = f"{path}.{k}" if path else str(k)
            if key_lower in FORBIDDEN_INPUT_KEYS:
                found.append(curr)
            found.extend(_find_forbidden_keys(v, curr))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_find_forbidden_keys(item, f"{path}[{idx}]"))
    return found


def validate_triage_input(payload: Any) -> Dict[str, Any]:
    """Validate synthetic topology and alerts payload and return a clean normalized copy."""
    if not isinstance(payload, dict):
        raise InputValidationError("Request body must be a JSON object containing 'topology' and 'alerts'.")

    forbidden = _find_forbidden_keys(payload)
    if forbidden:
        raise InputValidationError(
            "NetTriage accepts synthetic data only; forbidden credential/execution fields detected: "
            + ", ".join(forbidden)
        )

    topology = payload.get("topology")
    alerts = payload.get("alerts")

    if not isinstance(topology, dict):
        raise InputValidationError("Missing or invalid 'topology' object.")

    nodes = topology.get("nodes")
    links = topology.get("links", [])
    if not isinstance(nodes, list) or len(nodes) == 0:
        raise InputValidationError("'topology.nodes' must be a non-empty list of synthetic network devices.")
    if not isinstance(links, list):
        raise InputValidationError("'topology.links' must be a list of link objects.")

    node_ids: Set[str] = set()
    clean_nodes: List[Dict[str, Any]] = []
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict) or not isinstance(node.get("id"), str) or not node["id"].strip():
            raise InputValidationError(f"topology.nodes[{idx}] must include a non-empty string 'id'.")
        nid = node["id"].strip()
        if nid in node_ids:
            raise InputValidationError(f"Duplicate topology node id '{nid}'.")
        node_ids.add(nid)
        clean_nodes.append(
            {
                "id": nid,
                "label": str(node.get("label") or nid),
                "role": str(node.get("role") or "device"),
                "os": str(node.get("os") or "unknown"),
                "asn": node.get("asn"),
                "mgmt_ip": str(node.get("mgmt_ip") or ""),
                "tier": int(node.get("tier")) if isinstance(node.get("tier"), int) else 2,
            }
        )

    clean_links: List[Dict[str, Any]] = []
    for idx, link in enumerate(links):
        if not isinstance(link, dict):
            raise InputValidationError(f"topology.links[{idx}] must be an object.")
        src = str(link.get("source") or "").strip()
        dst = str(link.get("target") or "").strip()
        if src not in node_ids or dst not in node_ids:
            raise InputValidationError(
                f"topology.links[{idx}] references unknown node(s): source='{src}', target='{dst}'."
            )
        clean_links.append(
            {
                "id": str(link.get("id") or f"LNK-{idx + 1:02d}"),
                "source": src,
                "source_interface": str(link.get("source_interface") or ""),
                "target": dst,
                "target_interface": str(link.get("target_interface") or ""),
                "type": str(link.get("type") or "link"),
                "routing": str(link.get("routing") or ""),
            }
        )

    if not isinstance(alerts, list) or len(alerts) == 0:
        raise InputValidationError("'alerts' must be a non-empty list of synthetic alert objects.")
    if len(alerts) > 100:
        raise InputValidationError("Maximum of 100 synthetic alerts per triage request.")

    alert_ids: Set[str] = set()
    clean_alerts: List[Dict[str, Any]] = []
    for idx, alert in enumerate(alerts):
        if not isinstance(alert, dict):
            raise InputValidationError(f"alerts[{idx}] must be an object.")
        aid = str(alert.get("alert_id") or "").strip()
        ts = str(alert.get("timestamp") or "").strip()
        dev = str(alert.get("device") or "").strip()
        msg = str(alert.get("message") or "").strip()
        sev = str(alert.get("severity") or "unknown").strip().lower()
        if not aid or not ts or not dev or not msg:
            raise InputValidationError(
                f"alerts[{idx}] must include non-empty 'alert_id', 'timestamp', 'device', and 'message'."
            )
        if aid in alert_ids:
            raise InputValidationError(f"Duplicate alert_id '{aid}'.")
        alert_ids.add(aid)
        if sev not in ALLOWED_SEVERITIES:
            sev = "unknown"
        clean_alerts.append(
            {
                "alert_id": aid,
                "timestamp": ts,
                "device": dev,
                "interface": str(alert.get("interface") or ""),
                "severity": sev,
                "category": str(alert.get("category") or "general"),
                "code": str(alert.get("code") or ""),
                "message": msg,
            }
        )

    clean_alerts.sort(key=lambda a: a["timestamp"])

    return {
        "dataset_id": str(payload.get("id") or payload.get("dataset_id") or "custom"),
        "name": str(payload.get("name") or "Custom Synthetic Payload"),
        "topology": {
            "site": str(topology.get("site") or "synthetic-lab"),
            "nodes": clean_nodes,
            "links": clean_links,
        },
        "alerts": clean_alerts,
    }


def build_adjacency_summary(topology: Dict[str, Any]) -> List[str]:
    """Produce concise human/model-readable link dependency lines."""
    lines: List[str] = []
    for link in topology.get("links", []):
        src = f"{link['source']}({link['source_interface']})" if link.get("source_interface") else link["source"]
        dst = f"{link['target']}({link['target_interface']})" if link.get("target_interface") else link["target"]
        routing = f" | {link['routing']}" if link.get("routing") else ""
        lines.append(f"{link['id']}: {src} <-> {dst} [{link['type']}]{routing}")
    return lines


def extract_known_identifiers(payload: Dict[str, Any]) -> Tuple[Set[str], Set[str], Set[str]]:
    """Return sets of valid (alert_ids, device_ids, link_ids) for grounding checks."""
    alert_ids = {a["alert_id"] for a in payload.get("alerts", [])}
    device_ids = {n["id"] for n in payload.get("topology", {}).get("nodes", [])}
    device_ids.update(a["device"] for a in payload.get("alerts", []))
    link_ids = {l["id"] for l in payload.get("topology", {}).get("links", [])}
    return alert_ids, device_ids, link_ids


# OpenAPI-subset JSON Schema strictly compatible with Gemini 4 structured outputs (responseSchema).
TRIAGE_RESPONSE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "triage_overview": {
            "type": "string",
            "description": "Concise 1-2 sentence executive triage summary stating how many independent incidents were correlated from the alert flood.",
        },
        "incidents": {
            "type": "array",
            "description": "List of distinct correlated network incidents. Group causal cascades into one incident; keep topologically/causally independent outages as separate incidents.",
            "items": {
                "type": "object",
                "properties": {
                    "incident_id": {
                        "type": "string",
                        "description": "Identifier such as INC-01, INC-02.",
                    },
                    "title": {
                        "type": "string",
                        "description": "Short operational incident title.",
                    },
                    "severity": {
                        "type": "string",
                        "enum": list(ALLOWED_SEVERITIES),
                    },
                    "correlated_alert_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Exact alert_id values from input alerts belonging to this incident.",
                    },
                    "affected_devices": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Exact device node IDs from the input topology affected by this incident.",
                    },
                    "root_cause": {
                        "type": "object",
                        "properties": {
                            "hypothesis": {
                                "type": "string",
                                "description": "Probable root cause grounded strictly in submitted alerts and topology. State clearly if evidence is insufficient.",
                            },
                            "root_device": {
                                "type": "string",
                                "nullable": True,
                                "description": "Exact device ID most likely at the origin of the fault, or null if undetermined.",
                            },
                            "confidence_score": {
                                "type": "number",
                                "description": "Calibrated confidence score from 0.0 to 1.0. Must be <= 0.45 when upstream evidence is missing.",
                            },
                            "confidence_label": {
                                "type": "string",
                                "enum": list(ALLOWED_CONFIDENCE_LABELS),
                            },
                            "evidence": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "source_id": {
                                            "type": "string",
                                            "description": "Exact alert_id, link id, or device id supporting this claim.",
                                        },
                                        "detail": {
                                            "type": "string",
                                            "description": "Specific factual observation from that source.",
                                        },
                                    },
                                    "required": ["source_id", "detail"],
                                },
                            },
                            "missing_evidence": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Specific missing telemetry, logs, or checks needed to confirm the root cause with certainty.",
                            },
                        },
                        "required": [
                            "hypothesis",
                            "confidence_score",
                            "confidence_label",
                            "evidence",
                            "missing_evidence",
                        ],
                    },
                    "recommended_first_action": {
                        "type": "object",
                        "properties": {
                            "action": {
                                "type": "string",
                                "description": "Single highest-priority safe first verification step for the on-call engineer.",
                            },
                            "target_device": {
                                "type": "string",
                                "description": "Exact device ID where the first action should be performed.",
                            },
                            "rationale": {
                                "type": "string",
                                "description": "Why this check isolates the root cause fastest with zero risk.",
                            },
                        },
                        "required": ["action", "target_device", "rationale"],
                    },
                    "safe_commands": {
                        "type": "array",
                        "description": "Safe, non-mutating, read-only troubleshooting CLI commands without pipes, semicolons, or redirects.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "device": {"type": "string"},
                                "command": {"type": "string"},
                                "purpose": {"type": "string"},
                            },
                            "required": ["device", "command", "purpose"],
                        },
                    },
                    "timeline": {
                        "type": "array",
                        "description": "Chronological event progression for this incident.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "timestamp": {"type": "string"},
                                "alert_id": {"type": "string"},
                                "device": {"type": "string"},
                                "role": {
                                    "type": "string",
                                    "enum": list(ALLOWED_TIMELINE_ROLES),
                                },
                                "summary": {"type": "string"},
                            },
                            "required": ["timestamp", "alert_id", "device", "role", "summary"],
                        },
                    },
                    "incident_summary_markdown": {
                        "type": "string",
                        "description": "Concise, copy-ready Markdown incident handoff summary for NOC / Slack / Jira.",
                    },
                },
                "required": [
                    "incident_id",
                    "title",
                    "severity",
                    "correlated_alert_ids",
                    "affected_devices",
                    "root_cause",
                    "recommended_first_action",
                    "safe_commands",
                    "timeline",
                    "incident_summary_markdown",
                ],
            },
        },
        "uncorrelated_notes": {
            "type": "string",
            "description": "Notes on why separate incidents were kept uncorrelated or any telemetry gaps.",
        },
    },
    "required": ["triage_overview", "incidents", "uncorrelated_notes"],
}
