"""Post-AI structured response validation, anti-hallucination checks, and read-only CLI guardrails."""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from backend.schema import (
    ALLOWED_CONFIDENCE_LABELS,
    ALLOWED_SEVERITIES,
    ALLOWED_TIMELINE_ROLES,
    extract_known_identifiers,
)


class ResponseValidationError(ValueError):
    """Raised when the AI response cannot be parsed or violates the required structure."""


# Explicitly allowed read-only network diagnostic command prefixes (IOS-XE / NX-OS / IOS-XR / Junos / Linux).
ALLOWED_READONLY_PREFIXES = (
    "show ",
    "ping ",
    "traceroute ",
    "tracepath ",
    "mtr ",
    "dig ",
    "nslookup ",
    "host ",
    "ip route show",
    "ip route get ",
    "ip addr show",
    "ip link show",
    "ip -br ",
    "ss ",
    "netstat ",
    "systemctl status ",
    "journalctl ",
    "named-checkconf",
    "named-checkzone ",
    "cat /etc/resolv.conf",
)

# Forbidden shell metacharacters / command chaining / redirection.
FORBIDDEN_SHELL_PATTERNS = [
    (re.compile(r"[\r\n\x00]"), "multiline or null byte detected"),
    (re.compile(r";"), "shell command separator ';'"),
    (re.compile(r"&&|\|\|"), "shell logical chaining operator"),
    (re.compile(r"\|"), "pipe operator '|'"),
    (re.compile(r"`|\$\("), "command substitution"),
    (re.compile(r"[<>]"), "I/O redirection"),
]

# Forbidden state-changing / destructive / privileged tokens.
FORBIDDEN_ACTION_PATTERNS = [
    (re.compile(r"\bconfigure\b|\bconf\s+t\b", re.I), "configuration mode command"),
    (re.compile(r"\breload\b|\breboot\b|\bpoweroff\b|\bhalt\b", re.I), "device restart command"),
    (re.compile(r"\bshutdown\b|\bshut\b", re.I), "interface/system shutdown command"),
    (re.compile(r"^\s*no\s+|\bno\s+shutdown\b", re.I), "negating configuration command"),
    (re.compile(r"\bclear\b", re.I), "state/counter clearing command"),
    (re.compile(r"\bwrite\b|\bcopy\b|\bdelete\b|\berase\b|\bformat\b", re.I), "filesystem/config write command"),
    (re.compile(r"\bdebug\b|\bundebug\b", re.I), "high-CPU debug command"),
    (re.compile(r"\bsudo\b|\bsu\b", re.I), "privilege escalation"),
    (re.compile(r"\brm\b|\bmv\b|\bcp\b|\bchmod\b|\bchown\b|\bkill\b|\bpkill\b", re.I), "OS mutation command"),
    (
        re.compile(r"\bsystemctl\s+(restart|stop|start|reload|disable|enable|mask|edit)\b", re.I),
        "service state mutation",
    ),
    (re.compile(r"\bservice\s+\S+\s+(restart|stop|start|reload)\b", re.I), "service state mutation"),
    (re.compile(r"\b(commit|rollback|request\s+system|edit)\b", re.I), "config/system state mutation"),
    (re.compile(r"\b(set|add|del|replace|change|flush)\b", re.I), "route/interface mutation verb"),
    (re.compile(r"\b(bash|sh|zsh|python|python3|perl|curl|wget|nc|ssh|telnet)\b", re.I), "shell or outbound tool"),
]


def is_safe_readonly_command(command: str) -> Tuple[bool, str]:
    """Return (is_safe, reason) enforcing strict read-only troubleshooting command policy."""
    if not isinstance(command, str) or not command.strip():
        return False, "empty command"

    cmd = command.strip()
    if len(cmd) > 220:
        return False, "command exceeds maximum safe length"

    for pattern, reason in FORBIDDEN_SHELL_PATTERNS:
        if pattern.search(cmd):
            return False, f"blocked shell syntax ({reason})"

    for pattern, reason in FORBIDDEN_ACTION_PATTERNS:
        if pattern.search(cmd):
            return False, f"blocked non-read-only verb ({reason})"

    cmd_lower = cmd.lower()
    if not any(cmd_lower.startswith(prefix) for prefix in ALLOWED_READONLY_PREFIXES):
        return False, "command prefix is not on the read-only diagnostic allowlist"

    return True, "ok"


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _calibrate_confidence_label(score: float, requested_label: str) -> str:
    if requested_label == "insufficient_evidence" or score <= 0.35:
        return "insufficient_evidence" if requested_label == "insufficient_evidence" or score <= 0.30 else "low"
    if score <= 0.45:
        return "low"
    if score < 0.75:
        return "medium"
    return "high"


def _build_fallback_markdown(inc: Dict[str, Any]) -> str:
    rc = inc["root_cause"]
    fa = inc["recommended_first_action"]
    alerts_str = ", ".join(inc["correlated_alert_ids"]) or "None"
    devices_str = ", ".join(inc["affected_devices"]) or "Undetermined"
    cmds_md = "\n".join(f"- `{c['device']}`: `{c['command']}` — {c['purpose']}" for c in inc["safe_commands"])
    if not cmds_md:
        cmds_md = "- None (manual read-only telemetry collection required)"
    missing_md = "\n".join(f"- {m}" for m in rc["missing_evidence"]) if rc["missing_evidence"] else "- None noted"
    return (
        f"### {inc['incident_id']}: {inc['title']} [{inc['severity'].upper()}]\n"
        f"- **Correlated Alerts:** {alerts_str}\n"
        f"- **Affected Devices:** {devices_str}\n"
        f"- **Probable Root Cause ({int(round(rc['confidence_score'] * 100))}% / {rc['confidence_label']}):** {rc['hypothesis']}\n"
        f"- **Recommended First Action:** {fa['action']} (on `{fa['target_device']}`)\n"
        f"- **Safe Read-Only Commands:**\n{cmds_md}\n"
        f"- **Missing Evidence / Caveats:**\n{missing_md}"
    )


def validate_and_sanitize_triage_result(
    raw_text: str,
    input_payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Parse, validate, ground-check, and sanitize Gemini 4's structured JSON output."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ResponseValidationError("Gemini returned an empty response body.")

    cleaned_text = _strip_json_fences(raw_text)
    try:
        parsed = json.loads(cleaned_text)
    except json.JSONDecodeError as exc:
        raise ResponseValidationError(f"Gemini response was not valid JSON: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise ResponseValidationError("Gemini JSON root must be an object.")

    raw_incidents = parsed.get("incidents")
    if not isinstance(raw_incidents, list) or len(raw_incidents) == 0:
        raise ResponseValidationError("Gemini response must include a non-empty 'incidents' list.")

    known_alerts, known_devices, known_links = extract_known_identifiers(input_payload)
    known_sources = known_alerts | known_devices | known_links
    alerts_by_id = {a["alert_id"]: a for a in input_payload.get("alerts", [])}

    warnings: List[str] = []
    blocked_commands_count = 0
    assigned_alert_ids = set()
    validated_incidents: List[Dict[str, Any]] = []

    for idx, raw_inc in enumerate(raw_incidents):
        if not isinstance(raw_inc, dict):
            raise ResponseValidationError(f"incidents[{idx}] must be an object.")

        inc_id = str(raw_inc.get("incident_id") or f"INC-{idx + 1:02d}").strip()
        title = str(raw_inc.get("title") or "").strip()
        if not title:
            raise ResponseValidationError(f"{inc_id} is missing a non-empty 'title'.")

        severity = str(raw_inc.get("severity") or "unknown").strip().lower()
        if severity not in ALLOWED_SEVERITIES:
            warnings.append(f"{inc_id}: normalized unrecognized severity '{severity}' to 'unknown'.")
            severity = "unknown"

        # Ground correlated_alert_ids against submitted alerts
        raw_alert_ids = raw_inc.get("correlated_alert_ids")
        if not isinstance(raw_alert_ids, list):
            raise ResponseValidationError(f"{inc_id}: 'correlated_alert_ids' must be a list.")
        valid_alert_ids: List[str] = []
        for aid in raw_alert_ids:
            aid_s = str(aid).strip()
            if aid_s in known_alerts:
                if aid_s not in valid_alert_ids:
                    valid_alert_ids.append(aid_s)
                    assigned_alert_ids.add(aid_s)
            else:
                warnings.append(f"{inc_id}: removed ungrounded alert_id '{aid_s}' not present in input.")

        # Ground affected_devices against topology/alerts
        raw_devices = raw_inc.get("affected_devices")
        if not isinstance(raw_devices, list):
            raise ResponseValidationError(f"{inc_id}: 'affected_devices' must be a list.")
        valid_devices: List[str] = []
        for dev in raw_devices:
            dev_s = str(dev).strip()
            if dev_s in known_devices:
                if dev_s not in valid_devices:
                    valid_devices.append(dev_s)
            else:
                warnings.append(f"{inc_id}: removed unknown device '{dev_s}' not present in topology/alerts.")

        # Ensure devices from correlated alerts are included if AI omitted them
        for aid in valid_alert_ids:
            alert_dev = alerts_by_id[aid]["device"]
            if alert_dev not in valid_devices:
                valid_devices.append(alert_dev)

        # Validate root_cause
        raw_rc = raw_inc.get("root_cause")
        if not isinstance(raw_rc, dict):
            raise ResponseValidationError(f"{inc_id}: missing 'root_cause' object.")

        hypothesis = str(raw_rc.get("hypothesis") or "").strip()
        if not hypothesis:
            raise ResponseValidationError(f"{inc_id}: 'root_cause.hypothesis' must be non-empty.")

        root_device: Optional[str] = raw_rc.get("root_device")
        if root_device is not None:
            root_device = str(root_device).strip() or None
            if root_device and root_device not in known_devices:
                warnings.append(f"{inc_id}: cleared unknown root_device '{root_device}'.")
                root_device = None

        raw_score = raw_rc.get("confidence_score")
        if not isinstance(raw_score, (int, float)) or isinstance(raw_score, bool):
            raise ResponseValidationError(f"{inc_id}: 'root_cause.confidence_score' must be a number in [0.0, 1.0].")
        if raw_score < 0.0 or raw_score > 1.0:
            raise ResponseValidationError(
                f"{inc_id}: 'root_cause.confidence_score' ({raw_score}) out of valid range [0.0, 1.0]."
            )
        confidence_score = round(float(raw_score), 2)

        raw_conf_label = str(raw_rc.get("confidence_label") or "low").strip().lower()
        if raw_conf_label not in ALLOWED_CONFIDENCE_LABELS:
            warnings.append(f"{inc_id}: normalized unrecognized confidence_label '{raw_conf_label}'.")
            raw_conf_label = "low"

        # Ground evidence citations
        raw_evidence = raw_rc.get("evidence")
        if not isinstance(raw_evidence, list):
            raise ResponseValidationError(f"{inc_id}: 'root_cause.evidence' must be a list.")
        valid_evidence: List[Dict[str, str]] = []
        for ev in raw_evidence:
            if not isinstance(ev, dict):
                continue
            src_id = str(ev.get("source_id") or "").strip()
            detail = str(ev.get("detail") or "").strip()
            if not src_id or not detail:
                continue
            if src_id not in known_sources:
                warnings.append(f"{inc_id}: flagged ungrounded evidence source_id '{src_id}'.")
                continue
            valid_evidence.append({"source_id": src_id, "detail": detail})

        raw_missing = raw_rc.get("missing_evidence", [])
        if not isinstance(raw_missing, list):
            raw_missing = []
        missing_evidence = [str(m).strip() for m in raw_missing if str(m).strip()]

        # Missing-evidence honesty cap
        if len(valid_evidence) == 0:
            if confidence_score > 0.40:
                warnings.append(
                    f"{inc_id}: capped confidence_score from {confidence_score} to 0.40 due to zero grounded evidence items."
                )
                confidence_score = 0.40
            raw_conf_label = "insufficient_evidence"
            if not missing_evidence:
                missing_evidence.append(
                    "No corroborating alert or topology evidence was cited; collect direct interface, routing, and syslog telemetry."
                )
        elif raw_conf_label == "insufficient_evidence" and confidence_score > 0.45:
            warnings.append(
                f"{inc_id}: capped confidence_score from {confidence_score} to 0.45 to match insufficient_evidence."
            )
            confidence_score = 0.45

        confidence_label = _calibrate_confidence_label(confidence_score, raw_conf_label)

        # Validate recommended_first_action
        raw_fa = raw_inc.get("recommended_first_action")
        if not isinstance(raw_fa, dict) or not str(raw_fa.get("action") or "").strip():
            raise ResponseValidationError(f"{inc_id}: missing 'recommended_first_action.action'.")
        fa_target = str(raw_fa.get("target_device") or root_device or (valid_devices[0] if valid_devices else "unknown")).strip()
        if fa_target not in known_devices and valid_devices:
            warnings.append(f"{inc_id}: replaced unknown target_device '{fa_target}' with '{valid_devices[0]}'.")
            fa_target = valid_devices[0]
        first_action = {
            "action": str(raw_fa["action"]).strip(),
            "target_device": fa_target,
            "rationale": str(raw_fa.get("rationale") or "").strip(),
        }

        # Validate and filter safe_commands through strict read-only guardrail
        raw_cmds = raw_inc.get("safe_commands")
        if not isinstance(raw_cmds, list):
            raise ResponseValidationError(f"{inc_id}: 'safe_commands' must be a list.")
        safe_commands: List[Dict[str, str]] = []
        for cmd_obj in raw_cmds:
            if not isinstance(cmd_obj, dict):
                continue
            cmd_text = str(cmd_obj.get("command") or "").strip()
            cmd_dev = str(cmd_obj.get("device") or fa_target).strip()
            cmd_purpose = str(cmd_obj.get("purpose") or "").strip()
            is_safe, reason = is_safe_readonly_command(cmd_text)
            if not is_safe:
                blocked_commands_count += 1
                warnings.append(f"{inc_id}: blocked unsafe command '{cmd_text}' ({reason}).")
                continue
            if cmd_dev not in known_devices and valid_devices:
                cmd_dev = valid_devices[0]
            safe_commands.append({"device": cmd_dev, "command": cmd_text, "purpose": cmd_purpose})

        # Validate timeline
        raw_timeline = raw_inc.get("timeline", [])
        if not isinstance(raw_timeline, list):
            raw_timeline = []
        clean_timeline: List[Dict[str, str]] = []
        for item in raw_timeline:
            if not isinstance(item, dict):
                continue
            t_aid = str(item.get("alert_id") or "").strip()
            if t_aid and t_aid not in known_alerts:
                warnings.append(f"{inc_id}: omitted timeline entry for unknown alert_id '{t_aid}'.")
                continue
            t_ts = str(item.get("timestamp") or (alerts_by_id[t_aid]["timestamp"] if t_aid in alerts_by_id else "")).strip()
            t_dev = str(item.get("device") or (alerts_by_id[t_aid]["device"] if t_aid in alerts_by_id else "")).strip()
            t_role = str(item.get("role") or "symptom").strip().lower()
            if t_role not in ALLOWED_TIMELINE_ROLES:
                t_role = "symptom"
            t_summary = str(item.get("summary") or (alerts_by_id[t_aid]["message"] if t_aid in alerts_by_id else "")).strip()
            if t_ts and t_summary:
                clean_timeline.append(
                    {
                        "timestamp": t_ts,
                        "alert_id": t_aid,
                        "device": t_dev,
                        "role": t_role,
                        "summary": t_summary,
                    }
                )

        if not clean_timeline and valid_alert_ids:
            for a_idx, aid in enumerate(sorted(valid_alert_ids, key=lambda x: alerts_by_id[x]["timestamp"])):
                al = alerts_by_id[aid]
                clean_timeline.append(
                    {
                        "timestamp": al["timestamp"],
                        "alert_id": aid,
                        "device": al["device"],
                        "role": "trigger" if a_idx == 0 else "symptom",
                        "summary": al["message"],
                    }
                )
        clean_timeline.sort(key=lambda x: x["timestamp"])

        incident_record = {
            "incident_id": inc_id,
            "title": title,
            "severity": severity,
            "correlated_alert_ids": valid_alert_ids,
            "affected_devices": valid_devices,
            "root_cause": {
                "hypothesis": hypothesis,
                "root_device": root_device,
                "confidence_score": confidence_score,
                "confidence_label": confidence_label,
                "evidence": valid_evidence,
                "missing_evidence": missing_evidence,
            },
            "recommended_first_action": first_action,
            "safe_commands": safe_commands,
            "timeline": clean_timeline,
            "incident_summary_markdown": "",
        }
        summary_md = str(raw_inc.get("incident_summary_markdown") or "").strip()
        incident_record["incident_summary_markdown"] = summary_md or _build_fallback_markdown(incident_record)
        validated_incidents.append(incident_record)

    unassigned_alert_ids = sorted(known_alerts - assigned_alert_ids)
    if unassigned_alert_ids:
        warnings.append(
            "Some submitted alerts were not assigned to any incident by the model: "
            + ", ".join(unassigned_alert_ids)
        )

    all_affected_devices = sorted({dev for inc in validated_incidents for dev in inc["affected_devices"]})
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    highest_severity = max(
        (inc["severity"] for inc in validated_incidents),
        key=lambda s: severity_rank.get(s, 0),
        default="unknown",
    )

    return {
        "triage_overview": str(parsed.get("triage_overview") or "").strip()
        or f"Correlated {len(known_alerts)} alerts into {len(validated_incidents)} incident(s).",
        "incident_count": len(validated_incidents),
        "alert_count": len(known_alerts),
        "affected_devices": all_affected_devices,
        "highest_severity": highest_severity,
        "incidents": validated_incidents,
        "uncorrelated_notes": str(parsed.get("uncorrelated_notes") or "").strip(),
        "validation": {
            "valid": True,
            "warnings": warnings,
            "blocked_commands_count": blocked_commands_count,
            "unassigned_alert_ids": unassigned_alert_ids,
        },
    }
