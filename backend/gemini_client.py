"""Server-side Gemini 4 API client with model discovery, structured output enforcement, and zero key leakage."""

import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.schema import TRIAGE_RESPONSE_SCHEMA, build_adjacency_summary
from backend.validator import ResponseValidationError, validate_and_sanitize_triage_result

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_FALLBACK_MODEL = "gemini-4-neon"
PREFERRED_GEMINI4_MODELS = [
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-4-hydrogen",
]
MODEL_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,64}$")

SYSTEM_INSTRUCTION = """You are NetTriage, a senior Principal Network Reliability Engineer assisting an on-call NOC engineer during an alert flood.

STRICT OPERATIONAL RULES:
1. CAUSAL CORRELATION OVER TIMESTAMP PROXIMITY:
   - Correlate alerts into the SAME incident ONLY when topology links, routing dependencies, or protocol layers establish a causal chain (e.g., physical WAN uplink down -> BGP neighbor teardown on that link -> external reachability failure on downstream devices routing via that WAN edge).
   - Keep simultaneous but topologically/causally independent failures (e.g., an internal management-plane DNS service crash whose host/link is healthy and independent of the WAN uplink) as SEPARATE incidents.
2. GROUNDED EVIDENCE ONLY:
   - Cite ONLY exact `alert_id`, topology `link.id`, or `device` IDs present in the input payload. Never invent device names, alert IDs, optical readings, or logs not provided.
3. HONESTY UNDER MISSING EVIDENCE:
   - If upstream device logs, interface counters, optical DOM levels, or routing tables are absent or ambiguous, explicitly list them in `missing_evidence` and lower `confidence_score` accordingly (<= 0.45 and `low` or `insufficient_evidence` when root cause cannot be isolated from the input).
4. SAFE READ-ONLY CLI COMMANDS ONLY:
   - Suggest ONLY non-mutating, read-only verification commands appropriate for each device's OS (e.g., `show interfaces TenGigE0/0/0`, `show ip bgp summary`, `ping 198.51.100.1`, `systemctl status named`, `journalctl -u named -n 30 --no-pager`, `dig @10.20.0.53 corp.synthetic SOA`).
   - NEVER suggest configuration changes, reloads, shutdowns, `clear` commands, service restarts, pipes (`|`), semicolons (`;`), or shell redirects.
5. ACTIONABLE FIRST STEP & CLEAN HANDOFF:
   - Highlight one clear, safe `recommended_first_action` that most quickly confirms or narrows the probable root cause.
   - Provide a crisp, copy-ready Markdown `incident_summary_markdown` for each incident."""

_model_cache: Dict[str, Any] = {
    "timestamp": 0.0,
    "models": [],
    "error": None,
}


class GeminiClientError(Exception):
    """Structured, safe error returned when Gemini API calls fail."""

    def __init__(
        self,
        error_code: str,
        message: str,
        http_status: int = 502,
        retryable: bool = False,
        details: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.http_status = http_status
        self.retryable = retryable
        self.details = details or ""

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "error_code": self.error_code,
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.details:
            payload["details"] = self.details
        return payload


def load_local_dotenv(project_root: Path) -> None:
    """Load key=value pairs from local .env without overwriting existing shell env vars."""
    env_file = project_root / ".env"
    if not env_file.is_file():
        return
    try:
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ and val and val != "your_event_approved_gemini_api_key_here":
                os.environ[key] = val
    except OSError:
        pass


def get_api_key() -> Optional[str]:
    """Read event-approved Gemini API key strictly from server environment."""
    for var in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        value = os.environ.get(var, "").strip()
        if value and value != "your_event_approved_gemini_api_key_here":
            return value
    return None


def _scrub_secret(text: str, api_key: Optional[str]) -> str:
    if not text:
        return ""
    if api_key and api_key in text:
        text = text.replace(api_key, "[REDACTED]")
    return text


def sanitize_model_name(model_name: Optional[str]) -> Optional[str]:
    """Validate an explicit model identifier; returns None for blank or 'auto'."""
    if not model_name:
        return None
    cleaned = model_name.strip()
    if cleaned.lower() in ("", "auto"):
        return None
    if cleaned.startswith("models/"):
        cleaned = cleaned[len("models/") :]
    if not MODEL_NAME_RE.match(cleaned) or not cleaned.lower().startswith("gemini-"):
        raise GeminiClientError(
            "INVALID_MODEL_NAME",
            f"Model '{cleaned}' is not a valid Gemini model identifier.",
            http_status=400,
            retryable=False,
        )
    return cleaned


def discover_available_gemini4_models(api_key: Optional[str], force_refresh: bool = False) -> Tuple[List[str], Optional[str]]:
    """Query the Gemini API model list to discover available Gemini 4 models under the active key."""
    if not api_key:
        return list(PREFERRED_GEMINI4_MODELS), None

    now = time.time()
    if not force_refresh and _model_cache["models"] and (now - _model_cache["timestamp"] < 300):
        return list(_model_cache["models"]), _model_cache["error"]

    req = urllib.request.Request(
        url=f"{GEMINI_API_BASE}/models?pageSize=200",
        headers={"x-goog-api-key": api_key, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        err_msg = _scrub_secret(str(exc), api_key)
        _model_cache["timestamp"] = now
        _model_cache["models"] = list(PREFERRED_GEMINI4_MODELS)
        _model_cache["error"] = f"Model discovery unavailable ({err_msg}); using configured defaults."
        return list(PREFERRED_GEMINI4_MODELS), _model_cache["error"]

    discovered_g4: List[str] = []
    discovered_other: List[str] = []
    for item in data.get("models", []):
        methods = item.get("supportedGenerationMethods", [])
        if "generateContent" not in methods:
            continue
        raw_name = str(item.get("name") or "")
        short_name = raw_name[len("models/") :] if raw_name.startswith("models/") else raw_name
        lower = short_name.lower()
        if "live" in lower or "embedding" in lower or "tts" in lower or "image" in lower:
            continue
        if lower.startswith("gemini-4"):
            discovered_g4.append(short_name)
        elif lower.startswith("gemini-"):
            discovered_other.append(short_name)

    def _rank(name: str) -> Tuple[int, str]:
        lower = name.lower()
        for idx, pref in enumerate(PREFERRED_GEMINI4_MODELS):
            if lower == pref:
                return (idx, name)
            if lower.startswith(pref):
                return (idx + 10, name)
        return (50, name)

    discovered_g4.sort(key=_rank)
    chosen_list = discovered_g4 if discovered_g4 else (discovered_other[:8] or list(PREFERRED_GEMINI4_MODELS))

    _model_cache["timestamp"] = now
    _model_cache["models"] = chosen_list
    _model_cache["error"] = None
    return list(chosen_list), None


def resolve_active_model(requested_model: Optional[str] = None) -> Dict[str, Any]:
    """Resolve the active Gemini 4 model based on request override, GEMINI_MODEL env, or API discovery."""
    api_key = get_api_key()
    env_model = sanitize_model_name(os.environ.get("GEMINI_MODEL"))
    req_model = sanitize_model_name(requested_model)
    available_models, discovery_note = discover_available_gemini4_models(api_key)

    if req_model:
        active = req_model
        source = "request_override"
    elif env_model:
        active = env_model
        source = "env_GEMINI_MODEL"
    elif available_models:
        active = available_models[0]
        source = "auto_discovered" if (api_key and not discovery_note) else "default_gemini4"
    else:
        active = DEFAULT_FALLBACK_MODEL
        source = "default_gemini4"

    return {
        "active_model": active,
        "source": source,
        "available_models": available_models,
        "discovery_note": discovery_note,
        "api_key_configured": bool(api_key),
    }


def _build_user_prompt(payload: Dict[str, Any]) -> str:
    adjacency = build_adjacency_summary(payload["topology"])
    prompt_body = {
        "site": payload["topology"]["site"],
        "devices": payload["topology"]["nodes"],
        "topology_links_summary": adjacency,
        "alerts_chronological": payload["alerts"],
    }
    return (
        "Analyze the following synthetic network topology and alert stream. "
        "Correlate causally related alerts into incidents, isolate unrelated outages into separate incidents, "
        "identify probable root causes with cited evidence and honest confidence/missing-evidence notes, "
        "recommend the safest high-value first action and read-only CLI commands, and produce a copyable summary.\n\n"
        + json.dumps(prompt_body, indent=2)
    )


def _call_gemini_rest(api_key: str, model: str, user_prompt: str, timeout_seconds: int = 90) -> Tuple[str, Dict[str, Any]]:
    """Invoke the official Gemini 4 generateContent REST API using server-side header auth."""
    url = f"{GEMINI_API_BASE}/models/{model}:generateContent"
    thinking_level = os.environ.get("GEMINI_THINKING_LEVEL", "LOW").strip().upper()
    generation_config: Dict[str, Any] = {
        "maxOutputTokens": 16384,
        "responseMimeType": "application/json",
        "responseSchema": TRIAGE_RESPONSE_SCHEMA,
    }
    if model.lower().startswith("gemini-4") and thinking_level in ("LOW", "MEDIUM", "HIGH", "XHIGH"):
        generation_config["thinkingConfig"] = {"thinkingLevel": thinking_level}

    request_body = {
        "systemInstruction": {
            "parts": [{"text": SYSTEM_INSTRUCTION}],
        },
        "contents": [
            {
                "role": "user",
                "parts": [{"text": user_prompt}],
            }
        ],
        "generationConfig": generation_config,
    }

    encoded = json.dumps(request_body).encode("utf-8")
    req = urllib.request.Request(
        url=url,
        data=encoded,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            raw = resp.read().decode("utf-8")
            response_json = json.loads(raw)
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = _scrub_secret(exc.read().decode("utf-8", errors="replace"), api_key)
        except Exception:
            err_body = ""
        api_msg = ""
        try:
            api_msg = json.loads(err_body).get("error", {}).get("message", "")
        except Exception:
            api_msg = err_body[:240]
        api_msg = _scrub_secret(api_msg, api_key)

        if exc.code in (401, 403):
            raise GeminiClientError(
                "UPSTREAM_AUTH_ERROR",
                "Gemini API rejected the server-side API key (unauthorized or forbidden).",
                http_status=502,
                retryable=False,
                details=api_msg,
            ) from exc
        if exc.code == 404:
            raise GeminiClientError(
                "MODEL_NOT_AVAILABLE",
                f"Gemini model '{model}' is not available under your current API access. Select another Gemini 4 model or set GEMINI_MODEL.",
                http_status=400,
                retryable=False,
                details=api_msg,
            ) from exc
        if exc.code == 429:
            raise GeminiClientError(
                "UPSTREAM_RATE_LIMIT",
                "Gemini API rate limit or quota reached. Please wait briefly and retry.",
                http_status=429,
                retryable=True,
                details=api_msg,
            ) from exc
        if exc.code == 400:
            raise GeminiClientError(
                "UPSTREAM_BAD_REQUEST",
                f"Gemini API rejected the request payload for model '{model}'.",
                http_status=502,
                retryable=False,
                details=api_msg,
            ) from exc
        raise GeminiClientError(
            "UPSTREAM_API_ERROR",
            f"Gemini API returned HTTP {exc.code}.",
            http_status=502,
            retryable=exc.code >= 500,
            details=api_msg,
        ) from exc
    except urllib.error.URLError as exc:
        raise GeminiClientError(
            "UPSTREAM_NETWORK_ERROR",
            "Unable to reach the Gemini API endpoint from the local server.",
            http_status=503,
            retryable=True,
            details=_scrub_secret(str(exc.reason), api_key),
        ) from exc
    except (TimeoutError, socket.timeout) as exc:
        raise GeminiClientError(
            "UPSTREAM_TIMEOUT",
            "Gemini API request timed out before returning a structured triage response.",
            http_status=504,
            retryable=True,
        ) from exc

    candidates = response_json.get("candidates") or []
    if not candidates:
        block_reason = (response_json.get("promptFeedback") or {}).get("blockReason", "no candidates returned")
        raise GeminiClientError(
            "EMPTY_AI_RESPONSE",
            f"Gemini returned no triage candidates ({block_reason}).",
            http_status=502,
            retryable=True,
        )

    parts = (candidates[0].get("content") or {}).get("parts") or []
    text_chunks = [p.get("text", "") for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
    combined_text = "".join(text_chunks).strip()
    if not combined_text:
        raise GeminiClientError(
            "EMPTY_AI_RESPONSE",
            "Gemini returned a candidate with no text content.",
            http_status=502,
            retryable=True,
        )

    usage = response_json.get("usageMetadata") or {}
    return combined_text, usage


def run_gemini_triage(
    validated_payload: Dict[str, Any],
    requested_model: Optional[str] = None,
    transport_fn=None,
) -> Dict[str, Any]:
    """Execute end-to-end Gemini 4 triage and validate the structured response."""
    api_key = get_api_key()
    if not api_key and transport_fn is None:
        raise GeminiClientError(
            "API_KEY_MISSING",
            "Server-side GEMINI_API_KEY is not configured. Export GEMINI_API_KEY in your shell or add it to .env and restart the local server.",
            http_status=503,
            retryable=False,
        )

    model_info = resolve_active_model(requested_model)
    model = model_info["active_model"]
    user_prompt = _build_user_prompt(validated_payload)

    started = time.time()
    caller = transport_fn if transport_fn is not None else _call_gemini_rest
    raw_text, usage = caller(api_key or "", model, user_prompt)
    latency_ms = int(round((time.time() - started) * 1000))

    try:
        triage_result = validate_and_sanitize_triage_result(raw_text, validated_payload)
    except ResponseValidationError as exc:
        raise GeminiClientError(
            "SCHEMA_VALIDATION_FAILED",
            f"Gemini returned a response that failed strict structured validation: {exc}",
            http_status=502,
            retryable=True,
        ) from exc

    triage_result["metadata"] = {
        "model": model,
        "model_source": model_info["source"],
        "latency_ms": latency_ms,
        "dataset_id": validated_payload.get("dataset_id", "custom"),
        "usage": {
            "prompt_tokens": usage.get("promptTokenCount"),
            "output_tokens": usage.get("candidatesTokenCount"),
            "total_tokens": usage.get("totalTokenCount"),
        },
    }
    return triage_result
