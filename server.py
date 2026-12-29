#!/usr/bin/env python3
"""NetTriage local server and opt-in hosted synthetic demo."""

import json
import mimetypes
import os
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
STATIC_DIR = PROJECT_ROOT / "static"

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.gemini_client import (  # noqa: E402
    GeminiClientError,
    load_local_dotenv,
    resolve_active_model,
    run_gemini_triage,
)
from backend.schema import InputValidationError, validate_triage_input  # noqa: E402
from backend.fixture_demo import fixture_health, fixture_triage  # noqa: E402

DATASET_FILES = ("dataset_a.json", "dataset_b.json", "dataset_sparse.json")
MAX_REQUEST_BYTES = 512 * 1024  # 512 KB limit for synthetic payloads


def load_datasets() -> List[Dict[str, Any]]:
    """Load built-in synthetic demo datasets."""
    datasets: List[Dict[str, Any]] = []
    for filename in DATASET_FILES:
        path = DATA_DIR / filename
        if path.is_file():
            datasets.append(json.loads(path.read_text(encoding="utf-8")))
    return datasets


class NetTriageServer(ThreadingHTTPServer):
    """HTTP server with injectable triage handler; local-only by default."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        triage_runner: Optional[Callable[..., Dict[str, Any]]] = None,
        hosted: bool = False,
    ) -> None:
        super().__init__(server_address, RequestHandlerClass)
        self.triage_runner = triage_runner or run_gemini_triage
        self.hosted = hosted
        self.offline_fixtures = hosted and os.environ.get('NETTRIAGE_OFFLINE_FIXTURES') == '1'
        self.hosted_lock = threading.Lock()
        self.hosted_cache: Dict[str, Dict[str, Any]] = {}
        # The public demo accepts only the three built-in requests, caches success
        # and limits generation calls per process, including failed attempts.
        self.hosted_attempts = 0
        self.hosted_limit = min(12, max(3, int(os.environ.get("NETTRIAGE_HOSTED_LIMIT", "6"))))

    def hosted_triage(self, validated_input: Dict[str, Any]) -> Dict[str, Any]:
        canonical = next(
            (data for data in load_datasets()
             if validate_triage_input(data) == validated_input), None
        )
        if canonical is None:
            raise GeminiClientError(
                "HOSTED_BUILT_IN_ONLY",
                "The hosted demo accepts only the supplied synthetic datasets.",
                http_status=400,
            )
        dataset_id = canonical["id"]
        if self.offline_fixtures:
            return fixture_triage(validated_input)
        with self.hosted_lock:
            if dataset_id in self.hosted_cache:
                return self.hosted_cache[dataset_id]
            if self.hosted_attempts >= self.hosted_limit:
                raise GeminiClientError(
                    "HOSTED_DEMO_LIMIT",
                    "The hosted demo generation limit is reached. Use the local project with your own approved API key.",
                    http_status=429,
                )
            self.hosted_attempts += 1
            result = self.triage_runner(validated_input, requested_model=None)
            self.hosted_cache[dataset_id] = result
            return result


class NetTriageRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the static NOC SPA and JSON triage endpoints."""

    server_version = "NetTriageLocal/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Minimal request log; never logs headers, env vars, or API keys.
        sys.stderr.write(f"[NetTriage] {self.address_string()} - {format % args}\n")

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';",
        )

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, rel_path: str) -> None:
        safe_rel = rel_path.lstrip("/")
        if not safe_rel:
            safe_rel = "index.html"
        target = (STATIC_DIR / safe_rel).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error_code": "FORBIDDEN", "message": "Access denied."})
            return

        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error_code": "NOT_FOUND", "message": "Resource not found."})
            return

        content_type, _ = mimetypes.guess_type(str(target))
        if not content_type:
            content_type = "application/octet-stream"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", f"{content_type}; charset=utf-8" if content_type.startswith("text/") or "javascript" in content_type else content_type)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            try:
                model_info = fixture_health() if self.server.offline_fixtures else resolve_active_model()
            except GeminiClientError as exc:
                model_info = {
                    "active_model": "gemini-4-neon",
                    "source": "error_fallback",
                    "available_models": ["gemini-4-neon", "gemini-4-carbon", "gemini-4-hydrogen"],
                    "discovery_note": exc.message,
                    "api_key_configured": False,
                }
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "local_only": not self.server.hosted,
                    "hosted_demo": self.server.hosted,
                    "offline_fixture": self.server.offline_fixtures,
                    "synthetic_only": True,
                    **model_info,
                },
            )
            return

        if path == "/api/datasets":
            self._send_json(HTTPStatus.OK, {"datasets": load_datasets()})
            return

        if path == "/" or path == "/index.html":
            self._serve_static("index.html")
            return

        if path.startswith("/static/"):
            self._serve_static(path[len("/static/") :])
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error_code": "NOT_FOUND", "message": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/triage":
            self._send_json(HTTPStatus.NOT_FOUND, {"error_code": "NOT_FOUND", "message": "Unknown POST endpoint."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "INVALID_CONTENT_LENGTH", "message": "Invalid Content-Length header."},
            )
            return

        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error_code": "INVALID_PAYLOAD_SIZE",
                    "message": f"Request body must be between 1 byte and {MAX_REQUEST_BYTES} bytes.",
                },
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "INVALID_JSON", "message": f"Malformed JSON payload: {exc}"},
            )
            return

        requested_model = payload.get("model") if isinstance(payload, dict) else None
        try:
            validated_input = validate_triage_input(payload)
        except InputValidationError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error_code": "INPUT_VALIDATION_ERROR", "message": str(exc), "retryable": False},
            )
            return

        try:
            if self.server.hosted:
                result = self.server.hosted_triage(validated_input)
            else:
                result = self.server.triage_runner(validated_input, requested_model=requested_model)
        except GeminiClientError as exc:
            self._send_json(exc.http_status, exc.to_dict())
            return
        except Exception as exc:  # pragma: no cover - defensive catch
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {
                    "error_code": "INTERNAL_ERROR",
                    "message": f"Unexpected server error during triage: {type(exc).__name__}",
                    "retryable": False,
                },
            )
            return

        self._send_json(HTTPStatus.OK, result)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    triage_runner: Optional[Callable[..., Dict[str, Any]]] = None,
    hosted: bool = False,
) -> NetTriageServer:
    """Create NetTriage; a non-loopback bind requires explicit hosted mode."""
    if host not in ("127.0.0.1", "localhost") and not (hosted and host == "0.0.0.0"):
        raise ValueError("NetTriage must bind strictly to loopback (127.0.0.1 / localhost).")
    return NetTriageServer((host, port), NetTriageRequestHandler, triage_runner=triage_runner, hosted=hosted)


def main() -> None:
    load_local_dotenv(PROJECT_ROOT)
    port = int(os.environ.get("PORT", "8080"))
    hosted = os.environ.get("NETTRIAGE_HOSTED") == "1" or bool(os.environ.get("K_SERVICE"))
    host = "0.0.0.0" if hosted else "127.0.0.1"
    server = create_server(host=host, port=port, hosted=hosted)
    model_info = fixture_health() if server.offline_fixtures else resolve_active_model()
    print(f"NetTriage server running at http://{host}:{port}")
    print(
        f"  Synthetic-only {'hosted demo' if hosted else 'local mode'} | API key configured: {model_info['api_key_configured']} | "
        f"Default model: {model_info['active_model']} ({model_info['source']})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down NetTriage server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
