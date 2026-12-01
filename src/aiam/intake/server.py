"""Small HTTP front end for contributions.

Two callers: the browser form served at `/`, and a Power Automate flow behind the Teams
Adaptive Card. Both POST the same JSON to /api/submissions.

Security: with no AIAM_INTAKE_API_KEY the service only binds to loopback. With a key, every
/api/ call must send it as X-API-Key. Bodies are capped at 64 KB, contributor emails are never
returned, and the form is served with a strict Content-Security-Policy.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any

from ..config import load_governance
from .providers import ProviderError
from .service import SubmissionStore, submit

MAX_BODY = 64 * 1024
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/app.css": ("app.css", "text/css; charset=utf-8")}
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
_SUBMISSION_PATH = re.compile(r"^/api/submissions/([a-f0-9]{12})$")
_ASSET_PATH = re.compile(r"^/api/assets/([a-z0-9]+(?:-[a-z0-9]+)*)$")
EDITABLE = ("title", "display_prompt", "short_description", "audience", "domain", "data_classification")


def _public(record: dict[str, Any]) -> dict[str, Any]:
    out = dict(record)
    out["contributor"] = {k: v for k, v in (record.get("contributor") or {}).items() if k != "email"}
    return out


class IntakeApp:
    def __init__(self, root: Path, provider, store: SubmissionStore, api_key: str | None = None):
        self.root = root
        self.provider = provider
        self.store = store
        self.api_key = api_key

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, str, bytes, dict[str, str]]:
        path = path.split("?", 1)[0]
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            data = resources.files("aiam.intake").joinpath("static", name).read_bytes()
            return 200, ctype, data, {"Content-Security-Policy": CSP}
        if method == "GET" and path == "/healthz":
            return self._json(200, {"ok": True, "provider": self.provider.name})
        if not path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        if self.api_key and not hmac.compare_digest(headers.get("x-api-key", "").encode(), self.api_key.encode()):
            return self._json(401, {"error": "missing or invalid X-API-Key"})
        if method == "GET" and path == "/api/options":
            return self._json(200, self._options())
        if method == "POST" and path == "/api/submissions":
            return self._create(headers, body)
        m = _SUBMISSION_PATH.match(path)
        if method == "GET" and m:
            return self._status(m.group(1))
        m = _ASSET_PATH.match(path)
        if method == "GET" and m:
            return self._asset(m.group(1))
        return self._json(404 if method in ("GET", "POST") else 405, {"error": "not found"})

    def _options(self) -> dict[str, Any]:
        gov = load_governance(self.root)
        domains = [{"id": k, "name": v.get("display_name", k)} for k, v in sorted(gov.owners.get("domains", {}).items())]
        assets = [
            {"id": a.id, "kind": a.kind, "title": a.manifest.get("title"), "version": a.version}
            for a in self.provider.load_base().assets
            if a.manifest and a.kind in ("prompt", "agent")
        ]
        return {"domains": domains, "audiences": list(gov.policy.get("audiences", [])), "assets": assets}

    def _asset(self, asset_id: str) -> tuple[int, str, bytes, dict[str, str]]:
        """Current approved content, so an improvement starts from what is published."""
        asset = self.provider.load_base().get(asset_id)
        if asset is None or asset.manifest is None or asset.kind not in ("prompt", "agent"):
            return self._json(404, {"error": "unknown asset"})
        m = asset.manifest
        out = {"id": asset.id, "kind": asset.kind, "version": asset.version, "purpose": m.get("description"), "content": (asset.entry_text or "").strip()}
        out.update({k: m[k] for k in EDITABLE if k in m})
        return self._json(200, out)

    def _create(self, headers: dict[str, str], body: bytes) -> tuple[int, str, bytes, dict[str, str]]:
        if "application/json" not in headers.get("content-type", ""):
            return self._json(415, {"error": "send application/json"})
        try:
            submission = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._json(400, {"error": "body is not valid JSON"})
        if not isinstance(submission, dict):
            return self._json(400, {"error": "body must be a JSON object"})
        try:
            record = submit(submission, self.provider, self.root, self.store)
        except ProviderError as exc:
            return self._json(502, {"error": f"could not open the pull request: {exc}"})
        return self._json(201 if record["status"] == "pr-opened" else 422, _public(record))

    def _status(self, submission_id: str) -> tuple[int, str, bytes, dict[str, str]]:
        record = self.store.get(submission_id)
        if record is None:
            return self._json(404, {"error": "unknown submission"})
        out = _public(record)
        if record.get("pr"):
            try:
                out["pr_status"] = self.provider.status(record["pr"]["number"])
            except ProviderError as exc:
                out["pr_status_error"] = str(exc)
        return self._json(200, out)

    @staticmethod
    def _json(status: int, data: Any) -> tuple[int, str, bytes, dict[str, str]]:
        return status, "application/json", json.dumps(data, indent=2).encode("utf-8"), {}


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def make_server(app: IntakeApp, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    if not app.api_key and not _is_loopback(host):
        raise ValueError("refusing to listen beyond loopback without AIAM_INTAKE_API_KEY")

    class Handler(BaseHTTPRequestHandler):
        server_version = "aiam-intake"
        sys_version = ""

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._send(413, "application/json", b'{"error": "body larger than 64 KB"}', {})
                return
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            try:
                status, ctype, data, extra = app.handle(method, self.path, headers, body)
            except Exception as exc:  # report, never leak a stack trace to the caller
                self.log_error("unhandled error: %r", exc)
                status, ctype, data, extra = 500, "application/json", b'{"error": "internal error"}', {}
            self._send(status, ctype, data, extra)

        def _send(self, status: int, ctype: str, data: bytes, extra: dict[str, str]) -> None:
            self.send_response(status, HTTPStatus(status).phrase)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, fmt: str, *args: Any) -> None:
            print(f"intake {self.address_string()} {fmt % args}", flush=True)

    return ThreadingHTTPServer((host, port), Handler)
