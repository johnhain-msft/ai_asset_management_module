"""Microsoft 365 Copilot declarative agents: one Teams app package (zip) per agent.

Each package holds manifest.json (app manifest v1.30), declarativeAgent.json (v1.9) and two
icons, and is validated against Microsoft's published JSON schemas (aiam.schemas.vendor, or
schemas/vendor in the repository when it has its own copies) at build
time. Deployment submits packages to the organisation app catalog with Microsoft Graph; an
administrator still approves and publishes them (docs/destinations.md).
"""

from __future__ import annotations

import importlib.resources
import json
import os
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
import jsonschema

from . import ArtifactRecord, BuildContext, Check, DestinationError, Plan, PlanItem, deterministic_zip, read_zip, write_artifact
from ..semver import parse as parse_version
from .icons import color_icon, outline_icon

if TYPE_CHECKING:
    from ..release import Release

NAME = "m365-copilot-agent"
MANIFEST_SCHEMA_URL = "https://developer.microsoft.com/json-schemas/teams/v1.30/MicrosoftTeams.schema.json"
AGENT_SCHEMA_URL = "https://developer.microsoft.com/json-schemas/copilot/declarative-agent/v1.9/schema.json"
VENDOR_SCHEMAS = {
    "manifest.json": "teams-manifest-v1.30.schema.json",
    "declarativeAgent.json": "declarative-agent-v1.9.schema.json",
}
GRAPH_URL = "https://graph.microsoft.com/v1.0"


def app_id(settings: dict[str, Any], asset_id: str) -> str:
    return str(uuid.uuid5(uuid.UUID(settings["app_id_namespace"]), asset_id))


def artifact_rel(asset_id: str) -> str:
    return f"{NAME}/{asset_id}.zip"


def build_package(ctx: BuildContext, asset) -> dict[str, bytes]:
    m = asset.manifest
    settings = ctx.settings
    agent: dict[str, Any] = {
        "$schema": AGENT_SCHEMA_URL,
        "version": "v1.9",
        "name": m["title"],
        "description": m["description"],
        "instructions": (asset.entry_text or "").strip(),
    }
    caps = []
    for cap in ctx.surface_capabilities(asset, NAME):
        if cap.get("capability") and {"name": cap["capability"]} not in caps:
            caps.append({"name": cap["capability"]})
    if caps:
        agent["capabilities"] = caps
    starters = [{k: v for k, v in s.items() if k in ("title", "text")} for s in m.get("conversation_starters") or []]
    if starters:
        agent["conversation_starters"] = starters

    manifest = {
        "$schema": MANIFEST_SCHEMA_URL,
        "manifestVersion": "1.30",
        "version": asset.version,
        "id": app_id(settings, asset.id),
        "developer": settings["developer"],
        "name": {"short": m["title"], "full": m["title"]},
        "description": {"short": m["short_description"], "full": m["description"]},
        "icons": {"color": "color.png", "outline": "outline.png"},
        "accentColor": settings["accent_color"],
        "copilotAgents": {"declarativeAgents": [{"id": "declarativeAgent", "file": "declarativeAgent.json"}]},
    }
    files = {
        "manifest.json": (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        "declarativeAgent.json": (json.dumps(agent, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        "color.png": color_icon(asset.id, settings["accent_color"]),
        "outline.png": outline_icon(asset.id),
    }
    errors = validate_package(ctx.root, files)
    if errors:
        raise DestinationError(f"{asset.id}: generated package fails Microsoft's schema:\n  " + "\n  ".join(errors))
    return files


def validate_package(root: Path, files: dict[str, bytes]) -> list[str]:
    """Validate manifest.json and declarativeAgent.json against the vendored official schemas.

    `root` is the repository being released: a `schemas/vendor/` directory there overrides the
    copies bundled with aiam, and a repository without one is validated against the bundled copies.
    """
    errors = []
    for name, schema_file in VENDOR_SCHEMAS.items():
        if name not in files:
            errors.append(f"{name} is missing from the package")
            continue
        schema_path = root / "schemas" / "vendor" / schema_file
        if schema_path.is_file():
            schema_text = schema_path.read_text(encoding="utf-8-sig")
        else:
            schema_text = importlib.resources.files("aiam.schemas.vendor").joinpath(schema_file).read_text(encoding="utf-8-sig")
        schema = json.loads(schema_text)
        instance = json.loads(files[name].decode("utf-8"))
        for err in jsonschema.Draft202012Validator(schema).iter_errors(instance):
            where = "/".join(str(p) for p in err.absolute_path) or "(root)"
            errors.append(f"{name} {where}: {err.message[:300]}")
    manifest = json.loads(files["manifest.json"]) if "manifest.json" in files else {}
    for ref in manifest.get("copilotAgents", {}).get("declarativeAgents", []):
        if ref.get("file") not in files:
            errors.append(f"manifest.json references {ref.get('file')}, which is not in the package")
    for key in ("color", "outline"):
        if manifest.get("icons", {}).get(key) not in files:
            errors.append(f"icon {key} is not in the package")
    return errors


def build(ctx: BuildContext) -> list[ArtifactRecord]:
    out = []
    for asset in sorted(ctx.assets, key=lambda a: a.id):
        data = deterministic_zip(build_package(ctx, asset), ctx.commit_date)
        out.append(write_artifact(ctx, artifact_rel(asset.id), data, NAME, [asset.id]))
    return out


class GraphClient:
    """The few Microsoft Graph calls the pipeline needs. Publishing with requiresReview=true
    needs delegated AppCatalog.Submit; publishing directly (requiresReview=false) needs
    delegated AppCatalog.ReadWrite.All held by a Teams or Global Administrator."""

    def __init__(self, token: str, base_url: str = GRAPH_URL, transport: httpx.BaseTransport | None = None, retry_delay: float = 1.0):
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": "Bearer " + token},
            transport=transport,
            timeout=60,
        )
        self._retry_delay = 0.0 if transport is not None else retry_delay

    def _request(self, method: str, url: str, *ok: int, **kwargs: Any) -> httpx.Response:
        resp = self._http.request(method, url, **kwargs)
        retryable = (429, 502, 503, 504) if method == "GET" else (429, 503)
        for attempt in range(2):
            if resp.status_code not in retryable:
                break
            if self._retry_delay > 0:
                retry_after = resp.headers.get("Retry-After", "")
                wait = float(retry_after) if retry_after.isdigit() else self._retry_delay * (attempt + 1)
                time.sleep(min(wait, 10.0))
            resp = self._http.request(method, url, **kwargs)
        if resp.status_code not in ok:
            raise DestinationError(f"Graph {resp.request.method} {resp.request.url.path} returned {resp.status_code}: {resp.text[:500]}")
        return resp

    def find_app(self, external_id: str) -> dict[str, Any] | None:
        resp = self._request(
            "GET",
            "/appCatalogs/teamsApps",
            200,
            params={"$filter": f"externalId eq '{external_id}'", "$expand": "appDefinitions"},
        )
        apps = resp.json().get("value", [])
        return apps[0] if apps else None

    def publish(self, package: bytes, requires_review: bool) -> dict[str, Any]:
        resp = self._request(
            "POST",
            "/appCatalogs/teamsApps",
            200,
            201,
            params={"requiresReview": str(requires_review).lower()},
            content=package,
            headers={"Content-Type": "application/zip"},
        )
        return resp.json()

    def update(self, catalog_id: str, package: bytes, requires_review: bool) -> dict[str, Any]:
        resp = self._request(
            "POST",
            f"/appCatalogs/teamsApps/{catalog_id}/appDefinitions",
            200,
            201,
            204,
            params={"requiresReview": str(requires_review).lower()},
            content=package,
            headers={"Content-Type": "application/zip"},
        )
        return resp.json() if resp.content else {}


CLI_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
DEFAULT_GRAPH_SCOPE = "https://graph.microsoft.com/.default"


def _exchange_refresh_token(options: dict[str, Any]) -> str | None:
    rt = (os.environ.get("M365_REFRESH_TOKEN") or "").strip()
    if not rt:
        return None
    tenant = (os.environ.get("M365_TENANT_ID") or os.environ.get("AZURE_TENANT_ID") or "").strip()
    try:
        uuid.UUID(tenant)
    except ValueError as exc:
        raise DestinationError("M365_TENANT_ID (or AZURE_TENANT_ID) must be a valid tenant GUID when M365_REFRESH_TOKEN is set") from exc

    authority = (os.environ.get("M365_AUTHORITY_URL") or "https://login.microsoftonline.com").rstrip("/")
    token_url = f"{authority}/{tenant}/oauth2/v2.0/token"
    graph_scope = (os.environ.get("M365_GRAPH_SCOPE") or DEFAULT_GRAPH_SCOPE).strip()
    client_id = (os.environ.get("M365_CLIENT_ID") or "").strip()
    obo_client_id = (os.environ.get("M365_OBO_CLIENT_ID") or os.environ.get("AIAM_EVAL_CLIENT_ID") or "").strip()
    client_secret = (os.environ.get("M365_CLIENT_SECRET") or "").strip()
    client_assertion = (os.environ.get("M365_CLIENT_ASSERTION") or "").strip()
    req_url = (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL") or "").strip()
    req_tok = (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN") or "").strip()
    use_obo = bool(obo_client_id and (not client_id or client_id == CLI_CLIENT_ID))

    sensitive = [s for s in (rt, client_secret, client_assertion, req_tok) if s]

    def _redact(text: str) -> str:
        out = text
        for secret in sensitive:
            out = out.replace(secret, "[REDACTED]")
        return out[:300]

    def _token_post(http: httpx.Client, data: dict[str, str], step: str) -> str:
        resp = http.post(token_url, data=data)
        if resp.status_code != 200:
            raise DestinationError(f"M365 {step} failed ({resp.status_code}): {_redact(resp.text)}")
        tok = resp.json().get("access_token")
        if not isinstance(tok, str) or not tok.strip():
            raise DestinationError(f"M365 {step} returned no access_token")
        sensitive.append(tok)
        return tok

    with httpx.Client(transport=options.get("token_transport"), timeout=30) as http:
        if use_obo and not client_assertion and not client_secret and req_url and req_tok:
            sep = "&" if "?" in req_url else "?"
            oidc_resp = http.get(f"{req_url}{sep}audience=api://AzureADTokenExchange", headers={"Authorization": f"Bearer {req_tok}"})
            if oidc_resp.status_code != 200:
                raise DestinationError(f"GitHub OIDC token request failed ({oidc_resp.status_code}): {_redact(oidc_resp.text)}")
            client_assertion = (oidc_resp.json().get("value") or "").strip()
            if client_assertion:
                sensitive.append(client_assertion)

        auth_fields: dict[str, str] = {}
        if client_secret:
            auth_fields["client_secret"] = client_secret
        elif client_assertion:
            auth_fields["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            auth_fields["client_assertion"] = client_assertion

        if use_obo and auth_fields:
            assertion = _token_post(
                http,
                {
                    "client_id": CLI_CLIENT_ID,
                    "grant_type": "refresh_token",
                    "refresh_token": rt,
                    "scope": f"{obo_client_id}/.default",
                },
                "CLI refresh-token exchange",
            )
            return _token_post(
                http,
                {
                    "client_id": obo_client_id,
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                    "requested_token_use": "on_behalf_of",
                    "scope": graph_scope,
                    **auth_fields,
                },
                "OBO Graph token exchange",
            )

        return _token_post(
            http,
            {
                "client_id": client_id or obo_client_id or CLI_CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "scope": graph_scope,
                **auth_fields,
            },
            "refresh-token exchange",
        )


def make_client(options: dict[str, Any]) -> GraphClient | None:
    if options.get("graph_client") is not None:
        return options["graph_client"]
    token = (os.environ.get("AIAM_GRAPH_TOKEN") or "").strip() or _exchange_refresh_token(options)
    if not token:
        return None
    return GraphClient(token, os.environ.get("AIAM_GRAPH_URL", GRAPH_URL))


def _requires_review(settings: dict[str, Any]) -> bool:
    override = (os.environ.get("AIAM_M365_REQUIRES_REVIEW") or "").strip().lower()
    if override in ("false", "0", "no"):
        return False
    if override in ("true", "1", "yes"):
        return True
    return bool(settings.get("requires_review", True))


def _latest_definition(app: dict[str, Any], version: str) -> dict[str, Any] | None:
    defs = app.get("appDefinitions") or []
    matching = [d for d in defs if d.get("version") == version]
    return matching[-1] if matching else None


def _package(release: "Release", asset_id: str) -> bytes:
    path = release.artifact_path(artifact_rel(asset_id))
    files = read_zip(path)
    errors = validate_package(release.schemas_root, files)
    if errors:
        raise DestinationError(f"{asset_id}: package fails schema validation: {errors[0]}")
    return path.read_bytes()


def plan(release: "Release", options: dict[str, Any]) -> Plan:
    settings = release.settings(NAME)
    review = _requires_review(settings)
    client = make_client(options)
    result = Plan(NAME)
    if client is None:
        perm = "AppCatalog.Submit" if review else "AppCatalog.ReadWrite.All"
        result.notes.append(f"Catalog not queried: set AIAM_GRAPH_TOKEN or M365_REFRESH_TOKEN (delegated {perm}) to plan against the tenant.")
    for a in release.assets_for(NAME):
        _package(release, a["id"])  # fails the plan on a tampered or invalid package
        ext_id = app_id(settings, a["id"])
        if client is None:
            result.items.append(PlanItem(a["id"], "submit", f"app {ext_id}; package validated against manifest v1.30 + declarative agent v1.9", a["version"]))
            continue
        app = client.find_app(ext_id)
        if app is None:
            result.items.append(PlanItem(a["id"], "add", f"new app {ext_id}", a["version"]))
        elif _latest_definition(app, a["version"]):
            state = _latest_definition(app, a["version"]).get("publishingState")
            if state != "published" and not review:
                result.items.append(PlanItem(a["id"], "update", f"version {a['version']} is {state}; publishing directly", a["version"]))
            else:
                result.items.append(PlanItem(a["id"], "unchanged", f"version {a['version']} already in catalog ({state})", a["version"]))
        else:
            current = ", ".join(sorted({d.get("version", "?") for d in app.get("appDefinitions") or []})) or "none"
            result.items.append(PlanItem(a["id"], "update", f"catalog has {current}; catalog id {app['id']}", a["version"]))
    for asset_id in release.changes(NAME).get("retired", []):
        result.items.append(PlanItem(asset_id, "manual", "retired: remove it in the Teams admin center or Microsoft 365 admin center (not automated)"))
    if review:
        result.notes.append("Submissions use requiresReview=true: an administrator approves them under Teams apps > Manage apps or Agents > Requests.")
    return result


def apply(release: "Release", plan_: Plan, options: dict[str, Any]) -> dict[str, Any]:
    settings = release.settings(NAME)
    review = _requires_review(settings)
    client = make_client(options)
    if client is None:
        perm = "AppCatalog.Submit" if review else "AppCatalog.ReadWrite.All"
        raise DestinationError(f"AIAM_GRAPH_TOKEN or M365_REFRESH_TOKEN is required to deploy to Microsoft 365 (delegated token with {perm})")
    results = []
    for item in plan_.items:
        if item.action in ("unchanged", "manual"):
            continue
        package = _package(release, item.asset)
        app = client.find_app(app_id(settings, item.asset))
        if app is None:
            resp = client.publish(package, review)
            results.append({"asset": item.asset, "action": "published", "catalog_id": resp.get("id"), "version": item.version})
        else:
            resp = client.update(app["id"], package, review)
            results.append({"asset": item.asset, "action": "updated", "catalog_id": app["id"], "version": item.version, "publishingState": resp.get("publishingState")})
    return {"status": "submitted-for-review" if review else "published", "results": results}


def verify(release: "Release", options: dict[str, Any]) -> Check:
    client = make_client(options)
    if client is None:
        return Check(NAME, False, "not-verifiable", ["Set AIAM_GRAPH_TOKEN or M365_REFRESH_TOKEN to read the organisation app catalog."])
    settings = release.settings(NAME)
    details, states = [], {}
    for a in release.assets_for(NAME):
        app = client.find_app(app_id(settings, a["id"]))
        d = _latest_definition(app, a["version"]) if app else None
        state = d.get("publishingState") if d else "missing"
        states[a["id"]] = state
        details.append(f"{a['id']} {a['version']}: {state}")
    if all(s == "published" for s in states.values()):
        status, ok = "verified", True
    elif any(s in ("missing", "rejected") for s in states.values()):
        status, ok = "failed", False
    else:
        status, ok = "awaiting-admin-approval", False
    return Check(NAME, ok, status, details, {"states": states})


def drift(release: "Release", options: dict[str, Any]) -> Check:
    """Compare published catalog versions; Graph does not expose package contents for drift capture."""
    client = make_client(options)
    if client is None:
        return Check(NAME, False, "not-verifiable", ["Set AIAM_GRAPH_TOKEN or M365_REFRESH_TOKEN to read the organisation app catalog."])
    settings = release.settings(NAME)
    details = ["Metadata-only check: Graph does not expose app package content for comparison or capture."]
    states = {}
    mismatches = []
    for asset in release.assets_for(NAME):
        asset_id, expected = asset["id"], asset["version"]
        app = client.find_app(app_id(settings, asset_id))
        if app is None:
            published = None
            state = "missing"
        else:
            definitions = app.get("appDefinitions") or []
            if not isinstance(definitions, list) or not all(isinstance(d, dict) for d in definitions):
                raise DestinationError(f"{asset_id}: Graph returned malformed appDefinitions")
            published_definitions = [d for d in definitions if d.get("publishingState") == "published"]
            try:
                latest = max(published_definitions, key=lambda d: parse_version(str(d["version"]))) if published_definitions else None
                published = str(latest["version"]) if latest else None
            except (KeyError, ValueError) as exc:
                raise DestinationError(f"{asset_id}: Graph returned an invalid published app version") from exc
            state = "in-sync" if published == expected else "mismatch"
        states[asset_id] = {"expected": expected, "published": published, "state": state}
        if state != "in-sync":
            mismatch = f"{asset_id}: published {published or 'none'}, expected {expected}"
            details.append(mismatch)
            mismatches.append(mismatch)
    return Check(NAME, not mismatches, "metadata-drift" if mismatches else "metadata-in-sync", details, {"assets": states})
