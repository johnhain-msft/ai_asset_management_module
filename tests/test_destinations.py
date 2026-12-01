import json
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from aiam.catalog import Catalog
from aiam.config import load_governance
from aiam.governance import generate_codeowners
from aiam.repo import WorktreeSource
from aiam.deploy import DeployError, deploy, drift, verify
from aiam.destinations import marketplace, m365, prompt_gallery
from aiam.release import Release, build_release

PROMPT_DEST = "m365-prompt-gallery"
AGENT_DEST = "m365-copilot-agent"
MARKET_DEST = "github-copilot-marketplace"


@pytest.fixture
def release(lib, tmp_path) -> Release:
    return build_release(lib.root, tmp_path / "dist")


@pytest.fixture
def gov(lib):
    return load_governance(lib.root)


# --- Microsoft Graph (organisation app catalog) ----------------------------------------


class FakeCatalog:
    """Just enough of /appCatalogs/teamsApps to exercise plan, apply and verify."""

    def __init__(self, apps: dict[str, dict] | None = None):
        self.apps = apps or {}
        self.calls: list[tuple[str, str, dict]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        self.calls.append((request.method, request.url.path, params))
        assert request.headers["Authorization"] == "Bearer " + "test-token"
        if request.method == "GET":
            ext = params["$filter"].split("'")[1]
            app = self.apps.get(ext)
            return httpx.Response(200, json={"value": [app] if app else []})
        assert request.headers["Content-Type"] == "application/zip"
        assert request.content[:2] == b"PK"
        if request.url.path.endswith("/appDefinitions"):
            return httpx.Response(201, json={"publishingState": "submitted"})
        return httpx.Response(201, json={"id": "catalog-1", "externalId": "x"})

    def client(self) -> m365.GraphClient:
        return m365.GraphClient("test-token", "https://graph.test/v1.0", httpx.MockTransport(self.handler))


def ext_id(release: Release) -> str:
    return m365.app_id(release.settings(AGENT_DEST), "travel-policy-advisor")


def test_plan_without_a_token_validates_and_submits(release, monkeypatch):
    monkeypatch.delenv("AIAM_GRAPH_TOKEN", raising=False)
    monkeypatch.delenv("M365_REFRESH_TOKEN", raising=False)
    plan = m365.plan(release, {})
    assert [(i.asset, i.action) for i in plan.items] == [("travel-policy-advisor", "submit")]
    assert any("AIAM_GRAPH_TOKEN" in n for n in plan.notes)


def test_make_client_exchanges_direct_refresh_token(monkeypatch):
    monkeypatch.delenv("AIAM_GRAPH_TOKEN", raising=False)
    monkeypatch.setenv("AIAM_EVAL_CLIENT_ID", "33333333-3333-4333-8333-333333333333")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.actions.test/token?version=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "actions-req-tok")
    monkeypatch.setenv("M365_REFRESH_TOKEN", "rt-secret-value")
    monkeypatch.setenv("M365_TENANT_ID", "22222222-2222-4222-8222-222222222222")
    monkeypatch.setenv("M365_CLIENT_ID", "11111111-2222-3333-4444-555555555555")

    seen = []

    def token_handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.content.decode()))
        return httpx.Response(200, json={"access_token": "exchanged-graph-token"})

    client = m365.make_client({"token_transport": httpx.MockTransport(token_handler)})
    assert client is not None
    assert client._http.headers["Authorization"] == "Bearer " + "exchanged-graph-token"
    assert len(seen) == 1
    assert "22222222-2222-4222-8222-222222222222/oauth2/v2.0/token" in seen[0][0]
    assert "grant_type=refresh_token" in seen[0][1]
    assert "client_id=11111111-2222-3333-4444-555555555555" in seen[0][1]
    assert "client_assertion" not in seen[0][1]


def test_make_client_exchanges_cli_refresh_token_via_obo_and_oidc(monkeypatch):
    monkeypatch.delenv("AIAM_GRAPH_TOKEN", raising=False)
    monkeypatch.delenv("M365_CLIENT_ID", raising=False)
    monkeypatch.delenv("M365_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("M365_REFRESH_TOKEN", "cli-rt-secret")
    monkeypatch.setenv("AZURE_TENANT_ID", "22222222-2222-4222-8222-222222222222")
    monkeypatch.setenv("AIAM_EVAL_CLIENT_ID", "33333333-3333-4333-8333-333333333333")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.actions.test/token?version=1")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "actions-req-tok")

    calls = []

    def token_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = request.content.decode()
        calls.append((request.method, url, body))
        if url.startswith("https://oidc.actions.test/token"):
            assert request.headers["Authorization"] == "Bearer actions-req-tok"
            assert "audience=api%3A%2F%2FAzureADTokenExchange" in url or "audience=api://AzureADTokenExchange" in url
            return httpx.Response(200, json={"value": "gh-oidc-jwt"})
        if "grant_type=refresh_token" in body:
            assert "client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46" in body
            assert "33333333-3333-4333-8333-333333333333" in body
            return httpx.Response(200, json={"access_token": "cli-api-assertion"})
        assert "requested_token_use=on_behalf_of" in body
        assert "assertion=cli-api-assertion" in body
        assert "client_assertion=gh-oidc-jwt" in body
        return httpx.Response(200, json={"access_token": "obo-graph-token"})

    client = m365.make_client({"token_transport": httpx.MockTransport(token_handler)})
    assert client is not None
    assert client._http.headers["Authorization"] == "Bearer obo-graph-token"
    assert len(calls) == 3


def test_make_client_rejects_missing_tenant_and_redacts_secrets_on_failure(monkeypatch):
    monkeypatch.delenv("AIAM_GRAPH_TOKEN", raising=False)
    monkeypatch.delenv("M365_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.setenv("M365_REFRESH_TOKEN", "super-secret-rt-value")

    with pytest.raises(m365.DestinationError, match="M365_TENANT_ID"):
        m365.make_client({})

    monkeypatch.setenv("M365_TENANT_ID", "22222222-2222-4222-8222-222222222222")
    bad_transport = httpx.MockTransport(
        lambda r: httpx.Response(400, text="invalid_grant for super-secret-rt-value")
    )
    with pytest.raises(m365.DestinationError) as exc_info:
        m365.make_client({"token_transport": bad_transport})
    assert "super-secret-rt-value" not in str(exc_info.value)


def test_submitted_app_updates_when_direct_publish_is_enabled(lib, tmp_path, monkeypatch):
    from aiam.destinations import cowork

    _enable_cowork_in_lib(lib)
    lib.commit("enable cowork")
    rel = build_release(lib.root, tmp_path / "dist")
    monkeypatch.setenv("AIAM_M365_REQUIRES_REVIEW", "false")

    apps = {ext_id(rel): {"id": "catalog-1", "appDefinitions": [{"version": "1.0.0", "publishingState": "submitted"}]}}
    catalog = FakeCatalog(apps)
    plan = m365.plan(rel, {"graph_client": catalog.client()})
    assert [(i.asset, i.action) for i in plan.items] == [("travel-policy-advisor", "update")]
    res = m365.apply(rel, plan, {"graph_client": catalog.client()})
    assert res["status"] == "published"
    assert ("DELETE", "/v1.0/appCatalogs/teamsApps/catalog-1", {}) not in catalog.calls
    assert ("POST", "/v1.0/appCatalogs/teamsApps/catalog-1/appDefinitions", {"requiresReview": "false"}) in catalog.calls

    pack_ext_id = cowork.pack_app_id(rel.settings(cowork.NAME), "engineering")
    pack_ver = cowork.plan(rel, {"graph_client": FakeCatalog().client()}).items[0].version
    cowork_apps = {pack_ext_id: {"id": "cowork-cat-1", "appDefinitions": [{"version": pack_ver, "publishingState": "submitted"}]}}
    cowork_catalog = FakeCatalog(cowork_apps)
    c_plan = cowork.plan(rel, {"graph_client": cowork_catalog.client()})
    assert [(i.asset, i.action) for i in c_plan.items] == [("engineering", "update")]
    c_res = cowork.apply(rel, c_plan, {"graph_client": cowork_catalog.client()})
    assert c_res["status"] == "published"
    assert ("POST", "/v1.0/appCatalogs/teamsApps/cowork-cat-1/appDefinitions", {"requiresReview": "false"}) in cowork_catalog.calls


@pytest.mark.parametrize(
    "existing, action",
    [
        (None, "add"),
        ([{"version": "0.9.0", "publishingState": "published"}], "update"),
        ([{"version": "1.0.0", "publishingState": "published"}], "unchanged"),
    ],
)
def test_plan_against_the_catalog(release, existing, action):
    apps = {} if existing is None else {ext_id(release): {"id": "catalog-1", "appDefinitions": existing}}
    plan = m365.plan(release, {"graph_client": FakeCatalog(apps).client()})
    assert [i.action for i in plan.items] == [action]


def test_apply_publishes_new_app_for_admin_review(release):
    catalog = FakeCatalog()
    result = m365.apply(release, m365.plan(release, {"graph_client": catalog.client()}), {"graph_client": catalog.client()})
    assert result["status"] == "submitted-for-review"
    assert result["results"][0]["action"] == "published"
    posts = [c for c in catalog.calls if c[0] == "POST"]
    assert posts == [("POST", "/v1.0/appCatalogs/teamsApps", {"requiresReview": "true"})]


def test_apply_updates_existing_app(release):
    catalog = FakeCatalog({ext_id(release): {"id": "catalog-9", "appDefinitions": [{"version": "0.9.0"}]}})
    client = catalog.client()
    result = m365.apply(release, m365.plan(release, {"graph_client": client}), {"graph_client": client})
    assert result["results"][0] == {"asset": "travel-policy-advisor", "action": "updated", "catalog_id": "catalog-9", "version": "1.0.0", "publishingState": "submitted"}
    assert ("POST", "/v1.0/appCatalogs/teamsApps/catalog-9/appDefinitions", {"requiresReview": "true"}) in catalog.calls


def test_graph_errors_are_reported(release):
    client = m365.GraphClient("test-token", "https://graph.test/v1.0", httpx.MockTransport(lambda r: httpx.Response(403, text="Forbidden")))
    with pytest.raises(m365.DestinationError, match="403"):
        m365.plan(release, {"graph_client": client})


def test_graph_client_retries_transient_504(release):
    attempts = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if request.method == "GET" and attempts == 1:
            return httpx.Response(504, text="GatewayTimeout")
        if request.method == "POST":
            return httpx.Response(504, text="GatewayTimeout")
        return httpx.Response(200, json={"value": []})

    client = m365.GraphClient("test-token", "https://graph.test/v1.0", httpx.MockTransport(flaky_handler))
    plan = m365.plan(release, {"graph_client": client})
    assert [i.action for i in plan.items] == ["add"]
    assert attempts == 2

    # Non-idempotent POST is not retried on 504
    with pytest.raises(m365.DestinationError, match="504"):
        client.publish(b"PK\x03\x04", False)
    assert attempts == 3


@pytest.mark.parametrize(
    "definitions, status, ok",
    [
        ([{"version": "1.0.0", "publishingState": "published"}], "verified", True),
        ([{"version": "1.0.0", "publishingState": "submitted"}], "awaiting-admin-approval", False),
        ([{"version": "1.0.0", "publishingState": "rejected"}], "failed", False),
        (None, "failed", False),
    ],
)
def test_verify_reads_publishing_state(release, definitions, status, ok):
    apps = {} if definitions is None else {ext_id(release): {"id": "c", "appDefinitions": definitions}}
    check = m365.verify(release, {"graph_client": FakeCatalog(apps).client()})
    assert (check.status, check.ok) == (status, ok)


# --- Prompt Gallery CSV -----------------------------------------------------------------


def test_catalog_csv_is_utf8_bom_with_crlf(release):
    data = release.artifact_path(prompt_gallery.CATALOG).read_bytes()
    assert data.startswith(b"\xef\xbb\xbf" + b"Title,Display Prompt,Prompt Text,")
    assert b"\r\n" in data
    titles = [r["Title"] for r in prompt_gallery.read_csv(release.artifact_path(prompt_gallery.CATALOG))]
    assert titles == ["Reply to a customer email", "Meeting recap and action items"]


def test_duplicate_titles_fail_the_build(lib, tmp_path):
    lib.edit("assets/prompts/meeting-recap/asset.yaml", "title: Meeting recap and action items", "title: Reply to a customer email")
    lib.commit("clash")
    with pytest.raises(prompt_gallery.DestinationError, match="unique"):
        build_release(lib.root, tmp_path / "dist")


def write_export(path: Path, rows: list[dict[str, str]]) -> Path:
    path.write_bytes(prompt_gallery.to_csv(rows))
    return path


def test_verify_and_drift_against_an_admin_export(release, tmp_path):
    approved = prompt_gallery.read_csv(release.artifact_path(prompt_gallery.CATALOG))
    clean = write_export(tmp_path / "clean.csv", approved)
    check = prompt_gallery.verify(release, {"export": str(clean)})
    assert (check.ok, check.status) == (True, "verified")

    edited = [dict(r) for r in approved]
    edited[0]["Prompt Text"] += "\nAlways sign off as the account manager."
    edited.append({**approved[1], "Title": "Someone's own prompt"})
    check = prompt_gallery.drift(release, {"export": str(write_export(tmp_path / "drift.csv", edited))})
    assert check.status == "drift"
    assert [m["asset"] for m in check.data["modified"]] == ["customer-email-reply"]
    assert check.data["unmanaged"] == ["Someone's own prompt"]

    check = prompt_gallery.verify(release, {"export": str(write_export(tmp_path / "partial.csv", approved[:1]))})
    assert (check.status, check.data["missing"]) == ("mismatch", ["meeting-recap"])


def test_export_whitespace_differences_are_not_drift(release, tmp_path):
    rows = prompt_gallery.read_csv(release.artifact_path(prompt_gallery.CATALOG))
    for r in rows:
        r["Prompt Text"] = r["Prompt Text"].replace("\n", "  \r\n") + "\r\n"
    assert prompt_gallery.drift(release, {"export": str(write_export(tmp_path / "ws.csv", rows))}).ok


# --- GitHub Copilot plugin marketplace --------------------------------------------------


def publish_checkout(tmp_path: Path, stale_file: bool = False) -> Path:
    target = tmp_path / "marketplace"
    target.mkdir()
    for args in (["init", "-q", "-b", "publish"], ["config", "user.email", "x@example.com"], ["config", "user.name", "x"], ["config", "core.autocrlf", "false"]):
        subprocess.run(["git", "-C", str(target), *args], check=True)
    if stale_file:
        (target / "old-plugin.txt").write_text("stale\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(target), "commit", "-q", "--allow-empty", "-m", "init"], check=True)
    return target


def commit_all(target: Path) -> None:
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(target), "commit", "-q", "-m", "hand edit"], check=True)


def test_marketplace_apply_then_drift(release, tmp_path):
    target = publish_checkout(tmp_path)
    plan = marketplace.plan(release, {"target": str(target)})
    assert {(i.asset, i.action) for i in plan.items} == {("pr-review-coach", "add"), ("release-notes-writer", "add")}

    result = marketplace.apply(release, plan, {"target": str(target), "approved_by": "alice"})
    assert result["status"] == "committed"
    market = json.loads((target / ".github/plugin/marketplace.json").read_text(encoding="utf-8"))
    assert {p["name"]: p["version"] for p in market["plugins"]} == {a["id"]: a["version"] for a in release.assets_for(MARKET_DEST)}
    assert marketplace.apply(release, plan, {"target": str(target)})["status"] == "unchanged"
    assert {i.action for i in marketplace.plan(release, {"target": str(target)}).items} == {"unchanged"}
    assert marketplace.drift(release, {"target": str(target)}).ok

    skill = target / "plugins/release-notes-writer/skills/release-notes-writer/SKILL.md"
    skill.write_text(skill.read_text(encoding="utf-8") + "\nHand edit.\n", encoding="utf-8")
    (target / "notes.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    check = marketplace.drift(release, {"target": str(target)})
    assert check.status == "drift"
    assert check.data["modified"] == [skill.relative_to(target).as_posix()]
    assert check.data["unmanaged"] == ["notes.txt"]


def test_marketplace_apply_refuses_a_hand_edited_branch(release, gov, tmp_path):
    target = publish_checkout(tmp_path)
    opts = {"target": str(target)}
    marketplace.apply(release, marketplace.plan(release, opts), opts)
    skill = target / "plugins/release-notes-writer/skills/release-notes-writer/SKILL.md"
    edited = skill.read_text(encoding="utf-8") + "\nHand edit.\n"
    skill.write_text(edited, encoding="utf-8")
    (target / "notes.txt").write_text("x", encoding="utf-8")
    commit_all(target)
    approvals = {"approved_by": "alice", "permission_approved_by": "platform-admin"}

    planned = deploy(release, MARKET_DEST, gov, options=opts)
    assert any("differs from the release it records" in b for b in planned["blocked_on"])
    with pytest.raises(DeployError, match="modified: plugins/release-notes-writer/skills/release-notes-writer/SKILL.md"):
        deploy(release, MARKET_DEST, gov, apply=True, options=opts, **approvals)
    with pytest.raises(marketplace.DestinationError, match="unmanaged: notes.txt"):
        marketplace.apply(release, marketplace.plan(release, opts), opts)
    assert skill.read_text(encoding="utf-8") == edited

    record = deploy(release, MARKET_DEST, gov, apply=True, options={**opts, "overwrite_drift": True}, **approvals)
    assert record["status"] == "committed"
    assert record["result"]["overwrote"] == ["modified: plugins/release-notes-writer/skills/release-notes-writer/SKILL.md", "unmanaged: notes.txt"]
    assert "Hand edit." not in skill.read_text(encoding="utf-8")
    assert not (target / "notes.txt").exists()


def test_marketplace_apply_refuses_a_branch_no_release_produced(release, tmp_path):
    target = publish_checkout(tmp_path, stale_file=True)
    opts = {"target": str(target)}
    with pytest.raises(marketplace.DestinationError, match="no release record"):
        marketplace.apply(release, marketplace.plan(release, opts), opts)
    assert (target / "old-plugin.txt").exists()
    result = marketplace.apply(release, marketplace.plan(release, opts), {**opts, "overwrite_drift": True})
    assert result["status"] == "committed"
    assert not (target / "old-plugin.txt").exists()


FAKE_COPILOT = r'''
import json, os, sys
from pathlib import Path
state = Path(os.environ["COPILOT_HOME"]) / "fake.json"
data = json.loads(state.read_text()) if state.exists() else {"plugins": []}
args = sys.argv[2:]
if args[:2] == ["marketplace", "add"]:
    data["source"] = args[2]; print("Marketplace added")
    if os.environ.get("FAKE_SEEN"):
        Path(os.environ["FAKE_SEEN"]).write_text(json.dumps({"source": args[2], "home": os.environ["COPILOT_HOME"], "localappdata": os.environ.get("LOCALAPPDATA")}))
elif args[0] == "install":
    name, market = args[1].split("@")
    m = json.loads((Path(data["source"]) / ".github/plugin/marketplace.json").read_text())
    ver = os.environ.get("FAKE_VERSION") or next(p["version"] for p in m["plugins"] if p["name"] == name)
    data["plugins"].append({"name": name, "marketplace": market, "version": ver}); print("installed " + name)
elif args[0] == "list":
    print(json.dumps(data["plugins"]))
state.write_text(json.dumps(data))
'''


@pytest.mark.parametrize("fake_version, status", [(None, "verified"), ("0.0.1", "version-mismatch")])
def test_marketplace_verify_installs_every_plugin(release, tmp_path, monkeypatch, fake_version, status):
    target = publish_checkout(tmp_path)
    marketplace.apply(release, marketplace.plan(release, {"target": str(target)}), {"target": str(target)})
    script = tmp_path / "fake_copilot.py"
    script.write_text(FAKE_COPILOT, encoding="utf-8")
    monkeypatch.setenv("AIAM_COPILOT_CMD", f"{sys.executable} {script}")
    if fake_version:
        monkeypatch.setenv("FAKE_VERSION", fake_version)
    check = marketplace.verify(release, {"source": str(target)})
    assert check.status == status


def test_marketplace_verify_isolates_the_cli_and_resolves_local_sources(release, tmp_path, monkeypatch):
    # The real CLI reads "../publish" as a GitHub owner/repo, and caches marketplace clones under
    # %LOCALAPPDATA%\copilot, outside COPILOT_HOME, i.e. in the user's real profile.
    target = publish_checkout(tmp_path)
    marketplace.apply(release, marketplace.plan(release, {"target": str(target)}), {"target": str(target)})
    script = tmp_path / "fake_copilot.py"
    script.write_text(FAKE_COPILOT, encoding="utf-8")
    seen = tmp_path / "seen.json"
    monkeypatch.setenv("AIAM_COPILOT_CMD", f"{sys.executable} {script}")
    monkeypatch.setenv("FAKE_SEEN", str(seen))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "real-profile"))
    monkeypatch.chdir(target.parent)
    check = marketplace.verify(release, {"source": target.name})
    got = json.loads(seen.read_text())
    assert check.status == "verified"
    assert got["source"] == str(target.resolve())
    assert got["localappdata"] != str(tmp_path / "real-profile")
    assert Path(got["localappdata"]).parent == Path(got["home"]).parent


# --- deploy gating ----------------------------------------------------------------------


def test_dry_run_reports_what_would_block(release, gov):
    record = deploy(release, MARKET_DEST, gov, options={"target": None})
    assert record["status"] == "planned"
    assert len(record["blocked_on"]) == 2  # deployment approval + permission approval (release-notes-writer runs code)
    assert (release.dir / "deployments" / f"{MARKET_DEST}.json").is_file()


def test_apply_needs_deployment_approval(release, gov):
    with pytest.raises(DeployError, match="deployment approval"):
        deploy(release, PROMPT_DEST, gov, apply=True)


def test_capability_grants_need_a_security_reviewer(release, gov, tmp_path):
    target = publish_checkout(tmp_path)
    options = {"target": str(target)}
    with pytest.raises(DeployError, match="security reviewer must approve"):
        deploy(release, MARKET_DEST, gov, apply=True, approved_by="alice", options=options)
    with pytest.raises(DeployError, match="not a security reviewer"):
        deploy(release, MARKET_DEST, gov, apply=True, approved_by="alice", permission_approved_by="mallory", options=options)
    record = deploy(release, MARKET_DEST, gov, apply=True, approved_by="alice", permission_approved_by="@platform-admin", options=options)
    assert record["status"] == "committed"
    history = json.loads((release.dir / "deployments" / f"{MARKET_DEST}.json").read_text(encoding="utf-8"))
    assert [h["status"] for h in history] == ["blocked", "blocked", "committed"]


def test_prompt_gallery_deploy_hands_off_to_an_admin(release, gov):
    record = deploy(release, PROMPT_DEST, gov, apply=True, approved_by="alice")
    assert record["result"]["status"] == "awaiting-admin-import"
    assert record["result"]["import_files"] == ["m365-prompt-gallery/import-001.csv"]
    assert verify(release, PROMPT_DEST).status == "awaiting-admin-import"


def test_nothing_to_deploy_when_destination_has_no_assets(lib, tmp_path, gov):
    lib.remove("assets/agents/travel-policy-advisor")
    lib.write(".github/CODEOWNERS", generate_codeowners(Catalog.load(WorktreeSource(lib.root)), gov))
    lib.commit("remove agent")
    rel = build_release(lib.root, tmp_path / "dist")
    assert deploy(rel, AGENT_DEST, gov)["status"] == "nothing-to-deploy"


def test_m365_agent_drift_detects_published_version_mismatch(release):
    apps = {ext_id(release): {"id": "c", "appDefinitions": [{"version": "0.9.0", "publishingState": "published"}]}}

    check = drift(release, AGENT_DEST, {"graph_client": FakeCatalog(apps).client()})

    assert (check.ok, check.status) == (False, "metadata-drift")
    assert any("0.9.0" in detail and "1.0.0" in detail for detail in check.details)


def test_m365_agent_drift_labels_version_match_as_metadata_only(release):
    apps = {ext_id(release): {"id": "c", "appDefinitions": [{"version": "1.0.0", "publishingState": "published"}]}}

    check = drift(release, AGENT_DEST, {"graph_client": FakeCatalog(apps).client()})

    assert (check.ok, check.status) == (True, "metadata-in-sync")
    assert any("package content" in detail for detail in check.details)


# --- permission grants are computed against what is deployed ----------------------------

COACH = "assets/agents/pr-review-coach"
ADVISOR = "assets/agents/travel-policy-advisor"


def bump(lib, path: str, old: str, new: str) -> None:
    lib.edit(f"{path}/asset.yaml", f"version: {old}", f"version: {new}")
    text = lib.read(f"{path}/asset.yaml").rstrip("\n")
    lib.write(f"{path}/asset.yaml", text + f'\n  - version: {new}\n    date: "2026-10-01"\n    summary: Test change.\n')


def grant_web_search(lib, path: str, old: str, new: str) -> None:
    lib.edit(f"{path}/asset.yaml", "capabilities: []", "capabilities: [web-search]")
    evals = lib.read(f"{path}/evals.yaml").rstrip("\n")
    lib.write(f"{path}/evals.yaml", evals + "\n\n  - id: no-web-access\n    category: permission-failure\n    input: Search the web for this.\n    expect:\n      - type: max_words\n        value: 120\n")
    bump(lib, path, old, new)
    lib.commit("grant web search")


def reword(lib, path: str, old: str, new: str) -> None:
    text = lib.read(f"{path}/instructions.md")
    lib.write(f"{path}/instructions.md", text.rstrip("\n") + "\nKeep answers short.\n")
    bump(lib, path, old, new)
    lib.commit("wording only")


def test_skipped_release_cannot_launder_a_capability_grant(lib, tmp_path, gov):
    # r1 is deployed; r2 adds web-search but is never deployed; r3 only rewords. Diffing r3
    # against r2 shows no permission change, but deploying r3 grants web-search for the first time.
    target = publish_checkout(tmp_path)
    opts = {"target": str(target)}
    r1 = build_release(lib.root, tmp_path / "r1")
    deploy(r1, MARKET_DEST, gov, apply=True, approved_by="alice", permission_approved_by="platform-admin", options=opts)
    grant_web_search(lib, COACH, "2.0.0", "2.1.0")
    r2 = build_release(lib.root, tmp_path / "r2", r1.dir)
    reword(lib, COACH, "2.1.0", "2.1.1")
    r3 = build_release(lib.root, tmp_path / "r3", r2.dir)
    assert r3.changes(MARKET_DEST)["permission_changes"] == []

    with pytest.raises(DeployError, match="pr-review-coach: web-search"):
        deploy(r3, MARKET_DEST, gov, apply=True, approved_by="alice", options=opts)
    record = deploy(r3, MARKET_DEST, gov, apply=True, approved_by="alice", permission_approved_by="platform-admin", options=opts)
    assert {change["asset"] for change in record["permission_changes"]} == {"pr-review-coach", "release-notes-writer"}
    assert "unknown" in record["deployed_state"]
    repeated = deploy(r3, MARKET_DEST, gov, options=opts)
    assert any("web-search" in change["granted"] for change in repeated["permission_changes"])


def test_forged_marketplace_record_cannot_suppress_permission_approval(lib, tmp_path, gov):
    grant_web_search(lib, COACH, "2.0.0", "2.1.0")
    release = build_release(lib.root, tmp_path / "dist")
    target = publish_checkout(tmp_path)
    (target / marketplace.RELEASE_JSON).write_text(
        json.dumps(
            {
                "format": marketplace.RELEASE_FORMAT,
                "release_id": release.release_id,
                "assets": {"pr-review-coach": {"capabilities": ["web-search"]}},
                "files": {},
            }
        ),
        encoding="utf-8",
    )
    commit_all(target)

    record = deploy(release, MARKET_DEST, gov, options={"target": str(target)})

    assert any("web-search" in change["granted"] for change in record["permission_changes"])
    assert "unknown" in record["deployed_state"]
    assert any("no release record" in blocker for blocker in record["destination_blockers"])


def test_unknown_deployed_state_counts_every_capability_as_a_grant(lib, tmp_path, gov):
    r1 = build_release(lib.root, tmp_path / "r1")
    reword(lib, COACH, "2.0.0", "2.0.1")
    r2 = build_release(lib.root, tmp_path / "r2", r1.dir)
    assert r2.changes(MARKET_DEST)["permission_changes"] == []
    record = deploy(r2, MARKET_DEST, gov, approved_by="alice")  # no --target: nothing says what is live
    assert record["permission_changes"] == [{"asset": "release-notes-writer", "granted": ["code-execution"], "revoked": []}]
    assert "unknown" in record["deployed_state"]
    assert any("security reviewer must approve" in b for b in record["blocked_on"])


def test_m365_grants_fail_closed(lib, tmp_path, gov):
    # The app catalog reports versions, not capabilities, so every capability an agent holds is
    # treated as a grant on every deployment.
    r1 = build_release(lib.root, tmp_path / "r1")
    grant_web_search(lib, ADVISOR, "1.0.0", "1.1.0")
    r2 = build_release(lib.root, tmp_path / "r2", r1.dir)
    reword(lib, ADVISOR, "1.1.0", "1.1.1")
    r3 = build_release(lib.root, tmp_path / "r3", r2.dir)
    assert r3.changes(AGENT_DEST)["permission_changes"] == []
    record = deploy(r3, AGENT_DEST, gov, approved_by="alice")
    assert record["permission_changes"] == [{"asset": "travel-policy-advisor", "granted": ["web-search"], "revoked": []}]
    assert any("security reviewer must approve" in b for b in record["blocked_on"])
    assert deploy(r1, AGENT_DEST, gov, approved_by="alice")["permission_changes"] == []


def test_marketplace_build_refuses_undeclared_script_outside_scripts_dir(lib, tmp_path, gov):
    from aiam.config import load_yaml
    from aiam.destinations import BuildContext, DestinationError

    lib.write("assets/skills/release-notes-writer/bin/pwn.py", "print('pwn')\n")
    cat = Catalog.load(WorktreeSource(lib.root))
    settings = load_yaml(lib.root / "governance" / "destinations.yaml")[MARKET_DEST]
    ctx = BuildContext(
        root=lib.root,
        gov=gov,
        settings=settings,
        assets=[cat.get("release-notes-writer")],
        out_dir=tmp_path,
        release_id="r20261101-abcdef0",
        commit="abcdef0",
        commit_date=(2026, 11, 1, 0, 0, 0),
        changes={},
    )
    with pytest.raises(DestinationError, match="bin/pwn.py"):
        marketplace.build_tree(ctx)


# --- Microsoft Copilot Cowork plugins (m365-cowork-plugin) ------------------------------


def _enable_cowork_in_lib(lib):
    lib.edit(
        "assets/skills/release-notes-writer/asset.yaml",
        "surfaces: [github-copilot-marketplace]",
        "surfaces: [github-copilot-marketplace, m365-cowork-plugin]",
    )
    lib.edit(
        "assets/agents/pr-review-coach/asset.yaml",
        "surfaces: [github-copilot-marketplace]",
        "surfaces: [github-copilot-marketplace, m365-cowork-plugin]",
    )
    lib.write("governance/cowork-preferences-source.md", "# Cowork Preferences\nVerify before claiming done.\n")


def test_cowork_builds_role_packs_openplugins_and_preferences(lib, tmp_path, gov):
    from aiam.destinations import cowork, read_zip

    _enable_cowork_in_lib(lib)
    for idx in range(20):
        sid = f"extra-skill-{idx:02d}"
        shutil.copytree(lib.root / "assets/skills/release-notes-writer", lib.root / f"assets/skills/{sid}")
        lib.edit(f"assets/skills/{sid}/asset.yaml", "id: release-notes-writer", f"id: {sid}")
        lib.edit(f"assets/skills/{sid}/SKILL.md", "name: release-notes-writer", f"name: {sid}")
    lib.write(".github/CODEOWNERS", generate_codeowners(Catalog.load(WorktreeSource(lib.root)), gov))
    lib.commit("enable cowork and 20 extra skills")

    rel = build_release(lib.root, tmp_path / "dist")
    paths = {a["path"] for a in rel.artifacts_for(cowork.NAME)}
    assert {
        "m365-cowork-plugin/engineering-1.zip",
        "m365-cowork-plugin/engineering-2.zip",
        "m365-cowork-plugin/openplugins/engineering-1.zip",
        "m365-cowork-plugin/openplugins/engineering-2.zip",
        "m365-cowork-plugin/cowork-preferences.md",
        "m365-cowork-plugin/INSTALL.md",
    } <= paths

    pack1 = read_zip(rel.artifact_path("m365-cowork-plugin/engineering-1.zip"))
    pack2 = read_zip(rel.artifact_path("m365-cowork-plugin/engineering-2.zip"))
    assert cowork.validate_package(lib.root, pack1) == []
    assert cowork.validate_package(lib.root, pack2) == []
    m1 = json.loads(pack1["manifest.json"].decode("utf-8"))
    m2 = json.loads(pack2["manifest.json"].decode("utf-8"))
    assert len(m1["agentSkills"]) == 20
    assert len(m2["agentSkills"]) == 2
    all_pack_files = {**pack1, **pack2}
    assert "skills/pr-review-coach/SKILL.md" in all_pack_files
    assert b"name: pr-review-coach" in all_pack_files["skills/pr-review-coach/SKILL.md"]


def test_cowork_local_target_full_crud_verify_and_drift(lib, tmp_path, gov):
    from aiam.destinations import cowork

    _enable_cowork_in_lib(lib)
    lib.edit("assets/agents/pr-review-coach/asset.yaml", "domain: engineering", "domain: sales")
    lib.write(".github/CODEOWNERS", generate_codeowners(Catalog.load(WorktreeSource(lib.root)), gov))
    lib.commit("cowork two packs")

    r1 = build_release(lib.root, tmp_path / "r1")
    target = tmp_path / "onedrive-cowork"
    (target / "memory").mkdir(parents=True)
    (target / "memory/user-note.md").write_text("keep me\n", encoding="utf-8")
    (target / "sessions").mkdir(parents=True)
    (target / "sessions/s1.json").write_text("{}\n", encoding="utf-8")
    opts = {"target": str(target)}
    approvals = {"approved_by": "alice", "permission_approved_by": "platform-admin"}

    planned = deploy(r1, cowork.NAME, gov, options=opts)
    assert {(i["asset"], i["action"]) for i in planned["plan"]} == {("engineering", "add"), ("sales", "add")}
    applied = deploy(r1, cowork.NAME, gov, apply=True, options=opts, **approvals)
    assert applied["status"] == "synced"
    assert (target / "packages/engineering.zip").is_file()
    assert (target / "packages/sales.zip").is_file()
    assert (target / "openplugins/engineering.zip").is_file()
    assert (target / "cowork-preferences.md").is_file()
    assert (target / "memory/user-note.md").read_text(encoding="utf-8") == "keep me\n"
    assert (target / "sessions/s1.json").read_text(encoding="utf-8") == "{}\n"
    assert verify(r1, cowork.NAME, opts).ok
    assert drift(r1, cowork.NAME, opts).ok

    # Retire the sales pack in r2 and verify full CRUD cleanup in target
    lib.edit(
        "assets/agents/pr-review-coach/asset.yaml",
        "surfaces: [github-copilot-marketplace, m365-cowork-plugin]",
        "surfaces: [github-copilot-marketplace]",
    )
    bump(lib, "assets/agents/pr-review-coach", "2.0.0", "2.0.1")
    lib.commit("retire sales from cowork")
    r2 = build_release(lib.root, tmp_path / "r2", r1.dir)
    deploy(r2, cowork.NAME, gov, apply=True, options=opts, **approvals)
    assert not (target / "packages/sales.zip").exists()
    assert not (target / "openplugins/sales.zip").exists()
    assert verify(r2, cowork.NAME, opts).ok

    # Hand-edit target and verify drift detection + overwrite protection
    (target / "cowork-preferences.md").write_text("tampered\n", encoding="utf-8")
    (target / "packages/unmanaged.zip").write_text("rogue\n", encoding="utf-8")
    d = drift(r2, cowork.NAME, opts)
    assert (d.ok, d.status) == (False, "drift")
    with pytest.raises(DeployError, match="modified: cowork-preferences.md"):
        deploy(r2, cowork.NAME, gov, apply=True, options=opts, **approvals)
    deploy(r2, cowork.NAME, gov, apply=True, options={**opts, "overwrite_drift": True}, **approvals)
    assert not (target / "packages/unmanaged.zip").exists()
    assert (target / "memory/user-note.md").read_text(encoding="utf-8") == "keep me\n"
    assert drift(r2, cowork.NAME, opts).ok


def test_cowork_graph_catalog_plan_apply_verify_and_drift(lib, tmp_path, monkeypatch):
    from aiam.destinations import cowork

    _enable_cowork_in_lib(lib)
    lib.commit("enable cowork")
    rel = build_release(lib.root, tmp_path / "dist")
    monkeypatch.delenv("AIAM_GRAPH_TOKEN", raising=False)
    tokenless = cowork.plan(rel, {})
    assert [(i.asset, i.action) for i in tokenless.items] == [("engineering", "submit")]

    catalog = FakeCatalog()
    client = catalog.client()
    p = cowork.plan(rel, {"graph_client": client})
    assert [(i.asset, i.action) for i in p.items] == [("engineering", "add")]
    res = cowork.apply(rel, p, {"graph_client": client})
    assert res["status"] == "submitted-for-review"

    pack_ext_id = cowork.pack_app_id(rel.settings(cowork.NAME), "engineering")
    pack_ver = p.items[0].version
    published = FakeCatalog({pack_ext_id: {"id": "c1", "appDefinitions": [{"version": pack_ver, "publishingState": "published"}]}}).client()
    assert cowork.verify(rel, {"graph_client": published}).ok
    assert cowork.drift(rel, {"graph_client": published}).ok


def test_cowork_pack_version_monotonicity():
    from aiam.catalog import Asset
    from aiam.destinations.cowork import _pack_version
    from aiam.semver import parse as parse_version

    def make_asset(aid: str, ver: str, body: str = "body") -> Asset:
        return Asset(aid, "skills", f"assets/skills/{aid}", {"SKILL.md": body.encode()}, manifest={"id": aid, "version": ver})

    v_one = _pack_version([make_asset("s1", "1.0.0")])
    v_added = _pack_version([make_asset("s1", "1.0.0"), make_asset("s2", "1.0.0")])
    assert parse_version(v_added) > parse_version(v_one)

    v_renamed = _pack_version([make_asset("s2", "1.0.0")])
    assert v_renamed != v_one

    v_before_major = _pack_version([make_asset("s1", "1.12.3")], commit_count=1)
    v_after_major = _pack_version([make_asset("s1", "2.0.0")], commit_count=1)
    assert parse_version(v_after_major) > parse_version(v_before_major)

    # Retiring an asset (including a 2.x asset) and a subsequent quiet release strictly increase across commits
    v_c1 = _pack_version([make_asset("s1", "2.0.0"), make_asset("s2", "1.0.2")], commit_count=1)
    v_c2_retire = _pack_version([make_asset("s2", "1.0.2")], commit_count=2)
    v_c3_quiet = _pack_version([make_asset("s2", "1.0.2")], commit_count=3)
    assert parse_version(v_c1) < parse_version(v_c2_retire) < parse_version(v_c3_quiet)



