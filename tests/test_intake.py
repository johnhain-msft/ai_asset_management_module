import base64
import json
import re
import subprocess
import threading
import time
from pathlib import Path

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from aiam.catalog import Catalog
from aiam.config import load_governance, load_schema
from aiam.destinations import marketplace, prompt_gallery
from aiam.governance import assess_changes
from aiam.intake import SubmissionRejected, SubmissionStore, prepare_change, submit
from aiam.intake.core import ProposedChange
from aiam.intake.drift_capture import capture_drift
from aiam.intake.providers import GitHubApp, GitHubProvider, LocalGitProvider, ProviderError, make_provider
from aiam.intake.server import CSP, IntakeApp, make_server
from aiam.release import build_release
from aiam.repo import GitRefSource, WorktreeSource
from aiam.validate import validate_repo
from conftest import REPO, move_codeowners

EMAIL = "pat.contributor@example.com"


def new_prompt(**over) -> dict:
    sub = {
        "kind": "prompt",
        "title": "Summarise a support ticket",
        "purpose": "Gives support agents a three-line summary of a long ticket thread.",
        "display_prompt": "Summarise this ticket thread in three lines.",
        "audience": "customer-success",
        "domain": "customer-success",
        "content": "Summarise the ticket thread below in three lines: problem, what was tried, next step.\n\n{{ticket}}",
        "example_input": "Customer cannot sign in after a password reset; cleared cache; still failing.",
        "expected_output": "Problem: sign-in fails after reset. Tried: cache clear. Next: check account lock.",
        "contributor": {"name": "Pat Contributor", "email": EMAIL, "github": "patc"},
    }
    sub.update(over)
    return sub


def improvement(lib, **over) -> dict:
    content = lib.read("assets/prompts/meeting-recap/prompt.md").replace("Action items", "Action items (owner first)")
    sub = {
        "submission_type": "improvement",
        "asset_id": "meeting-recap",
        "kind": "prompt",
        "title": "Meeting recap and action items",
        "purpose": "Turns raw meeting notes into a short recap with a summary, the decisions made, and owned action items.",
        "audience": "all-employees",
        "domain": "customer-success",
        "content": content,
        "change_summary": "Put the owner first in each action item.",
        "contributor": {"name": "Sam Seller", "email": EMAIL},
    }
    sub.update(over)
    return sub


def prepare(lib, sub):
    base = Catalog.load(GitRefSource(lib.root, "main"))
    return prepare_change(sub, base, load_governance(lib.root), lib.root)


def branches(lib) -> set[str]:
    return set(lib.git("for-each-ref", "--format=%(refname:short)", "refs/heads").split())


def fake_secret() -> str:
    return "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


# --- preparing the change ---------------------------------------------------------------


def test_new_prompt_becomes_a_complete_asset(lib):
    change = prepare(lib, new_prompt())
    root = "assets/prompts/summarise-a-support-ticket"
    assert set(change.files) == {f"{root}/asset.yaml", f"{root}/prompt.md", f"{root}/evals.yaml", ".github/CODEOWNERS"}
    assert (change.change, change.version) == ("new", "1.0.0")
    assert change.branch.startswith("intake/summarise-a-support-ticket-")
    manifest = change.files[f"{root}/asset.yaml"].decode()
    assert "surfaces: [m365-prompt-gallery]" in manifest and "capabilities: []" in manifest
    assert "via: teams-intake" in manifest and "github: patc" in manifest
    assert re.search(r'^    date: "\d{4}-\d{2}-\d{2}"$', manifest, re.M), "changelog dates are double-quoted like the library's"
    evals = change.files[f"{root}/evals.yaml"].decode()
    assert "contributed-example" in evals and "no-input-provided" in evals
    assert f"/{root}/ @platform-admin" in change.files[".github/CODEOWNERS"].decode()
    for data in change.files.values():
        assert EMAIL.encode() not in data
    assert EMAIL not in change.pr_body


def test_title_collision_gets_a_unique_id(lib):
    change = prepare(lib, new_prompt(title="Meeting recap", display_prompt="Recap my meeting."))
    assert change.asset_id == "meeting-recap-2"


def test_improvement_is_a_minimal_minor_bump(lib):
    change = prepare(lib, improvement(lib))
    assert (change.change, change.version) == ("improvement", "1.1.0")
    old = lib.read("assets/prompts/meeting-recap/asset.yaml").splitlines()
    new = change.files["assets/prompts/meeting-recap/asset.yaml"].decode().splitlines()
    removed = [line for line in old if line not in new]
    added = [line for line in new if line not in old]
    assert removed == ["version: 1.0.0"]
    assert added[0] == "version: 1.1.0"
    assert "  - name: Sam Seller" in added and "    summary: Put the owner first in each action item." in added
    assert any(re.fullmatch(r'    date: "\d{4}-\d{2}-\d{2}"', line) for line in added)
    assert ".github/CODEOWNERS" not in change.files
    assert "owner first" in change.files["assets/prompts/meeting-recap/prompt.md"].decode()


@pytest.mark.parametrize(
    "over, code",
    [
        ({"content": "Use token " + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + " to call the API."}, "secret-github-token"),
        ({"display_prompt": None}, "submission-schema"),
        ({"domain": "legal"}, "unknown-domain"),
        ({"audience": "everyone-on-earth"}, None),
        ({"capabilities": ["web-search"]}, "submission-schema"),
    ],
)
def test_bad_submissions_are_rejected(lib, over, code):
    sub = {k: v for k, v in new_prompt(**over).items() if v is not None}
    with pytest.raises(SubmissionRejected) as exc:
        prepare(lib, sub)
    codes = {p["code"] for p in exc.value.problems}
    assert code in codes if code else codes


@pytest.mark.parametrize(
    "over, code",
    [({"asset_id": "no-such-asset"}, "unknown-asset"), ({"kind": "agent"}, "kind-mismatch")],
)
def test_improvement_must_target_an_existing_asset_of_that_kind(lib, over, code):
    with pytest.raises(SubmissionRejected) as exc:
        prepare(lib, improvement(lib, **over))
    assert [p["code"] for p in exc.value.problems] == [code]


# --- policy.yaml decides where the generated CODEOWNERS file lives ------------------------


@pytest.mark.parametrize("path", ["CODEOWNERS", "docs/CODEOWNERS"])
def test_a_new_asset_regenerates_codeowners_where_policy_keeps_it(lib, path):
    move_codeowners(lib, path)
    change = prepare(lib, new_prompt())
    root = "assets/prompts/summarise-a-support-ticket"
    assert set(change.files) == {f"{root}/asset.yaml", f"{root}/prompt.md", f"{root}/evals.yaml", path}
    assert change.codeowners_path == path
    assert f"/{root}/ @platform-admin" in change.files[path].decode()


def test_the_change_for_a_moved_codeowners_file_validates_and_needs_no_security_review(lib):
    # What CI judges once the change is a PR: CODEOWNERS must still match owners.yaml and the assets,
    # and the file it was regenerated in must not read as a change to the governance paths.
    move_codeowners(lib, "CODEOWNERS")
    change = prepare(lib, new_prompt())
    for path, data in change.files.items():
        lib.write(path, data.decode())
    assert [f for f in validate_repo(lib.root, "main") if f.severity == "error"] == []
    assessments = assess_changes(
        Catalog.load(GitRefSource(lib.root, "main")), Catalog.load(WorktreeSource(lib.root)), load_governance(lib.root, "main"), list(change.files)
    )
    assert [t for a in assessments for t in a.triggers] == []
    assert not (lib.root / ".github" / "CODEOWNERS").exists()


def test_the_pr_for_a_moved_codeowners_file_updates_that_file(lib, tmp_path):
    move_codeowners(lib, "CODEOWNERS")
    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")
    record = submit(new_prompt(), provider, lib.root, SubmissionStore(tmp_path / "state"))
    assert record["status"] == "pr-opened"
    changed = lib.git("diff", "--name-only", "main", provider.get_pr(record["pr"]["number"])["head"]).split()
    assert "CODEOWNERS" in changed and ".github/CODEOWNERS" not in changed


# --- local git provider -----------------------------------------------------------------


def test_rejected_secret_never_reaches_git(lib, tmp_path):
    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")
    before = (branches(lib), lib.git("count-objects", "-v"))
    record = submit(new_prompt(content="key: " + fake_secret() + " for the ticket system"), provider, lib.root, SubmissionStore(tmp_path / "state"))
    assert record["status"] == "rejected"
    assert (branches(lib), lib.git("count-objects", "-v")) == before
    assert fake_secret() not in json.dumps(record)


def test_pr_is_built_without_touching_the_worktree(lib, tmp_path):
    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")
    store = SubmissionStore(tmp_path / "state")
    record = submit(improvement(lib), provider, lib.root, store)
    assert record["status"] == "pr-opened"
    assert lib.git("status", "--porcelain") == ""
    assert lib.git("rev-parse", "--abbrev-ref", "HEAD").strip() == "main"
    pr = provider.get_pr(record["pr"]["number"])
    assert pr["draft"] is True
    changed = lib.git("diff", "--name-only", "main", pr["head"]).split()
    assert changed == ["assets/prompts/meeting-recap/asset.yaml", "assets/prompts/meeting-recap/prompt.md"]
    assert store.get(record["submission_id"])["contributor"]["email"] == EMAIL
    assert store.get("../../etc") is None


def test_merge_is_gated_like_github(lib, tmp_path):
    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")
    n = submit(improvement(lib), provider, lib.root, SubmissionStore(tmp_path / "state"))["pr"]["number"]
    with pytest.raises(ProviderError, match="draft"):
        provider.merge(n, "owner")
    provider.mark_ready(n)
    provider.record_check(n, "validate", "failure")
    with pytest.raises(ProviderError, match="failing checks: validate"):
        provider.merge(n, "owner")
    provider.record_check(n, "validate", "success")
    lib.write("scratch.txt", "x")
    lib.git("add", "scratch.txt")
    with pytest.raises(ProviderError, match="uncommitted"):
        provider.merge(n, "owner")
    lib.git("rm", "-q", "--cached", "scratch.txt")
    (lib.root / "scratch.txt").unlink()
    provider.merge(n, "owner")
    assert "version: 1.1.0" in lib.read("assets/prompts/meeting-recap/asset.yaml")
    assert provider.get_pr(n)["merged"] is True


def test_pr_is_built_on_the_base_it_was_computed_from(lib, tmp_path):
    # If main moves between reading the base and opening the PR, the PR must sit on the commit its
    # files were computed from. On the newer tree they would silently revert the newer commit.
    class MovingBase(LocalGitProvider):
        def load_base(self):
            catalog = super().load_base()
            lib.write("NOTES.md", "landed concurrently\n")
            lib.commit("concurrent change")
            return catalog

    validated = lib.git("rev-parse", "main").strip()
    provider = MovingBase(lib.root, state_dir=tmp_path / "state")
    record = submit(new_prompt(), provider, lib.root, SubmissionStore(tmp_path / "state"))
    pr = provider.get_pr(record["pr"]["number"])
    assert lib.git("rev-parse", "main").strip() != validated
    assert pr["base_sha"] == validated
    assert lib.git("rev-parse", pr["head"] + "^").strip() == validated


@pytest.mark.parametrize("path", [".github/workflows/release.yml", "governance/owners.yaml", "assets/skills/x/SKILL.md"])
def test_providers_refuse_paths_outside_assets(lib, tmp_path, path):
    change = ProposedChange("abc123abc123", "x", "prompt", "new", "1.0.0", "intake/x-abc123", {path: b"x"}, "t", "b")
    with pytest.raises(ProviderError):
        LocalGitProvider(lib.root, state_dir=tmp_path / "state").open_pr(change)
    assert "intake/x-abc123" not in branches(lib)


def test_the_local_provider_writes_the_codeowners_path_the_change_names(lib, tmp_path):
    files = {"CODEOWNERS": b"* @platform-admin\n"}
    change = ProposedChange("abc123abc123", "x", "prompt", "new", "1.0.0", "intake/x-abc123", files, "t", "b", codeowners_path="CODEOWNERS")
    LocalGitProvider(lib.root, state_dir=tmp_path / "state").open_pr(change)
    assert lib.git("diff", "--name-only", "main", "intake/x-abc123").split() == ["CODEOWNERS"]


@pytest.mark.parametrize("path, declared", [(".github/CODEOWNERS", "CODEOWNERS"), ("CODEOWNERS", ".github/CODEOWNERS"), (".github/workflows/CODEOWNERS", ".github/workflows/CODEOWNERS")])
def test_the_local_provider_refuses_any_codeowners_path_the_change_does_not_name(lib, tmp_path, path, declared):
    # Only the one path policy.yaml keeps CODEOWNERS at is writable; a stale default location is not,
    # and workflows stay off limits even when the policy points there.
    change = ProposedChange("abc123abc123", "x", "prompt", "new", "1.0.0", "intake/x-abc123", {path: b"x"}, "t", "b", codeowners_path=declared)
    with pytest.raises(ProviderError, match="refusing to write"):
        LocalGitProvider(lib.root, state_dir=tmp_path / "state").open_pr(change)
    assert "intake/x-abc123" not in branches(lib)


# --- GitHub App provider ----------------------------------------------------------------


@pytest.fixture(scope="module")
def rsa_key() -> tuple[str, object]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return pem, key.public_key()


class FakeGitHub:
    def __init__(self, public_key, draft_unsupported: bool = False, heads: list[str] | None = None):
        self.public_key = public_key
        self.draft_unsupported = draft_unsupported
        self.heads = list(heads or ["base-sha"])
        self.calls: list[tuple[str, str]] = []
        self.bodies: dict[str, list] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        body = json.loads(request.content) if request.content else None
        self.bodies.setdefault(path, []).append(body)
        auth = request.headers["Authorization"]
        if path.endswith("/access_tokens"):
            claims = jwt.decode(auth.removeprefix("Bearer "), self.public_key, algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
            assert claims["iss"] == "Iv1.client" and claims["exp"] - claims["iat"] == 600
            return httpx.Response(201, json={"token": "inst-token", "expires_at": "2099-01-01T00:00:00Z"})
        assert auth == "Bearer " + "inst-token"
        if path.endswith("/git/ref/heads/main"):
            # main moves on after each read when more than one head is queued
            sha = self.heads.pop(0) if len(self.heads) > 1 else self.heads[0]
            return httpx.Response(200, json={"object": {"sha": sha}})
        if "/git/commits/" in path:
            return httpx.Response(200, json={"tree": {"sha": path.rsplit("/", 1)[-1] + "-tree"}})
        if "/git/trees/" in path:
            entry = {"path": "assets/prompts/p/prompt.md", "type": "blob", "sha": "b1"}
            return httpx.Response(200, json={"tree": [entry, {"path": "README.md", "type": "blob", "sha": "b2"}], "truncated": False})
        if "/git/blobs/" in path:
            return httpx.Response(200, json={"content": base64.b64encode(b"hello").decode()})
        if path.endswith("/git/blobs"):
            return httpx.Response(201, json={"sha": f"blob-{len(self.bodies[path])}"})
        if path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "new-tree"})
        if path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "new-commit"})
        if path.endswith("/git/refs"):
            return httpx.Response(201, json={})
        if path.endswith("/dispatches"):
            return httpx.Response(204)
        if path.endswith("/pulls"):
            if body["draft"] and self.draft_unsupported:
                return httpx.Response(422, json={"message": "Draft pull requests are not supported in this repository."})
            return httpx.Response(201, json={"number": 7, "html_url": "https://github.com/o/r/pull/7", "state": "open", "draft": body["draft"]})
        return httpx.Response(404, json={"message": path})


def github_provider(rsa_key, fake) -> GitHubProvider:
    app = GitHubApp("Iv1.client", rsa_key[0], "42", "o/r", transport=httpx.MockTransport(fake))
    return GitHubProvider(app)


def a_change(base_sha: str | None = None) -> ProposedChange:
    files = {"assets/prompts/p/prompt.md": b"text\n", ".github/CODEOWNERS": b"* @o\n"}
    return ProposedChange("abc123abc123", "p", "prompt", "new", "1.0.0", "intake/p-abc123", files, "New prompt", "body", base_sha=base_sha)


def test_github_provider_creates_branch_commit_and_draft_pr(rsa_key):
    fake = FakeGitHub(rsa_key[1])
    pr = github_provider(rsa_key, fake).open_pr(a_change())
    assert pr["number"] == 7 and pr["draft"] is True and pr["head_sha"] == "new-commit"
    sequence = [c for c in fake.calls if c[0] == "POST"]
    assert [p.rsplit("/", 1)[-1] for _, p in sequence] == ["access_tokens", "blobs", "blobs", "trees", "commits", "refs", "pulls"]
    token_body = fake.bodies["/app/installations/42/access_tokens"][0]
    assert token_body == {"repositories": ["r"], "permissions": {"contents": "write", "pull_requests": "write", "checks": "read", "metadata": "read"}}
    tree = fake.bodies["/repos/o/r/git/trees"][0]
    assert tree["base_tree"] == "base-sha-tree" and {e["path"] for e in tree["tree"]} == {"assets/prompts/p/prompt.md", ".github/CODEOWNERS"}
    assert fake.bodies["/repos/o/r/git/refs"][0] == {"ref": "refs/heads/intake/p-abc123", "sha": "new-commit"}


def test_github_provider_writes_the_codeowners_path_the_change_names(rsa_key):
    change = a_change()
    change.files = {"assets/prompts/p/prompt.md": b"text\n", "CODEOWNERS": b"* @o\n"}
    change.codeowners_path = "CODEOWNERS"
    fake = FakeGitHub(rsa_key[1])
    github_provider(rsa_key, fake).open_pr(change)
    assert {e["path"] for e in fake.bodies["/repos/o/r/git/trees"][0]["tree"]} == {"assets/prompts/p/prompt.md", "CODEOWNERS"}


def test_github_provider_refuses_the_default_codeowners_path_once_policy_moved_it(rsa_key):
    change = a_change()  # carries .github/CODEOWNERS
    change.codeowners_path = "CODEOWNERS"
    fake = FakeGitHub(rsa_key[1])
    with pytest.raises(ProviderError, match="refusing to write .github/CODEOWNERS"):
        github_provider(rsa_key, fake).open_pr(change)
    assert fake.calls == []  # nothing reached GitHub


def test_github_provider_builds_on_the_base_it_read(rsa_key):
    fake = FakeGitHub(rsa_key[1], heads=["base-sha", "moved-sha"])
    provider = github_provider(rsa_key, fake)
    catalog = provider.load_base()
    provider.open_pr(a_change(base_sha=catalog.revision))
    assert catalog.revision == "base-sha"
    assert fake.bodies["/repos/o/r/git/commits"][0]["parents"] == ["base-sha"]
    assert fake.bodies["/repos/o/r/git/trees"][0]["base_tree"] == "base-sha-tree"
    assert sum(1 for _, p in fake.calls if "/git/ref/" in p) == 1


def test_github_provider_falls_back_when_drafts_are_unavailable(rsa_key):
    fake = FakeGitHub(rsa_key[1], draft_unsupported=True)
    pr = github_provider(rsa_key, fake).open_pr(a_change())
    assert pr["draft"] is False
    assert [b["draft"] for b in fake.bodies["/repos/o/r/pulls"]] == [True, False]


def test_github_provider_reads_only_assets_and_caches_its_token(rsa_key):
    fake = FakeGitHub(rsa_key[1])
    provider = github_provider(rsa_key, fake)
    catalog = provider.load_base()
    provider.load_base()
    assert [p for m, p in fake.calls if "blobs/" in p] == ["/repos/o/r/git/blobs/b1", "/repos/o/r/git/blobs/b1"]
    assert sum(1 for _, p in fake.calls if p.endswith("access_tokens")) == 1
    assert catalog.source_label == "o/r@main"


def test_github_provider_dispatches_a_payload_with_a_narrow_token(rsa_key):
    fake = FakeGitHub(rsa_key[1])
    provider = github_provider(rsa_key, fake)
    provider.load_base()

    provider.dispatch("aiam-deploy", {"release": "r20261101-abcdef0", "destination": "m365-prompt-gallery"})

    assert fake.bodies["/repos/o/r/dispatches"] == [
        {"event_type": "aiam-deploy", "client_payload": {"release": "r20261101-abcdef0", "destination": "m365-prompt-gallery"}}
    ]
    assert fake.bodies["/app/installations/42/access_tokens"][1] == {
        "repositories": ["r"],
        "permissions": {"contents": "write"},
    }


def _optional_subcommand_module(monkeypatch, name: str, command: str):
    """Make `aiam.<name>` importable, with one `register(sub)` that adds `command`."""
    import sys
    import types

    module = types.ModuleType(f"aiam.{name}")

    def register(sub):
        sub.add_parser(command).set_defaults(func=lambda args: 0)

    module.register = register
    monkeypatch.setitem(sys.modules, f"aiam.{name}", module)


@pytest.mark.parametrize("name, command", [("reconcile", "reconcile"), ("sdlc_preset", "sdlc-preset")])
def test_parser_registers_an_optional_subcommand_module_when_it_exists(monkeypatch, name, command):
    from aiam.cli import build_parser

    _optional_subcommand_module(monkeypatch, name, command)
    assert build_parser().parse_args([command]).cmd == command


@pytest.mark.parametrize("name, command", [("reconcile", "reconcile"), ("sdlc_preset", "sdlc-preset")])
def test_parser_works_without_an_optional_subcommand_module(monkeypatch, capsys, name, command):
    import sys

    from aiam.cli import build_parser

    monkeypatch.setitem(sys.modules, f"aiam.{name}", None)  # the import machinery reports the module as absent
    parser = build_parser()
    assert parser.parse_args(["validate"]).cmd == "validate"
    with pytest.raises(SystemExit):
        parser.parse_args([command])
    assert "invalid choice" in capsys.readouterr().err


def test_parser_does_not_hide_an_optional_module_that_fails_to_import(monkeypatch):
    import importlib.abc
    import importlib.machinery
    import sys

    from aiam.cli import build_parser

    class BrokenModule(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def find_spec(self, fullname, path, target=None):
            return importlib.machinery.ModuleSpec(fullname, self) if fullname == "aiam.reconcile" else None

        def create_module(self, spec):
            return None

        def exec_module(self, module):
            raise ModuleNotFoundError("No module named 'a_dependency'", name="a_dependency")

    monkeypatch.delitem(sys.modules, "aiam.reconcile", raising=False)
    monkeypatch.setattr(sys, "meta_path", [BrokenModule(), *sys.meta_path])
    with pytest.raises(ModuleNotFoundError, match="a_dependency"):
        build_parser()


def test_release_dispatch_command_uses_the_app_without_a_ref(lib, rsa_key, monkeypatch):
    from aiam.cli import build_parser

    fake = FakeGitHub(rsa_key[1])
    provider = github_provider(rsa_key, fake)
    monkeypatch.setattr("aiam.intake.providers.make_provider", lambda _: provider)
    monkeypatch.setenv("AIAM_GH_APP_CLIENT_ID", "Iv1.client")
    monkeypatch.setenv("AIAM_GH_APP_INSTALLATION_ID", "42")
    monkeypatch.setenv("AIAM_GH_REPOSITORY", "o/r")
    monkeypatch.setenv("AIAM_GH_APP_PRIVATE_KEY", rsa_key[0])

    args = build_parser().parse_args(["--root", str(lib.root), "release", "dispatch", "--release", "r20261101-abcdef0", "--destination", "m365-prompt-gallery"])

    assert args.func(args) == 0
    assert fake.bodies["/repos/o/r/dispatches"] == [
        {
            "event_type": "aiam-deploy",
            "client_payload": {
                "release": "r20261101-abcdef0",
                "destination": "m365-prompt-gallery",
                "overwrite_drift": False,
            },
        }
    ]


def _workflows_dir(lib) -> Path:
    """Where the deploy and release workflows of a library like `lib` come from.

    With a reconciler (`aiam reconcile`), they are rendered from the library's governance into
    `lib`. A build without one has only the checked-in copies under examples/.
    """
    try:
        import aiam.reconcile  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name != "aiam.reconcile":
            raise
        return REPO / "examples" / ".github" / "workflows"
    from aiam.cli import main

    assert main(["--root", str(lib.root), "reconcile"]) == 0
    return lib.root / ".github" / "workflows"


def test_deployment_workflow_has_only_the_fixed_repository_dispatch_trigger(lib):
    from ruamel.yaml import YAML

    workflows = _workflows_dir(lib)
    load = YAML(typ="safe").load
    deploy_text = (workflows / "deploy.yml").read_text(encoding="utf-8")
    deploy = load(deploy_text)
    release = load((workflows / "release.yml").read_text(encoding="utf-8"))

    assert deploy["on"] == {"repository_dispatch": {"types": ["aiam-deploy"]}}
    assert "workflow_dispatch" not in release["on"]

    release_steps = "\n".join(s.get("run", "") for s in release["jobs"]["build"]["steps"])
    assert "aiam release dispatch" in release_steps
    for dest in ("github-copilot-marketplace", "m365-copilot-agent", "m365-cowork-plugin"):
        assert dest in release_steps

    deploy_steps = "\n".join(s.get("run", "") for s in deploy["jobs"]["deploy"]["steps"])
    assert "M365_REFRESH_TOKEN" in deploy_text
    assert "M365_REFRESH_TOKEN" not in "\n".join(str(s.get("env", "")) for s in deploy["jobs"]["plan"]["steps"])
    assert '--destination "$DEST" --apply' in deploy_steps


def test_make_provider_defaults_to_local(lib):
    assert isinstance(make_provider(lib.root, {}), LocalGitProvider)


# --- HTTP surface -----------------------------------------------------------------------


@pytest.fixture
def app(lib, tmp_path):
    return IntakeApp(lib.root, LocalGitProvider(lib.root, state_dir=tmp_path / "state"), SubmissionStore(tmp_path / "state"))


def post(app, sub, **headers):
    status, _, body, _ = app.handle("POST", "/api/submissions", {"content-type": "application/json", **headers}, json.dumps(sub).encode())
    return status, json.loads(body)


def test_form_is_served_with_a_strict_csp(app):
    status, ctype, body, extra = app.handle("GET", "/", {}, b"")
    assert status == 200 and ctype.startswith("text/html") and extra["Content-Security-Policy"] == CSP
    assert b"<script src=\"app.js\"" in body or b"app.js" in body


def test_submission_round_trip_never_returns_email(app):
    status, record = post(app, new_prompt())
    assert status == 201 and record["status"] == "pr-opened"
    assert "email" not in record["contributor"]
    status, _, body, _ = app.handle("GET", f"/api/submissions/{record['submission_id']}", {}, b"")
    out = json.loads(body)
    assert status == 200 and out["pr_status"]["draft"] is True and EMAIL not in body.decode()


def test_rejection_is_422_with_problems(app):
    status, record = post(app, new_prompt(content="call " + fake_secret()))
    assert status == 422 and record["problems"][0]["code"] == "secret-github-token"


@pytest.mark.parametrize(
    "method, path, headers, body, status",
    [
        ("POST", "/api/submissions", {"content-type": "text/plain"}, b"{}", 415),
        ("POST", "/api/submissions", {"content-type": "application/json"}, b"{nope", 400),
        ("POST", "/api/submissions", {"content-type": "application/json"}, b"[]", 400),
        ("GET", "/api/assets/no-such-asset", {}, b"", 404),
        ("GET", "/api/assets/release-notes-writer", {}, b"", 404),
        ("GET", "/api/submissions/..%2f..%2fx", {}, b"", 404),
        ("DELETE", "/api/options", {}, b"", 405),
    ],
)
def test_bad_requests(app, method, path, headers, body, status):
    assert app.handle(method, path, headers, body)[0] == status


def test_asset_prefill_returns_current_content(app):
    status, _, body, _ = app.handle("GET", "/api/assets/meeting-recap", {}, b"")
    data = json.loads(body)
    assert status == 200 and data["version"] == "1.0.0" and data["display_prompt"].startswith("Turn my meeting notes")
    options = json.loads(app.handle("GET", "/api/options", {}, b"")[2])
    assert "customer-success" in options["audiences"]
    assert {a["id"] for a in options["assets"]} == {"meeting-recap", "customer-email-reply", "travel-policy-advisor", "pr-review-coach"}  # skills excluded


def test_form_prefill_ignores_a_stale_asset_response(lib, tmp_path):
    """Choosing an asset while an earlier choice's prefill is in flight must not let the late response win."""
    sync_api = pytest.importorskip("playwright.sync_api")

    class SlowApp(IntakeApp):
        def handle(self, method, path, headers, body):
            if path.startswith("/api/assets/") and path != "/api/assets/meeting-recap":
                time.sleep(1.0)
            return super().handle(method, path, headers, body)

    server = make_server(SlowApp(lib.root, LocalGitProvider(lib.root, state_dir=tmp_path / "s"), SubmissionStore(tmp_path / "s")), "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_api.sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except sync_api.Error as exc:
                pytest.skip(f"Playwright's Chromium is not installed: {exc}")
            page = browser.new_page()
            page.goto(f"http://127.0.0.1:{server.server_address[1]}/")
            page.wait_for_selector("#domain option", state="attached")
            page.select_option("#submission_type", "improvement")  # prefills the first listed prompt, slowly
            page.select_option("#asset_id", "meeting-recap")
            sync_api.expect(page.locator("#content")).to_have_value(re.compile("Action items"))
            page.wait_for_timeout(1500)  # the slow, stale response arrives in this window
            assert page.input_value("#title") == "Meeting recap and action items"
            assert "Action items" in page.input_value("#content")
            browser.close()
    finally:
        server.shutdown()


def test_api_key_is_enforced_when_set(lib, tmp_path):
    keyed = IntakeApp(lib.root, LocalGitProvider(lib.root, state_dir=tmp_path / "s"), SubmissionStore(tmp_path / "s"), api_key="k3y")
    assert keyed.handle("GET", "/api/options", {}, b"")[0] == 401
    assert keyed.handle("GET", "/api/options", {"x-api-key": "wrong"}, b"")[0] == 401
    assert keyed.handle("GET", "/api/options", {"x-api-key": "k3y"}, b"")[0] == 200
    assert keyed.handle("GET", "/healthz", {}, b"")[0] == 200


def test_public_bind_requires_an_api_key(app):
    with pytest.raises(ValueError, match="loopback"):
        make_server(app, "0.0.0.0", 0)


# --- capturing production edits ---------------------------------------------------------


def _published_marketplace(release, tmp_path):
    target = tmp_path / "marketplace"
    target.mkdir()
    for args in (["init", "-q", "-b", "publish"], ["config", "user.email", "x@example.com"], ["config", "user.name", "x"]):
        subprocess.run(["git", "-C", str(target), *args], check=True)
    marketplace.apply(release, marketplace.plan(release, {"target": str(target)}), {"target": str(target)})
    return target


def test_admin_edit_in_production_comes_back_as_a_pr(lib, tmp_path):
    release = build_release(lib.root, tmp_path / "dist")
    rows = prompt_gallery.read_csv(release.artifact_path(prompt_gallery.CATALOG))
    rows[0]["Prompt Text"] += "\nAlways offer a follow-up call."
    rows.append({**rows[1], "Title": "Admin's own prompt"})
    export = tmp_path / "export.csv"
    export.write_bytes(prompt_gallery.to_csv(rows))
    check = prompt_gallery.drift(release, {"export": str(export)})

    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")
    lines = list(capture_drift(lib.root, release, check, provider, SubmissionStore(tmp_path / "state")))
    assert re.match(r"customer-email-reply: captured as PR #1 .* -> \d+\.\d+\.0$", lines[0])
    assert "unmanaged prompt 'Admin's own prompt'" in lines[1]
    pr = provider.get_pr(1)
    text = subprocess.run(["git", "-C", str(lib.root), "show", f"{pr['head']}:assets/prompts/customer-email-reply/prompt.md"], capture_output=True, text=True, check=True).stdout
    assert "Always offer a follow-up call." in text
    manifest = subprocess.run(["git", "-C", str(lib.root), "show", f"{pr['head']}:assets/prompts/customer-email-reply/asset.yaml"], capture_output=True, text=True, check=True).stdout
    assert "via: drift-capture" in manifest


def test_marketplace_agent_edit_comes_back_as_a_pr(lib, tmp_path):
    release = build_release(lib.root, tmp_path / "dist")
    target = _published_marketplace(release, tmp_path)
    agent_path = target / "plugins/pr-review-coach/agents/pr-review-coach.agent.md"
    text = agent_path.read_text(encoding="utf-8")
    agent_path.write_text(text + "\nUse a short checklist in the final answer.\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(target), "commit", "-q", "-m", "admin edit"], check=True)
    check = marketplace.drift(release, {"target": str(target)})

    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")
    lines = list(capture_drift(lib.root, release, check, provider, SubmissionStore(tmp_path / "state"), target=target))

    assert "pr-review-coach: captured as PR #1" in lines[0]
    pr = provider.get_pr(1)
    instructions = subprocess.run(
        ["git", "-C", str(lib.root), "show", f"{pr['head']}:assets/agents/pr-review-coach/instructions.md"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "Use a short checklist in the final answer." in instructions


def test_marketplace_agent_metadata_edit_is_not_auto_captured(lib, tmp_path):
    release = build_release(lib.root, tmp_path / "dist")
    target = _published_marketplace(release, tmp_path)
    agent_path = target / "plugins/pr-review-coach/agents/pr-review-coach.agent.md"
    text = agent_path.read_text(encoding="utf-8")
    assert "tools:\n- read\n- search" in text
    agent_path.write_text(text.replace("tools:\n- read\n- search", "tools:\n- read\n- search\n- web", 1), encoding="utf-8")
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(target), "commit", "-q", "-m", "admin adds web tool"], check=True)
    check = marketplace.drift(release, {"target": str(target)})
    provider = LocalGitProvider(lib.root, state_dir=tmp_path / "state")

    lines = list(capture_drift(lib.root, release, check, provider, SubmissionStore(tmp_path / "state"), target=target))

    assert "generated agent metadata changed" in lines[0]
    assert provider.list_prs() == []


def test_drift_json_capture_keeps_stdout_valid_json(lib, tmp_path, capsys, monkeypatch):
    from aiam.cli import main

    release = build_release(lib.root, tmp_path / "dist")
    target = _published_marketplace(release, tmp_path)
    agent_path = target / "plugins/pr-review-coach/agents/pr-review-coach.agent.md"
    agent_path.write_text(agent_path.read_text(encoding="utf-8") + "\nAdd a short summary.\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(target), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(target), "commit", "-q", "-m", "edit"], check=True)
    monkeypatch.setenv("AIAM_INTAKE_STATE", str(tmp_path / "state"))

    rc = main(
        [
            "--root",
            str(lib.root),
            "drift",
            "--release",
            str(release.dir),
            "--destination",
            "github-copilot-marketplace",
            "--target",
            str(target),
            "--format",
            "json",
            "--capture",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    parsed = json.loads(captured.out)
    assert parsed["status"] == "drift"
    assert "pr-review-coach: captured as PR #1" in captured.err



# --- Teams Adaptive Card ----------------------------------------------------------------

CARD = REPO / "examples" / "integrations" / "teams" / "submission-card.json"


def card_inputs() -> dict[str, dict]:
    card = json.loads(CARD.read_text(encoding="utf-8"))
    return {el["id"]: el for el in card["body"] if el["type"].startswith("Input.")}


def test_card_inputs_match_the_submission_schema(lib):
    schema = load_schema(lib.root, "submission")
    props = schema["properties"]
    inputs = card_inputs()
    assert set(inputs) <= set(props)
    assert set(schema["required"]) - {"contributor"} <= set(inputs)  # the flow adds the contributor
    for name, el in inputs.items():
        if "maxLength" in props[name] and el["type"] == "Input.Text":
            assert el.get("maxLength") == props[name]["maxLength"], name
        if "enum" in props[name]:
            assert {c["value"] for c in el["choices"]} == set(props[name]["enum"]), name
    gov = load_governance(REPO / "examples")
    assert [c["value"] for c in inputs["audience"]["choices"]] == list(gov.policy["audiences"])
    assert {c["value"] for c in inputs["domain"]["choices"]} == set(gov.owners["domains"])
    action = json.loads(CARD.read_text(encoding="utf-8"))["actions"][0]
    assert set(action["data"]) <= set(props)


def test_blank_card_answers_are_dropped_before_validation(lib):
    card_response = {name: "" for name in card_inputs()}
    card_response.update(new_prompt(contributor={"name": "Pat"}))
    card_response.update({"submission_type": "new", "asset_id": "", "short_description": "  ", "title": "  Summarise a support ticket  "})
    change = prepare(lib, card_response)
    assert change.asset_id == "summarise-a-support-ticket"
    assert "short_description" not in change.files["assets/prompts/summarise-a-support-ticket/asset.yaml"].decode()

