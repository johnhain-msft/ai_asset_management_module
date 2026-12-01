"""Where proposed changes become pull requests.

LocalGitProvider  writes a real branch and commit into a local repository with git plumbing
                  (never touching the worktree) and keeps PR records in a state directory.
                  Used for development, tests and the recorded demo.
GitHubProvider    a narrowly scoped GitHub App: installation token limited to one repository
                  and contents/pull-requests write, Git Data API commit, then a draft PR.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from ..catalog import Catalog
from ..repo import GitRefSource, RepoError, Source, git
from .core import ALLOWED_PATH, ProposedChange

API_VERSION = "2022-11-28"
APP_PERMISSIONS = {"contents": "write", "pull_requests": "write", "checks": "read", "metadata": "read"}


class ProviderError(RuntimeError):
    pass


def _check_paths(change: ProposedChange) -> None:
    for path in change.files:
        if path.startswith(".github/workflows/") or not (path == change.codeowners_path or ALLOWED_PATH.match(path)):
            raise ProviderError(f"refusing to write {path}: intake may only change asset directories and CODEOWNERS")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class MemorySource(Source):
    def __init__(self, files: dict[str, bytes], label: str):
        self.files = files
        self.label = label

    def list_files(self, prefix: str) -> list[str]:
        prefix = prefix.rstrip("/") + "/"
        return sorted(p for p in self.files if p.startswith(prefix))

    def read_bytes(self, path: str) -> bytes:
        return self.files[path]

    def exists(self, path: str) -> bool:
        return path in self.files


class LocalGitProvider:
    name = "local-git"

    def __init__(self, root: Path, base: str = "main", state_dir: Path | None = None):
        self.root = root
        self.base = base
        self.state_dir = state_dir or root / ".intake-state"

    # -- reading ---------------------------------------------------------------------
    def load_base(self) -> Catalog:
        sha = git(self.root, "rev-parse", "--verify", f"{self.base}^{{commit}}").strip()
        catalog = Catalog.load(GitRefSource(self.root, sha))
        catalog.source_label, catalog.revision = self.base, sha
        return catalog

    # -- writing ---------------------------------------------------------------------
    def _git_env(self, index: str) -> dict[str, str]:
        return {
            **os.environ,
            "GIT_INDEX_FILE": index,
            "GIT_AUTHOR_NAME": "aiam intake",
            "GIT_AUTHOR_EMAIL": "aiam-intake@users.noreply.github.com",
            "GIT_COMMITTER_NAME": "aiam intake",
            "GIT_COMMITTER_EMAIL": "aiam-intake@users.noreply.github.com",
        }

    def _run(self, env: dict[str, str], *args: str, data: bytes | None = None) -> str:
        proc = subprocess.run(["git", "-C", str(self.root), *args], input=data, capture_output=True, env=env)
        if proc.returncode != 0:
            raise ProviderError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
        return proc.stdout.decode().strip()

    def open_pr(self, change: ProposedChange) -> dict[str, Any]:
        _check_paths(change)
        if git(self.root, "rev-parse", "--verify", "--quiet", f"refs/heads/{change.branch}", check=False).strip():
            raise ProviderError(f"branch {change.branch} already exists")
        base_sha = change.base_sha or git(self.root, "rev-parse", self.base).strip()
        with tempfile.TemporaryDirectory(prefix="aiam-index-") as tmp:
            env = self._git_env(str(Path(tmp) / "index"))
            self._run(env, "read-tree", base_sha)
            for path, data in sorted(change.files.items()):
                blob = self._run(env, "hash-object", "-w", "--stdin", data=data)
                self._run(env, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
            tree = self._run(env, "write-tree")
            commit = self._run(env, "commit-tree", tree, "-p", base_sha, "-m", change.pr_title)
            self._run(env, "update-ref", f"refs/heads/{change.branch}", commit)
        number = self._next_number()
        pr = {
            "number": number,
            "url": f"local://{self.root.name}/pull/{number}",
            "title": change.pr_title,
            "body": change.pr_body,
            "head": change.branch,
            "base": self.base,
            "base_sha": base_sha,
            "head_sha": commit,
            "state": "open",
            "draft": True,
            "merged": False,
            "created_at": _now(),
            "asset_id": change.asset_id,
            "submission_id": change.submission_id,
            "checks": [],
            "reviews": [],
        }
        self._save_pr(pr)
        return pr

    # -- PR records (stand-in for GitHub's PR objects) ----------------------------------
    def _pr_path(self, number: int) -> Path:
        return self.state_dir / "prs" / f"{number}.json"

    def _next_number(self) -> int:
        existing = [int(p.stem) for p in (self.state_dir / "prs").glob("*.json")] if (self.state_dir / "prs").exists() else []
        return max(existing, default=0) + 1

    def _save_pr(self, pr: dict[str, Any]) -> None:
        path = self._pr_path(pr["number"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(pr, indent=2) + "\n", encoding="utf-8")

    def get_pr(self, number: int) -> dict[str, Any]:
        path = self._pr_path(number)
        if not path.is_file():
            raise ProviderError(f"no pull request #{number}")
        return json.loads(path.read_text(encoding="utf-8"))

    def list_prs(self) -> list[dict[str, Any]]:
        d = self.state_dir / "prs"
        return sorted((json.loads(p.read_text(encoding="utf-8")) for p in d.glob("*.json")), key=lambda p: p["number"]) if d.exists() else []

    def status(self, number: int) -> dict[str, Any]:
        pr = self.get_pr(number)
        return {k: pr[k] for k in ("number", "url", "state", "draft", "merged", "head_sha", "checks")}

    def record_check(self, number: int, name: str, conclusion: str, summary: str = "") -> None:
        pr = self.get_pr(number)
        pr["checks"] = [c for c in pr["checks"] if c["name"] != name] + [{"name": name, "status": "completed", "conclusion": conclusion, "summary": summary}]
        self._save_pr(pr)

    def record_review(self, number: int, login: str, state: str) -> None:
        pr = self.get_pr(number)
        pr["reviews"].append({"user": {"login": login}, "state": state, "commit_id": pr["head_sha"], "submitted_at": _now()})
        self._save_pr(pr)

    def mark_ready(self, number: int) -> None:
        pr = self.get_pr(number)
        pr["draft"] = False
        self._save_pr(pr)

    def merge(self, number: int, merged_by: str) -> str:
        """Merge like GitHub's merge button: requires a non-draft PR, the base branch checked out and clean."""
        pr = self.get_pr(number)
        if pr["state"] != "open" or pr["draft"]:
            raise ProviderError(f"PR #{number} is {'a draft' if pr['draft'] else pr['state']}; mark it ready and approve it first")
        failed = [c["name"] for c in pr["checks"] if c["conclusion"] != "success"]
        if failed:
            raise ProviderError(f"PR #{number} has failing checks: {', '.join(failed)}")
        if git(self.root, "rev-parse", "--abbrev-ref", "HEAD").strip() != self.base:
            raise ProviderError(f"check out {self.base} before merging")
        if git(self.root, "status", "--porcelain", "--untracked-files=no").strip():
            raise ProviderError("the worktree has uncommitted changes")
        try:
            git(self.root, "-c", "user.name=aiam merge", "-c", "user.email=aiam-merge@users.noreply.github.com",
                "merge", "--no-ff", "-m", f"Merge pull request #{number} from {pr['head']}\n\n{pr['title']}\n\nMerged by {merged_by}.", pr["head"])
        except RepoError as exc:
            git(self.root, "merge", "--abort", check=False)
            raise ProviderError(str(exc)) from exc
        pr.update(state="closed", merged=True, merged_by=merged_by, merge_commit=git(self.root, "rev-parse", "HEAD").strip(), merged_at=_now())
        self._save_pr(pr)
        return pr["merge_commit"]


class GitHubApp:
    """Mint short-lived, repository-scoped installation tokens for a GitHub App."""

    def __init__(self, client_id: str, private_key: str, installation_id: str, repository: str,
                 api_url: str = "https://api.github.com", transport: httpx.BaseTransport | None = None, clock=time.time):
        self.client_id = client_id
        self.private_key = private_key
        self.installation_id = installation_id
        self.repository = repository
        self.api_url = api_url.rstrip("/")
        self.transport = transport
        self.clock = clock
        self._token: str | None = None
        self._token_permissions: dict[str, str] | None = None
        self._expires = 0.0

    def app_jwt(self) -> str:
        import jwt

        now = int(self.clock())
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.client_id}, self.private_key, algorithm="RS256")

    def token(self, permissions: dict[str, str] | None = None) -> str:
        requested = dict(APP_PERMISSIONS if permissions is None else permissions)
        if self._token and self._token_permissions == requested and self._expires - 300 > self.clock():
            return self._token
        with httpx.Client(base_url=self.api_url, transport=self.transport, timeout=30) as http:
            resp = http.post(
                f"/app/installations/{self.installation_id}/access_tokens",
                headers={"Authorization": "Bearer " + self.app_jwt(), "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION},
                json={"repositories": [self.repository.split("/", 1)[1]], "permissions": requested},
            )
        if resp.status_code != 201:
            raise ProviderError(f"GitHub App token request failed ({resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        self._token = data["token"]
        self._token_permissions = requested
        self._expires = datetime.fromisoformat(data["expires_at"].replace("Z", "+00:00")).timestamp()
        return self._token


class GitHubProvider:
    name = "github-app"

    def __init__(self, app: GitHubApp, base: str = "main"):
        self.app = app
        self.repo = app.repository
        self.base = base

    def _http(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.app.api_url,
            transport=self.app.transport,
            timeout=30,
            headers={"Authorization": "Bearer " + self.app.token(), "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION},
        )

    def dispatch(self, event_type: str, payload: dict[str, Any]) -> None:
        """Send a repository_dispatch event using a repository-scoped, contents-only token."""
        token = self.app.token({"contents": "write"})
        with httpx.Client(
            base_url=self.app.api_url,
            transport=self.app.transport,
            timeout=30,
            headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION},
        ) as http:
            self._ok(http.post(f"/repos/{self.repo}/dispatches", json={"event_type": event_type, "client_payload": payload}), 204)

    @staticmethod
    def _ok(resp: httpx.Response, *codes: int) -> dict[str, Any]:
        if resp.status_code not in codes:
            raise ProviderError(f"GitHub {resp.request.method} {resp.request.url.path} returned {resp.status_code}: {resp.text[:300]}")
        return resp.json() if resp.content else {}

    def load_base(self) -> Catalog:
        with self._http() as http:
            base_sha = self._ok(http.get(f"/repos/{self.repo}/git/ref/heads/{self.base}"), 200)["object"]["sha"]
            tree = self._ok(http.get(f"/repos/{self.repo}/git/trees/{base_sha}", params={"recursive": "1"}), 200)
            if tree.get("truncated"):
                raise ProviderError("repository tree too large to read in one request")
            files = {}
            for entry in tree["tree"]:
                if entry["type"] == "blob" and entry["path"].startswith("assets/"):
                    blob = self._ok(http.get(f"/repos/{self.repo}/git/blobs/{entry['sha']}"), 200)
                    files[entry["path"]] = base64.b64decode(blob["content"])
        catalog = Catalog.load(MemorySource(files, f"{self.repo}@{self.base}"))
        catalog.revision = base_sha
        return catalog

    def open_pr(self, change: ProposedChange) -> dict[str, Any]:
        _check_paths(change)
        r = self.repo
        with self._http() as http:
            base_sha = change.base_sha or self._ok(http.get(f"/repos/{r}/git/ref/heads/{self.base}"), 200)["object"]["sha"]
            base_tree = self._ok(http.get(f"/repos/{r}/git/commits/{base_sha}"), 200)["tree"]["sha"]
            entries = []
            for path, data in sorted(change.files.items()):
                blob = self._ok(http.post(f"/repos/{r}/git/blobs", json={"content": base64.b64encode(data).decode(), "encoding": "base64"}), 201)
                entries.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})
            tree = self._ok(http.post(f"/repos/{r}/git/trees", json={"base_tree": base_tree, "tree": entries}), 201)
            commit = self._ok(http.post(f"/repos/{r}/git/commits", json={"message": change.pr_title, "tree": tree["sha"], "parents": [base_sha]}), 201)
            self._ok(http.post(f"/repos/{r}/git/refs", json={"ref": f"refs/heads/{change.branch}", "sha": commit["sha"]}), 201)
            body = {"title": change.pr_title, "head": change.branch, "base": self.base, "body": change.pr_body, "draft": True}
            resp = http.post(f"/repos/{r}/pulls", json=body)
            if resp.status_code == 422 and "draft" in resp.text.lower():
                # Draft PRs are unavailable on some plans; fall back to a normal PR.
                resp = http.post(f"/repos/{r}/pulls", json={**body, "draft": False})
            pr = self._ok(resp, 201)
        return {
            "number": pr["number"], "url": pr["html_url"], "head": change.branch, "base": self.base,
            "head_sha": commit["sha"], "state": pr["state"], "draft": pr.get("draft", False), "merged": False,
        }

    def status(self, number: int) -> dict[str, Any]:
        with self._http() as http:
            pr = self._ok(http.get(f"/repos/{self.repo}/pulls/{number}"), 200)
            runs = self._ok(http.get(f"/repos/{self.repo}/commits/{pr['head']['sha']}/check-runs"), 200)
        return {
            "number": number, "url": pr["html_url"], "state": pr["state"], "draft": pr.get("draft", False),
            "merged": pr.get("merged", False), "head_sha": pr["head"]["sha"],
            "checks": [{"name": c["name"], "status": c["status"], "conclusion": c.get("conclusion")} for c in runs.get("check_runs", [])],
        }


def make_provider(root: Path, env: dict[str, str] | None = None):
    env = dict(os.environ if env is None else env)
    client_id = env.get("AIAM_GH_APP_CLIENT_ID")
    if not client_id:
        return LocalGitProvider(root, env.get("AIAM_INTAKE_BASE", "main"), Path(env["AIAM_INTAKE_STATE"]) if env.get("AIAM_INTAKE_STATE") else None)
    key = env.get("AIAM_GH_APP_PRIVATE_KEY") or Path(env["AIAM_GH_APP_PRIVATE_KEY_PATH"]).read_text(encoding="utf-8")
    app = GitHubApp(client_id, key, env["AIAM_GH_APP_INSTALLATION_ID"], env["AIAM_GH_REPOSITORY"], env.get("AIAM_GH_API_URL", "https://api.github.com"))
    return GitHubProvider(app, env.get("AIAM_INTAKE_BASE", "main"))
