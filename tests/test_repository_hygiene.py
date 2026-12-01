"""S3 artifact contracts, without requiring a mutable checkout to stay at its first commit.

The repository's own address and owner are read from pyproject.toml ([project.urls]), never written in a test, and no test holds a digest
of a private term: what the private leak-guard profile checks is kept outside the repository."""

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

from ruamel.yaml import YAML

ROOT = Path(os.environ.get("AIAM_QA_ARTIFACT_ROOT", Path(__file__).resolve().parents[1]))

# The standard MIT license text that follows the copyright line. The line itself names the holder, which no test repeats.
MIT_LICENSE_BODY = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def repo_git(*args: str, input: str | None = None) -> str:
    result = subprocess.run(
        ["git", "--no-pager", "-C", str(ROOT), *args],
        input=input.encode("utf-8") if input is not None else None,
        check=False,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8")
    return result.stdout.decode("utf-8")


def pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def project_version() -> str:
    return pyproject()["project"]["version"]


def repository_slug() -> str:
    """owner/repo of the GitHub repository, from the Repository URL in pyproject.toml: the one place tests read it from."""
    url = pyproject()["project"]["urls"]["Repository"]
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?", url)
    assert match, "project.urls.Repository must be a https://github.com/<owner>/<repo> URL"
    return match.group(1)


def test_ci_pins_actions_and_enforces_full_read_only_scan():
    workflow = YAML(typ="safe").load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert workflow["on"] == {"pull_request": {"branches": ["main"]}, "push": {"branches": ["main"]}}
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["concurrency"] == {
        "group": "ci-${{ github.workflow }}-${{ github.ref }}", "cancel-in-progress": True,
    }
    job = workflow["jobs"]["test-and-scan"]
    assert job["runs-on"] == "ubuntu-latest" and job["timeout-minutes"] == 15
    steps = job["steps"]
    assert [step["uses"] for step in steps if "uses" in step] == [
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    ]
    assert steps[0]["with"] == {"fetch-depth": 0, "persist-credentials": False}
    assert steps[1]["with"]["python-version"] == "3.12"
    commands = [step["run"] for step in steps if "run" in step]
    assert commands == [
        'python -m pip install --quiet -e ".[dev]"',
        "python -m pytest -q",
        "aiam --root examples validate",
        "node tools/leak-guard/scan.mjs --profile public --tree --history",
    ]
    # CI holds no denylist: it runs the generic rules alone, over the tree and over the whole history.
    assert steps[-1]["name"] == "Run the public leak-guard profile on worktree and git history"
    assert "--denylist" not in commands[-1]
    assert not any("permissions" in step for step in steps)


def test_ignore_rules_exclude_caches_and_generated_artifacts():
    required = {
        "__pycache__/", "*.py[cod]", "*.egg-info/", ".pytest_cache/", ".ruff_cache/",
        "build/", "dist/", ".venv/", "venv/",
    }
    assert required <= set((ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())
    paths = [
        "pkg/__pycache__/module.pyc", "module.pyc", "module.pyo", "module.pyd",
        "src/pkg.egg-info/PKG-INFO", ".pytest_cache/result", ".ruff_cache/result",
        "build/package.py", "dist/package.whl", ".venv/pyvenv.cfg", "venv/pyvenv.cfg",
    ]
    ignored = repo_git("check-ignore", "--no-index", "--stdin", input="\n".join(paths) + "\n").splitlines()
    assert set(ignored) == set(paths)
    tracked = repo_git("ls-files", "-z").split("\0")
    forbidden = {"__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist", ".venv", "venv"}
    assert not any(
        forbidden.intersection(Path(item).parts)
        or any(part.endswith(".egg-info") for part in Path(item).parts)
        or item.endswith((".pyc", ".pyo", ".pyd"))
        for item in filter(None, tracked)
    )


def test_attributes_force_lf_for_repository_text():
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"
    attributes = repo_git("check-attr", "text", "eol", "--", "README.md", "src/aiam/cli.py")
    assert "README.md: text: auto" in attributes and "README.md: eol: lf" in attributes
    assert "src/aiam/cli.py: eol: lf" in attributes


def test_public_docs_and_license_match_the_cli():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    # The copyright line names its holder, which no test repeats: the line is checked for its shape and the text around it exactly.
    title, copyright_line, body = license_text.split("\n\n", 2)
    assert title == "MIT License"
    assert re.fullmatch(r"Copyright \(c\) \d{4} \S.*", copyright_line)
    assert body == MIT_LICENSE_BODY
    commands = {
        "validate", "eval", "governance", "release", "deploy", "verify", "drift",
        "sync-upstream", "intake", "init", "reconcile", "sdlc-preset",
    }
    for command in commands:
        assert f"aiam {command}" in readme
    assert "--root examples" in readme and "governance/policy.yaml" in readme
    assert all(f"{key}:" in readme for key in ("package", "source", "ref", "private"))
    slug, version = repository_slug(), project_version()
    slugs = {
        slug.removesuffix(".git")
        for slug in re.findall(r"(?:https://github\.com/|github:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", readme)
    }
    assert slugs <= {"example-org/ai-assets", slug}
    assert "example-org/ai-assets" in readme and slug in readme
    # The install command and the engine block pin the version of this source tree, from the repository that pyproject.toml names.
    assert f'python -m pip install "aiam @ git+https://github.com/{slug}.git@v{version}"' in readme
    assert re.search(rf"^  source: github:{re.escape(slug)}(?:\s+#.*)?$", readme, re.MULTILINE)
    assert re.search(rf"^  ref: v{re.escape(version)}(?:\s+#.*)?$", readme, re.MULTILINE)
    assert re.search(r"^  private: false(?:\s+#.*)?$", readme, re.MULTILINE)
    for link in ("docs/installation.md", "docs/architecture.md", "SECURITY.md", "CHANGELOG.md"):
        assert f"]({link})" in readme, link
        assert (ROOT / link).is_file(), link
    assert all(email.endswith("@example.com") for email in re.findall(r"[\w.+-]+@[\w.-]+\.[A-Za-z]+", readme))
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    help_result = subprocess.run(
        [sys.executable, "-m", "aiam", "--help"], cwd=ROOT, env=env,
        check=False, capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    assert help_result.returncode == 0, help_result.stderr
    assert all(command in help_result.stdout for command in commands)


def has_digests_key(value) -> bool:
    if isinstance(value, dict):
        return "digests" in value or any(has_digests_key(item) for item in value.values())
    if isinstance(value, list):
        return any(has_digests_key(item) for item in value)
    return False


def test_no_denylist_is_tracked_and_no_tracked_json_holds_digests():
    # The denylist of the private profile is kept outside the repository. Nothing here may carry it, or a part of it.
    assert not (ROOT / "tools/leak-guard/denylist.json").exists()
    tracked = [item for item in repo_git("ls-files", "-z").split("\0") if item]
    assert "tools/leak-guard/denylist.json" not in tracked
    documents = [item for item in tracked if item.endswith(".json") and (ROOT / item).is_file()]
    assert documents
    for item in documents:
        assert not has_digests_key(json.loads((ROOT / item).read_text(encoding="utf-8"))), item


def test_functional_waivers_are_exact_and_generic():
    document = json.loads((ROOT / "tools/leak-guard/allow.json").read_text(encoding="utf-8"))
    assert document["version"] == 1
    entries = document["entries"]
    # The public allow file holds generic waivers only: a digest waiver is reviewed in the private config, outside this repository.
    assert not any(entry["rule"].startswith("digest") for entry in entries)
    generic = {entry["rule"]: entry for entry in entries}
    assert len(generic) == len(entries) and set(generic) == {"guid", "issue-or-pr-number", "microsoft-email"}
    assert generic["guid"]["paths"] == [
        "src/aiam/destinations/m365.py", "examples/governance/destinations.yaml", "tests/test_destinations.py",
    ]
    assert generic["issue-or-pr-number"]["paths"] == ["tests/test_intake.py"]
    assert generic["microsoft-email"]["paths"] == ["tests/test_screening.py"]
    assert all(entry["reason"].strip() for entry in entries)
    assert not any(path.startswith(("commit:", "tag:")) for entry in entries for path in entry["paths"])


def test_every_commit_reachable_from_head_has_a_github_identity():
    # The history scan rejects any other address, so every author and committer must use a GitHub no-reply (or GitHub's own) address.
    allowed = {"users.noreply.github.com", "github.com"}
    commits = [line for line in repo_git("log", "--format=%H%x00%ae%x00%ce", "HEAD").splitlines() if line]
    assert commits
    for line in commits:
        sha, *emails = line.split("\0")
        assert len(emails) == 2, sha
        for email in emails:
            # A failure names the commit, never the address.
            assert email.rpartition("@")[2].lower() in allowed, f"commit {sha[:10]} has an author or committer outside {sorted(allowed)}"


def test_version_and_project_metadata_agree_across_the_package_and_documents():
    project = pyproject()["project"]
    version, slug = project["version"], repository_slug()
    assert re.search(rf'^__version__ = "{re.escape(version)}"$', (ROOT / "src/aiam/__init__.py").read_text(encoding="utf-8"), re.MULTILINE)
    assert project["readme"] == "README.md"
    base = f"https://github.com/{slug}"
    expected_urls = {"Homepage": base, "Repository": base, "Issues": f"{base}/issues", "Changelog": f"{base}/blob/main/CHANGELOG.md"}
    assert expected_urls.items() <= project["urls"].items()
    # The setuptools floor predates PEP 639, so the license is not given as an SPDX string.
    assert "setuptools>=68" in pyproject()["build-system"]["requires"]
    assert not isinstance(project.get("license"), str)
    policy = (ROOT / "examples/governance/policy.yaml").read_text(encoding="utf-8")
    assert f"\n#   ref: v{version}\n" in policy
    install = f'python -m pip install "aiam @ git+{base}.git@v{version}"'
    for name in ("README.md", "docs/installation.md"):
        assert install in (ROOT / name).read_text(encoding="utf-8"), name
    assert re.search(rf"^## \[{re.escape(version)}\]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.MULTILINE)
    security = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
    assert "Report a vulnerability" in security and "if private vulnerability reporting is available" in security.lower()
    assert f"latest {version.rpartition('.')[0]}.x release" in security


# Where each vendored schema comes from: the upstream path and the upstream commit that the file was taken at.
VENDORED_SCHEMAS = {
    "teams-manifest-v1.30.schema.json": ("teams/v1.30/MicrosoftTeams.schema.json", "42329ec05a66dce71f7fc2bc9df2f645246fc488"),
    "declarative-agent-v1.9.schema.json": ("copilot/declarative-agent/v1.9/schema.json", "8c5f599f32b169c1539a3ae435950526ffd8c61e"),
}


def test_vendored_schemas_ship_with_their_license_and_notice():
    package = ROOT / "src" / "aiam"
    vendor = package / "schemas" / "vendor"
    patterns = pyproject()["tool"]["setuptools"]["package-data"]["aiam"]
    packaged = {path for pattern in patterns for path in package.glob(pattern)}
    # Python modules are packages, not package data; everything else under the vendor directory must be shipped.
    data = [
        path for path in vendor.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".py"
    ]
    assert data
    unpackaged = sorted(path.relative_to(package).as_posix() for path in data if path not in packaged)
    assert not unpackaged, f"not matched by a package-data pattern: {unpackaged}"
    assert {path.name for path in data} == {"LICENSE", "NOTICE.md", *VENDORED_SCHEMAS}
    license_text = " ".join((vendor / "LICENSE").read_text(encoding="utf-8").split())
    assert "MIT License" in license_text
    assert "Permission is hereby granted, free of charge, to any person obtaining a copy of this software" in license_text
    notice = (vendor / "NOTICE.md").read_text(encoding="utf-8")
    assert "https://github.com/microsoft/json-schemas" in notice and "MIT" in notice and "LF" in notice
    for name, (upstream_path, commit) in VENDORED_SCHEMAS.items():
        row = [line for line in notice.splitlines() if name in line]
        assert len(row) == 1, name
        assert upstream_path in row[0] and commit in row[0], name
        # Only the line endings were changed: the schema is stored with LF.
        assert b"\r" not in (vendor / name).read_bytes(), name
