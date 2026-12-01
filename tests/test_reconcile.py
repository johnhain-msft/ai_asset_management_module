"""`aiam init` and `aiam reconcile`: reference-workflow parity, engine modes, drift detection and scaffolding."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
import yaml
from ruamel.yaml import YAML

from aiam import __version__, reconcile
from aiam.catalog import Catalog
from aiam.cli import build_parser, main
from aiam.config import load_governance
from aiam.reconcile import Engine, ReconcileError, install_steps, parse_engine, render_managed_files, render_workflows
from aiam.repo import WorktreeSource
from conftest import REPO

WORKFLOWS = ("pr-checks", "security-gate", "release", "deploy", "drift")
CODEOWNERS = ".github/CODEOWNERS"
MANAGED = [*(f".github/workflows/{name}.yml" for name in WORKFLOWS), CODEOWNERS]

# sha256 of the reference workflows the templates were extracted from (commit 8680128 of the instance repository).
# Rendering without an engine must reproduce those files byte for byte.
REFERENCE_SHA256 = {
    "pr-checks": "826c7f49fcbe9dce21d9032e624d189b5b453d069abe5059d872fd825e1895e1",
    "security-gate": "8a64c336903841f8f18806a5fe132ee992e2ac75be8924f2167579477b48ae1d",
    "release": "14f43175378f8cf93f7c9373d72e073238e26bcf9990c5004a8901579f77ac9c",
    "deploy": "d41b82b9214e2c286cec2d9fbaac7f7256e3c8192c2844b03d083ae2d5b716a6",
    "drift": "6dfcba0c26359e2732d26b356c5e735e3614fdb5d23ddd5d5bebbf7e32a021ed",
}

GITHUB_ENGINE = {"package": "aiam", "source": "github:example-org/aiam-engine", "ref": "v0.1.0"}
MODES = {
    "monorepo": None,
    "private": {**GITHUB_ENGINE, "private": True},
    "public": {**GITHUB_ENGINE, "private": False},
    "pypi": {"package": "aiam", "source": "pypi", "ref": "0.1.0"},
}
ENGINE_MODES = [mode for mode in MODES if mode != "monorepo"]

# The steps a job gets when the engine lives in a private repository, written out in full and independently of the renderer.
MINT = """\
      - name: Mint the engine read token
        id: engine_token
        uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0
        with:
          client-id: ${{ secrets.AIAM_GH_APP_CLIENT_ID || vars.AIAM_GH_APP_CLIENT_ID }}
          private-key: ${{ secrets.AIAM_GH_APP_PRIVATE_KEY }}
          owner: example-org
          repositories: aiam-engine
          permission-contents: read
"""
PRIVATE_INSTALL = (
    MINT
    + """\
      - name: Install the aiam toolkit
        env:
          GIT_TERMINAL_PROMPT: "0"
          GIT_CONFIG_COUNT: "3"
          GIT_CONFIG_KEY_0: url.https://x-access-token:${{ steps.engine_token.outputs.token }}@github.com/example-org/aiam-engine.insteadOf
          GIT_CONFIG_VALUE_0: ssh://git@github.com/example-org/aiam-engine
          GIT_CONFIG_KEY_1: url.https://x-access-token:${{ steps.engine_token.outputs.token }}@github.com/example-org/aiam-engine.insteadOf
          GIT_CONFIG_VALUE_1: git@github.com:example-org/aiam-engine
          GIT_CONFIG_KEY_2: url.https://x-access-token:${{ steps.engine_token.outputs.token }}@github.com/example-org/aiam-engine.insteadOf
          GIT_CONFIG_VALUE_2: https://github.com/example-org/aiam-engine
        run: python -m pip install --quiet "aiam @ git+https://github.com/example-org/aiam-engine.git@v0.1.0"
"""
)
PUBLIC_INSTALL = """\
      - name: Install the aiam toolkit
        run: python -m pip install --quiet "aiam @ git+https://github.com/example-org/aiam-engine.git@v0.1.0"
"""
PYPI_INSTALL = """\
      - name: Install the aiam toolkit
        run: python -m pip install --quiet "aiam==0.1.0"
"""
INSTALL_BLOCK = {"private": PRIVATE_INSTALL, "public": PUBLIC_INSTALL, "pypi": PYPI_INSTALL}
# How many jobs of each workflow run `aiam`, and so install it.
INSTALLS = {"pr-checks": 2, "security-gate": 1, "release": 1, "deploy": 3, "drift": 1}

# What monorepo mode has and an engine replaces (copied from the reference workflows, not from the renderer).
TESTS_JOB = """\
  tests:
    name: Toolkit tests
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - run: python -m pip install --quiet -e ".[dev]"
      - run: python -m pytest -q

"""
BASE_CHECKOUT = """\
      - name: Check out the base commit (toolkit)
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: tool
          persist-credentials: false
"""
TOOL_INSTALL = "      - run: python -m pip install --quiet ./tool\n"
SELF_INSTALL = "      - run: python -m pip install --quiet .\n"
MONOREPO_PATHS = 'paths: ["assets/**", "governance/**", "schemas/**", "src/**"]'
ENGINE_PATHS = 'paths: ["assets/**", "governance/**"]'
# The ways monorepo mode installs the toolkit: from the repository, from the base commit's checkout, or editable with its dev extras.
IN_TREE_INSTALLS = ("./tool", '-e ".[dev]"', "pip install --quiet .")
# The engine `aiam init` scaffolds: a placeholder repository, pinned to the version of the toolkit that scaffolded the library.
SCAFFOLD_ENGINE = {"package": "aiam", "source": "github:example-org/aiam-engine", "ref": f"v{__version__}", "private": False}
SCAFFOLD_INSTALL = f"""\
      - name: Install the aiam toolkit
        run: python -m pip install --quiet "aiam @ git+https://github.com/example-org/aiam-engine.git@v{__version__}"
"""

DELETE = object()


# --- helpers ----------------------------------------------------------------------------------------------


def run(root: Path, *args: str) -> int:
    return main(["--root", str(root), *args])


def edit_governance(root: Path, name: str, **changes) -> None:
    """Set top-level keys of governance/<name>.yaml, or remove them with `DELETE`."""
    path = root / "governance" / f"{name}.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    for key, value in changes.items():
        if value is DELETE:
            data.pop(key, None)
        else:
            data[key] = value
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8", newline="\n")


def edit_policy(root: Path, **changes) -> None:
    edit_governance(root, "policy", **changes)


def engine_with(**over) -> dict:
    block = {**GITHUB_ENGINE, "private": True}
    for key, value in over.items():
        if value is DELETE:
            block.pop(key)
        else:
            block[key] = value
    return block


def snapshot(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def workflow(root: Path, name: str) -> dict:
    return YAML(typ="safe").load((root / ".github" / "workflows" / f"{name}.yml").read_text(encoding="utf-8"))


def drift_lines(out: str) -> list[str]:
    return [line for line in out.splitlines() if line.startswith("drift: ")]


@pytest.fixture
def library(tmp_path: Path) -> Path:
    """A library with governance and assets, and nothing generated yet."""
    root = tmp_path / "library"
    ignore = shutil.ignore_patterns("__pycache__", "upstream-provenance.json", "cowork-preferences-source.md", "upstream-sync.yaml")
    shutil.copytree(REPO / "examples" / "governance", root / "governance", ignore=ignore)
    shutil.copytree(REPO / "examples" / "assets", root / "assets", ignore=shutil.ignore_patterns("__pycache__"))
    edit_policy(root, engine=DELETE)
    return root


@pytest.fixture
def reconciled(library: Path) -> Path:
    assert run(library, "reconcile") == 0
    return library


# --- the command line --------------------------------------------------------------------------------------


def test_init_and_reconcile_are_registered():
    parser = build_parser()
    assert parser.parse_args(["init"]).func is reconcile.cmd_init
    default = parser.parse_args(["reconcile"])
    assert default.func is reconcile.cmd_reconcile
    assert default.check is False
    assert parser.parse_args(["reconcile", "--check"]).check is True
    assert parser.parse_args(["reconcile", "--write"]).check is False


def test_check_and_write_cannot_be_combined(capsys):
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["reconcile", "--check", "--write"])
    assert exc.value.code == 2
    assert "not allowed with" in capsys.readouterr().err


def test_reconcile_finds_the_repository_root_from_a_subdirectory(library, monkeypatch):
    monkeypatch.chdir(library / "assets")
    assert main(["reconcile"]) == 0
    assert (library / CODEOWNERS).is_file()
    assert not (library / "assets" / ".github").exists()


def test_reconcile_outside_a_repository_is_a_usage_error(tmp_path, capsys):
    assert main(["--root", str(tmp_path), "reconcile"]) == 2
    assert "governance/policy.yaml" in capsys.readouterr().err


# --- parity with the reference workflows -----------------------------------------------------------------------


def test_monorepo_rendering_is_the_reference_workflows_byte_for_byte():
    rendered = render_workflows(None)
    assert list(rendered) == [f".github/workflows/{name}.yml" for name in WORKFLOWS]
    digests = {Path(path).stem: hashlib.sha256(text.encode("utf-8")).hexdigest() for path, text in rendered.items()}
    assert digests == REFERENCE_SHA256


def test_reconcile_writes_the_reference_workflows_byte_for_byte(reconciled):
    written = {name: hashlib.sha256((reconciled / ".github" / "workflows" / f"{name}.yml").read_bytes()).hexdigest() for name in WORKFLOWS}
    assert written == REFERENCE_SHA256


def test_the_example_catalog_is_reconciled():
    """If this fails after examples/governance or examples/assets changed, run `aiam --root examples reconcile`."""
    assert main(["--root", str(REPO / "examples"), "reconcile", "--check"]) == 0


def test_generated_files_are_utf8_with_lf_endings(reconciled):
    for rel in MANAGED:
        data = (reconciled / rel).read_bytes()
        assert data.decode("utf-8")
        assert b"\r" not in data
        assert data.endswith(b"\n") and not data.endswith(b"\n\n")
        assert not data.startswith(b"\xef\xbb\xbf")


def test_the_managed_files_are_the_five_workflows_then_codeowners(library):
    files = render_managed_files(load_governance(library), Catalog.load(WorktreeSource(library)))
    assert list(files) == MANAGED
    assert files[CODEOWNERS].startswith("# Generated by")
    assert "/assets/agents/travel-policy-advisor/" in files[CODEOWNERS]


@pytest.mark.parametrize("mode", ENGINE_MODES)
def test_every_workflow_changes_when_an_engine_is_configured_and_rendering_is_deterministic(mode):
    monorepo = render_workflows(None)
    rendered = render_workflows(parse_engine({"engine": MODES[mode]}))
    assert rendered == render_workflows(parse_engine({"engine": MODES[mode]}))
    assert all(rendered[path] != monorepo[path] for path in monorepo)


# --- round trips ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
def test_reconcile_then_check_round_trips(library, mode, capsys):
    if MODES[mode] is not None:
        edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile", "--check") == 1  # nothing is generated yet
    assert not (library / ".github").exists()  # and checking wrote nothing
    capsys.readouterr()

    assert run(library, "reconcile") == 0
    assert "6 written" in capsys.readouterr().out
    assert run(library, "reconcile", "--check") == 0
    assert "in sync" in capsys.readouterr().out.lower()

    before = snapshot(library)
    assert run(library, "reconcile", "--write") == 0  # a second write changes nothing
    assert "0 written" in capsys.readouterr().out
    assert snapshot(library) == before


def test_reconcile_leaves_unchanged_files_modification_times_alone(reconciled):
    """A no-op write must not trigger downstream watchers by rewriting identical bytes."""
    for rel in MANAGED:
        os.utime(reconciled / rel, ns=(946684800123456700, 946684800123456700))
    before = {rel: (reconciled / rel).stat().st_mtime_ns for rel in MANAGED}
    contents = snapshot(reconciled)

    assert run(reconciled, "reconcile", "--write") == 0
    assert {rel: (reconciled / rel).stat().st_mtime_ns for rel in MANAGED} == before
    assert snapshot(reconciled) == contents


# --- engine rendering ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ENGINE_MODES)
def test_engine_install_steps_replace_the_toolkit_install_in_every_job(library, mode):
    edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile") == 0
    for name in WORKFLOWS:
        text = (library / ".github" / "workflows" / f"{name}.yml").read_text(encoding="utf-8")
        assert text.count(INSTALL_BLOCK[mode]) == INSTALLS[name], name
        assert text.count("name: Install the aiam toolkit") == INSTALLS[name], name
        assert "pip install --quiet ./tool" not in text
        assert SELF_INSTALL not in text
        assert text.count("name: Mint the engine read token") == (INSTALLS[name] if mode == "private" else 0), name


@pytest.mark.parametrize("mode", ENGINE_MODES)
def test_the_engine_is_installed_right_after_python_is_set_up(library, mode):
    edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile") == 0
    for name in WORKFLOWS:
        installs = 0
        for job in workflow(library, name)["jobs"].values():
            steps = job.get("steps", [])
            for index, step in enumerate(steps):
                if step.get("name") != "Install the aiam toolkit":
                    continue
                installs += 1
                before = steps[index - 1]
                if mode == "private":
                    assert before["name"] == "Mint the engine read token"
                    assert before["id"] == "engine_token"
                    before = steps[index - 2]
                assert before["uses"].startswith("actions/setup-python@")
        assert installs == INSTALLS[name]


def test_the_private_install_rewrites_every_way_git_can_name_the_engine_repository(library):
    edit_policy(library, engine=MODES["private"])
    assert run(library, "reconcile") == 0
    steps = workflow(library, "drift")["jobs"]["marketplace"]["steps"]
    install = next(s for s in steps if s.get("name") == "Install the aiam toolkit")
    token_url = "https://x-access-token:${{ steps.engine_token.outputs.token }}@github.com/example-org/aiam-engine"
    assert install["env"] == {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "3",
        **{f"GIT_CONFIG_KEY_{i}": f"url.{token_url}.insteadOf" for i in range(3)},
        "GIT_CONFIG_VALUE_0": "ssh://git@github.com/example-org/aiam-engine",
        "GIT_CONFIG_VALUE_1": "git@github.com:example-org/aiam-engine",
        "GIT_CONFIG_VALUE_2": "https://github.com/example-org/aiam-engine",
    }
    mint = next(s for s in steps if s.get("name") == "Mint the engine read token")
    assert mint["with"] == {
        "client-id": "${{ secrets.AIAM_GH_APP_CLIENT_ID || vars.AIAM_GH_APP_CLIENT_ID }}",
        "private-key": "${{ secrets.AIAM_GH_APP_PRIVATE_KEY }}",
        "owner": "example-org",
        "repositories": "aiam-engine",
        "permission-contents": "read",
    }


@pytest.mark.parametrize("mode", ["public", "pypi"])
def test_a_public_engine_needs_no_token_and_no_git_rewrites(library, mode):
    edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile") == 0
    for name in WORKFLOWS:
        text = (library / ".github" / "workflows" / f"{name}.yml").read_text(encoding="utf-8")
        for absent in ("create-github-app-token", "engine_token", "GIT_CONFIG", "GIT_TERMINAL_PROMPT", "x-access-token", "insteadOf"):
            assert absent not in text, f"{name} mentions {absent}"


def test_a_package_name_other_than_the_default_is_installed(library):
    edit_policy(library, engine={**MODES["public"], "package": "aiam-toolkit"})
    assert run(library, "reconcile") == 0
    text = (library / ".github" / "workflows" / "drift.yml").read_text(encoding="utf-8")
    assert 'pip install --quiet "aiam-toolkit @ git+https://github.com/example-org/aiam-engine.git@v0.1.0"' in text


def test_the_package_defaults_to_aiam_and_private_to_false():
    engine = parse_engine({"engine": {"source": "github:example-org/aiam-engine", "ref": "v0.1.0"}})
    assert engine == Engine("aiam", "github:example-org/aiam-engine", "v0.1.0", False)
    assert engine.repository == ("example-org", "aiam-engine")
    assert parse_engine({"engine": {"source": "pypi", "ref": "0.1.0"}}).repository is None


def test_an_engine_cannot_be_built_from_values_that_are_unsafe_to_render():
    """The check lives in Engine itself, so nothing that reaches the renderer can carry a shell metacharacter."""
    with pytest.raises(ReconcileError, match=r"engine\.ref must be"):
        Engine("aiam", "github:example-org/aiam-engine", "v1; echo x")
    with pytest.raises(ReconcileError, match=r"engine\.package must be"):
        Engine("aiam toolkit", "pypi", "0.1.0")
    with pytest.raises(ReconcileError, match=r"engine\.private needs"):
        Engine("aiam", "pypi", "0.1.0", True)


@pytest.mark.parametrize(
    "source, repository",
    [
        ("github:example-org/aiam-engine", ("example-org", "aiam-engine")),
        ("github:Example-Org/ai_assets.v2", ("Example-Org", "ai_assets.v2")),
        ("github:o/r", ("o", "r")),
        ("github:example-org/.github", ("example-org", ".github")),
    ],
)
def test_github_sources_of_every_valid_shape_are_rendered(library, source, repository):
    edit_policy(library, engine={**MODES["private"], "source": source})
    assert run(library, "reconcile") == 0
    steps = workflow(library, "drift")["jobs"]["marketplace"]["steps"]
    mint = next(s for s in steps if s.get("name") == "Mint the engine read token")
    assert (mint["with"]["owner"], mint["with"]["repositories"]) == repository
    install = next(s for s in steps if s.get("name") == "Install the aiam toolkit")
    assert install["run"] == f'python -m pip install --quiet "aiam @ git+https://github.com/{repository[0]}/{repository[1]}.git@v0.1.0"'
    assert install["env"]["GIT_CONFIG_VALUE_2"] == f"https://github.com/{repository[0]}/{repository[1]}"


@pytest.mark.parametrize("ref", ["v0.1.0", "main", "release/1.0", "0123456789abcdef0123456789abcdef01234567", "v0.1.0-rc.1+build.5"])
def test_a_tag_branch_or_commit_is_a_valid_ref(ref):
    assert parse_engine({"engine": {**GITHUB_ENGINE, "ref": ref}}).ref == ref


@pytest.mark.parametrize("mode", ENGINE_MODES)
def test_an_engine_changes_only_the_toolkit_steps_the_tests_job_and_the_release_paths(mode):
    """The engine rendering is the monorepo rendering with exactly these edits, and no others."""
    monorepo = render_workflows(None)
    expected = {}
    for path, text in monorepo.items():
        text = text.replace(TESTS_JOB, "").replace(BASE_CHECKOUT, "").replace(MONOREPO_PATHS, ENGINE_PATHS)
        expected[path] = text.replace(TOOL_INSTALL, INSTALL_BLOCK[mode]).replace(SELF_INSTALL, INSTALL_BLOCK[mode])
    assert render_workflows(parse_engine({"engine": MODES[mode]})) == expected


@pytest.mark.parametrize("mode", MODES)
def test_the_in_tree_tests_job_and_base_commit_checkouts_exist_only_without_an_engine(library, mode):
    if MODES[mode] is not None:
        edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile") == 0
    in_tree = MODES[mode] is None
    pr_checks, gate = workflow(library, "pr-checks"), workflow(library, "security-gate")
    assert list(pr_checks["jobs"]) == (["tests", "validate", "evaluate"] if in_tree else ["validate", "evaluate"])
    text = (library / ".github" / "workflows" / "pr-checks.yml").read_text(encoding="utf-8")
    gate_text = (library / ".github" / "workflows" / "security-gate.yml").read_text(encoding="utf-8")
    assert text.count("name: Check out the base commit (toolkit)") == (2 if in_tree else 0)
    assert gate_text.count("name: Check out the base commit (toolkit)") == (1 if in_tree else 0)
    assert text.count("path: tool") == (2 if in_tree else 0)
    assert gate_text.count("path: tool") == (1 if in_tree else 0)
    assert ('pip install --quiet -e ".[dev]"' in text) == in_tree
    for job in (pr_checks["jobs"]["validate"], pr_checks["jobs"]["evaluate"], gate["jobs"]["security-gate"]):
        checkout = next(s for s in job["steps"] if s.get("name") == "Check out the PR (data)")
        assert checkout["with"]["path"] == "head"


@pytest.mark.parametrize("mode", MODES)
def test_the_workflows_keep_what_the_pipeline_depends_on(library, mode):
    if MODES[mode] is not None:
        edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile") == 0
    in_tree = MODES[mode] is None
    docs = {name: workflow(library, name) for name in WORKFLOWS}

    drift = docs["drift"]
    assert drift["on"] == {"schedule": [{"cron": "17 6 * * 1"}], "workflow_dispatch": None}
    drift_steps = {s["name"]: s for s in drift["jobs"]["marketplace"]["steps"] if "name" in s}
    assert '--target "$RUNNER_TEMP/publish"' in drift_steps["Compare the publish branch with the latest release"]["run"]
    assert "git clone --quiet --branch marketplace --single-branch" in drift_steps["Compare the publish branch with the latest release"]["run"]

    gate = docs["security-gate"]
    assert gate["on"] == {
        "pull_request": {"branches": ["main"], "types": ["opened", "synchronize", "reopened", "ready_for_review"]},
        "pull_request_review": {"types": ["submitted", "dismissed"]},
    }
    assert gate["permissions"] == {"contents": "read", "pull-requests": "read"}

    release = docs["release"]
    assert release["on"]["push"]["paths"] == (["assets/**", "governance/**", "schemas/**", "src/**"] if in_tree else ["assets/**", "governance/**"])
    dispatch = next(s for s in release["jobs"]["build"]["steps"] if s.get("name") == "Auto-dispatch destination deployments")
    assert "for dest in github-copilot-marketplace m365-copilot-agent m365-cowork-plugin; do" in dispatch["run"]
    assert release["jobs"]["build"]["permissions"] == {"contents": "write"}

    deploy = docs["deploy"]
    assert deploy["on"] == {"repository_dispatch": {"types": ["aiam-deploy"]}}
    assert list(deploy["jobs"]) == ["plan", "security-review", "deploy", "verify"]
    assert deploy["jobs"]["deploy"]["permissions"]["id-token"] == "write"
    catalog_step = next(s for s in deploy["jobs"]["deploy"]["steps"] if s.get("name") == "Deploy and verify in the Microsoft 365 app catalog")
    assert "M365_REFRESH_TOKEN" in catalog_step["env"]

    pr_checks = docs["pr-checks"]
    assert pr_checks["on"] == {"pull_request": {"branches": ["main"]}}
    assert pr_checks["jobs"]["evaluate"]["permissions"] == {"contents": "read", "id-token": "write"}

    # Only the drift workflow is scheduled, which is how tooling that reads the repository tells them apart.
    assert [name for name, doc in docs.items() if "schedule" in doc["on"]] == ["drift"]


@pytest.mark.parametrize("mode", MODES)
def test_every_action_is_pinned_to_a_full_commit_sha(library, mode):
    if MODES[mode] is not None:
        edit_policy(library, engine=MODES[mode])
    assert run(library, "reconcile") == 0
    pinned = re.compile(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}")
    for name in WORKFLOWS:
        for job in workflow(library, name)["jobs"].values():
            for step in job.get("steps", []):
                assert "uses" not in step or pinned.fullmatch(step["uses"]), f"{name}: {step['uses']}"


@pytest.mark.parametrize("owner, repo", [("null", "true"), ("example-org", "null"), ("123", "456")])
def test_an_owner_or_repository_that_yaml_would_not_read_as_text_is_quoted(library, owner, repo):
    """`repositories: null` would be an empty list, which mints a token for every repository of the owner."""
    edit_policy(library, engine={**MODES["private"], "source": f"github:{owner}/{repo}"})
    assert run(library, "reconcile") == 0
    mint = next(s for s in workflow(library, "drift")["jobs"]["marketplace"]["steps"] if s.get("name") == "Mint the engine read token")
    assert mint["with"]["owner"] == owner
    assert mint["with"]["repositories"] == repo


def test_install_steps_are_indented_for_a_jobs_steps():
    assert install_steps(None) == "      - run: python -m pip install --quiet .\n"
    assert install_steps(None, "./tool") == "      - run: python -m pip install --quiet ./tool\n"
    assert install_steps(parse_engine({"engine": MODES["private"]})) == PRIVATE_INSTALL
    assert install_steps(parse_engine({"engine": MODES["public"]})) == PUBLIC_INSTALL
    assert install_steps(parse_engine({"engine": MODES["pypi"]})) == PYPI_INSTALL


# --- drift --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rel", MANAGED)
def test_check_reports_a_missing_file_and_reconcile_restores_it(reconciled, rel, capsys):
    original = (reconciled / rel).read_bytes()
    (reconciled / rel).unlink()
    capsys.readouterr()

    assert run(reconciled, "reconcile", "--check") == 1
    captured = capsys.readouterr()
    assert drift_lines(captured.out) == [f"drift: {rel} is missing"]
    assert rel in captured.err
    assert not (reconciled / rel).exists()  # --check never writes

    assert run(reconciled, "reconcile") == 0
    assert (reconciled / rel).read_bytes() == original
    assert run(reconciled, "reconcile", "--check") == 0


@pytest.mark.parametrize("rel", MANAGED)
def test_check_reports_an_edited_file_and_reconcile_restores_it(reconciled, rel, capsys):
    path = reconciled / rel
    original = path.read_bytes()
    lines = original.decode("utf-8").split("\n")
    lines[3] = lines[3] + " (edited by hand)"
    path.write_bytes("\n".join(lines).encode("utf-8"))
    capsys.readouterr()

    assert run(reconciled, "reconcile", "--check") == 1
    captured = capsys.readouterr()
    assert drift_lines(captured.out) == [f"drift: {rel} differs from what governance/ renders (first difference at line 4)"]
    assert rel in captured.err and "aiam reconcile" in captured.err
    assert path.read_bytes() != original  # --check leaves the hand edit alone

    assert run(reconciled, "reconcile") == 0
    assert path.read_bytes() == original
    assert run(reconciled, "reconcile", "--check") == 0


def test_check_lists_every_file_that_drifted(reconciled, capsys):
    (reconciled / ".github/workflows/deploy.yml").unlink()
    (reconciled / CODEOWNERS).write_text("* @example-org/nobody\n", encoding="utf-8", newline="\n")
    capsys.readouterr()
    assert run(reconciled, "reconcile", "--check") == 1
    out = capsys.readouterr().out
    assert [line.split()[1] for line in drift_lines(out)] == [".github/workflows/deploy.yml", CODEOWNERS]


def test_check_accepts_crlf_checkouts_and_write_returns_them_to_lf(reconciled):
    for rel in MANAGED:
        path = reconciled / rel
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert run(reconciled, "reconcile", "--check") == 0
    assert run(reconciled, "reconcile") == 0
    assert all(b"\r" not in (reconciled / rel).read_bytes() for rel in MANAGED)


def test_check_without_a_final_newline_is_drift(reconciled):
    path = reconciled / ".github/workflows/drift.yml"
    path.write_bytes(path.read_bytes().rstrip(b"\n"))
    assert run(reconciled, "reconcile", "--check") == 1


def test_check_treats_an_invalid_utf8_managed_file_as_drift_and_write_repairs_it(reconciled, capsys):
    path = reconciled / ".github/workflows/drift.yml"
    original = path.read_bytes()
    damaged = original + b"# editor encoding: \xff\n"
    path.write_bytes(damaged)
    capsys.readouterr()

    assert run(reconciled, "reconcile", "--check") == 1
    captured = capsys.readouterr()
    assert len(drift_lines(captured.out)) == 1
    assert drift_lines(captured.out)[0].startswith("drift: .github/workflows/drift.yml differs")
    assert path.read_bytes() == damaged

    assert run(reconciled, "reconcile", "--write") == 0
    assert path.read_bytes() == original
    assert run(reconciled, "reconcile", "--check") == 0


def test_changing_the_engine_makes_the_workflows_drift_and_removing_it_restores_the_reference(reconciled, capsys):
    edit_policy(reconciled, engine=MODES["private"])
    capsys.readouterr()
    assert run(reconciled, "reconcile", "--check") == 1
    drifted = [line.split()[1] for line in drift_lines(capsys.readouterr().out)]
    assert drifted == [f".github/workflows/{name}.yml" for name in WORKFLOWS]  # CODEOWNERS does not depend on the engine

    assert run(reconciled, "reconcile") == 0
    assert run(reconciled, "reconcile", "--check") == 0

    edit_policy(reconciled, engine=DELETE)
    assert run(reconciled, "reconcile", "--check") == 1
    assert run(reconciled, "reconcile") == 0
    written = {name: hashlib.sha256((reconciled / ".github" / "workflows" / f"{name}.yml").read_bytes()).hexdigest() for name in WORKFLOWS}
    assert written == REFERENCE_SHA256


def test_a_changed_owner_makes_codeowners_drift(reconciled, capsys):
    edit_governance(reconciled, "owners", platform_owners=["@example-org/platform-team"])
    capsys.readouterr()
    assert run(reconciled, "reconcile", "--check") == 1
    assert [line.split()[1] for line in drift_lines(capsys.readouterr().out)] == [CODEOWNERS]
    assert run(reconciled, "reconcile") == 0
    assert "* @example-org/platform-team" in (reconciled / CODEOWNERS).read_text(encoding="utf-8")


def test_reconcile_tracks_asset_owner_changes_and_asset_removal(reconciled, capsys):
    asset = reconciled / "assets/agents/travel-policy-advisor"
    manifest = asset / "asset.yaml"
    data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    data["owner"] = "@example-org/content-team"
    manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8", newline="\n")
    workflows = {rel: (reconciled / rel).read_bytes() for rel in MANAGED if rel != CODEOWNERS}
    capsys.readouterr()

    assert run(reconciled, "reconcile", "--check") == 1
    assert [line.split()[1] for line in drift_lines(capsys.readouterr().out)] == [CODEOWNERS]
    assert run(reconciled, "reconcile") == 0
    rule = next(line for line in (reconciled / CODEOWNERS).read_text(encoding="utf-8").splitlines() if line.startswith("/assets/agents/travel-policy-advisor/ "))
    assert rule.split()[1] == "@example-org/content-team"
    assert run(reconciled, "reconcile", "--check") == 0

    shutil.rmtree(asset)
    assert run(reconciled, "reconcile", "--check") == 1
    assert run(reconciled, "reconcile") == 0
    assert "/assets/agents/travel-policy-advisor/" not in (reconciled / CODEOWNERS).read_text(encoding="utf-8")
    assert {rel: (reconciled / rel).read_bytes() for rel in workflows} == workflows
    assert run(reconciled, "reconcile", "--check") == 0


def test_the_codeowners_path_setting_decides_where_codeowners_is_written(library, capsys):
    edit_policy(library, codeowners_path="docs/CODEOWNERS")
    assert run(library, "reconcile") == 0
    assert (library / "docs" / "CODEOWNERS").is_file()
    assert not (library / CODEOWNERS).exists()
    assert run(library, "reconcile", "--check") == 0

    (library / "docs" / "CODEOWNERS").unlink()
    capsys.readouterr()
    assert run(library, "reconcile", "--check") == 1
    assert drift_lines(capsys.readouterr().out) == ["drift: docs/CODEOWNERS is missing"]


# --- invalid configuration -----------------------------------------------------------------------------------

BAD_ENGINES = [
    pytest.param("aiam", "engine must be a mapping", id="string"),
    pytest.param(["aiam"], "engine must be a mapping", id="list"),
    pytest.param(None, "engine must be a mapping", id="null"),
    pytest.param({}, "engine.source is required", id="empty"),
    pytest.param(engine_with(source=DELETE), "engine.source is required", id="no-source"),
    pytest.param(engine_with(ref=DELETE), "engine.ref is required", id="no-ref"),
    pytest.param(engine_with(source="example-org/aiam-engine"), "engine.source must be", id="source-without-prefix"),
    pytest.param(engine_with(source="github:example-org"), "engine.source must be", id="source-without-repository"),
    pytest.param(engine_with(source="github:example-org/"), "engine.source must be", id="source-empty-repository"),
    pytest.param(engine_with(source="github:example-org/.."), "engine.source must be", id="source-dot-dot"),
    pytest.param(engine_with(source="github:example-org/."), "engine.source must be", id="source-dot"),
    pytest.param(engine_with(source="github:example-org/aiam-engine.git"), "engine.source must be", id="source-dot-git"),
    pytest.param(engine_with(source="github:-org/aiam-engine"), "engine.source must be", id="source-owner-starts-with-dash"),
    pytest.param(engine_with(source="github:example-org/aiam engine"), "engine.source must be", id="source-space"),
    pytest.param(engine_with(source="github:example-org/aiam-engine\n"), "engine.source must be", id="source-trailing-newline"),
    pytest.param(engine_with(source="https://github.com/example-org/aiam-engine"), "engine.source must be", id="source-url"),
    pytest.param(engine_with(source="PyPI"), "engine.source must be", id="source-case"),
    pytest.param(engine_with(source=5), "engine.source must be", id="source-number"),
    pytest.param(engine_with(ref=""), "engine.ref must be", id="ref-empty"),
    pytest.param(engine_with(ref=1.2), "engine.ref must be", id="ref-float"),
    pytest.param(engine_with(ref=3), "engine.ref must be", id="ref-integer"),
    pytest.param(engine_with(ref=True), "engine.ref must be", id="ref-boolean"),
    *[
        pytest.param(engine_with(ref=ref), "engine.ref must be", id=f"ref-{label}")
        for label, ref in {
            "space": "v1 x",
            "and": "v1 && echo x",
            "substitution": "$(id)",
            "variable": "v$HOME",
            "backtick": "v1`id`",
            "semicolon": "v1;x",
            "double-quote": 'v1"x',
            "single-quote": "v1'x",
            "pipe": "v1|x",
            "ampersand": "v1&x",
            "redirect": "v1>x",
            "less-than": "v1<x",
            "backslash": "v1\\x",
            "fragment": "v1#egg",
            "at": "v1@x",
            "star": "v1*",
            "question": "v1?",
            "braces": "v1{a}",
            "parens": "v1(a)",
            "bang": "v1!",
            "tilde": "v1~",
            "newline": "v1\n  - run: x",
            "trailing-newline": "v1\n",
            "leading-dash": "-v1",
            "leading-dot": ".v1",
            "parent": "../v1",
        }.items()
    ],
    pytest.param(engine_with(source="pypi", private=False, ref="release/1.0"), "engine.ref must be a version", id="pypi-version-with-slash"),
    pytest.param(engine_with(package=""), "engine.package must be", id="package-empty"),
    pytest.param(engine_with(package="bad name"), "engine.package must be", id="package-space"),
    pytest.param(engine_with(package="-bad"), "engine.package must be", id="package-leading-dash"),
    pytest.param(engine_with(package="a;b"), "engine.package must be", id="package-semicolon"),
    pytest.param(engine_with(package="a/b"), "engine.package must be", id="package-slash"),
    pytest.param(engine_with(package="aiam\n"), "engine.package must be", id="package-trailing-newline"),
    pytest.param(engine_with(package=7), "engine.package must be", id="package-number"),
    pytest.param(engine_with(private="true"), "engine.private must be true or false", id="private-string"),
    pytest.param(engine_with(private=1), "engine.private must be true or false", id="private-integer"),
    pytest.param(engine_with(private=None), "engine.private must be true or false", id="private-null"),
    pytest.param(engine_with(source="pypi", ref="0.1.0", private=True), "engine.private needs a github", id="private-pypi"),
    pytest.param({**engine_with(), "privte": True}, "unknown key(s) privte", id="typo-in-a-key"),
]


@pytest.mark.parametrize("engine, message", BAD_ENGINES)
def test_a_malformed_engine_is_an_error_that_writes_nothing(library, capsys, engine, message):
    edit_policy(library, engine=engine)
    for args in (["reconcile"], ["reconcile", "--check"], ["reconcile", "--write"]):
        assert run(library, *args) == 1
        err = capsys.readouterr().err
        assert err.startswith("error: governance/policy.yaml: engine"), err
        assert message in err, err
    assert not (library / ".github").exists()


def test_parse_engine_raises_reconcile_error_which_is_a_value_error():
    with pytest.raises(ReconcileError, match="engine.ref is required") as excinfo:
        parse_engine({"engine": {"source": "pypi"}})
    assert isinstance(excinfo.value, ValueError)
    assert parse_engine({}) is None  # no engine block: the toolkit is built from the repository
    assert parse_engine(None) is None


def test_init_stops_on_a_malformed_engine_and_leaves_the_policy_alone(tmp_path, capsys):
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    edit_policy(root, engine={"source": "github:example-org/aiam-engine"})
    policy = (root / "governance" / "policy.yaml").read_bytes()
    shutil.rmtree(root / ".github")
    capsys.readouterr()

    assert main(["--root", str(root), "init"]) == 1
    assert "engine.ref is required" in capsys.readouterr().err
    assert (root / "governance" / "policy.yaml").read_bytes() == policy
    assert not (root / ".github").exists()


def test_invalid_yaml_in_the_policy_is_an_error(library, capsys):
    (library / "governance" / "policy.yaml").write_text("surfaces_by_kind: [unclosed\n", encoding="utf-8")
    assert run(library, "reconcile") == 1
    assert capsys.readouterr().err.startswith("error: ")
    assert not (library / ".github").exists()


@pytest.mark.parametrize("name", ["policy", "owners"])
def test_a_governance_file_that_is_not_a_mapping_is_an_error(library, capsys, name):
    (library / "governance" / f"{name}.yaml").write_text("- a\n- list\n", encoding="utf-8")
    assert run(library, "reconcile") == 1
    assert f"governance/{name}.yaml must be a YAML mapping" in capsys.readouterr().err
    assert not (library / ".github").exists()


def test_reconcile_refuses_malformed_nested_owners_before_updating_any_file(reconciled, capsys):
    edit_governance(reconciled, "owners", domains=["general"])
    (reconciled / ".github/workflows/drift.yml").write_text("# local edit\n", encoding="utf-8")
    before = snapshot(reconciled)
    capsys.readouterr()

    for args in (["reconcile"], ["reconcile", "--check"]):
        assert run(reconciled, *args) == 1
        err = capsys.readouterr().err
        assert "cannot generate .github/CODEOWNERS" in err and "malformed" in err
        assert snapshot(reconciled) == before


def test_a_missing_owners_file_is_an_error(library, capsys):
    (library / "governance" / "owners.yaml").unlink()
    assert run(library, "reconcile") == 1
    assert "owners.yaml" in capsys.readouterr().err


def test_a_codeowners_path_outside_the_repository_is_refused(library, tmp_path, capsys):
    edit_policy(library, codeowners_path="../outside/CODEOWNERS")
    assert run(library, "reconcile") == 1
    assert "resolves outside the repository" in capsys.readouterr().err
    assert not (tmp_path / "outside").exists()
    assert not (library / ".github").exists()  # nothing was written, not even the workflows


@pytest.mark.parametrize(
    "bad_path, match",
    [
        (".github/workflows/deploy.yml", "is one of the generated workflows"),
        (".github/workflows/DRIFT.yml", "is one of the generated workflows"),
        (".github/workflows/../workflows/drift.yml", "is one of the generated workflows"),
        ("governance/policy.yaml", "cannot be inside governance/"),
        ("governance/CODEOWNERS", "cannot be inside governance/"),
    ],
)
def test_a_codeowners_path_that_is_a_generated_workflow_or_inside_governance_is_refused(library, capsys, bad_path, match):
    policy_before = (library / "governance" / "policy.yaml").read_bytes()
    edit_policy(library, codeowners_path=bad_path)
    assert run(library, "reconcile") == 1
    assert match in capsys.readouterr().err
    assert not (library / ".github").exists()
    assert b"surfaces_by_kind" in (library / "governance" / "policy.yaml").read_bytes()
    (library / "governance" / "policy.yaml").write_bytes(policy_before)


def test_underscore_prefixed_git_ref_is_accepted(library):
    edit_policy(library, engine=engine_with(ref="_release"))
    assert run(library, "reconcile") == 0
    assert '.git@_release"' in (library / ".github/workflows/drift.yml").read_text(encoding="utf-8")


def test_a_generated_path_that_is_a_directory_is_refused(reconciled, capsys):
    (reconciled / CODEOWNERS).unlink()
    (reconciled / CODEOWNERS).mkdir()
    capsys.readouterr()
    for args in (["reconcile"], ["reconcile", "--check"]):
        assert run(reconciled, *args) == 1
        assert "is a directory" in capsys.readouterr().err


def test_reconcile_reports_a_blocked_output_directory_without_clobbering_files(library, capsys):
    (library / ".github").write_bytes(b"existing operator notes\n")
    before = snapshot(library)

    assert run(library, "reconcile", "--write") == 1
    assert capsys.readouterr().err.startswith("error: ")
    assert snapshot(library) == before


def link_directory(link: Path, target: Path) -> None:
    """Make `link` a directory link to `target`: a symbolic link, or a junction where Windows will not allow one."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        if os.name != "nt":
            pytest.skip("this account cannot create symbolic links")
    made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
    if made.returncode != 0:
        pytest.skip(f"this account can create neither symbolic links nor junctions: {made.stdout}{made.stderr}")


def test_a_symlink_that_leaves_the_repository_is_refused(reconciled, tmp_path, capsys):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    shutil.rmtree(reconciled / ".github" / "workflows")
    link_directory(reconciled / ".github" / "workflows", elsewhere)
    capsys.readouterr()
    for args in (["reconcile"], ["reconcile", "--check"]):
        assert run(reconciled, *args) == 1
        assert "resolves outside the repository" in capsys.readouterr().err
    assert list(elsewhere.iterdir()) == []


# --- aiam init -----------------------------------------------------------------------------------------------


def test_init_scaffolds_a_repository_that_validates_and_reconciles(tmp_path, capsys):
    root = tmp_path / "new-library"  # does not exist yet
    assert main(["--root", str(root), "init"]) == 0
    out = capsys.readouterr().out
    for rel in ("governance/policy.yaml", "governance/owners.yaml", "governance/destinations.yaml"):
        assert (root / rel).is_file()
        assert f"created {rel}" in out
    for kind in ("skills", "agents", "prompts"):
        assert (root / "assets" / kind).is_dir()
    for rel in MANAGED:
        assert (root / rel).is_file()

    assert main(["--root", str(root), "validate"]) == 0
    assert main(["--root", str(root), "reconcile", "--check"]) == 0
    assert main(["--root", str(root), "governance", "codeowners"]) == 0
    # The scaffolded policy leaves engine commented out (fail-closed) so no third-party namespace is ever installed from.
    policy = yaml.safe_load((root / "governance" / "policy.yaml").read_text(encoding="utf-8"))
    assert "engine" not in policy
    expected = render_workflows(None)
    assert {rel: (root / rel).read_bytes() for rel in expected} == {rel: text.encode("utf-8") for rel, text in expected.items()}


def test_init_never_scaffolds_an_install_from_a_third_party_placeholder_namespace(tmp_path):
    """Fail-closed: a freshly scaffolded library must never pip-install from example-org or any hardcoded placeholder."""
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    for name in WORKFLOWS:
        text = (root / ".github" / "workflows" / f"{name}.yml").read_text(encoding="utf-8")
        assert "example-org" not in text, f"{name}.yml installs from a third-party placeholder namespace"
        assert "aiam-engine" not in text, name


def test_the_scaffolded_policy_has_a_commented_engine_template_pinned_to_the_version(tmp_path):
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    policy_text = (root / "governance" / "policy.yaml").read_text(encoding="utf-8")
    assert "# engine:" in policy_text
    assert f"#   ref: v{__version__}" in policy_text
    assert parse_engine(yaml.safe_load(policy_text)) is None


def test_init_tells_the_operator_to_point_the_engine_at_their_toolkit_and_reconcile(tmp_path, capsys):
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    captured = capsys.readouterr()
    next_steps = captured.out[captured.out.index("Next:") :]
    assert "Uncomment and point `engine` in governance/policy.yaml at where your workflows install aiam from" in next_steps
    assert "`aiam reconcile`" in next_steps
    assert "warning: governance/policy.yaml has no `engine`" in captured.err


def test_following_the_next_steps_configures_the_engine_in_every_workflow(tmp_path):
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    edit_policy(root, engine=engine_with(ref="v9.9.9"))  # step 1: the operator pins an engine of their own (here: private, at another ref)
    assert run(root, "reconcile", "--check") == 1  # the workflows still have the fail-closed monorepo render
    assert run(root, "reconcile") == 0
    assert run(root, "reconcile", "--check") == 0
    for name in WORKFLOWS:
        text = (root / ".github" / "workflows" / f"{name}.yml").read_text(encoding="utf-8")
        assert text.count('.git@v9.9.9"') == INSTALLS[name], name
        assert text.count("name: Mint the engine read token") == INSTALLS[name], name
        for in_tree in IN_TREE_INSTALLS:
            assert in_tree not in text, name


def test_init_warns_when_an_existing_policy_names_no_engine_and_the_repository_has_no_toolkit(library, capsys):
    """`init` never overwrites governance/policy.yaml, so it cannot add the engine itself: it says what CI will fail on."""
    assert "engine" not in yaml.safe_load((library / "governance" / "policy.yaml").read_text(encoding="utf-8"))
    assert main(["--root", str(library), "init"]) == 0
    captured = capsys.readouterr()
    assert "warning: governance/policy.yaml has no `engine`" in captured.err
    assert "no pyproject.toml or setup.py" in captured.err
    assert "`aiam reconcile`" in captured.err
    assert SELF_INSTALL in (library / ".github/workflows/drift.yml").read_text(encoding="utf-8")  # the warning is true
    assert "Uncomment and point `engine` in governance/policy.yaml" in captured.out


@pytest.mark.parametrize("toolkit_file", ["pyproject.toml", "setup.py"])
def test_init_does_not_warn_when_the_repository_holds_the_toolkit_it_installs(library, capsys, toolkit_file):
    (library / toolkit_file).write_text("", encoding="utf-8")
    assert main(["--root", str(library), "init"]) == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("mode", ENGINE_MODES)
def test_init_does_not_warn_when_the_existing_policy_names_an_engine(library, capsys, mode):
    edit_policy(library, engine=MODES[mode])
    assert main(["--root", str(library), "init"]) == 0
    assert capsys.readouterr().err == ""


def test_init_uses_the_current_directory_when_no_root_is_given(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    for rel in ("governance/policy.yaml", "governance/owners.yaml", "governance/destinations.yaml", *MANAGED):
        assert (tmp_path / rel).is_file()
    assert main(["reconcile", "--check"]) == 0


def test_init_reports_a_scaffold_error_when_the_root_is_an_existing_file(tmp_path, capsys):
    root = tmp_path / "not-a-directory"
    root.write_bytes(b"keep this file\n")

    assert main(["--root", str(root), "init"]) == 1
    assert capsys.readouterr().err.startswith("error: ")
    assert root.read_bytes() == b"keep this file\n"


def test_concurrent_scaffold_creation_keeps_exactly_one_writers_complete_file(tmp_path):
    """Two scaffolders racing to create governance must never overwrite one another."""
    path = tmp_path / "governance/policy.yaml"
    barrier = Barrier(2)
    texts = ("engine:\n  source: pypi\n  ref: '1.0'\n", "engine:\n  source: pypi\n  ref: '2.0'\n")

    def create(text):
        barrier.wait(timeout=10)
        return reconcile._create(path, text)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(create, texts))

    assert sorted(results) == [False, True]
    assert path.read_text(encoding="utf-8") == texts[results.index(True)]


def test_init_never_overwrites_a_governance_file_and_creates_the_ones_that_are_missing(library):
    kept = {rel: (library / rel).read_bytes() + b"# local edit\n" for rel in ("governance/policy.yaml", "governance/owners.yaml")}
    for rel, data in kept.items():
        (library / rel).write_bytes(data)
    destinations = library / "governance" / "destinations.yaml"
    destinations.unlink()

    assert main(["--root", str(library), "init"]) == 0
    assert {rel: (library / rel).read_bytes() for rel in kept} == kept
    assert yaml.safe_load(destinations.read_text(encoding="utf-8"))["m365-copilot-agent"]["app_id_namespace"]
    assert main(["--root", str(library), "reconcile", "--check"]) == 0


def test_init_leaves_an_existing_destinations_file_alone(library):
    destinations = library / "governance" / "destinations.yaml"
    before = destinations.read_bytes()
    assert main(["--root", str(library), "init"]) == 0
    assert destinations.read_bytes() == before


def test_init_is_idempotent(tmp_path, capsys):
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    first = snapshot(root)
    capsys.readouterr()
    assert main(["--root", str(root), "init"]) == 0
    out = capsys.readouterr().out
    assert snapshot(root) == first
    assert [line for line in out.splitlines() if line.startswith("created ")] == []
    assert "0 written, 6 unchanged" in out


def test_init_keeps_the_empty_asset_folders_in_version_control_but_only_where_they_are_empty(tmp_path):
    root = tmp_path / "library"
    (root / "assets" / "skills").mkdir(parents=True)
    (root / "assets" / "skills" / "notes.txt").write_text("existing\n", encoding="utf-8")
    assert main(["--root", str(root), "init"]) == 0
    assert not (root / "assets" / "skills" / ".gitkeep").exists()
    assert (root / "assets" / "agents" / ".gitkeep").is_file()
    assert (root / "assets" / "prompts" / ".gitkeep").is_file()
    assert main(["--root", str(root), "validate"]) == 0  # the catalog ignores both


def test_init_gives_each_library_its_own_app_id_namespace(tmp_path):
    namespaces = []
    for name in ("one", "two"):
        root = tmp_path / name
        assert main(["--root", str(root), "init"]) == 0
        destinations = yaml.safe_load((root / "governance" / "destinations.yaml").read_text(encoding="utf-8"))
        namespace = destinations["m365-copilot-agent"]["app_id_namespace"]
        assert uuid.UUID(namespace).version == 4
        assert destinations["m365-cowork-plugin"]["app_id_namespace"] == namespace
        namespaces.append(namespace)
    assert namespaces[0] != namespaces[1]


def test_the_scaffolded_policy_accepts_the_example_assets(tmp_path):
    """The scaffold is a working policy: assets validate against it once their owners are registered."""
    root = tmp_path / "library"
    assert main(["--root", str(root), "init"]) == 0
    shutil.copy(REPO / "examples" / "governance" / "owners.yaml", root / "governance" / "owners.yaml")
    shutil.copytree(REPO / "examples" / "assets", root / "assets", dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))

    assert main(["--root", str(root), "reconcile"]) == 0
    assert "/assets/agents/travel-policy-advisor/" in (root / CODEOWNERS).read_text(encoding="utf-8")
    assert main(["--root", str(root), "validate"]) == 0
    assert main(["--root", str(root), "reconcile", "--check"]) == 0


def test_init_through_the_real_command_line(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(REPO / "src"), "PYTHONUTF8": "1"}
    for args in (["init"], ["validate"], ["reconcile", "--check"]):
        proc = subprocess.run([sys.executable, "-m", "aiam", *args], cwd=tmp_path, env=env, capture_output=True, text=True)
        assert proc.returncode == 0, f"aiam {' '.join(args)}\n{proc.stdout}\n{proc.stderr}"
    assert (tmp_path / CODEOWNERS).is_file()
