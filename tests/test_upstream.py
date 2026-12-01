import json
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from aiam.upstream import UpstreamError, synchronize
from aiam.validate import validate_repo
from conftest import committed_template, move_codeowners


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def write(root: Path, relative: str, content: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def commit(root: Path, message: str) -> str:
    git(root, "add", "-A")
    git(root, "commit", "-qm", message)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture(scope="session")
def _upstream_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The upstream checkout, committed once per test session. Every test gets its own copy of it."""
    root = tmp_path_factory.mktemp("upstream-template") / "upstream"
    root.mkdir()
    write(
        root,
        "skills/alpha/SKILL.md",
        "---\nname: alpha\ndescription: Use for the alpha workflow.\n---\n\n# Alpha\nOriginal.\n",
    )
    write(root, "skills/alpha/references/guide.md", "# Guide\n")
    write(
        root,
        "agents/bravo.agent.md",
        "---\nname: Bravo\ndescription: Use to review a bravo request.\n---\n\n# Bravo\nReview.\n",
    )
    write(
        root,
        "prompts/charlie.prompt.md",
        "---\ndescription: Draft a charlie summary.\n---\n\nSummarize the supplied material.\n",
    )
    committed_template(root, message="initial upstream")
    return root


@pytest.fixture
def upstream(tmp_path: Path, _upstream_template: Path) -> Path:
    root = tmp_path / "upstream"
    shutil.copytree(_upstream_template, root)
    return root


@pytest.fixture
def configured(lib):
    config = {
        "upstream_repository": "example-owner/copilot-config",
        "provenance_file": "governance/upstream-provenance.json",
        "default_owner": "@platform-admin",
        "default_domain": "engineering",
        "default_audience": "engineering",
        "default_classification": "general",
        "domain_routing": [],
        "exclusions": [],
        "surface_exclusions": {"m365-cowork-plugin": []},
        "path_rewrites": [],
        "agent_companions": {},
        "guardrails": {"enabled": False},
    }
    lib.write("governance/upstream-sync.yaml", yaml.safe_dump(config, sort_keys=False))
    return lib


def test_full_crud_and_unchanged_sync_are_idempotent(configured, upstream):
    lib = configured
    first_sha = git(upstream, "rev-parse", "HEAD")
    synchronize(lib.root, upstream)
    alpha = lib.root / "assets/skills/alpha"
    bravo = lib.root / "assets/agents/bravo"
    charlie = lib.root / "assets/prompts/charlie"
    assert (alpha / "references/guide.md").read_text(encoding="utf-8") == "# Guide\n"
    assert "Review." in (bravo / "instructions.md").read_text(encoding="utf-8")
    assert "Summarize" in (charlie / "prompt.md").read_text(encoding="utf-8")
    provenance = json.loads(lib.read("governance/upstream-provenance.json"))
    assert provenance["commit"] == first_sha
    assert provenance["repository"] == "example-owner/copilot-config"

    before = {p.relative_to(lib.root): p.read_bytes() for p in (lib.root / "assets").rglob("*") if p.is_file()}
    before_provenance = lib.read("governance/upstream-provenance.json")
    synchronize(lib.root, upstream)
    assert before == {p.relative_to(lib.root): p.read_bytes() for p in (lib.root / "assets").rglob("*") if p.is_file()}
    assert before_provenance == lib.read("governance/upstream-provenance.json")

    write(upstream, "skills/alpha/references/guide.md", "# Updated guide\n")
    (upstream / "agents/bravo.agent.md").unlink()
    second_sha = commit(upstream, "change skill and retire agent")
    synchronize(lib.root, upstream)
    manifest = yaml.safe_load((alpha / "asset.yaml").read_text(encoding="utf-8"))
    assert manifest["version"] == "1.0.1"
    assert second_sha[:7] in manifest["changelog"][0]["summary"]
    assert (alpha / "references/guide.md").read_text(encoding="utf-8") == "# Updated guide\n"
    assert not bravo.exists()
    assert charlie.exists()
    assert (lib.root / "assets/skills/release-notes-writer").exists()


def test_local_edits_or_unmanaged_collisions_never_get_overwritten(configured, upstream):
    lib = configured
    collision = lib.root / "assets/skills/alpha"
    collision.mkdir()
    (collision / "notes.md").write_text("hand-written", encoding="utf-8")
    with pytest.raises(UpstreamError, match="unmanaged"):
        synchronize(lib.root, upstream)
    assert (collision / "notes.md").read_text(encoding="utf-8") == "hand-written"
    assert not (lib.root / "assets/agents/bravo").exists()

    shutil.rmtree(collision)
    synchronize(lib.root, upstream)
    write(lib.root, "assets/skills/alpha/SKILL.md", "hand-edited")
    (upstream / "agents/bravo.agent.md").unlink()
    commit(upstream, "retire bravo")
    with pytest.raises(UpstreamError, match="modified"):
        synchronize(lib.root, upstream)
    assert (collision / "SKILL.md").read_text(encoding="utf-8") == "hand-edited"
    assert (lib.root / "assets/agents/bravo/instructions.md").exists()


def test_dirty_upstream_is_refused_without_falsifying_commit(configured, upstream):
    write(upstream, "skills/alpha/SKILL.md", "uncommitted source")
    with pytest.raises(UpstreamError, match="uncommitted"):
        synchronize(configured.root, upstream)
    assert not (configured.root / "assets/skills/alpha").exists()
    assert not (configured.root / "governance/upstream-provenance.json").exists()


def test_imported_assets_pass_existing_static_governance(configured, upstream):
    synchronize(configured.root, upstream)
    failures = [finding for finding in validate_repo(configured.root) if finding.severity == "error"]
    assert failures == []


def test_unrelated_upstream_commit_advances_provenance_without_version_bump(configured, upstream):
    synchronize(configured.root, upstream)
    original = configured.read("assets/skills/alpha/asset.yaml")
    write(upstream, "README.md", "An unrelated upstream change.\n")
    revision = commit(upstream, "change unrelated file")
    synchronize(configured.root, upstream)
    assert configured.read("assets/skills/alpha/asset.yaml") == original
    assert json.loads(configured.read("governance/upstream-provenance.json"))["commit"] == revision


def test_a_write_failure_rolls_back_already_replaced_assets(configured, upstream, monkeypatch):
    from aiam import upstream as module

    synchronize(configured.root, upstream)
    before = configured.read("assets/skills/alpha/SKILL.md")
    before_provenance = configured.read("governance/upstream-provenance.json")
    write(upstream, "skills/alpha/SKILL.md", "---\nname: alpha\ndescription: Use for the alpha workflow.\n---\nChanged.\n")
    write(upstream, "prompts/charlie.prompt.md", "---\ndescription: Draft a charlie summary.\n---\nChanged prompt.\n")
    commit(upstream, "change two assets")
    original = module.os.replace
    failed = False

    def fail_once(source, destination):
        nonlocal failed
        if not failed and str(source).endswith("new-1"):
            failed = True
            raise OSError("simulated disk failure")
        return original(source, destination)

    monkeypatch.setattr(module.os, "replace", fail_once)
    with pytest.raises(OSError, match="simulated"):
        synchronize(configured.root, upstream)
    assert configured.read("assets/skills/alpha/SKILL.md") == before
    assert configured.read("governance/upstream-provenance.json") == before_provenance


def test_guardrail_sources_are_tracked_and_user_edits_are_protected(configured, upstream):
    config = yaml.safe_load(configured.read("governance/upstream-sync.yaml"))
    config["guardrails"] = {
        "enabled": True,
        "instructions": "rules/global.md",
        "hook_readme": "rules/hook.md",
        "hook_script": "rules/hook.sh",
    }
    configured.write("governance/upstream-sync.yaml", yaml.safe_dump(config, sort_keys=False))
    write(upstream, "rules/global.md", "Ask before a write.\n")
    write(upstream, "rules/hook.md", "The hook checks writes.\n")
    write(upstream, "rules/hook.sh", "#!/bin/sh\nexit 0\n")
    commit(upstream, "add guardrail sources")
    synchronize(configured.root, upstream)
    skill = configured.read("assets/skills/copilot-rigor-and-guardrails/SKILL.md")
    assert "Ask before a write." in skill
    assert "not installed or enforced" in skill
    prefs = configured.read("governance/cowork-preferences-source.md")
    assert prefs.startswith("Ask before a write.\n")
    assert "CLI Hook Safeguards" in prefs
    configured.write("governance/cowork-preferences-source.md", "My personal instructions.\n")
    with pytest.raises(UpstreamError, match="preferences.*modified"):
        synchronize(configured.root, upstream)
    assert configured.read("governance/cowork-preferences-source.md") == "My personal instructions.\n"


def test_companion_compaction_skill_companions_and_long_agent_splitting(configured, upstream):
    config = yaml.safe_load(configured.read("governance/upstream-sync.yaml"))
    config["companion_compaction"] = {
        "alpha": [{"pattern": "queries/*.kql", "target": "references/queries-bundle.md"}],
    }
    config["skill_companions"] = {"alpha": ["shared/scripts"]}
    config["agent_companions"] = {"bravo": ["shared/docs"]}
    configured.write("governance/upstream-sync.yaml", yaml.safe_dump(config, sort_keys=False))

    for idx in range(22):
        write(upstream, f"skills/alpha/queries/Q{idx:02d}.kql", f"// query {idx}\nResources | take 1\n")
    write(upstream, "shared/scripts/helper.py", "print('ok')\n")
    write(upstream, "shared/docs/ref.md", "# Shared reference\n")
    long_body = "# Bravo\n\n" + ("\n\n## Section\n\n" + ("Detailed guidance paragraph. " * 60)) * 20
    write(
        upstream,
        "agents/bravo.agent.md",
        f"---\nname: Bravo\ndescription: Use to review a bravo request.\n---\n\n{long_body}\n",
    )
    commit(upstream, "add queries, shared companions and long agent body")

    synchronize(configured.root, upstream)
    failures = [f for f in validate_repo(configured.root) if f.severity == "error"]
    assert failures == []
    assert (configured.root / "assets/skills/alpha/references/queries-bundle.md").is_file()
    assert not (configured.root / "assets/skills/alpha/queries").exists()
    assert (configured.root / "assets/skills/alpha/scripts/helper.py").is_file()
    assert (configured.root / "assets/agents/bravo/references/shared/docs/ref.md").is_file()
    assert (configured.root / "assets/agents/bravo/references/extended-instructions.md").is_file()
    assert len(configured.read("assets/agents/bravo/instructions.md")) <= 30000

    # Agent companions must never accept executable scripts
    write(upstream, "shared/docs/bad.py", "print('nope')\n")
    commit(upstream, "add script to agent companion")
    with pytest.raises(UpstreamError, match="script"):
        synchronize(configured.root, upstream)


def test_adding_script_to_existing_skill_and_custom_evals_do_not_deadlock(configured, upstream):
    synchronize(configured.root, upstream)
    assert [f for f in validate_repo(configured.root) if f.severity == "error"] == []

    # Maintainer refines evals.yaml downstream
    evals_path = "assets/skills/alpha/evals.yaml"
    custom_evals = configured.read(evals_path).replace("Generated smoke case", "Custom behavioral evaluation")
    configured.write(evals_path, custom_evals)

    # Upstream adds a script to alpha (which previously had no capabilities)
    write(upstream, "skills/alpha/scripts/helper.py", "print('helper')\n")
    commit(upstream, "add helper script to alpha")

    # Sync succeeds, preserves the custom eval, adds permission-failure case, and passes validation
    synchronize(configured.root, upstream)
    assert "Custom behavioral evaluation" in configured.read(evals_path)
    assert "permission-failure" in configured.read(evals_path)
    assert [f for f in validate_repo(configured.root) if f.severity == "error"] == []


def test_asset_id_scoped_script_rewrite_preserves_cross_skill_paths(configured, upstream):
    config = yaml.safe_load(configured.read("governance/upstream-sync.yaml"))
    config["path_rewrites"] = [
        {
            "pattern": r"(?:\$env:USERPROFILE|~)[\\/]+\." + r"copilot[\\/]+skills[\\/]+{asset_id}[\\/]+scripts[\\/]+",
            "replacement": "scripts/",
        },
        {
            "pattern": r"\$env:USERPROFILE[\\/]+\.copilot",
            "replacement": "~/.copilot",
        },
    ]
    configured.write("governance/upstream-sync.yaml", yaml.safe_dump(config, sort_keys=False))
    write(
        upstream,
        "skills/alpha/SKILL.md",
        "---\nname: alpha\ndescription: Use for the alpha workflow.\n---\n"
        r"Run `$env:USERPROFILE\.copilot\skills\alpha\scripts\own.py` and "
        r"`$env:USERPROFILE\.copilot\skills\other-skill\scripts\foreign.py`." "\n",
    )
    commit(upstream, "self and cross skill script refs")
    synchronize(configured.root, upstream)
    skill_text = configured.read("assets/skills/alpha/SKILL.md")
    assert "`scripts/own.py`" in skill_text
    assert "`~/.copilot\\skills\\other-skill\\scripts\\foreign.py`" in skill_text


def test_example_configuration_is_valid_against_the_bundled_schema():
    from aiam.upstream import _configuration
    from conftest import REPO

    assert not (REPO / "examples" / "schemas").exists()
    config = _configuration(REPO / "examples")
    assert config["upstream_repository"] == "example-org/copilot-config"
    assert config["default_owner"] == "@platform-admin"


def test_example_configuration_imports_a_checkout(lib, upstream):
    from conftest import REPO

    lib.write("governance/upstream-sync.yaml", (REPO / "examples" / "governance" / "upstream-sync.yaml").read_text(encoding="utf-8"))
    synchronize(lib.root, upstream)
    assert (lib.root / "assets/skills/alpha/asset.yaml").is_file()
    assert [f for f in validate_repo(lib.root) if f.severity == "error"] == []


def test_sync_checks_and_regenerates_the_codeowners_file_where_policy_keeps_it(configured, upstream):
    lib = configured
    move_codeowners(lib, "CODEOWNERS")
    in_sync = lib.read("CODEOWNERS")
    lib.write("CODEOWNERS", "# edited by hand\n")
    with pytest.raises(UpstreamError, match="CODEOWNERS has local edits or is out of sync"):
        synchronize(lib.root, upstream)
    assert not (lib.root / "assets/skills/alpha").exists()

    lib.write("CODEOWNERS", in_sync)
    synchronize(lib.root, upstream)
    assert "/assets/skills/alpha/ @platform-admin" in lib.read("CODEOWNERS")
    assert not (lib.root / ".github" / "CODEOWNERS").exists()
    assert [f for f in validate_repo(lib.root) if f.severity == "error"] == []

