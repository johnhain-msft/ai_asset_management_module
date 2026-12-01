import pytest
import yaml

from aiam.catalog import Catalog
from aiam.cli import main
from aiam.config import load_governance
from aiam.governance import (
    CODEOWNERS_PATH,
    GOVERNANCE_PATH_EXEMPT,
    GOVERNANCE_PATH_PREFIXES,
    PLATFORM_PATHS,
    SECURITY_OWNED_PATHS,
    ChangeAssessment,
    assess_changes,
    codeowners_findings,
    evaluate_security_gate,
    generate_codeowners,
)
from aiam.repo import GitRefSource, WorktreeSource
from aiam.validate import validate_repo

AGENT = "assets/agents/travel-policy-advisor"
SKILL = "assets/skills/release-notes-writer"
HEAD_SHA = "a" * 40


def assess(lib, changed_paths=None):
    gov = load_governance(lib.root)
    return assess_changes(Catalog.load(GitRefSource(lib.root, "HEAD")), Catalog.load(WorktreeSource(lib.root)), gov, changed_paths)


def triggers(lib, changed_paths=None):
    return {t for a in assess(lib, changed_paths) for t in a.triggers}


def test_content_only_change_needs_no_security_review(lib):
    lib.edit(f"{AGENT}/instructions.md", "Contoso", "Contoso Ltd")
    result = assess(lib)
    assert [(a.asset_id, a.change, a.triggers) for a in result] == [("travel-policy-advisor", "modified", [])]


def test_capability_added(lib):
    lib.edit(f"{AGENT}/asset.yaml", "capabilities: []", "capabilities: [graph.mail.read]")
    assert triggers(lib) == {"capability_added"}


def test_classification_raised(lib):
    lib.edit(f"{AGENT}/asset.yaml", "data_classification: general", "data_classification: confidential")
    assert triggers(lib) == {"classification_raised"}


def test_classification_lowered_is_not_a_trigger(lib):
    lib.edit(f"{AGENT}/asset.yaml", "data_classification: general", "data_classification: public")
    assert triggers(lib) == set()


def test_scripts_and_dependencies_changed(lib):
    lib.write(f"{SKILL}/scripts/collect_commits.py", lib.read(f"{SKILL}/scripts/collect_commits.py") + "\n# tweak\n")
    lib.write(f"{SKILL}/requirements.txt", "httpx==0.27.0\n")
    assert triggers(lib) == {"scripts_changed", "dependencies_changed"}


def test_new_asset_with_capabilities(lib):
    lib.remove(SKILL)
    lib.commit("drop skill")
    lib.git("checkout", "-q", "HEAD~1", "--", SKILL)
    lib.git("reset", "-q")
    assert {"new_asset_with_capabilities", "scripts_changed"} <= triggers(lib)


def test_new_confidential_asset_and_undeclared_script_trigger_security_review(lib):
    lib.remove(AGENT)
    lib.commit("drop agent")
    lib.git("checkout", "-q", "HEAD~1", "--", AGENT)
    lib.git("reset", "-q")
    lib.edit(f"{AGENT}/asset.yaml", "data_classification: general", "data_classification: confidential")
    lib.write(f"{AGENT}/bin/helper.py", "print('hi')\n")
    assert {"classification_raised", "scripts_changed"} <= triggers(lib)


def test_governance_paths_trigger_review(lib):
    assert triggers(lib, ["governance/policy.yaml"]) == {"governance_changed"}
    assert triggers(lib, [".github/workflows/deploy.yml"]) == {"governance_changed"}
    assert triggers(lib, [".github/actions/setup/action.yml"]) == {"governance_changed"}
    assert triggers(lib, ["src/aiam/governance.py"]) == {"governance_changed"}
    assert triggers(lib, ["pyproject.toml"]) == {"governance_changed"}
    assert triggers(lib, ["tests/test_intake.py"]) == {"governance_changed"}
    assert triggers(lib, ["integrations/teams/submission-card.json"]) == {"governance_changed"}
    assert triggers(lib, ["docs/contributing.md"]) == set()
    assert triggers(lib, ["README.md"]) == set()


def test_generated_codeowners_alone_does_not_trigger_review(lib):
    # validation pins CODEOWNERS to owners.yaml + manifests, so it cannot change independently
    assert triggers(lib, [".github/CODEOWNERS"]) == set()


def test_codeowners_lists_owner_and_domain_owners(lib):
    text = generate_codeowners(Catalog.load(WorktreeSource(lib.root)), load_governance(lib.root))
    assert f"/{AGENT}/ @platform-admin" in text
    assert "/governance/" in text


def test_codeowners_gives_workflows_to_security_reviewers(lib):
    # A PR's workflows run from its own commit; GitHub reads CODEOWNERS from the base branch, so
    # code-owner review on these paths is the control a PR can't rewrite.
    lib.edit("governance/owners.yaml", 'security_reviewers: ["platform-admin"]', 'security_reviewers: ["sec-lead", "sec-two"]')
    lines = generate_codeowners(Catalog.load(WorktreeSource(lib.root)), load_governance(lib.root)).splitlines()
    assert "/.github/workflows/ @sec-lead @sec-two" in lines
    assert "/.github/actions/ @sec-lead @sec-two" in lines
    assert lines.index("/.github/ @platform-admin") < lines.index("/.github/workflows/ @sec-lead @sec-two")


# --- policy.yaml decides which paths are platform-owned, security-owned and governance --------


def set_policy(lib, **updates):
    policy = yaml.safe_load(lib.read("governance/policy.yaml"))
    policy.update(updates)
    lib.write("governance/policy.yaml", yaml.safe_dump(policy, sort_keys=False))


def codeowners_lines(lib):
    return generate_codeowners(Catalog.load(WorktreeSource(lib.root)), load_governance(lib.root)).splitlines()


def test_path_settings_default_to_the_module_constants(lib):
    gov = load_governance(lib.root)
    assert gov.platform_paths == PLATFORM_PATHS
    assert gov.security_owned_paths == SECURITY_OWNED_PATHS
    assert gov.governance_path_prefixes == GOVERNANCE_PATH_PREFIXES
    assert gov.codeowners_path == CODEOWNERS_PATH
    assert gov.governance_path_exempt == GOVERNANCE_PATH_EXEMPT
    assert gov.engine is None


def test_configured_platform_and_security_paths_replace_the_defaults(lib):
    set_policy(lib, platform_paths=["/governance/", "/docs/"], security_owned_paths=["/.github/workflows/"])
    lines = codeowners_lines(lib)
    assert "/governance/ @platform-admin" in lines and "/docs/ @platform-admin" in lines
    assert not {"/src/ @platform-admin", "/tests/ @platform-admin", "/pyproject.toml @platform-admin"} & set(lines)
    assert "/.github/workflows/ @platform-admin" in lines
    assert "/.github/actions/ @platform-admin" not in lines


def test_configured_governance_prefixes_and_exemptions_decide_what_needs_security_review(lib):
    set_policy(lib, governance_path_prefixes=["policy/", "CODEOWNERS"], governance_path_exempt=["policy/generated.md"])
    assert triggers(lib, ["policy/rules.md"]) == {"governance_changed"}
    assert triggers(lib, ["policy/generated.md"]) == set()
    assert triggers(lib, ["governance/policy.yaml"]) == set()  # not a governance path any more
    assert triggers(lib, ["CODEOWNERS"]) == {"governance_changed"}  # an explicit exemption list replaces the default one


def test_the_generated_codeowners_file_is_exempt_wherever_it_lives(lib):
    set_policy(lib, codeowners_path="CODEOWNERS", governance_path_prefixes=["CODEOWNERS", "docs/"])
    assert triggers(lib, ["CODEOWNERS"]) == set()
    assert triggers(lib, ["docs/guide.md"]) == {"governance_changed"}


def test_codeowners_path_is_configurable(lib):
    default_file = lib.read(".github/CODEOWNERS")
    set_policy(lib, codeowners_path="CODEOWNERS")
    findings = codeowners_findings(lib.root, Catalog.load(WorktreeSource(lib.root)), load_governance(lib.root))
    assert [(f.code, f.file) for f in findings] == [("codeowners-out-of-sync", "CODEOWNERS")]

    assert main(["--root", str(lib.root), "governance", "codeowners", "--write"]) == 0
    assert lib.read("CODEOWNERS") == default_file
    assert lib.read(".github/CODEOWNERS") == default_file
    assert main(["--root", str(lib.root), "governance", "codeowners"]) == 0
    assert validate_repo(lib.root) == []


def test_engine_setting_is_a_mapping_and_each_read_is_a_copy(lib):
    engine = {"package": "aiam", "source": "github:example-org/aiam", "ref": "v0.1.0", "private": True}
    set_policy(lib, engine=engine)
    gov = load_governance(lib.root)
    assert gov.engine == engine
    gov.engine["ref"] = "changed"
    assert gov.engine == engine
    set_policy(lib, engine="pypi")
    assert load_governance(lib.root).engine is None


# --- security review gate -------------------------------------------------------------

TRIGGERED = [ChangeAssessment("travel-policy-advisor", "modified", ["capability_added"], ["adds capabilities: graph.mail.read"])]


def review(login, state, commit=HEAD_SHA, at="2026-10-01T10:00:00Z"):
    return {"user": {"login": login}, "state": state, "commit_id": commit, "submitted_at": at}


@pytest.fixture
def gov(lib):
    return load_governance(lib.root)


def test_gate_not_required_without_triggers(gov):
    result = evaluate_security_gate([ChangeAssessment("x", "modified")], [], HEAD_SHA, gov)
    assert (result.required, result.satisfied) == (False, True)


def test_gate_blocks_without_reviews(gov):
    result = evaluate_security_gate(TRIGGERED, [], HEAD_SHA, gov, "contributor")
    assert (result.required, result.satisfied) == (True, False)
    assert "platform-admin" in result.message


def test_gate_passes_with_security_approval_on_head(gov):
    result = evaluate_security_gate(TRIGGERED, [review("Platform-Admin", "APPROVED")], HEAD_SHA, gov, "contributor")
    assert result.satisfied and result.approvers == ["platform-admin"]


def test_gate_ignores_stale_approval(gov):
    result = evaluate_security_gate(TRIGGERED, [review("platform-admin", "APPROVED", commit="b" * 40)], HEAD_SHA, gov, "contributor")
    assert not result.satisfied and "older commit" in result.message


def test_gate_ignores_authors_own_approval(gov):
    result = evaluate_security_gate(TRIGGERED, [review("platform-admin", "APPROVED")], HEAD_SHA, gov, "platform-admin")
    assert not result.satisfied


def test_gate_ignores_non_security_reviewer(gov):
    result = evaluate_security_gate(TRIGGERED, [review("random-dev", "APPROVED")], HEAD_SHA, gov, "contributor")
    assert not result.satisfied


def test_latest_changes_requested_overrides_earlier_approval(gov):
    reviews = [review("platform-admin", "APPROVED", at="2026-10-01T10:00:00Z"), review("platform-admin", "CHANGES_REQUESTED", at="2026-10-01T11:00:00Z")]
    result = evaluate_security_gate(TRIGGERED, reviews, HEAD_SHA, gov, "contributor")
    assert not result.satisfied and "requested changes" in result.message


def test_comment_review_does_not_reset_approval(gov):
    reviews = [review("platform-admin", "APPROVED", at="2026-10-01T10:00:00Z"), review("platform-admin", "COMMENTED", at="2026-10-01T11:00:00Z")]
    assert evaluate_security_gate(TRIGGERED, reviews, HEAD_SHA, gov, "contributor").satisfied


def test_gate_judges_a_pr_by_the_base_branch_governance(lib, capsys):
    """A PR can't approve itself by editing the rules it is judged by."""
    import json

    from aiam.cli import main

    lib.git("checkout", "-q", "-b", "pr")
    lib.edit("governance/policy.yaml", "  - capability_added\n", "")
    lib.edit("governance/owners.yaml", "security_reviewers: [", "security_reviewers: [mallory, ")
    lib.edit(f"{AGENT}/asset.yaml", "capabilities: []", "capabilities: [graph.mail.read]")
    head = lib.commit("widen access and change the rules")
    reviews = lib.write("reviews.json", json.dumps({"head_sha": head, "author": "pat", "reviews": [
        {"user": {"login": "mallory"}, "state": "APPROVED", "commit_id": head, "submitted_at": "2026-01-01T00:00:00Z"}]}))

    assert main(["--root", str(lib.root), "governance", "security-gate", "--base", "main", "--reviews-file", str(reviews)]) == 1
    out = capsys.readouterr().out
    assert "BLOCKED" in out and "adds capabilities: graph.mail.read" in out and "governance/owners.yaml" in out

