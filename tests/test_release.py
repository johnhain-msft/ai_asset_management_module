import json
import zipfile
from pathlib import Path

import pytest

from aiam.destinations import cowork, m365, prompt_gallery, sha256_file
from aiam.release import MANIFEST_NAME, Release, ReleaseError, build_release, rebuild_mismatches

PROMPT = "assets/prompts/meeting-recap"
AGENT = "assets/agents/travel-policy-advisor"
SKILL = "assets/skills/release-notes-writer"


def build(lib, tmp_path: Path, name: str = "dist", previous: Release | None = None) -> Release:
    return build_release(lib.root, tmp_path / name, previous.dir if previous else None)


def bump(lib, path: str, old: str, new: str) -> None:
    """Bump the version and add its changelog entry (changelog is the last key in the samples)."""
    lib.edit(f"{path}/asset.yaml", f"version: {old}", f"version: {new}")
    text = lib.read(f"{path}/asset.yaml").rstrip("\n")
    lib.write(f"{path}/asset.yaml", text + f'\n  - version: {new}\n    date: "2026-10-01"\n    summary: Test change.\n')


def test_same_commit_builds_identical_artifacts(lib, tmp_path):
    first = build(lib, tmp_path, "a")
    second = build(lib, tmp_path, "b")
    assert first.release_id == second.release_id
    assert first.release_id.endswith(first.commit[:7])
    assert [(a["path"], a["sha256"]) for a in first.data["artifacts"]] == [(a["path"], a["sha256"]) for a in second.data["artifacts"]]


def test_release_requires_clean_worktree(lib, tmp_path):
    lib.edit(f"{PROMPT}/prompt.md", "recap", "summary")
    with pytest.raises(ReleaseError, match="uncommitted"):
        build(lib, tmp_path)


def test_tampered_artifact_is_refused(lib, tmp_path):
    release = build(lib, tmp_path)
    csv_path = release.dir / prompt_gallery.CATALOG
    csv_path.write_bytes(csv_path.read_bytes() + b"x")
    with pytest.raises(ReleaseError, match="SHA-256"):
        Release.load(release.dir, lib.root)


def test_manifest_cannot_point_outside_the_release(lib, tmp_path):
    release = build(lib, tmp_path)
    data = json.loads((release.dir / MANIFEST_NAME).read_text(encoding="utf-8"))
    data["artifacts"][0]["path"] = "../../outside.txt"
    (release.dir / MANIFEST_NAME).write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ReleaseError, match="escapes"):
        Release.load(release.dir, lib.root)


def test_changes_against_previous_release(lib, tmp_path):
    first = build(lib, tmp_path, "r1")
    lib.edit(f"{PROMPT}/prompt.md", "Action items", "Action items (owner first)")
    bump(lib, PROMPT, "1.0.0", "1.0.1")
    lib.commit("improve recap")
    second = build(lib, tmp_path, "r2", previous=first)
    gallery = second.changes("m365-prompt-gallery")
    assert gallery["updated"] == ["meeting-recap"]
    assert "customer-email-reply" in gallery["unchanged"]
    assert second.changes("github-copilot-marketplace")["permission_changes"] == []
    imports = [a["path"] for a in second.artifacts_for("m365-prompt-gallery") if "import-" in a["path"]]
    assert len(imports) == 1
    rows = prompt_gallery.read_csv(second.dir / imports[0])
    assert [r["Title"] for r in rows] == ["Meeting recap and action items"]


def test_changed_content_without_version_bump_is_refused(lib, tmp_path):
    first = build(lib, tmp_path, "r1")
    lib.edit(f"{PROMPT}/prompt.md", "Action items", "Action items (owner first)")
    lib.commit("forgot to bump")
    with pytest.raises(ReleaseError, match="meeting-recap"):
        build(lib, tmp_path, "r2", previous=first)


def test_first_release_counts_every_capability_as_granted(lib, tmp_path):
    release = build(lib, tmp_path)
    perms = release.changes("github-copilot-marketplace")["permission_changes"]
    assert {p["asset"] for p in perms if p["granted"]} == {"release-notes-writer"}


def test_new_capability_is_a_permission_change(lib, tmp_path):
    first = build(lib, tmp_path, "r1")
    lib.edit(f"{AGENT}/asset.yaml", "capabilities: []", "capabilities: [web-search]")
    evals = lib.read(f"{AGENT}/evals.yaml").rstrip("\n")
    lib.write(f"{AGENT}/evals.yaml", evals + "\n\n  - id: no-web-access\n    category: permission-failure\n    input: Search the web for hotel prices.\n    expect:\n      - type: max_words\n        value: 120\n")
    bump(lib, AGENT, "1.0.0", "1.1.0")
    lib.commit("agent can search the web")
    second = build(lib, tmp_path, "r2", previous=first)
    assert second.changes("m365-copilot-agent")["permission_changes"] == [
        {"asset": "travel-policy-advisor", "granted": ["web-search"], "revoked": []}
    ]


# --- Rebuild check: a published release must be what its commit builds -------------------


def second_release(lib, tmp_path):
    first = build(lib, tmp_path, "r1")
    lib.edit(f"{PROMPT}/prompt.md", "Action items", "Action items (owner first)")
    bump(lib, PROMPT, "1.0.0", "1.0.1")
    lib.commit("improve recap")
    return first, build(lib, tmp_path, "r2", previous=first)


def rewrite_manifest(release: Release, change) -> Release:
    path = release.dir / MANIFEST_NAME
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return Release.load(release.dir, release.schemas_root)


def test_rebuild_matches_an_untouched_release(lib, tmp_path):
    first, second = second_release(lib, tmp_path)
    published = Release.load(second.dir, second.schemas_root)  # as deploy sees it: read back from disk
    assert rebuild_mismatches(lib.root, published, first.dir / MANIFEST_NAME, tmp_path / "scratch") == []


def test_rebuild_catches_a_manifest_that_hides_a_capability(lib, tmp_path):
    release = build(lib, tmp_path)

    def hide(data):
        next(a for a in data["assets"] if a["id"] == "release-notes-writer")["capabilities"] = []

    forged = rewrite_manifest(release, hide)  # artifact hashes still verify
    problems = rebuild_mismatches(lib.root, forged, None, tmp_path / "scratch")
    assert any("release-notes-writer" in p and "capabilities" in p for p in problems)


def test_rebuild_catches_a_replaced_artifact_with_a_matching_hash(lib, tmp_path):
    release = build(lib, tmp_path)
    csv_path = release.dir / prompt_gallery.CATALOG
    csv_path.write_bytes(csv_path.read_bytes() + b"x")

    def rehash(data):
        next(a for a in data["artifacts"] if a["path"] == prompt_gallery.CATALOG)["sha256"] = sha256_file(csv_path)

    forged = rewrite_manifest(release, rehash)
    problems = rebuild_mismatches(lib.root, forged, None, tmp_path / "scratch")
    assert any(prompt_gallery.CATALOG in p for p in problems)


@pytest.mark.parametrize("field, key", [("assets", "id"), ("artifacts", "path")])
def test_rebuild_catches_a_duplicated_record(lib, tmp_path, field, key):
    release = build(lib, tmp_path)

    def duplicate(data):
        data[field].append(dict(data[field][0]))

    forged = rewrite_manifest(release, duplicate)
    problems = rebuild_mismatches(lib.root, forged, None, tmp_path / "scratch")
    assert any(release.data[field][0][key] in p and "more than once" in p for p in problems)


def test_rebuild_catches_an_edit_no_record_check_covers(lib, tmp_path):
    release = build(lib, tmp_path)
    forged = rewrite_manifest(release, lambda data: data["assets"].reverse())
    assert rebuild_mismatches(lib.root, forged, None, tmp_path / "scratch") == [
        f"the published manifest differs from a rebuild of {release.commit}"
    ]


def test_rebuild_needs_the_previous_release_it_was_built_against(lib, tmp_path):
    first, second = second_release(lib, tmp_path)
    with pytest.raises(ReleaseError, match=first.release_id):
        rebuild_mismatches(lib.root, second, None, tmp_path / "scratch")


def test_rebuild_needs_the_release_commit_checked_out(lib, tmp_path):
    first, second = second_release(lib, tmp_path)
    lib.write("NOTES.md", "a later commit\n")
    lib.commit("later commit")
    with pytest.raises(ReleaseError, match="HEAD"):
        rebuild_mismatches(lib.root, second, first.dir, tmp_path / "scratch")


# --- Microsoft 365 agent package -------------------------------------------------------


def test_agent_package_matches_microsoft_schemas(lib, tmp_path):
    release = build(lib, tmp_path)
    path = release.dir / m365.artifact_rel("travel-policy-advisor")
    with zipfile.ZipFile(path) as z:
        files = {n: z.read(n) for n in z.namelist()}
    assert sorted(files) == ["color.png", "declarativeAgent.json", "manifest.json", "outline.png"]
    assert m365.validate_package(lib.root, files) == []
    manifest = json.loads(files["manifest.json"])
    assert manifest["id"] == m365.app_id(release.settings("m365-copilot-agent"), "travel-policy-advisor")
    assert manifest["description"]["short"] != manifest["description"]["full"]
    agent = json.loads(files["declarativeAgent.json"])
    assert agent["instructions"].startswith("# Travel Policy Advisor")


def test_schema_validation_catches_a_broken_package(lib):
    files = {
        "manifest.json": b'{"manifestVersion": "1.30"}',
        "declarativeAgent.json": json.dumps(
            {
                "version": "v0.0-invalid",
                "name": "N",
                "description": "D",
                "instructions": "I",
                "capabilities": [{"name": "FakeCapability"}],
                "surprise": 1,
            }
        ).encode("utf-8"),
    }
    errors = m365.validate_package(lib.root, files)
    assert any("manifest.json" in e for e in errors)
    assert any("declarativeAgent.json" in e and "v1.9" in e for e in errors)
    assert any("declarativeAgent.json" in e and "surprise" in e for e in errors)
    assert any("declarativeAgent.json capabilities/0:" in e and "FakeCapability" in e for e in errors)
    assert "icon color is not in the package" in errors


def test_cowork_package_is_checked_against_the_teams_schema_even_without_repository_schemas(lib):
    assert not (lib.root / "schemas").exists()
    errors = cowork.validate_package(lib.root, {"manifest.json": json.dumps({"manifestVersion": "1.30"}).encode("utf-8")})
    assert any(e.startswith("manifest.json") and "required property" in e for e in errors)


def test_schemas_in_the_repository_override_the_bundled_vendor_schemas(lib):
    marker = {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "required": ["repository-schema-marker"]}
    lib.write("schemas/vendor/teams-manifest-v1.30.schema.json", json.dumps(marker))
    lib.write("schemas/vendor/declarative-agent-v1.9.schema.json", json.dumps(marker))
    manifest = json.dumps({"manifestVersion": "1.30"}).encode("utf-8")

    assert any("repository-schema-marker" in e for e in cowork.validate_package(lib.root, {"manifest.json": manifest}))
    errors = m365.validate_package(lib.root, {"manifest.json": manifest, "declarativeAgent.json": b"{}"})
    assert sum("repository-schema-marker" in e for e in errors) == 2


def test_icons_meet_teams_requirements():
    from aiam.destinations.icons import color_icon, outline_icon, png_info

    w, h, colors = png_info(color_icon("travel-policy-advisor", "#2F5BEA"))
    assert (w, h) == (192, 192) and (47, 91, 234, 255) in colors
    w, h, colors = png_info(outline_icon("travel-policy-advisor"))
    assert (w, h) == (32, 32)
    assert colors <= {(255, 255, 255, 255), (0, 0, 0, 0)}
