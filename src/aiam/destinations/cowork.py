"""Microsoft Copilot Cowork plugins: deterministic role/domain plugin packs (<=20 skills/pack),
OpenPlugin/Claude archives and custom preferences (<=20 KB).
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jsonschema
import yaml

from ..catalog import EVALS, MANIFEST, Asset, parse_frontmatter
from ..repo import git, normalize_eol
from ..semver import parse as parse_version
from . import (
    ArtifactRecord,
    BuildContext,
    Check,
    DestinationError,
    Plan,
    PlanItem,
    deterministic_zip,
    read_zip,
    sha256_bytes,
    write_artifact,
)
from .icons import color_icon, outline_icon
from .m365 import _requires_review, make_client

if TYPE_CHECKING:
    from ..release import Release

NAME = "m365-cowork-plugin"
MANIFEST_SCHEMA_URL = "https://developer.microsoft.com/json-schemas/teams/v1.30/MicrosoftTeams.schema.json"
VENDOR_SCHEMA = "teams-manifest-v1.30.schema.json"
PREFERENCES_SOURCE = "governance/cowork-preferences-source.md"
PREFERENCES_ARTIFACT = f"{NAME}/cowork-preferences.md"
INSTALL_ARTIFACT = f"{NAME}/INSTALL.md"
RELEASE_JSON = "RELEASE.json"
RELEASE_FORMAT = "aiam-cowork-release/1"
MAX_SKILLS_PER_PACK = 20
MAX_FOLDER_LEN = 256
MAX_COMPANION_FILES = 20
MAX_COMPANION_FILE_BYTES = 5_242_880
MAX_COMPANION_TOTAL_BYTES = 10_485_760
MAX_PREFERENCES_BYTES = 20_480
_SKILL_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._ !-]+$")
_WIN_RESERVED = re.compile(r"^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$")
_EXCLUDED_ASSET_FILES = {MANIFEST, EVALS, "instructions.md", "prompt.md", "upstream-frontmatter.yaml"}


def pack_app_id(settings: dict[str, Any], pack_id: str) -> str:
    return str(uuid.uuid5(uuid.UUID(settings["app_id_namespace"]), f"cowork-pack:{pack_id}"))


def artifact_rel(pack_id: str) -> str:
    return f"{NAME}/{pack_id}.zip"


def openplugin_rel(pack_id: str) -> str:
    return f"{NAME}/openplugins/{pack_id}.zip"


def _skill_files(asset: Asset) -> dict[str, bytes]:
    if asset.kind == "skill":
        declared_scripts = {s.get("path") for s in (asset.manifest or {}).get("scripts") or [] if isinstance(s, dict)}
        undeclared = sorted(set(asset.script_files()) - declared_scripts)
        if undeclared:
            raise DestinationError(f"{asset.id}: refuses to package undeclared script(s): {', '.join(undeclared)}")
        out = {}
        for name, data in sorted(asset.files.items()):
            if name not in (MANIFEST, EVALS):
                out[name] = data
        return out
    if asset.kind == "agent":
        front = {
            "name": asset.id,
            "description": str((asset.manifest or {}).get("description") or "").strip(),
        }
        body = (asset.entry_text or "").strip()
        skill_md = "---\n" + yaml.safe_dump(front, sort_keys=False, allow_unicode=True, width=1000) + "---\n\n" + body + "\n"
        out = {"SKILL.md": skill_md.encode("utf-8")}
        for name, data in sorted(asset.files.items()):
            if name not in _EXCLUDED_ASSET_FILES and name != "SKILL.md":
                out[name] = data
        return out
    raise DestinationError(f"{asset.id}: kind {asset.kind} cannot be published to {NAME}")


def _group_packs(assets: list[Asset], max_per_pack: int = MAX_SKILLS_PER_PACK) -> list[tuple[str, str, int, int, list[Asset]]]:
    by_group: dict[str, list[Asset]] = {}
    for asset in sorted(assets, key=lambda a: a.id):
        m = asset.manifest or {}
        group = str(m.get("pack") or m.get("domain") or "general")
        by_group.setdefault(group, []).append(asset)
    packs: list[tuple[str, str, int, int, list[Asset]]] = []
    for group in sorted(by_group):
        items = by_group[group]
        chunks = [items[i : i + max_per_pack] for i in range(0, len(items), max_per_pack)]
        total = len(chunks)
        for idx, chunk in enumerate(chunks, start=1):
            pack_id = group if total == 1 else f"{group}-{idx}"
            packs.append((pack_id, group, idx, total, chunk))
    return packs


def _pack_version(assets: list[Asset], commit_count: int = 1, previous_version: str | None = None) -> str:
    versions = []
    for a in assets:
        try:
            ver = parse_version(str(a.version or "1.0.0"))
            if ver.major >= 1 and not ver.pre:
                versions.append(ver)
        except ValueError:
            continue
    if not versions:
        return "1.0.0"
    minor = max(commit_count, 1) * 1000 + len(assets) + sum((v.major - 1) * 100 + v.minor for v in versions)
    fingerprint = "\0".join(f"{a.id}:{a.version}:{a.content_hash()}" for a in sorted(assets, key=lambda x: x.id))
    digest_offset = int(hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:3], 16) % 1000
    patch = sum(v.patch for v in versions) * 1000 + digest_offset
    candidate = f"1.{minor}.{patch}"
    if previous_version:
        try:
            prev = parse_version(previous_version)
            if parse_version(candidate) <= prev:
                return f"{prev.major}.{prev.minor}.{prev.patch + 1}"
        except ValueError:
            pass
    return candidate


def _commit_count(ctx: BuildContext) -> int:
    try:
        return int(git(ctx.root, "rev-list", "--count", ctx.commit).strip())
    except Exception:
        return 1


def _pack_metadata(ctx: BuildContext, pack_id: str, group: str, part: int, total: int) -> tuple[str, str, str, str]:
    configured = (ctx.settings.get("packs") or {}).get(group) or {}
    base_name = str(configured.get("name") or f"Copilot {ctx.domain_name(group)}")
    suffix = f" {part}" if total > 1 else ""
    short_name = (base_name[: 30 - len(suffix)].rstrip() + suffix)[:30]
    full_name = (f"{base_name} (Part {part} of {total})" if total > 1 else base_name)[:100]
    short_desc = str(configured.get("short_description") or f"Copilot Cowork skills for {ctx.domain_name(group)}.")[:80]
    full_desc = str(
        configured.get("description")
        or f"Approved Copilot Cowork skills and specialist personas for {ctx.domain_name(group)} ({pack_id})."
    )[:4000]
    if short_desc.strip() == full_desc.strip():
        full_desc = f"{full_desc} Built from release {ctx.release_id}."[:4000]
    return short_name, full_name, short_desc, full_desc


def build_pack_package(ctx: BuildContext, pack_id: str, group: str, part: int, total: int, assets: list[Asset]) -> dict[str, bytes]:
    settings = ctx.settings
    short_name, full_name, short_desc, full_desc = _pack_metadata(ctx, pack_id, group, part, total)
    manifest_version = str(settings.get("manifest_version") or "1.29")
    manifest = {
        "$schema": MANIFEST_SCHEMA_URL,
        "manifestVersion": manifest_version,
        "version": _pack_version(assets, commit_count=_commit_count(ctx)),
        "id": pack_app_id(settings, pack_id),
        "developer": settings["developer"],
        "name": {"short": short_name, "full": full_name},
        "description": {"short": short_desc, "full": full_desc},
        "icons": {"color": "color.png", "outline": "outline.png"},
        "accentColor": settings["accent_color"],
        "agentSkills": [{"folder": f"./skills/{a.id}"} for a in assets],
    }
    files: dict[str, bytes] = {
        "manifest.json": (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
        "color.png": color_icon(f"cowork-{pack_id}", settings["accent_color"]),
        "outline.png": outline_icon(f"cowork-{pack_id}"),
    }
    for asset in assets:
        for rel, data in _skill_files(asset).items():
            files[f"skills/{asset.id}/{rel}"] = data
    errors = validate_package(ctx.root, files)
    if errors:
        raise DestinationError(f"{pack_id}: generated Cowork package fails validation:\n  " + "\n  ".join(errors))
    return files


def build_openplugin_package(ctx: BuildContext, pack_id: str, group: str, part: int, total: int, assets: list[Asset]) -> dict[str, bytes]:
    _, full_name, _, full_desc = _pack_metadata(ctx, pack_id, group, part, total)
    plugin_meta = {
        "name": pack_id,
        "title": full_name,
        "description": full_desc,
        "version": _pack_version(assets, commit_count=_commit_count(ctx)),
        "skills": [f"./skills/{a.id}" for a in assets],
    }
    files: dict[str, bytes] = {
        ".claude-plugin/plugin.json": (json.dumps(plugin_meta, indent=2, ensure_ascii=False) + "\n").encode("utf-8"),
    }
    for asset in assets:
        for rel, data in _skill_files(asset).items():
            files[f"skills/{asset.id}/{rel}"] = data
    return files


def validate_package(root: Path, files: dict[str, bytes]) -> list[str]:
    """Validate a Cowork plugin package against the Teams manifest schema, ASKILL-M001..M003, ASKILL-P001..P008 and companion rules."""
    errors: list[str] = []
    if "manifest.json" not in files:
        return ["manifest.json is missing from the package"]
    try:
        manifest = json.loads(files["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return [f"manifest.json is not valid JSON: {exc}"]

    mver = manifest.get("manifestVersion")
    if mver not in ("1.28", "1.29", "1.30"):
        errors.append(f"manifestVersion must be 1.28, 1.29 or 1.30 (got {mver!r})")
    schema_path = root / "schemas" / "vendor" / VENDOR_SCHEMA
    if schema_path.is_file():
        schema_text = schema_path.read_text(encoding="utf-8-sig")
    else:
        schema_text = importlib.resources.files("aiam.schemas.vendor").joinpath(VENDOR_SCHEMA).read_text(encoding="utf-8-sig")
    schema = json.loads(schema_text)
    check_instance = {**manifest, "manifestVersion": "1.30"} if mver in ("1.28", "1.29") else manifest
    for err in jsonschema.Draft202012Validator(schema).iter_errors(check_instance):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        errors.append(f"manifest.json {where}: {err.message[:300]}")

    for key in ("color", "outline"):
        if manifest.get("icons", {}).get(key) not in files:
            errors.append(f"icon {key} is not in the package")

    skills = manifest.get("agentSkills")
    if not isinstance(skills, list) or not skills:
        errors.append("ASKILL-M001: manifest.json must declare a non-empty agentSkills array")
        return errors
    if len(skills) > MAX_SKILLS_PER_PACK:
        errors.append(f"ASKILL-M002: agentSkills has {len(skills)} entries (maximum {MAX_SKILLS_PER_PACK})")

    seen_folders: set[str] = set()
    for idx, entry in enumerate(skills):
        folder = entry.get("folder") if isinstance(entry, dict) else None
        if not isinstance(folder, str) or not folder.strip():
            errors.append(f"ASKILL-M001: agentSkills[{idx}].folder must be a non-empty string")
            continue
        if len(folder) > MAX_FOLDER_LEN:
            errors.append(f"ASKILL-M003: agentSkills[{idx}].folder exceeds {MAX_FOLDER_LEN} characters")
        norm = folder.lstrip("./").rstrip("/")
        if norm in seen_folders:
            errors.append(f"ASKILL-P008: duplicate agentSkills folder '{folder}'")
            continue
        seen_folders.add(norm)
        skill_md_path = f"{norm}/SKILL.md"
        if skill_md_path not in files:
            errors.append(f"ASKILL-P001/P002: '{skill_md_path}' is missing from the package")
            continue
        try:
            fm, _ = parse_frontmatter(files[skill_md_path].decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            errors.append(f"ASKILL-P003: '{skill_md_path}' frontmatter is invalid: {exc}")
            continue
        if fm is None:
            errors.append(f"ASKILL-P003: '{skill_md_path}' is missing YAML frontmatter")
            continue
        expected_name = norm.split("/")[-1]
        sname = fm.get("name")
        if not isinstance(sname, str) or not (1 <= len(sname) <= 64) or not _SKILL_NAME.fullmatch(sname) or sname != expected_name:
            errors.append(f"ASKILL-P004/P005: '{skill_md_path}' name {sname!r} must match folder '{expected_name}' (1..64 chars strict kebab-case)")
        sdesc = fm.get("description")
        if not isinstance(sdesc, str) or not (1 <= len(sdesc.strip()) <= 1024):
            errors.append(f"ASKILL-P006/P007: '{skill_md_path}' description must be 1..1024 characters")

        prefix = f"{norm}/"
        companions = {k[len(prefix) :]: v for k, v in files.items() if k.startswith(prefix) and k != skill_md_path}
        if len(companions) > MAX_COMPANION_FILES:
            errors.append(f"{expected_name}: {len(companions)} companion files exceed maximum {MAX_COMPANION_FILES}")
        total_bytes = 0
        for rel, data in sorted(companions.items()):
            size = len(data)
            total_bytes += size
            if size > MAX_COMPANION_FILE_BYTES:
                errors.append(f"{expected_name}/{rel}: size {size} exceeds {MAX_COMPANION_FILE_BYTES} bytes")
            segs = rel.split("/")
            if any(not s or s in (".", "..") or s.startswith(".") or _WIN_RESERVED.match(s) or not _SAFE_SEGMENT.match(s) for s in segs):
                errors.append(f"{expected_name}/{rel}: invalid companion file path")
        if total_bytes > MAX_COMPANION_TOTAL_BYTES:
            errors.append(f"{expected_name}: total companion size {total_bytes} exceeds {MAX_COMPANION_TOTAL_BYTES} bytes")
    return errors


def _preferences_bytes(ctx: BuildContext) -> bytes:
    pref_path = ctx.root / PREFERENCES_SOURCE
    if pref_path.is_file():
        data = normalize_eol(pref_path.read_bytes())
    else:
        default_text = (
            "# Copilot Cowork Custom Instructions\n\n"
            "- Verify high-consequence factual claims against primary sources before asserting them.\n"
            "- Ask for explicit user confirmation before taking any irreversible or external write action.\n"
            "- Never include secrets, credentials or personal data in generated outputs.\n"
        )
        data = default_text.encode("utf-8")
    limit = ctx.gov.limit(NAME, "preferences_max_bytes") or MAX_PREFERENCES_BYTES
    if len(data) > limit:
        raise DestinationError(f"{PREFERENCES_SOURCE} is {len(data)} bytes (maximum {limit})")
    return data


def _install_markdown(ctx: BuildContext, packs: list[tuple[str, str, int, int, list[Asset]]]) -> bytes:
    lines = [
        f"# Microsoft Copilot Cowork Release `{ctx.release_id}`",
        "",
        f"Built from commit `{ctx.commit}`.",
        "",
        "## 1. Custom Instructions (`Customize > Preferences`)",
        "",
        "Open **Microsoft Copilot Cowork > Customize > Preferences** and paste the contents of `cowork-preferences.md` (validated `<= 20 KB`).",
        "",
        "## 2. Role-Based Plugin Packs (`<= 20` skills per pack)",
        "",
        "Upload the standard M365 plugin packages (`<pack-id>.zip`) or OpenPlugin archives (`openplugins/<pack-id>.zip`) under **Customize > Plugins > Upload plugin**:",
        "",
        "| Pack | Package | OpenPlugin | Skills |",
        "|---|---|---|---|",
    ]
    for pack_id, _, _, _, assets in packs:
        skill_list = ", ".join(f"`{a.id}`" for a in assets)
        lines.append(f"| `{pack_id}` | `{pack_id}.zip` | `openplugins/{pack_id}.zip` | {skill_list} |")
    lines += [
        "",
        "## 3. Local / OneDrive Handoff Sync",
        "",
        "```powershell",
        f'aiam deploy --release dist/{ctx.release_id} --destination {NAME} --apply --target "$env:USERPROFILE\\OneDrive - Microsoft\\Documents\\Cowork" --approved-by <approver> --permission-approved-by <security-reviewer>',
        "```",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def build(ctx: BuildContext) -> list[ArtifactRecord]:
    max_per_pack = ctx.gov.limit(NAME, "skills_per_pack_max") or MAX_SKILLS_PER_PACK
    packs = _group_packs(ctx.assets, max_per_pack)
    out: list[ArtifactRecord] = []
    all_asset_ids = [a.id for a in sorted(ctx.assets, key=lambda x: x.id)]
    for pack_id, group, part, total, pack_assets in packs:
        ids = [a.id for a in pack_assets]
        pkg_bytes = deterministic_zip(build_pack_package(ctx, pack_id, group, part, total, pack_assets), ctx.commit_date)
        out.append(write_artifact(ctx, artifact_rel(pack_id), pkg_bytes, NAME, ids))
        open_bytes = deterministic_zip(build_openplugin_package(ctx, pack_id, group, part, total, pack_assets), ctx.commit_date)
        out.append(write_artifact(ctx, openplugin_rel(pack_id), open_bytes, NAME, ids))
    out.append(write_artifact(ctx, PREFERENCES_ARTIFACT, _preferences_bytes(ctx), NAME, all_asset_ids))
    out.append(write_artifact(ctx, INSTALL_ARTIFACT, _install_markdown(ctx, packs), NAME, all_asset_ids))
    return out


def _released_packs(release: "Release") -> list[dict[str, Any]]:
    packs = []
    for art in release.artifacts_for(NAME):
        path = art["path"]
        if path.startswith(f"{NAME}/") and path.endswith(".zip") and "/openplugins/" not in path:
            pack_id = path[len(f"{NAME}/") : -len(".zip")]
            raw = release.artifact_path(path).read_bytes()
            files = read_zip(release.artifact_path(path))
            errors = validate_package(release.schemas_root, files)
            if errors:
                raise DestinationError(f"{pack_id}: package fails validation: {errors[0]}")
            manifest = json.loads(files["manifest.json"].decode("utf-8"))
            packs.append(
                {
                    "pack_id": pack_id,
                    "version": str(manifest["version"]),
                    "assets": list(art["assets"]),
                    "package_bytes": raw,
                    "openplugin_bytes": release.artifact_path(openplugin_rel(pack_id)).read_bytes(),
                }
            )
    return sorted(packs, key=lambda p: p["pack_id"])


def _expected_target_files(release: "Release") -> dict[str, bytes]:
    packs = _released_packs(release)
    files: dict[str, bytes] = {
        "cowork-preferences.md": release.artifact_path(PREFERENCES_ARTIFACT).read_bytes(),
        "INSTALL.md": release.artifact_path(INSTALL_ARTIFACT).read_bytes(),
    }
    for pack in packs:
        pid = pack["pack_id"]
        files[f"packages/{pid}.zip"] = pack["package_bytes"]
        files[f"openplugins/{pid}.zip"] = pack["openplugin_bytes"]
    return files


def _read_target_record(target: Path) -> dict[str, Any] | None:
    path = target / RELEASE_JSON
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (
        not isinstance(data, dict)
        or data.get("format") != RELEASE_FORMAT
        or not isinstance(data.get("release_id"), str)
        or not isinstance(data.get("packs"), dict)
        or not isinstance(data.get("files"), dict)
    ):
        return None
    return data


_MANAGED_TOP_FILES = {"cowork-preferences.md", "INSTALL.md"}
_MANAGED_DIRS = ("packages", "openplugins")


def _target_files(target: Path) -> list[str]:
    if not target.exists():
        return []
    found: list[str] = []
    for name in _MANAGED_TOP_FILES:
        if (target / name).is_file():
            found.append(name)
    for dname in _MANAGED_DIRS:
        sub = target / dname
        if sub.is_dir():
            for p in sub.rglob("*"):
                if p.is_file():
                    found.append(p.relative_to(target).as_posix())
    return sorted(found)


def _target_drift(target: Path) -> tuple[str, list[str]]:
    present = _target_files(target)
    record = _read_target_record(target)
    if record is None:
        if not present:
            return "", []
        return "the Cowork target directory has no release record (RELEASE.json) to check it against", [f"unmanaged: {p}" for p in present]
    expected = {k: v for k, v in record["files"].items() if k != RELEASE_JSON}
    actual = {p: sha256_bytes(normalize_eol((target / p).read_bytes())) for p in present}
    details = (
        [f"modified: {p}" for p in sorted(p for p in expected if p in actual and actual[p] != expected[p])]
        + [f"missing: {p}" for p in sorted(set(expected) - set(actual))]
        + [f"unmanaged: {p}" for p in sorted(set(actual) - set(expected))]
    )
    return (f"the Cowork target directory differs from the release it records ({record.get('release_id')})" if details else ""), details


def deployed_capabilities(release: "Release", options: dict[str, Any]) -> tuple[dict[str, list[str]] | None, str]:
    target = options.get("target")
    if not target:
        return None, "no --target directory was given and Microsoft 365 does not report live capabilities"
    target_path = Path(target)
    if not _target_files(target_path) and not (target_path / RELEASE_JSON).exists():
        return {}, "the Cowork target directory is empty"
    return None, "capability state in a mutable target directory is not independently verifiable"


def plan(release: "Release", options: dict[str, Any]) -> Plan:
    packs = _released_packs(release)
    result = Plan(NAME)
    target = options.get("target")
    if target is not None:
        target_path = Path(target)
        reason, details = _target_drift(target_path)
        if details and options.get("overwrite_drift"):
            result.notes.append(f"{reason}; --overwrite-drift replaces: {', '.join(details)}")
        elif details:
            result.blockers.append(f"{reason}: {'; '.join(details)}. Pass --overwrite-drift to replace them")
        record = _read_target_record(target_path)
        current_packs = (record or {}).get("packs") or {}
        for pack in packs:
            pid, ver = pack["pack_id"], pack["version"]
            if pid not in current_packs:
                result.items.append(PlanItem(pid, "add", f"new Cowork pack ({len(pack['assets'])} skills)", ver))
            elif current_packs[pid].get("sha256") != sha256_bytes(pack["package_bytes"]):
                result.items.append(PlanItem(pid, "update", f"{current_packs[pid].get('version', '?')} -> {ver}", ver))
            else:
                result.items.append(PlanItem(pid, "unchanged", "", ver))
        released_ids = {p["pack_id"] for p in packs}
        for old_pid in sorted(set(current_packs) - released_ids):
            result.items.append(PlanItem(old_pid, "retire", "remove retired pack archives from target directory"))
        return result

    settings = release.settings(NAME)
    review = _requires_review(settings)
    client = make_client(options)
    if client is None:
        result.notes.append("Catalog not queried: set AIAM_GRAPH_TOKEN or M365_REFRESH_TOKEN, or pass --target <dir> to plan against a target.")
    for pack in packs:
        pid, ver = pack["pack_id"], pack["version"]
        ext_id = pack_app_id(settings, pid)
        if client is None:
            result.items.append(PlanItem(pid, "submit", f"pack app {ext_id} ({len(pack['assets'])} skills)", ver))
            continue
        app = client.find_app(ext_id)
        defs = (app or {}).get("appDefinitions") or []
        matching = [d for d in defs if d.get("version") == ver]
        if app is None:
            result.items.append(PlanItem(pid, "add", f"new pack app {ext_id}", ver))
        elif matching:
            state = matching[-1].get("publishingState")
            if state != "published" and not review:
                result.items.append(PlanItem(pid, "update", f"version {ver} is {state}; publishing directly", ver))
            else:
                result.items.append(PlanItem(pid, "unchanged", f"version {ver} already in catalog ({state})", ver))
        else:
            current = ", ".join(sorted({d.get("version", "?") for d in defs})) or "none"
            result.items.append(PlanItem(pid, "update", f"catalog has {current}; catalog id {app['id']}", ver))
    for asset_id in release.changes(NAME).get("retired", []):
        result.items.append(PlanItem(asset_id, "manual", "retired: remove or update the pack in the Teams admin center or Microsoft 365 admin center (not automated)"))
    if review:
        result.notes.append("Submissions use requiresReview=true: an administrator approves them under Teams apps > Manage apps or Agents > Requests.")
    return result


def apply(release: "Release", plan_: Plan, options: dict[str, Any]) -> dict[str, Any]:
    packs = _released_packs(release)
    target = options.get("target")
    if target is not None:
        target_path = Path(target)
        reason, overwrote = _target_drift(target_path)
        if overwrote and not options.get("overwrite_drift"):
            raise DestinationError(f"{reason}: {'; '.join(overwrote)}. Pass --overwrite-drift to replace them")
        expected = _expected_target_files(release)
        for rel in _target_files(target_path):
            if rel not in expected:
                (target_path / rel).unlink(missing_ok=True)
        for rel, data in sorted(expected.items()):
            dest = target_path / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        record = {
            "format": RELEASE_FORMAT,
            "release_id": release.release_id,
            "commit": release.commit,
            "packs": {
                p["pack_id"]: {"version": p["version"], "assets": p["assets"], "sha256": sha256_bytes(p["package_bytes"])}
                for p in packs
            },
            "files": {rel: sha256_bytes(normalize_eol(data)) for rel, data in sorted(expected.items())},
        }
        target_path.mkdir(parents=True, exist_ok=True)
        (target_path / RELEASE_JSON).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
        out: dict[str, Any] = {"status": "synced", "target": str(target_path), "packs": [p["pack_id"] for p in packs]}
        if overwrote:
            out["overwrote"] = overwrote
        return out

    client = make_client(options)
    if client is None:
        raise DestinationError("Pass --target <dir> for local/OneDrive sync or set AIAM_GRAPH_TOKEN or M365_REFRESH_TOKEN to submit to the Microsoft 365 app catalog")
    settings = release.settings(NAME)
    review = _requires_review(settings)
    by_id = {p["pack_id"]: p for p in packs}
    results = []
    for item in plan_.items:
        if item.action in ("unchanged", "manual"):
            continue
        pack = by_id[item.asset]
        app = client.find_app(pack_app_id(settings, item.asset))
        if app is None:
            resp = client.publish(pack["package_bytes"], review)
            results.append({"pack": item.asset, "action": "published", "catalog_id": resp.get("id"), "version": item.version})
        else:
            resp = client.update(app["id"], pack["package_bytes"], review)
            results.append({"pack": item.asset, "action": "updated", "catalog_id": app["id"], "version": item.version, "publishingState": resp.get("publishingState")})
    return {"status": "submitted-for-review" if review else "published", "results": results}


def verify(release: "Release", options: dict[str, Any]) -> Check:
    packs = _released_packs(release)
    target = options.get("target")
    if target is not None:
        target_path = Path(target)
        record = _read_target_record(target_path)
        if record is None or record.get("release_id") != release.release_id:
            return Check(NAME, False, "mismatch", [f"target records release {(record or {}).get('release_id')!r}, expected {release.release_id!r}"])
        d = drift(release, options)
        return Check(NAME, d.ok, "verified" if d.ok else "mismatch", d.details or [f"verified {len(packs)} Cowork pack(s) in {target_path}"], d.data)

    client = make_client(options)
    if client is None:
        return Check(NAME, False, "not-verifiable", ["Pass --target <dir> or set AIAM_GRAPH_TOKEN to verify Cowork packs."])
    settings = release.settings(NAME)
    details, states = [], {}
    for pack in packs:
        pid, ver = pack["pack_id"], pack["version"]
        app = client.find_app(pack_app_id(settings, pid))
        defs = (app or {}).get("appDefinitions") or []
        matching = [d for d in defs if d.get("version") == ver]
        state = matching[-1].get("publishingState") if matching else "missing"
        states[pid] = state
        details.append(f"{pid} {ver}: {state}")
    if all(s == "published" for s in states.values()):
        status, ok = "verified", True
    elif any(s in ("missing", "rejected") for s in states.values()):
        status, ok = "failed", False
    else:
        status, ok = "awaiting-admin-approval", False
    return Check(NAME, ok, status, details, {"states": states})


def drift(release: "Release", options: dict[str, Any]) -> Check:
    packs = _released_packs(release)
    target = options.get("target")
    if target is not None:
        target_path = Path(target)
        expected = _expected_target_files(release)
        actual = {rel: (target_path / rel).read_bytes() for rel in _target_files(target_path)}
        changed = sorted(r for r in expected if r in actual and normalize_eol(actual[r]) != normalize_eol(expected[r]))
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        details = [f"modified: {r}" for r in changed] + [f"missing: {r}" for r in missing] + [f"unmanaged: {r}" for r in extra]
        ok = not details
        return Check(NAME, ok, "in-sync" if ok else "drift", details, {"modified": changed, "missing": missing, "unmanaged": extra})

    client = make_client(options)
    if client is None:
        return Check(NAME, False, "not-verifiable", ["Pass --target <dir> or set AIAM_GRAPH_TOKEN to check Cowork drift."])
    settings = release.settings(NAME)
    details = ["Metadata-only check: Graph does not expose app package content for comparison."]
    states, mismatches = {}, []
    for pack in packs:
        pid, expected_ver = pack["pack_id"], pack["version"]
        app = client.find_app(pack_app_id(settings, pid))
        if app is None:
            published, state = None, "missing"
        else:
            defs = [d for d in (app.get("appDefinitions") or []) if isinstance(d, dict) and d.get("publishingState") == "published"]
            latest = max(defs, key=lambda d: parse_version(str(d["version"]))) if defs else None
            published = str(latest["version"]) if latest else None
            state = "in-sync" if published == expected_ver else "mismatch"
        states[pid] = {"expected": expected_ver, "published": published, "state": state}
        if state != "in-sync":
            msg = f"{pid}: published {published or 'none'}, expected {expected_ver}"
            details.append(msg)
            mismatches.append(msg)
    return Check(NAME, not mismatches, "metadata-drift" if mismatches else "metadata-in-sync", details, {"packs": states})
