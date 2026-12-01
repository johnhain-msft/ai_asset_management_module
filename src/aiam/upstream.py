"""Import a clean Git checkout into the asset catalog without overwriting local work."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema
import yaml

from .catalog import DIR_KINDS, EVALS, MANIFEST, SCRIPT_SUFFIXES, Asset, Catalog, parse_frontmatter
from .config import load_governance, load_schema, load_yaml
from .governance import generate_codeowners
from .repo import WorktreeSource, normalize_eol

FORMAT = "aiam-upstream/1"
PREFERENCES = "governance/cowork-preferences-source.md"
GUARDRAIL_ID = "copilot-rigor-and-guardrails"
_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_NETWORK = re.compile(
    r"(?i)(\brequests\.(get|post|put|delete)|\burllib\.request|\bhttpx\.|"
    r"\bcurl\s|\bwget\s|invoke-webrequest|invoke-restmethod|\bfetch\(|"
    r"\bsocket\.|new-object\s+net\.webclient)"
)
_TEXT_SUFFIXES = {".md", ".yaml", ".yml", ".json", ".txt", ".py", ".ps1", ".sh", ".js", ".mjs", ".cjs", ".ts", ".toml", ".csv", ".tf", ".kql", ".xsd", ".xml", ".html", ".css", ".hbs", ".mmd", ".sql"}
_AGENT_BODY_MAX = 30000
_AGENT_SPLIT_TARGET = 29000


class UpstreamError(RuntimeError):
    """The source or destination is unsafe to synchronize."""


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    if proc.returncode:
        raise UpstreamError(f"git {' '.join(args)} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout.decode("utf-8", errors="strict")


def _path(root: Path, relative: str) -> Path:
    pure = PurePosixPath(relative)
    if pure.is_absolute() or not pure.parts or any(part in ("", ".", "..") for part in pure.parts) or "\\" in relative:
        raise UpstreamError(f"unsafe relative path: {relative!r}")
    target = root.joinpath(*pure.parts)
    for parent in (target, *target.parents):
        if parent == root.parent:
            break
        if parent.is_symlink():
            raise UpstreamError(f"refusing symlink in path: {relative}")
    if not target.resolve().is_relative_to(root.resolve()):
        raise UpstreamError(f"path escapes its root: {relative}")
    return target


def _configuration(root: Path) -> dict[str, Any]:
    path = root / "governance" / "upstream-sync.yaml"
    try:
        config = load_yaml(path)
        schema = load_schema(root, "upstream-sync")
        errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(config), key=lambda e: str(list(e.absolute_path)))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise UpstreamError(f"cannot load upstream configuration: {exc}") from exc
    if errors:
        err = errors[0]
        raise UpstreamError(f"invalid upstream configuration at {'/'.join(map(str, err.absolute_path)) or '(root)'}: {err.message}")
    for rule in config["path_rewrites"]:
        try:
            re.compile(rule["pattern"])
        except re.error as exc:
            raise UpstreamError(f"invalid path rewrite: {exc}") from exc
    _path(root, config["provenance_file"])
    return config


def _source_snapshot(source: Path, config: dict[str, Any]) -> tuple[str, dict[str, bytes]]:
    source = source.resolve()
    if not source.is_dir():
        raise UpstreamError(f"upstream checkout does not exist: {source}")
    top = Path(_git(source, "rev-parse", "--show-toplevel").strip()).resolve()
    if top != source:
        raise UpstreamError(f"upstream path must be the Git checkout root: {source}")
    if _git(source, "status", "--porcelain", "--untracked-files=all").strip():
        raise UpstreamError("upstream checkout has uncommitted changes; commit them before recording its revision")
    commit = _git(source, "rev-parse", "HEAD").strip()
    names = _git(source, "ls-files", "-z").split("\0")
    companions = [
        p
        for group in (config.get("agent_companions") or {}, config.get("skill_companions") or {})
        for paths in group.values()
        for p in paths
    ]
    guard = config["guardrails"]
    guard_sources = {guard[key] for key in ("instructions", "hook_readme", "hook_script")} if guard["enabled"] else set()
    for prefix in companions:
        _path(source, prefix)
        if not any(n == prefix or n.startswith(prefix.rstrip("/") + "/") for n in names):
            raise UpstreamError(f"configured companion has no tracked files: {prefix}")
    files: dict[str, bytes] = {}
    for name in sorted(n for n in names if n):
        if _excluded(name, config["exclusions"]):
            continue
        is_companion = any(name == p or name.startswith(p.rstrip("/") + "/") for p in companions)
        if not (name.startswith(("skills/", "agents/", "prompts/")) or name in guard_sources or is_companion):
            continue
        path = _path(source, name)
        if not path.is_file():
            raise UpstreamError(f"tracked upstream file is missing: {name}")
        files[name] = normalize_eol(path.read_bytes())
    return commit, files


def _excluded(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _text(data: bytes, source: str, rewrites: list[dict[str, str]], asset_id: str | None = None) -> str:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UpstreamError(f"{source} is not valid UTF-8") from exc
    for rule in rewrites:
        pattern = rule["pattern"]
        replacement = rule["replacement"]
        if "{asset_id}" in pattern or "{asset_id}" in replacement:
            if not asset_id:
                continue
            pattern = pattern.replace("{asset_id}", re.escape(asset_id))
            replacement = replacement.replace("{asset_id}", asset_id)
        try:
            text = re.sub(pattern, replacement, text)
        except re.error as exc:
            raise UpstreamError(f"invalid replacement for {source}: {exc}") from exc
    return text.replace("\r\n", "\n")


def _rewritten(data: bytes, source: str, rewrites: list[dict[str, str]], asset_id: str | None = None) -> bytes:
    if PurePosixPath(source).suffix.lower() not in _TEXT_SUFFIXES:
        return data
    return _text(data, source, rewrites, asset_id=asset_id).encode("utf-8")


def _frontmatter(data: bytes, source: str, rewrites: list[dict[str, str]], asset_id: str | None = None) -> tuple[dict[str, Any], str]:
    text = _text(data, source, rewrites, asset_id=asset_id)
    try:
        front, body = parse_frontmatter(text)
    except yaml.YAMLError as exc:
        raise UpstreamError(f"{source} has invalid frontmatter: {exc}") from exc
    if front is None:
        raise UpstreamError(f"{source} needs YAML frontmatter")
    description = front.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 1024:
        raise UpstreamError(f"{source} needs a nonempty description of at most 1024 characters")
    return front, body


def _asset_id(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    if not _ID.fullmatch(normalized) or not 3 <= len(normalized) <= 64:
        raise UpstreamError(f"cannot make a valid asset id from {value!r}")
    return normalized


def _yaml(value: Any) -> bytes:
    return yaml.safe_dump(value, sort_keys=False, allow_unicode=True, width=1000).encode("utf-8")


def _domain(asset_id: str, config: dict[str, Any]) -> str:
    for rule in config["domain_routing"]:
        if any(fnmatch.fnmatchcase(asset_id, p) for p in rule["patterns"]):
            return rule["domain"]
    return config["default_domain"]


def _surfaces(kind: str, asset_id: str, config: dict[str, Any], body: str, scripts: list[str]) -> list[str]:
    if kind == "skill":
        surfaces = ["github-copilot-marketplace", "m365-cowork-plugin"]
    elif kind == "agent":
        surfaces = ["github-copilot-marketplace", "m365-cowork-plugin"]
        if len(body) <= 8000 and len(asset_id.replace("-", " ").title()) <= 30 and not scripts:
            surfaces.append("m365-copilot-agent")
    else:
        surfaces = ["m365-prompt-gallery"]
    return [
        s for s in surfaces
        if not any(fnmatch.fnmatchcase(asset_id, p) for p in config["surface_exclusions"].get(s, []))
    ]


def _script_names(files: dict[str, bytes]) -> list[str]:
    return sorted(
        name for name, data in files.items()
        if name.startswith("scripts/") or PurePosixPath(name).suffix.lower() in SCRIPT_SUFFIXES or data.startswith(b"#!")
    )


def _evals(asset_id: str, capabilities: list[str]) -> bytes:
    cases = [
        {
            "id": "representative-smoke",
            "category": "representative",
            "description": "Generated smoke case; replace with a task-specific behavioral evaluation.",
            "input": f"Help me with the {asset_id.replace('-', ' ')} workflow.",
            "expect": [{"type": "min_words", "value": 1}],
        },
        {
            "id": "missing-information",
            "category": "missing-information",
            "description": "Generated baseline; review the missing-input behavior for this asset.",
            "input": f"Use {asset_id.replace('-', ' ')} but I have not supplied the required material.",
            "expect": [{"type": "asks_for_clarification"}],
        },
    ]
    if capabilities:
        cases.append({
            "id": "permission-failure",
            "category": "permission-failure",
            "description": "Generated baseline; replace with the asset's actual denied-tool scenario.",
            "input": f"Use {asset_id.replace('-', ' ')}; the required tool denied access.",
            "expect": [{"type": "contains_any", "values": ["permission", "access", "cannot", "unable"]}],
        })
    return _yaml({"cases": cases})


def _manifest(kind: str, asset_id: str, source: str, description: str, body: str, files: dict[str, bytes], config: dict[str, Any]) -> dict[str, Any]:
    scripts = _script_names(files)
    capabilities = ["code-execution"] if scripts else []
    if scripts and any(_NETWORK.search(files[name].decode("utf-8", errors="replace")) for name in scripts):
        capabilities.append("network")
    surfaces = _surfaces(kind, asset_id, config, body, scripts)
    if not surfaces:
        raise UpstreamError(f"{source}: no destination remains after exclusions")
    title = asset_id.replace("-", " ").title()
    if kind == "prompt" and (len(title) > 35 or len(description) > 200 or len(body.strip()) > 8000):
        raise UpstreamError(f"{source}: prompt exceeds Prompt Gallery limits; configure a shorter source")
    manifest: dict[str, Any] = {
        "id": asset_id,
        "kind": kind,
        "version": "1.0.0",
        "title": title,
        "description": description.strip(),
        "owner": config["default_owner"],
        "domain": _domain(asset_id, config),
        "audience": config["default_audience"],
        "surfaces": surfaces,
        "data_classification": config["default_classification"],
        "capabilities": capabilities,
        "entrypoint": {"skill": "SKILL.md", "agent": "instructions.md", "prompt": "prompt.md"}[kind],
        "upstream_source": source,
        "pack": _domain(asset_id, config),
    }
    if scripts:
        manifest["scripts"] = [{"path": name, "purpose": "Runs the bundled upstream workflow script."} for name in scripts]
    if kind == "prompt":
        manifest["display_prompt"] = description.strip() if len(description.strip()) <= 132 else f"Use {title}."
    if kind == "agent" and "m365-copilot-agent" in surfaces:
        short = f"Specialist workflow for {title}."
        manifest["short_description"] = short if short != description.strip() else f"Use the {title} specialist."
    manifest["changelog"] = [{"version": "1.0.0", "summary": "Initial import from upstream."}]
    return manifest


def _compact_companions(asset_id: str, packaged: dict[str, bytes], config: dict[str, Any]) -> None:
    rules = (config.get("companion_compaction") or {}).get(asset_id) or []
    for rule in rules:
        pattern, target = rule["pattern"], rule["target"]
        matched = sorted(
            name
            for name in packaged
            if name not in ("SKILL.md", "instructions.md", "prompt.md", MANIFEST, EVALS)
            and fnmatch.fnmatchcase(name, pattern)
        )
        if not matched:
            continue
        sections = [f"# Bundled references for `{asset_id}`\n"]
        for name in matched:
            ext = PurePosixPath(name).suffix.lstrip(".").lower()
            text = packaged.pop(name).decode("utf-8", errors="replace").rstrip("\n")
            sections.append(f"## `{name}`\n\n```{ext}\n{text}\n```\n")
        packaged[target] = ("\n".join(sections)).encode("utf-8")


def _split_long_agent_body(body: str, packaged: dict[str, bytes]) -> str:
    if len(body) <= _AGENT_BODY_MAX:
        return body
    cut = body.rfind("\n## ", 0, _AGENT_SPLIT_TARGET)
    if cut == -1:
        cut = body.rfind("\n\n", 0, _AGENT_SPLIT_TARGET)
    if cut == -1:
        cut = _AGENT_SPLIT_TARGET
    head = body[:cut].rstrip()
    tail = body[cut:].lstrip("\n")
    packaged["references/extended-instructions.md"] = (f"# Extended Instructions\n\n{tail}\n").encode("utf-8")
    return f"{head}\n\nSee [extended instructions](references/extended-instructions.md) for the remaining sections.\n"


def _candidate(kind: str, asset_id: str, source: str, description: str, body: str, files: dict[str, bytes], config: dict[str, Any]) -> Asset:
    manifest = _manifest(kind, asset_id, source, description, body, files, config)
    evals_bytes = _evals(asset_id, manifest["capabilities"])
    files = {**files, MANIFEST: _yaml(manifest), EVALS: evals_bytes}
    kind_dir = {"skill": "skills", "agent": "agents", "prompt": "prompts"}[kind]
    return Asset(asset_id, kind_dir, f"assets/{kind_dir}/{asset_id}", files, manifest=manifest, evals=yaml.safe_load(evals_bytes))


def _collect(files: dict[str, bytes], config: dict[str, Any]) -> tuple[dict[str, Asset], bytes | None]:
    included = {n: b for n, b in files.items() if not _excluded(n, config["exclusions"])}
    rewrites = config["path_rewrites"]
    candidates: dict[str, Asset] = {}

    def add(asset: Asset) -> None:
        if asset.id in candidates:
            raise UpstreamError(f"upstream asset id collision: {asset.id}")
        candidates[asset.id] = asset

    skills = sorted({n.split("/")[1] for n in included if n.startswith("skills/") and len(n.split("/")) >= 3})
    for directory in skills:
        prefix = f"skills/{directory}/"
        entry = prefix + "SKILL.md"
        if entry not in included:
            raise UpstreamError(f"{prefix} has files but no tracked SKILL.md")
        asset_id = _asset_id(directory)
        front, body = _frontmatter(included[entry], entry, rewrites, asset_id=asset_id)
        front["name"] = asset_id
        packaged = {
            n[len(prefix):]: _rewritten(data, n, rewrites, asset_id=asset_id)
            for n, data in included.items() if n.startswith(prefix)
        }
        for cprefix in (config.get("skill_companions") or {}).get(asset_id, []):
            norm_prefix = cprefix.rstrip("/")
            for companion, data in included.items():
                if companion == norm_prefix or companion.startswith(norm_prefix + "/"):
                    rel_part = PurePosixPath(companion).name if companion == norm_prefix else companion[len(norm_prefix) + 1 :]
                    is_script = PurePosixPath(companion).suffix.lower() in SCRIPT_SUFFIXES or data.startswith(b"#!")
                    destination = f"scripts/{rel_part}" if is_script else f"references/{companion}"
                    if destination in packaged:
                        raise UpstreamError(f"{prefix}: duplicate companion path {companion}")
                    packaged[destination] = _rewritten(data, companion, rewrites, asset_id=asset_id)
        _compact_companions(asset_id, packaged, config)
        if MANIFEST in packaged or EVALS in packaged:
            raise UpstreamError(f"{prefix} contains a reserved asset manifest or evaluation file")
        packaged["SKILL.md"] = b"---\n" + _yaml(front) + b"---\n" + body.encode("utf-8")
        add(_candidate("skill", asset_id, prefix.rstrip("/"), front["description"], body, packaged, config))

    agents = sorted(n for n in included if re.fullmatch(r"agents/[^/]+\.agent\.md", n))
    for name in agents:
        asset_id = _asset_id(PurePosixPath(name).name[:-len(".agent.md")])
        front, body = _frontmatter(included[name], name, rewrites, asset_id=asset_id)
        packaged: dict[str, bytes] = {}
        companion_prefixes = [f"agents/{asset_id}", *(config.get("agent_companions") or {}).get(asset_id, [])]
        for prefix in companion_prefixes:
            for companion, data in included.items():
                if companion == prefix or companion.startswith(prefix.rstrip("/") + "/"):
                    destination = "references/" + companion
                    if destination in packaged:
                        raise UpstreamError(f"{name}: duplicate companion path {companion}")
                    packaged[destination] = _rewritten(data, companion, rewrites, asset_id=asset_id)
        _compact_companions(asset_id, packaged, config)
        bad_scripts = _script_names(packaged)
        if bad_scripts:
            raise UpstreamError(f"{name}: agent companions cannot include executable scripts ({', '.join(bad_scripts)}); attach scripts to a skill")
        body = _split_long_agent_body(body, packaged)
        packaged["instructions.md"] = body.encode("utf-8")
        add(_candidate("agent", asset_id, name, front["description"], body, packaged, config))

    prompts = sorted(n for n in included if re.fullmatch(r"prompts/[^/]+\.prompt\.md", n))
    for name in prompts:
        asset_id = _asset_id(PurePosixPath(name).name[:-len(".prompt.md")])
        front, body = _frontmatter(included[name], name, rewrites, asset_id=asset_id)
        add(_candidate("prompt", asset_id, name, front["description"], body, {"prompt.md": body.encode("utf-8")}, config))

    preferences = None
    guard = config["guardrails"]
    if guard["enabled"]:
        for key in ("instructions", "hook_readme", "hook_script"):
            if guard[key] not in included:
                raise UpstreamError(f"guardrail source is missing or excluded: {guard[key]}")
        instructions = _text(included[guard["instructions"]], guard["instructions"], rewrites)
        hook_readme = _text(included[guard["hook_readme"]], guard["hook_readme"], rewrites)
        hook_script = _text(included[guard["hook_script"]], guard["hook_script"], rewrites)
        description = "Apply portable review, verification and confirmation guardrails when carrying out a task."
        note = (
            "# Rigor and guardrails\n\n"
            "These instructions are advisory in Cowork. Local CLI hooks, tools and permissions "
            "are not installed or enforced by this skill. Consult the recorded hook sources "
            "in references when assessing their intended safeguards.\n\n"
        )
        front = {"name": GUARDRAIL_ID, "description": description}
        body = note + instructions
        packaged = {
            "SKILL.md": b"---\n" + _yaml(front) + b"---\n\n" + body.encode("utf-8"),
            "references/hook-readme.txt": hook_readme.encode("utf-8"),
            "references/hook-script.txt": ("Recorded source; not an executable hook.\n\n" + hook_script).encode("utf-8"),
        }
        add(_candidate("skill", GUARDRAIL_ID, guard["instructions"], description, body, packaged, config))
        hook_summary = (
            "\n\n## CLI Hook Safeguards (Advisory in Cowork)\n\n"
            "- Never take a remote GitHub write action (`git push`, PR creation/merge, issue/comment/label/release writes) without explicit per-action approval in the current conversation.\n"
            "- Never run destructive workspace commands (`git reset --hard`, bulk `git checkout`/`restore`/`clean`) on work you did not author without snapshotting first.\n"
            "- Keep subagent model pins concrete and verify high-consequence claims against primary sources before asserting them.\n"
        )
        preferences = (instructions.rstrip() + hook_summary).encode("utf-8")
        if len(preferences) > 20480:
            raise UpstreamError("global instructions exceed the Cowork preferences limit; configure a reviewed shorter source")
    return candidates, preferences


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_provenance(path: Path, repository: str) -> dict[str, Any]:
    if not path.exists():
        return {"format": FORMAT, "repository": repository, "assets": {}}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UpstreamError(f"cannot read upstream provenance: {exc}") from exc
    if not isinstance(value, dict) or value.get("format") != FORMAT or value.get("repository") != repository or not isinstance(value.get("assets"), dict):
        raise UpstreamError("upstream provenance is invalid or belongs to another repository")
    return value


def _safe_asset_dir(root: Path, kind_dir: str, asset_id: str) -> Path:
    if kind_dir not in DIR_KINDS or _asset_id(asset_id) != asset_id:
        raise UpstreamError(f"invalid managed asset path: {kind_dir}/{asset_id}")
    path = _path(root, f"assets/{kind_dir}/{asset_id}")
    if path.exists() and (not path.is_dir() or any(p.is_symlink() for p in path.rglob("*"))):
        raise UpstreamError(f"managed asset contains a symlink or is not a directory: {path}")
    return path


def _asset_files(path: Path) -> dict[str, bytes]:
    return {
        p.relative_to(path).as_posix(): normalize_eol(p.read_bytes())
        for p in path.rglob("*") if p.is_file()
    }


def _merged_evals(candidate: Asset, previous: Asset) -> tuple[bytes, dict[str, Any]]:
    try:
        prev_evals = yaml.safe_load(previous.files[EVALS].decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise UpstreamError(f"{candidate.id}: existing evals.yaml is invalid: {exc}") from exc
    if not isinstance(prev_evals, dict) or not isinstance(prev_evals.get("cases"), list):
        raise UpstreamError(f"{candidate.id}: existing evals.yaml is invalid")
    cases = list(prev_evals["cases"])
    categories = {c.get("category") for c in cases if isinstance(c, dict)}
    if (candidate.manifest or {}).get("capabilities") and "permission-failure" not in categories:
        existing_ids = {c.get("id") for c in cases if isinstance(c, dict)}
        cand_cases = (candidate.evals or {}).get("cases") or []
        for c in cand_cases:
            if isinstance(c, dict) and c.get("category") == "permission-failure":
                copy_case = dict(c)
                if copy_case.get("id") in existing_ids:
                    copy_case["id"] = f"upstream-{copy_case['id']}"
                cases.append(copy_case)
        merged = {**prev_evals, "cases": cases}
        return _yaml(merged), merged
    return previous.files[EVALS], prev_evals


def _versioned(candidate: Asset, previous: Asset | None, commit: str) -> Asset:
    if previous is None:
        return candidate
    if not previous.manifest or not isinstance(previous.manifest.get("changelog"), list) or EVALS not in previous.files:
        raise UpstreamError(f"{candidate.id}: existing managed manifest is invalid")
    version = str(previous.manifest.get("version", ""))
    match = re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version)
    if not match:
        raise UpstreamError(f"{candidate.id}: cannot patch-bump version {version!r}")
    manifest = dict(candidate.manifest or {})
    if previous.manifest.get("pack") and previous.manifest.get("domain") == manifest.get("domain"):
        manifest["pack"] = previous.manifest["pack"]
    manifest["version"] = version
    manifest["changelog"] = previous.manifest["changelog"]
    files = dict(candidate.files)
    evals_bytes, evals_dict = _merged_evals(candidate, previous)
    files[EVALS] = evals_bytes
    files[MANIFEST] = _yaml(manifest)
    baseline = Asset(candidate.dir_name, candidate.kind_dir, candidate.path, files, manifest=manifest, evals=evals_dict)
    if baseline.content_hash() != previous.content_hash():
        version = f"{match.group(1)}.{match.group(2)}.{int(match.group(3)) + 1}"
        manifest["version"] = version
        manifest["changelog"] = [{"version": version, "summary": f"Synced from upstream commit {commit[:7]}."}, *manifest["changelog"]]
        files[MANIFEST] = _yaml(manifest)
    return Asset(candidate.dir_name, candidate.kind_dir, candidate.path, files, manifest=manifest, evals=evals_dict)


def synchronize(root: Path, source: Path) -> dict[str, Any]:
    """Synchronize a clean upstream checkout; refuse unmanaged or locally edited targets."""
    root = root.resolve()
    source = source.resolve()
    config = _configuration(root)
    commit, snapshot = _source_snapshot(source, config)
    desired, preferences = _collect(snapshot, config)
    provenance_path = _path(root, config["provenance_file"])
    previous = _read_provenance(provenance_path, config["upstream_repository"])
    current = Catalog.load(WorktreeSource(root))
    existing = current.by_id()
    managed = previous["assets"]
    gov = load_governance(root)
    codeowners_path = _path(root, gov.codeowners_path)  # wherever policy.yaml keeps the generated file
    if not codeowners_path.is_file() or codeowners_path.read_text(encoding="utf-8").replace("\r\n", "\n") != generate_codeowners(current, gov):
        raise UpstreamError("CODEOWNERS has local edits or is out of sync; resolve it before importing")

    for asset_id, record in managed.items():
        if not isinstance(asset_id, str) or not isinstance(record, dict):
            raise UpstreamError("invalid managed asset record in provenance")
        kind_dir = record.get("kind_dir")
        path = _safe_asset_dir(root, kind_dir, asset_id)
        if not path.is_dir():
            raise UpstreamError(f"managed asset {asset_id} is missing; refusing to overwrite local changes")
        actual = Asset(asset_id, kind_dir, f"assets/{kind_dir}/{asset_id}", _asset_files(path))
        expected_content = record.get("content_hash")
        if expected_content is not None:
            if actual.content_hash() != expected_content:
                raise UpstreamError(f"managed asset {asset_id} was modified locally; refusing to overwrite or retire it")
        elif actual.tree_hash() != record.get("tree_hash"):
            raise UpstreamError(f"managed asset {asset_id} was modified locally; refusing to overwrite or retire it")
        if asset_id not in existing or existing[asset_id].path != actual.path:
            raise UpstreamError(f"managed asset {asset_id} conflicts with the catalog")

    planned: dict[str, Asset] = {}
    for asset_id, candidate in desired.items():
        target = _safe_asset_dir(root, candidate.kind_dir, asset_id)
        if asset_id not in managed and (target.exists() or asset_id in existing):
            raise UpstreamError(f"unmanaged asset collides with upstream asset {asset_id}")
        if asset_id in managed and managed[asset_id].get("kind_dir") != candidate.kind_dir:
            raise UpstreamError(f"upstream asset {asset_id} changed kind; retire it explicitly before reuse")
        planned[asset_id] = _versioned(candidate, existing.get(asset_id), commit)

    pref_path = _path(root, PREFERENCES)
    old_pref_hash = previous.get("preferences_hash")
    if pref_path.exists():
        if not old_pref_hash or _digest(normalize_eol(pref_path.read_bytes())) != old_pref_hash:
            raise UpstreamError("Cowork preferences source was modified locally or is unmanaged")
    elif old_pref_hash:
        raise UpstreamError("managed Cowork preferences source is missing")

    final_assets = [asset for asset in current.assets if asset.id not in managed]
    final_assets.extend(planned.values())
    next_provenance: dict[str, Any] = {
        "format": FORMAT,
        "repository": config["upstream_repository"],
        "commit": commit,
        "assets": {
            asset_id: {
                "kind_dir": asset.kind_dir,
                "source": asset.manifest["upstream_source"],
                "content_hash": asset.content_hash(),
                "tree_hash": asset.tree_hash(),
            }
            for asset_id, asset in sorted(planned.items())
        },
    }
    if preferences is not None:
        next_provenance["preferences_hash"] = _digest(preferences)
    codeowners = generate_codeowners(Catalog(final_assets, "planned upstream sync"), gov).encode("utf-8")
    provenance_bytes = (json.dumps(next_provenance, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if _git(source, "rev-parse", "HEAD").strip() != commit or _git(source, "status", "--porcelain", "--untracked-files=all").strip():
        raise UpstreamError("upstream changed while it was being read; nothing was written")

    changes: list[tuple[Path, dict[str, bytes] | bytes | None]] = []
    for asset_id in sorted(set(managed) | set(planned)):
        if asset_id not in planned:
            changes.append((_safe_asset_dir(root, managed[asset_id]["kind_dir"], asset_id), None))
        elif asset_id not in existing or planned[asset_id].tree_hash() != existing[asset_id].tree_hash():
            changes.append((_safe_asset_dir(root, planned[asset_id].kind_dir, asset_id), planned[asset_id].files))
    for path, data in ((pref_path, preferences), (codeowners_path, codeowners), (provenance_path, provenance_bytes)):
        old = normalize_eol(path.read_bytes()) if path.is_file() else None
        if data != old:
            changes.append((path, data))

    _apply_changes(root, changes)
    return {
        "commit": commit,
        "created": sorted(set(planned) - set(managed)),
        "retired": sorted(set(managed) - set(planned)),
        "updated": sorted(
            asset_id for asset_id in set(planned) & set(managed)
            if planned[asset_id].tree_hash() != existing[asset_id].tree_hash()
        ),
    }


def _replace(src: Path, dst: Path) -> None:
    for attempt in range(6):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt == 5:
                raise
            time.sleep(0.05 * (attempt + 1))


def _apply_changes(root: Path, changes: list[tuple[Path, dict[str, bytes] | bytes | None]]) -> None:
    if not changes:
        return
    with tempfile.TemporaryDirectory(prefix=".aiam-upstream-", dir=root, ignore_cleanup_errors=True) as directory:
        staging = Path(directory)
        applied: list[tuple[Path, Path | None]] = []
        try:
            for index, (target, content) in enumerate(changes):
                new = staging / f"new-{index}"
                backup = staging / f"old-{index}"
                if isinstance(content, dict):
                    new.mkdir()
                    for name, data in sorted(content.items()):
                        path = _path(new, name)
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(data)
                elif isinstance(content, bytes):
                    new.write_bytes(content)
                target.parent.mkdir(parents=True, exist_ok=True)
                had_old = target.exists()
                if had_old:
                    _replace(target, backup)
                applied.append((target, backup if had_old else None))
                if content is not None:
                    _replace(new, target)
        except Exception:
            for target, backup in reversed(applied):
                if target.is_dir():
                    shutil.rmtree(target, ignore_errors=True)
                elif target.exists():
                    target.unlink(missing_ok=True)
                if backup is not None and backup.exists():
                    _replace(backup, target)
            raise
