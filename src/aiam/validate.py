"""Static validation: manifests, structure, references, scripts, dependencies, evals, screening, versions."""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from .catalog import DIR_KINDS, KIND_DIRS, Asset, Catalog, parse_frontmatter
from .config import Governance, load_governance, load_schema
from .findings import Finding
from .repo import GitRefSource, WorktreeSource
from .screening import scan_text
from .semver import parse as parse_semver

ENTRYPOINT_BY_KIND = {"prompt": "prompt.md", "skill": "SKILL.md", "agent": "instructions.md"}
DEPENDENCY_FILES = re.compile(r"(^|/)(requirements[^/]*\.txt|package\.json|pyproject\.toml|package-lock\.json)$")
TEXT_SUFFIXES = {".md", ".yaml", ".yml", ".json", ".txt", ".py", ".ps1", ".sh", ".js", ".mjs", ".cjs", ".ts", ".csv", ".toml", ".tf", ".kql", ".xsd", ".xml", ".html", ".css", ".hbs", ".mmd", ".sql"}
ALLOWED_BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".svg"}
_MD_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

_SCRIPT_RULES = [
    ("script-remote-exec", "error", re.compile(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b"), "Downloads and executes remote code."),
    ("script-remote-exec", "error", re.compile(r"(?i)\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|\s*(iex|invoke-expression)\b"), "Downloads and executes remote code."),
    ("script-privilege", "error", re.compile(r"(?i)(\bsudo\s|set-executionpolicy|chmod\s+777|rm\s+-rf\s+/(\s|$)|\bHKLM:|reg\s+add\s+HKLM)"), "Elevates privilege or changes machine-wide state."),
    ("script-dynamic-exec", "warning", re.compile(r"(?i)(\binvoke-expression\b|\biex\s|\beval\(|\bexec\(|base64\s+(-d|--decode)|frombase64string)"), "Executes dynamically constructed code; reviewers must confirm the input is trusted."),
]
_NETWORK = re.compile(r"(?i)(\brequests\.(get|post|put|delete)|\burllib\.request|\bhttpx\.|\bcurl\s|\bwget\s|invoke-webrequest|invoke-restmethod|\bfetch\(|\bsocket\.|new-object\s+net\.webclient)")
_COWORK_SEGMENT = re.compile(r"^[A-Za-z0-9._ !-]+$")
_WIN_RESERVED = re.compile(r"^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$")
_COWORK_NON_COMPANION = {"asset.yaml", "evals.yaml", "SKILL.md", "instructions.md", "prompt.md", "upstream-frontmatter.yaml"}


def validate_repo(root: Path, base_ref: str | None = None) -> list[Finding]:
    """Validate the worktree. With a base ref, policy and schemas come from the base, so a PR is
    judged by the rules already approved rather than by rules it edits."""
    gov = load_governance(root, base_ref)
    asset_schema = load_schema(root, "asset", base_ref)
    evals_schema = load_schema(root, "evals", base_ref)
    head = Catalog.load(WorktreeSource(root))

    findings: list[Finding] = []
    findings += _check_duplicates(head)
    for asset in head.assets:
        findings += validate_asset(asset, gov, asset_schema, evals_schema)

    if base_ref:
        base = Catalog.load(GitRefSource(root, base_ref))
        findings += check_versions(base, head)

    from .governance import codeowners_findings

    # CODEOWNERS must agree with the owners file it ships with; GitHub enforces the base's copy.
    findings += codeowners_findings(root, head, load_governance(root))
    pref_path = root / "governance" / "cowork-preferences-source.md"
    if pref_path.is_file():
        pref_limit = gov.limit("m365-cowork-plugin", "preferences_max_bytes") or 20480
        pref_size = len(pref_path.read_bytes())
        if pref_size > pref_limit:
            findings.append(
                Finding(
                    "error",
                    "cowork-preferences-length",
                    f"Cowork preferences source is {pref_size} bytes (maximum {pref_limit}).",
                    "cowork-preferences",
                    "governance/cowork-preferences-source.md",
                )
            )
    return findings


def _check_duplicates(catalog: Catalog) -> list[Finding]:
    seen: dict[str, str] = {}
    out = []
    for a in catalog.assets:
        if a.id in seen:
            out.append(Finding("error", "asset-duplicate-id", f"Asset id '{a.id}' is also used by {seen[a.id]}.", a.id, a.path))
        else:
            seen[a.id] = a.path
    return out


def _schema_errors(instance: Any, schema: dict, code: str, asset: Asset, file: str) -> list[Finding]:
    validator = jsonschema.Draft202012Validator(schema)
    out = []
    for err in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        out.append(Finding("error", code, f"{where}: {err.message}", asset.id, asset.file_path(file)))
    return out


def validate_asset(asset: Asset, gov: Governance, asset_schema: dict, evals_schema: dict) -> list[Finding]:
    f: list[Finding] = []
    mpath = asset.file_path("asset.yaml")
    if asset.kind_dir not in DIR_KINDS:
        return [Finding("error", "asset-unknown-kind-dir", f"'{asset.kind_dir}' is not one of {sorted(DIR_KINDS)}.", asset.id, asset.path)]
    if asset.manifest is None:
        code = "manifest-missing" if "missing" in (asset.manifest_error or "") else "manifest-invalid"
        return [Finding("error", code, asset.manifest_error or "manifest unreadable", asset.id, mpath)]

    m = asset.manifest
    f += _schema_errors(m, asset_schema, "manifest-schema", asset, "asset.yaml")

    if m.get("id") != asset.dir_name:
        f.append(Finding("error", "manifest-id-mismatch", f"id '{m.get('id')}' must equal the directory name '{asset.dir_name}'.", asset.id, mpath))
    expected_kind = DIR_KINDS[asset.kind_dir]
    if m.get("kind") != expected_kind:
        f.append(Finding("error", "manifest-kind-mismatch", f"kind '{m.get('kind')}' does not match folder '{asset.kind_dir}' (expected '{expected_kind}').", asset.id, mpath))

    f += _check_ownership(asset, gov)
    f += _check_metadata(asset, gov)
    f += _check_entrypoint(asset, gov)
    f += _check_changelog(asset)
    f += _check_references(asset)
    f += _check_scripts(asset)
    f += _check_dependencies(asset)
    f += _check_cowork(asset, gov)
    f += _check_evals(asset, gov, evals_schema)
    f += _check_content_screening(asset, gov)
    return f


def _check_ownership(asset: Asset, gov: Governance) -> list[Finding]:
    m = asset.manifest or {}
    domain, owner = m.get("domain"), m.get("owner")
    path = asset.file_path("asset.yaml")
    owners = gov.domain_owners(domain) if isinstance(domain, str) else None
    if owners is None:
        return [Finding("error", "ownership-unknown-domain", f"Domain '{domain}' is not registered in governance/owners.yaml.", asset.id, path)]
    if owner not in owners:
        return [Finding("error", "ownership-not-domain-owner", f"Owner '{owner}' is not an owner of domain '{domain}' ({', '.join(owners)}).", asset.id, path)]
    return []


def _check_metadata(asset: Asset, gov: Governance) -> list[Finding]:
    m = asset.manifest or {}
    path = asset.file_path("asset.yaml")
    out = []
    policy = gov.policy
    if m.get("audience") not in policy.get("audiences", []):
        out.append(Finding("error", "metadata-unknown-audience", f"Audience '{m.get('audience')}' is not one of {policy.get('audiences')}.", asset.id, path))
    allowed = policy.get("surfaces_by_kind", {}).get(asset.kind, [])
    for s in asset.surfaces:
        if s not in allowed:
            out.append(Finding("error", "surface-not-allowed", f"A {asset.kind} cannot target '{s}' (allowed: {allowed}).", asset.id, path))
    classification = m.get("data_classification")
    if classification in gov.classification_rank:
        for s in asset.surfaces:
            ceiling = policy.get("max_classification_by_surface", {}).get(s)
            if ceiling and gov.rank(classification) > gov.rank(ceiling):
                out.append(Finding("error", "classification-exceeds-surface", f"'{classification}' content cannot be published to '{s}' (maximum '{ceiling}').", asset.id, path))
    for cap in asset.capabilities:
        spec = gov.capability(cap)
        if spec is None:
            out.append(Finding("error", "capability-unknown", f"Capability '{cap}' is not in the governance/policy.yaml registry.", asset.id, path))
            continue
        for s in asset.surfaces:
            if s not in (spec.get("surfaces") or {}):
                out.append(Finding("error", "capability-unsupported-on-surface", f"'{s}' cannot honour capability '{cap}'; remove the capability or the surface.", asset.id, path))
    if "code-execution" in asset.capabilities and asset.kind != "skill":
        out.append(Finding("error", "capability-not-allowed-for-kind", "Only skills may declare 'code-execution'.", asset.id, path))
    return out


def _check_entrypoint(asset: Asset, gov: Governance) -> list[Finding]:
    m = asset.manifest or {}
    entry = m.get("entrypoint")
    expected = ENTRYPOINT_BY_KIND.get(asset.kind)
    path = asset.file_path("asset.yaml")
    out = []
    if entry != expected:
        out.append(Finding("error", "entrypoint-convention", f"A {asset.kind} must use '{expected}' as its entrypoint (got '{entry}').", asset.id, path))
    text = asset.text(entry) if isinstance(entry, str) else None
    if text is None:
        out.append(Finding("error", "entrypoint-missing", f"Entrypoint '{entry}' does not exist.", asset.id, path))
        return out
    if not text.strip():
        out.append(Finding("error", "entrypoint-empty", f"Entrypoint '{entry}' is empty.", asset.id, asset.file_path(entry)))
        return out

    epath = asset.file_path(entry)
    if asset.kind == "prompt" and "m365-prompt-gallery" in asset.surfaces:
        if not m.get("display_prompt"):
            out.append(Finding("error", "gallery-display-prompt-missing", "Prompt Gallery prompts need 'display_prompt' (the short text users see before selecting the prompt).", asset.id, path))
        checks = [
            ("prompt_max", len(text.strip()), "limit-prompt-length", "Prompt text length", epath),
            ("title_max", len(str(m.get("title", ""))), "limit-title-length", "Title length", path),
            ("description_max", len(str(m.get("description", ""))), "limit-description-length", "Description length", path),
        ]
        out += _limit_findings(asset, gov, "m365-prompt-gallery", "Prompt Gallery", checks)
    if asset.kind == "agent" and "m365-copilot-agent" in asset.surfaces:
        short = m.get("short_description")
        if not short:
            out.append(Finding("error", "m365-short-description-missing", "Microsoft 365 agents need 'short_description' (app manifest description.short, 80 characters).", asset.id, path))
        elif short.strip() == str(m.get("description", "")).strip():
            out.append(Finding("error", "m365-short-description-same", "short_description must differ from description (Microsoft 365 app manifest rule).", asset.id, path))
        try:
            version = parse_semver(str(m.get("version", "")))
        except ValueError:
            version = None
        if version is not None and (version.major < 1 or version.pre):
            out.append(Finding("error", "m365-version-format", f"Version {m.get('version')} cannot be published: Microsoft 365 app packages need a #.#.# version with major >= 1 and no pre-release tag.", asset.id, path))
        checks = [
            ("instructions_max", len(text), "limit-instructions-length", "Instructions length", epath),
            ("description_max", len(str(m.get("description", ""))), "limit-description-length", "Description length", path),
            ("short_description_max", len(str(m.get("short_description", ""))), "limit-short-description-length", "Short description length", path),
            ("name_max", len(str(m.get("title", ""))), "limit-name-length", "Title length", path),
            ("conversation_starters_max", len(m.get("conversation_starters") or []), "limit-conversation-starters", "Conversation starter count", path),
        ]
        out += _limit_findings(asset, gov, "m365-copilot-agent", "Microsoft 365 agent", checks)
    if asset.kind == "agent" and "github-copilot-marketplace" in asset.surfaces:
        out += _limit_findings(asset, gov, "github-copilot-marketplace", "Copilot custom agent", [("agent_body_max", len(text), "limit-agent-body-length", "Instructions length", epath)])
    if asset.kind == "skill":
        try:
            fm, _ = parse_frontmatter(text)
        except yaml.YAMLError as exc:
            return out + [Finding("error", "skill-frontmatter-invalid", f"SKILL.md frontmatter is not valid YAML: {exc}", asset.id, epath)]
        if fm is None:
            out.append(Finding("error", "skill-frontmatter-missing", "SKILL.md must start with YAML frontmatter containing name and description.", asset.id, epath))
        else:
            if fm.get("name") != asset.dir_name:
                out.append(Finding("error", "skill-name-mismatch", f"SKILL.md name '{fm.get('name')}' must equal the asset id '{asset.dir_name}'.", asset.id, epath))
            desc = fm.get("description")
            lim = gov.limit("skill", "description_max") or 1024
            if not isinstance(desc, str) or not desc.strip():
                out.append(Finding("error", "skill-description-missing", "SKILL.md frontmatter needs a description that says when to use the skill.", asset.id, epath))
            elif len(desc) > lim:
                out.append(Finding("error", "skill-description-length", f"SKILL.md description is {len(desc)} characters (maximum {lim}).", asset.id, epath))
    return out


def _limit_findings(asset: Asset, gov: Governance, scope: str, label: str, checks: list[tuple[str, int, str, str, str]]) -> list[Finding]:
    out = []
    for key, value, code, what, where in checks:
        lim = gov.limit(scope, key)
        if lim and value > lim:
            out.append(Finding("error", code, f"{what} is {value}; the {label} limit is {lim}.", asset.id, where))
    return out


def _check_changelog(asset: Asset) -> list[Finding]:
    m = asset.manifest or {}
    versions = [c.get("version") for c in (m.get("changelog") or []) if isinstance(c, dict)]
    if m.get("version") and m.get("version") not in versions:
        return [Finding("error", "changelog-missing-version", f"changelog has no entry for version {m.get('version')}.", asset.id, asset.file_path("asset.yaml"))]
    return []


def _check_references(asset: Asset) -> list[Finding]:
    out = []
    for name, data in asset.files.items():
        if not name.endswith(".md"):
            continue
        text = data.decode("utf-8", errors="replace")
        base = posixpath.dirname(name)
        in_fence = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith(("```", "~~~")):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            scrubbed = re.sub(r"`+[^`]*`+", "", line)
            for target in _MD_LINK.findall(scrubbed):
                if (
                    re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I)
                    or target.startswith("#")
                    or (target.startswith("<") and target.endswith(">"))
                ):
                    continue
                clean = target.split("#", 1)[0]
                if not clean:
                    continue
                resolved = posixpath.normpath(posixpath.join(base, clean))
                if resolved.startswith("..") or clean.startswith("/"):
                    out.append(Finding("error", "reference-escapes-asset", f"Link '{target}' points outside the asset; assets must be self-contained.", asset.id, asset.file_path(name), lineno))
                elif resolved not in asset.files and not any(k.startswith(resolved + "/") for k in asset.files):
                    out.append(Finding("error", "reference-broken", f"Link '{target}' does not resolve to a file in the asset.", asset.id, asset.file_path(name), lineno))
    return out


def _check_scripts(asset: Asset) -> list[Finding]:
    m = asset.manifest or {}
    path = asset.file_path("asset.yaml")
    declared = {s.get("path") for s in (m.get("scripts") or []) if isinstance(s, dict)}
    present = set(asset.script_files())
    out = []
    for p in sorted(present - declared):
        out.append(Finding("error", "script-undeclared", f"'{p}' is not declared under scripts: in asset.yaml.", asset.id, asset.file_path(p)))
    for p in sorted(declared - present):
        out.append(Finding("error", "script-missing", f"Declared script '{p}' does not exist.", asset.id, path))
    if present and asset.kind != "skill":
        out.append(Finding("error", "script-not-allowed-for-kind", "Only skills may bundle scripts.", asset.id, path))
    if present and "code-execution" not in asset.capabilities:
        out.append(Finding("error", "script-capability-missing", "Bundled scripts require the 'code-execution' capability.", asset.id, path))
    for p in sorted(present):
        text = asset.files[p].decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for code, severity, rx, msg in _SCRIPT_RULES:
                if rx.search(line):
                    out.append(Finding(severity, code, msg, asset.id, asset.file_path(p), lineno))
            if _NETWORK.search(line) and "network" not in asset.capabilities:
                out.append(Finding("error", "script-network-undeclared", "Script makes network calls but the asset does not declare the 'network' capability.", asset.id, asset.file_path(p), lineno))
    return out


def _check_dependencies(asset: Asset) -> list[Finding]:
    out = []
    for name, data in sorted(asset.files.items()):
        if not DEPENDENCY_FILES.search(name):
            continue
        fpath = asset.file_path(name)
        text = data.decode("utf-8", errors="replace")
        base = posixpath.basename(name)
        if base.startswith("requirements") and base.endswith(".txt"):
            for lineno, raw in enumerate(text.splitlines(), start=1):
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if line.startswith("-") or "://" in line or line.startswith("git+"):
                    out.append(Finding("error", "dependency-untrusted-source", f"'{line}' changes the package source; only the default index is allowed.", asset.id, fpath, lineno))
                elif not re.match(r"^[A-Za-z0-9._-]+(\[[A-Za-z0-9,._-]+\])?==[A-Za-z0-9.+!-]+$", line):
                    out.append(Finding("error", "dependency-unpinned", f"'{line}' must be pinned to an exact version (name==x.y.z).", asset.id, fpath, lineno))
        elif base == "package.json":
            try:
                pkg = json.loads(text)
            except json.JSONDecodeError as exc:
                out.append(Finding("error", "dependency-manifest-invalid", f"package.json is not valid JSON: {exc}", asset.id, fpath))
                continue
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                if hook in (pkg.get("scripts") or {}):
                    out.append(Finding("error", "dependency-install-hook", f"package.json defines a '{hook}' lifecycle script, which runs code at install time.", asset.id, fpath))
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for dep, ver in (pkg.get(section) or {}).items():
                    if not re.match(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$", str(ver)):
                        out.append(Finding("error", "dependency-unpinned", f"{section}.{dep} = '{ver}' must be an exact version.", asset.id, fpath))
        else:
            out.append(Finding("warning", "dependency-manifest-unreviewed", f"'{base}' is not machine-checked; reviewers must confirm pinning and sources.", asset.id, fpath))
    return out


def _check_cowork(asset: Asset, gov: Governance) -> list[Finding]:
    if "m365-cowork-plugin" not in asset.surfaces:
        return []
    out: list[Finding] = []
    m = asset.manifest or {}
    mpath = asset.file_path("asset.yaml")
    folder_ref = f"./skills/{asset.id}"
    folder_max = gov.limit("m365-cowork-plugin", "folder_path_max") or 256
    if len(folder_ref) > folder_max:
        out.append(Finding("error", "cowork-folder-path-length", f"Skill folder path '{folder_ref}' is {len(folder_ref)} characters (maximum {folder_max}).", asset.id, mpath))
    desc = str(m.get("description") or "").strip()
    desc_max = gov.limit("skill", "description_max") or 1024
    if not desc or len(desc) > desc_max:
        out.append(Finding("error", "cowork-description-length", f"Description is {len(desc)} characters (Cowork skill limit is 1..{desc_max}).", asset.id, mpath))

    companions = {k: v for k, v in asset.files.items() if k not in _COWORK_NON_COMPANION}
    max_files = gov.limit("m365-cowork-plugin", "companion_files_max") or 20
    if len(companions) > max_files:
        out.append(Finding("error", "cowork-companion-count", f"Asset has {len(companions)} companion files; Cowork allows at most {max_files}.", asset.id, mpath))

    max_file_bytes = gov.limit("m365-cowork-plugin", "companion_file_size_max_bytes") or 5242880
    max_total_bytes = gov.limit("m365-cowork-plugin", "companion_total_size_max_bytes") or 10485760
    total_bytes = 0
    for name, data in sorted(companions.items()):
        fpath = asset.file_path(name)
        size = len(data)
        total_bytes += size
        if size > max_file_bytes:
            out.append(Finding("error", "cowork-companion-file-size", f"Companion file '{name}' is {size} bytes (maximum {max_file_bytes}).", asset.id, fpath))
        segments = name.split("/")
        if (
            name.startswith("/")
            or "\\" in name
            or any(not seg or seg in (".", "..") or seg.startswith(".") or _WIN_RESERVED.match(seg) or not _COWORK_SEGMENT.match(seg) for seg in segments)
        ):
            out.append(Finding("error", "cowork-companion-path", f"Companion file '{name}' violates Cowork path rules (no hidden files, reserved names or unsafe characters).", asset.id, fpath))
    if total_bytes > max_total_bytes:
        out.append(Finding("error", "cowork-companion-total-size", f"Total companion file size is {total_bytes} bytes (maximum {max_total_bytes}).", asset.id, mpath))
    return out


def _check_evals(asset: Asset, gov: Governance, evals_schema: dict) -> list[Finding]:
    path = asset.file_path("evals.yaml")
    if asset.evals is None:
        code = "evals-missing" if "missing" in (asset.evals_error or "") else "evals-invalid"
        return [Finding("error", code, asset.evals_error or "evals unreadable", asset.id, path)]
    out = _schema_errors(asset.evals, evals_schema, "evals-schema", asset, "evals.yaml")
    cases = [c for c in asset.evals.get("cases") or [] if isinstance(c, dict)]
    ids = [c.get("id") for c in cases]
    for dup in sorted({i for i in ids if ids.count(i) > 1 and i}):
        out.append(Finding("error", "evals-duplicate-case", f"Case id '{dup}' is used more than once.", asset.id, path))
    categories = {c.get("category") for c in cases}
    required = list(gov.policy.get("evals", {}).get("required_categories", []))
    if asset.capabilities:
        required += gov.policy.get("evals", {}).get("required_categories_with_capabilities", [])
    for cat in required:
        if cat not in categories:
            reason = " because the asset declares capabilities" if cat == "permission-failure" else ""
            out.append(Finding("error", "evals-missing-category", f"Needs at least one '{cat}' case{reason}.", asset.id, path))
    for c in cases:
        if asset.kind in ("agent", "skill") and not str(c.get("input") or "").strip():
            out.append(Finding("error", "evals-empty-input", f"Case '{c.get('id')}' needs a user input; only prompt cases may rely on the prompt text alone.", asset.id, path))
        for a in c.get("expect") or []:
            if isinstance(a, dict) and a.get("type") in ("regex", "not_regex"):
                try:
                    re.compile(str(a.get("pattern")))
                except re.error as exc:
                    out.append(Finding("error", "evals-bad-regex", f"Case '{c.get('id')}': {exc}", asset.id, path))
    return out


def _check_content_screening(asset: Asset, gov: Governance) -> list[Finding]:
    cfg = gov.policy.get("sensitive_content", {})
    scripts = set(asset.script_files())
    out = []
    for name, data in sorted(asset.files.items()):
        suffix = posixpath.splitext(name)[1].lower()
        if suffix in ALLOWED_BINARY_SUFFIXES and suffix != ".svg":
            continue
        if suffix not in TEXT_SUFFIXES and suffix != ".svg" and name not in scripts:
            out.append(Finding("warning", "asset-unknown-file-type", f"'{name}' is not a recognised text or image file and is not screened.", asset.id, asset.file_path(name)))
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            out.append(Finding("error", "asset-not-utf8", f"'{name}' is not valid UTF-8 text.", asset.id, asset.file_path(name)))
            continue
        for hit in scan_text(text, cfg.get("allow_email_domains"), cfg.get("blocked_markers"), cfg.get("allow_emails")):
            out.append(Finding(hit.severity, hit.code, hit.message, asset.id, asset.file_path(name), hit.line))
    return out


def check_versions(base: Catalog, head: Catalog) -> list[Finding]:
    out = []
    base_by_id = base.by_id()
    head_by_id = head.by_id()
    for asset_id, a in head_by_id.items():
        b = base_by_id.get(asset_id)
        if b is None or b.content_hash() == a.content_hash():
            continue
        try:
            newer = parse_semver(a.version or "") > parse_semver(b.version or "")
        except ValueError:
            continue  # schema validation already reports malformed versions
        if not newer:
            out.append(Finding("error", "version-not-bumped", f"Content changed but version {a.version} is not greater than {b.version} on the base branch.", asset_id, a.file_path("asset.yaml")))
    for asset_id, b in base_by_id.items():
        if asset_id not in head_by_id:
            out.append(Finding("notice", "asset-removed", f"Asset '{asset_id}' is removed; the next release will retire it from every destination.", asset_id, b.path))
    return out


def changed_asset_ids(base: Catalog, head: Catalog) -> list[str]:
    base_by_id = base.by_id()
    return sorted(a.id for a in head.assets if a.id not in base_by_id or base_by_id[a.id].tree_hash() != a.tree_hash())


__all__ = ["validate_repo", "validate_asset", "check_versions", "changed_asset_ids", "ENTRYPOINT_BY_KIND", "KIND_DIRS"]
