"""`aiam sdlc-preset`: print the ai-sdlc-factory `sdlc.yaml` entries that onboard this repository.

An aiam instance repository is the downstream of the upstream named in `governance/upstream-sync.yaml`.
ai-sdlc-factory runs that relationship as a mechanical cascade: it watches the upstream, runs
`aiam sync-upstream` in the instance and opens a pull request. This command prints what describes it, as
`{"projects": [...], "dependencyEdges": [...]}` (JSON, or YAML with `--format yaml`), ready to merge into the
factory's `sdlc.yaml`:

* without `governance/upstream-sync.yaml`, one enabled project for this repository and no edge;
* with it, the upstream as a project (nothing of it is inspected: it is not checked out), this repository as a
  project that is not enabled, and one mechanical edge whose baseline is the commit recorded in the provenance
  file. The edge installs the toolkit with a setup step derived from the `engine` block of the policy and runs
  `aiam validate` and `aiam governance codeowners` after the import. It needs a first `aiam sync-upstream`
  to have written the provenance file.

The document is the one the factory's own onboarding writes for the same repository. `inspect_repository`,
`synthesize_project` and `synthesize_edge` are ports of `inspectRepository`, `synthesizeProject` and
`synthesizeEdge` (bin/lib/inspect-repo.mjs and bin/lib/synthesize.mjs there), and both test suites check the
same documents, so a change to a field is a change on both sides.

Exit codes: 0 printed, 1 invalid or incomplete configuration, 2 no repository (find_root raises RepoError) or a
malformed argument.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from .config import Governance, load_governance, load_schema, load_yaml
from .repo import find_root, git

POLICY = "governance/policy.yaml"
UPSTREAM_SYNC = "governance/upstream-sync.yaml"
DESTINATIONS = "governance/destinations.yaml"
DEFAULT_CODEOWNERS = ".github/CODEOWNERS"
VERIFY_COMMANDS = ("aiam validate", "aiam governance codeowners")
IMPORT_COMMAND = "aiam sync-upstream --from <checkout>"
PYTHON_VERSION = "3.12"
INSTALL_STEP = "Install the aiam toolkit"
STATE_VARIABLE_PREFIX = "SDLC_SYNC_STATE_"

# The factory's defaults (bin/lib/synthesize.mjs and inspect-repo.mjs).
DEFAULT_SCHEDULE = "23 6 * * 1"
MODERNIZATION = "dependency-and-pattern-modernization"
CONTEXT7_ARGS = ("-y", "@upstash/context7-mcp@latest")
DEFAULT_PROVENANCE_NAMES = ("source.json", "provenance.json")
MANIFEST_NAMES = ("package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "Gemfile", "composer.json")
MANIFEST_EXTENSIONS = (".csproj", ".fsproj", ".vbproj")
SKIPPED_DIRECTORIES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"})
MAX_FILES = 20000
MAX_DEPTH = 10
MAX_FILE_BYTES = 1024 * 1024

_SHA = re.compile(r"[0-9a-f]{40}")
_REPO_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}$)[A-Za-z0-9._-]+")
_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
_GLOB_ENTRY = re.compile(r"(?!/)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9_.@+*/-]+")  # `globEntry` of sdlc.schema.json
_INDIVIDUAL = re.compile(r"@([A-Za-z0-9][A-Za-z0-9-]{0,38})")
_TEAM = re.compile(r"@[^/\s]+/[^/\s]+")
_SCP_URL = re.compile(r"[^@/\s]+@[^:/\s]+:(.+)")
_WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.(?:ya?ml|md)")
_PLACEHOLDER_TEST = re.compile(r"no test specified", re.IGNORECASE)


class PresetError(ValueError):
    """The repository cannot be described as sdlc.yaml entries (invalid or incomplete configuration)."""


# --- helpers that mirror bin/lib/validators.mjs, codeowners.mjs and central-repo.mjs --------------------------------------


def derive_project_key(repo_name: str) -> str:
    """The projectKey of a repository name: lower-cased, each run outside [a-z0-9] one "-", trimmed, at most 63 characters."""
    return re.sub(r"[^a-z0-9]+", "-", str(repo_name).lower()).strip("-")[:63]


def project_key_of(repo_slug: str) -> str:
    return derive_project_key(repo_slug[repo_slug.find("/") + 1 :])


def slug_of(project_key: str) -> str:
    """The upstreamSlug of a project key: upper-cased, with "-" and "." replaced by "_"."""
    return project_key.upper().replace("-", "_").replace(".", "_")


def parse_remote_url(url: str) -> str | None:
    """`owner/repo` of a git remote URL (https, ssh, scp-like); None when it names no GitHub-style repository."""
    text = str(url).strip()
    repo_path: str | None = None
    scp = _SCP_URL.fullmatch(text)
    if scp:
        repo_path = scp.group(1)
    else:
        try:
            parts = urlsplit(text)
            if parts.scheme and parts.scheme != "file":
                repo_path = unquote(parts.path, errors="strict")
        except (ValueError, UnicodeDecodeError):
            repo_path = None
    if repo_path is None:
        return None
    segments = re.sub(r"\.git\Z", "", re.sub(r"^/+|/+\Z", "", repo_path), flags=re.IGNORECASE).split("/")
    if len(segments) < 2:
        return None
    slug = "/".join(segments[-2:])
    return slug if _REPO_SLUG.fullmatch(slug) else None


def parse_codeowners(text: str) -> dict[str, list[str]]:
    """The individual owners (logins without "@", first appearance order, no duplicates) and the teams of a CODEOWNERS file."""
    individuals: list[str] = []
    teams: list[str] = []
    seen: set[str] = set()
    for raw_line in re.split(r"\r?\n", str(text)):
        line = re.sub(r"(^|\s)#[^\r\n\u2028\u2029]*$", "", raw_line, count=1).strip()
        if line == "":
            continue
        for owner in re.split(r"\s+", line)[1:]:
            individual = _INDIVIDUAL.fullmatch(owner)
            if individual:
                login = individual.group(1)
                if login.lower() not in seen:
                    seen.add(login.lower())
                    individuals.append(login)
            elif _TEAM.fullmatch(owner) and owner not in teams:
                teams.append(owner)
    return {"individuals": individuals, "teams": teams}


def individual_owners(text: str | None) -> list[str]:
    """The reviewers of a pull request: only `@login` owners can be requested, so a team or an e-mail owner is not one."""
    return [] if text is None else parse_codeowners(text)["individuals"]


def _is_array_index(key: str) -> bool:
    return key.isascii() and key.isdigit() and str(int(key)) == key and int(key) < 2**32 - 1


def _object_order(node: dict[str, Any]) -> list[str]:
    """The keys of an object in the order a JavaScript engine enumerates them: array indices first, ascending."""
    keys = list(node)
    return sorted((key for key in keys if _is_array_index(key)), key=int) + [key for key in keys if not _is_array_index(key)]


def find_commit_pointer(value: Any) -> dict[str, str] | None:
    """The first 40-hex `commit` value of a JSON document and its JSON Pointer (RFC 6901), shallowest first; None when there is none."""
    queue: list[tuple[Any, str]] = [(value, "")]
    index = 0
    while index < len(queue):
        node, pointer = queue[index]
        index += 1
        if isinstance(node, list):
            queue.extend((child, f"{pointer}/{position}") for position, child in enumerate(node) if isinstance(child, (dict, list)))
        elif isinstance(node, dict):
            commit = node.get("commit")
            if isinstance(commit, str) and _SHA.fullmatch(commit):
                return {"commit": commit, "pointer": f"{pointer}/commit"}
            for key in _object_order(node):
                if isinstance(node[key], (dict, list)):
                    queue.append((node[key], f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"))
    return None


def declares_schedule(text: str, file: str) -> bool:
    """Whether a workflow file (or the front matter of an agentic .md workflow) has a schedule trigger."""
    try:
        source = text
        if file.endswith(".md"):
            front_matter = re.match(r"---\r?\n([\s\S]*?)\r?\n---", text)
            source = front_matter.group(1) if front_matter else ""
        document = yaml.safe_load(source)
    except (yaml.YAMLError, ValueError, RecursionError):
        return False
    if not isinstance(document, dict):
        return False
    on = document.get("on")
    if on is None:
        on = document.get(True)  # YAML 1.1 reads the key `on` as a boolean
    if isinstance(on, str):
        return on == "schedule"
    if isinstance(on, list):
        return "schedule" in on
    return isinstance(on, dict) and "schedule" in on


def _utf16(text: str) -> bytes:
    """A sort key that orders strings by UTF-16 code unit, as a JavaScript sort does."""
    return text.encode("utf-16-be", "surrogatepass")


def _basename(file: str) -> str:
    return file[file.rfind("/") + 1 :]


# --- the file walk and the read-only inspection (bin/lib/inspect-repo.mjs) ----------------------------------------------------


def _is_junction(entry: os.DirEntry[str]) -> bool:
    """Whether a directory entry is a Windows junction, which the factory's walk (Node reports it as a link) does not enter."""
    check = getattr(entry, "is_junction", None)  # Python 3.12 and later
    if check is not None:
        return bool(check())
    if os.name == "nt":
        try:
            return entry.stat(follow_symlinks=False).st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
        except (OSError, AttributeError):
            return False
    return False


def list_files(root: Path) -> list[str]:
    """Every regular file below `root` as a POSIX path, in the factory's walk order.

    Symbolic links and junctions are not followed, `.git`, `node_modules`, `.venv`, `venv`, `__pycache__` and `.tox`
    are not entered, and the walk stops at ten levels and at 20,000 files.
    """
    files: list[str] = []

    def walk(relative: str, depth: int) -> None:
        if depth > MAX_DEPTH or len(files) >= MAX_FILES:
            return
        try:
            with os.scandir(root / relative if relative else root) as listing:
                entries = sorted(listing, key=lambda entry: _utf16(entry.name))
        except OSError:
            return
        for entry in entries:
            path = entry.name if relative == "" else f"{relative}/{entry.name}"
            try:
                if _is_junction(entry):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in SKIPPED_DIRECTORIES:
                        walk(path, depth + 1)
                elif entry.is_file(follow_symlinks=False):
                    files.append(path)
            except OSError:
                continue

    walk("", 0)
    return files


def read_file(root: Path, relative: str) -> str | None:
    """The text of a file below `root`, or None when it cannot be read or is over 1 MiB."""
    try:
        target = root.joinpath(*relative.split("/"))
        if target.stat().st_size > MAX_FILE_BYTES:
            return None
        return target.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None


def _load_governance(root: Path) -> Governance:
    try:
        gov = load_governance(root)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise PresetError(f"cannot read the governance files: {exc}") from exc
    for name, document in (("policy", gov.policy), ("owners", gov.owners)):
        if not isinstance(document, dict):
            raise PresetError(f"governance/{name}.yaml must be a YAML mapping")
    return gov


def _load_upstream_sync(root: Path) -> dict[str, Any]:
    import jsonschema

    try:
        config = load_yaml(root / UPSTREAM_SYNC)
        errors = sorted(jsonschema.Draft202012Validator(load_schema(root, "upstream-sync")).iter_errors(config), key=lambda error: str(list(error.absolute_path)))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise PresetError(f"cannot load {UPSTREAM_SYNC}: {exc}") from exc
    if errors:
        first = errors[0]
        raise PresetError(f"invalid {UPSTREAM_SYNC} at {'/'.join(map(str, first.absolute_path)) or '(root)'}: {first.message}")
    return config


def _read_provenance(root: Path, file: str, upstream_repository: str) -> dict[str, Any]:
    from .upstream import FORMAT

    text = read_file(root, file)
    if text is None:
        raise PresetError(f"{file} cannot be read")
    try:
        value = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise PresetError(f"{file} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict) or value.get("format") != FORMAT or value.get("repository") != upstream_repository or not isinstance(value.get("assets"), dict):
        raise PresetError(f"{file} is invalid or belongs to another repository than {upstream_repository} (it needs format {FORMAT!r}, that repository, a commit and assets)")
    return value


def inspect_repository(root: Path, *, repo: str, default_branch: str = "main", gov: Governance | None = None) -> dict[str, Any]:
    """The read-only inspection of an aiam instance repository, in the shape of the factory's `inspectRepository`.

    Invalid aiam configuration (the engine block, upstream-sync.yaml, its provenance file) raises PresetError where the
    factory records a warning: this command has no manifest to merge a warning into, so it refuses instead.
    """
    gov = gov if gov is not None else _load_governance(root)
    files = list_files(root)
    present = set(files)
    warnings: list[str] = []
    package_manifests = sorted((file for file in files if _basename(file) in MANIFEST_NAMES or file.endswith(MANIFEST_EXTENSIONS)), key=_utf16)

    script_names: list[str] = []
    root_package = read_file(root, "package.json") if "package.json" in present else None
    if root_package is not None:
        try:
            parsed = json.loads(root_package)
        except (ValueError, RecursionError):
            warnings.append("package.json is not valid JSON; no script was read from it")
        else:
            scripts = parsed.get("scripts") if isinstance(parsed, dict) else None
            if isinstance(scripts, dict) and scripts:
                script_names = [name for name in _object_order(scripts) if isinstance(scripts[name], str) and not (name == "test" and _PLACEHOLDER_TEST.search(scripts[name]))]
                if isinstance(scripts.get("test"), str) and _PLACEHOLDER_TEST.search(scripts["test"]):
                    warnings.append("package.json has only the placeholder test script of npm init, which is not treated as a test script")
    build_commands = ["npm run build"] if "build" in script_names else []

    workflows = []
    for file in sorted((file for file in files if _WORKFLOW.fullmatch(file)), key=_utf16):
        text = read_file(root, file)
        workflows.append({"path": file, "scheduled": text is not None and declares_schedule(text, file)})

    provenance_files: list[dict[str, Any]] = []
    for file in sorted((file for file in files if _basename(file) in DEFAULT_PROVENANCE_NAMES), key=_utf16):
        commit = pointer = None
        if file.endswith(".json"):
            text = read_file(root, file)
            try:
                found = None if text is None else find_commit_pointer(json.loads(text))
            except (ValueError, RecursionError):
                warnings.append(f"{file} is not valid JSON")
                found = None
            if found:
                commit, pointer = found["commit"], found["pointer"]
        provenance_files.append({"path": file, "commit": commit, "pointer": pointer})

    codeowners_path = gov.codeowners_path
    codeowners_text = read_file(root, codeowners_path) if codeowners_path in present else None
    codeowners: dict[str, Any] = {"present": False, "individuals": [], "teams": []} if codeowners_text is None else {"present": True, **parse_codeowners(codeowners_text)}

    setup_steps = engine_setup_steps(gov.policy)
    aiam: dict[str, Any] = {"kind": "instance"}
    if UPSTREAM_SYNC in present:
        from .upstream import PREFERENCES

        config = _load_upstream_sync(root)
        upstream_repository, provenance_file = config["upstream_repository"], config["provenance_file"]
        if provenance_file not in present:
            raise PresetError(
                f"{provenance_file}, the provenance_file of {UPSTREAM_SYNC}, does not exist: run `aiam sync-upstream --from <checkout>` once, so that the edge has a baseline commit"
            )
        document = _read_provenance(root, provenance_file, upstream_repository)
        if not any(entry["path"] == provenance_file for entry in provenance_files):
            found = find_commit_pointer(document)
            provenance_files.append({"path": provenance_file, "commit": found["commit"] if found else None, "pointer": found["pointer"] if found else None})
            provenance_files.sort(key=lambda entry: _utf16(entry["path"]))
        has_root_project = "pyproject.toml" in present or "setup.py" in present
        installs_only_toolkit = bool(setup_steps) and not has_root_project
        aiam = {
            "kind": "instance",
            "upstreamRepo": upstream_repository,
            "provenanceFile": provenance_file,
            "importCommands": [IMPORT_COMMAND],
            "allowedFiles": ["assets/**", PREFERENCES, codeowners_path, provenance_file],
            "pythonVersion": PYTHON_VERSION,
            **({"installDirectories": []} if installs_only_toolkit else {}),
            "setupSteps": setup_steps,
        }

    return {
        "repo": repo,
        "defaultBranch": default_branch,
        "headSha": None,
        "packageManifests": package_manifests,
        "scriptNames": script_names,
        "buildCommands": build_commands,
        "verifyCommands": list(VERIFY_COMMANDS),
        "importScripts": [name for name in script_names if name.startswith("import:")],
        "workflows": workflows,
        "provenanceFiles": provenance_files,
        "codeowners": codeowners,
        "warnings": warnings,
        "aiam": aiam,
    }


# --- the engine block ---------------------------------------------------------------------------------------------------------

_ENGINE_KEYS = ("package", "source", "ref", "private")
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_GITHUB_SOURCE = re.compile(r"github:(?P<owner>[A-Za-z0-9][A-Za-z0-9-]*)/(?P<repo>(?!\.{1,2}$)[A-Za-z0-9._-]+)")
# The same allow-lists as `aiam reconcile` (aiam.reconcile.Engine): the values end up in a shell command and a pip URL.
_GIT_REF = re.compile(r"(?!\.)(?!.*\.\.)(?!.*//)[A-Za-z0-9_][A-Za-z0-9._+/-]*")
_PYPI_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


def engine_setup_steps(policy: Any) -> list[dict[str, str]]:
    """The `setupSteps` of the edge: one step that installs the toolkit from the policy's `engine` block, or none without one.

    A private engine is installed through three `url.<base>.insteadOf` rewrites that carry `${GH_TOKEN}`, set through
    GIT_CONFIG_COUNT in the environment of that one command. The token is the plain shell variable and never an Actions
    expression, because the factory's manifest validator refuses the expression opener in any manifest string.
    """
    if not isinstance(policy, dict) or "engine" not in policy:
        return []
    raw = policy["engine"]
    if not isinstance(raw, dict):
        raise PresetError(f"{POLICY}: engine must be a mapping with package, source, ref and private (got {type(raw).__name__})")
    unknown = sorted(str(key) for key in raw if key not in _ENGINE_KEYS)
    if unknown:
        raise PresetError(f"{POLICY}: engine has unknown key(s) {', '.join(unknown)}; expected {', '.join(_ENGINE_KEYS)}")
    package, source, ref, private = raw.get("package", "aiam"), raw.get("source"), raw.get("ref"), raw.get("private", False)
    if not isinstance(package, str) or not _PACKAGE.fullmatch(package):
        raise PresetError(f"{POLICY}: engine.package must be a package name of letters, digits, '.', '_' and '-' (got {package!r})")
    if source is None:
        raise PresetError(f"{POLICY}: engine.source is required: 'pypi' or 'github:<owner>/<repo>'")
    github = _GITHUB_SOURCE.fullmatch(source) if isinstance(source, str) else None
    if not isinstance(source, str) or not (source == "pypi" or github) or source.endswith(".git"):
        raise PresetError(f"{POLICY}: engine.source must be 'pypi' or 'github:<owner>/<repo>' without a '.git' suffix (got {source!r})")
    if ref is None:
        raise PresetError(f"{POLICY}: engine.ref is required: a tag, branch or commit SHA (a version for pypi)")
    if not isinstance(ref, str) or not (_PYPI_VERSION if source == "pypi" else _GIT_REF).fullmatch(ref):
        what = "a version" if source == "pypi" else "a tag, branch or commit SHA"
        raise PresetError(f"{POLICY}: engine.ref must be {what}, a quoted string without whitespace or shell metacharacters (got {ref!r})")
    if not isinstance(private, bool):
        raise PresetError(f"{POLICY}: engine.private must be true or false (got {private!r})")
    if private and github is None:
        raise PresetError(f"{POLICY}: engine.private needs a github:<owner>/<repo> source; a PyPI package has no repository to read with a token")

    if github is None:
        requirement = f"{package}=={ref}"
    else:
        slug = f"{github['owner']}/{github['repo']}"
        requirement = f"{package} @ git+https://github.com/{slug}.git@{ref}"
    install = f'python -m pip install --quiet "{requirement}"'
    if not private:
        return [{"name": INSTALL_STEP, "run": install}]
    rewrite = f"url.https://x-access-token:${{GH_TOKEN}}@github.com/{slug}.insteadOf"
    prefixes = (f"ssh://git@github.com/{slug}", f"git@github.com:{slug}", f"https://github.com/{slug}")
    assignments = ["GIT_TERMINAL_PROMPT=0", f"GIT_CONFIG_COUNT={len(prefixes)}"]
    for index, prefix in enumerate(prefixes):
        assignments += [f'GIT_CONFIG_KEY_{index}="{rewrite}"', f'GIT_CONFIG_VALUE_{index}="{prefix}"']
    return [{"name": INSTALL_STEP, "run": " ".join([*assignments, install])}]


# --- the synthesis (bin/lib/synthesize.mjs) -----------------------------------------------------------------------------------


def resolve_strategy(inspection: dict[str, Any]) -> str:
    """`auto` upkeep strategy: provenance first, then a package manifest, then the plain scan."""
    if inspection["provenanceFiles"]:
        return "content-and-docs-sync"
    if inspection["packageManifests"]:
        return MODERNIZATION
    return "code-quality-and-improvement-scan"


def resolve_mode(downstream: dict[str, Any]) -> str:
    """`auto` mode: mechanical when the downstream has one import script or its own import commands, else ai-adaptation."""
    return "mechanical" if len(downstream["importScripts"]) == 1 or downstream.get("aiam", {}).get("importCommands") else "ai-adaptation"


def synthesize_project(inspection: dict[str, Any], strategy: str, *, enabled: bool = True) -> dict[str, Any]:
    """One projects[] entry. The inspected repository is enabled; a downstream hub is not, so that it gains no drift workflow."""
    servers = {"context7": {"command": "npx", "args": list(CONTEXT7_ARGS)}} if strategy == MODERNIZATION else {}
    return {
        "projectKey": project_key_of(inspection["repo"]),
        "repo": inspection["repo"],
        "defaultBranch": inspection["defaultBranch"],
        "deconflictInRepoSchedules": "none",
        "deconflictWorkflowIds": [],
        "driftAudit": {
            "enabled": enabled,
            "schedule": DEFAULT_SCHEDULE,
            "upkeepStrategy": strategy,
            "instructions": "",
            "instructionsFile": None,
            "knowledgeSources": {"watchUrls": [], "packageManifests": list(inspection["packageManifests"]), "mcpServers": servers},
            "buildCommands": list(inspection["buildCommands"]),
            "verifyCommands": list(inspection["verifyCommands"]),
            "draft": False,
            "reviewers": list(inspection["codeowners"]["individuals"]),
        },
    }


def synthesize_edge(*, upstream: dict[str, Any], downstream: dict[str, Any], mode: str = "auto") -> dict[str, Any]:
    """One dependencyEdges[] entry from the upstream to the downstream: {"edge", "missing", "baselineSource", "notes"}.

    `missing` lists the required fields that the inspections cannot supply, and `edge` is None then: nothing is invented.
    """
    upstream_key = project_key_of(upstream["repo"])
    missing: list[str] = []
    notes: list[str] = []

    files = downstream["provenanceFiles"]
    provenance = files[0] if len(files) == 1 else None
    if len(files) != 1:
        found = "no provenance file" if not files else f"{len(files)} provenance files"
        missing.append(f"provenanceFile, provenanceJsonPointer and allowedFiles ({found} found in {downstream['repo']}; exactly one is needed)")
    elif provenance["pointer"] is None:
        missing.append(f"provenanceJsonPointer ({provenance['path']} holds no 40-hex \"commit\" key)")
    aiam = downstream.get("aiam") or {}
    named = aiam.get("provenanceFile")
    if isinstance(named, str) and provenance is not None and provenance["path"] != named:
        missing.append(f"provenanceFile ({named}, the provenance_file of {UPSTREAM_SYNC}, is not in {downstream['repo']}; {provenance['path']} cannot stand in for it)")
    named_upstream = aiam.get("upstreamRepo")
    if isinstance(named_upstream, str) and named_upstream.lower() != upstream["repo"].lower():
        missing.append(
            f"upstreamRepo ({UPSTREAM_SYNC} of {downstream['repo']} names {named_upstream} as its upstream, not {upstream['repo']}; onboard {named_upstream}, or correct that file)"
        )

    baseline = None
    baseline_source = ""
    if provenance and provenance["commit"]:
        baseline = provenance["commit"]
        baseline_source = f"the commit recorded by the downstream provenance file {provenance['path']}"
    elif upstream["headSha"]:
        baseline = upstream["headSha"]
        baseline_source = f"the head of {upstream['repo']}@{upstream['defaultBranch']} at inspection time"
    else:
        missing.append("initialBaselineSha (the downstream provenance file records no commit and the upstream head could not be read)")

    reviewers = list(downstream["codeowners"]["individuals"])
    if not reviewers:
        missing.append(f"reviewers (no individual owner in .github/CODEOWNERS of {downstream['repo']}; a team cannot be requested as a reviewer)")
    resolved = mode if mode != "auto" else resolve_mode(downstream)
    import_commands = list(aiam.get("importCommands") or [])
    if resolved == "mechanical" and not import_commands:
        notes.append("importCommands is empty: add the command that imports the upstream into the downstream to sdlc.yaml")
    if missing:
        return {"edge": None, "missing": missing, "baselineSource": baseline_source, "notes": notes}

    allowed_files = list(aiam["allowedFiles"]) if aiam.get("allowedFiles") else _allowed_files_for(provenance["path"])
    edge: dict[str, Any] = {
        "edgeId": upstream_key,
        "upstreamRepo": upstream["repo"],
        "upstreamKey": upstream_key,
        "upstreamSlug": slug_of(upstream_key),
        "upstreamDefaultBranch": upstream["defaultBranch"],
        "initialBaselineSha": baseline,
        "downstreamRepo": downstream["repo"],
        "mode": resolved,
        "schedule": None,
        "onCommitOnlyAdvance": "noop",
        "stateVariable": f"{STATE_VARIABLE_PREFIX}{slug_of(upstream_key)}",
        "provenanceFile": provenance["path"],
        "provenanceJsonPointer": provenance["pointer"],
        "branchName": f"sdlc/cascade-{upstream_key}",
        "closeOlderKey": f"sdlc-cascade-{upstream_key}",
        "reviewers": reviewers,
    }
    if "installDirectories" in aiam and aiam["installDirectories"] is not None:
        edge["installDirectories"] = list(aiam["installDirectories"])
    if aiam.get("pythonVersion"):
        edge["pythonVersion"] = aiam["pythonVersion"]
    if aiam.get("setupSteps"):
        edge["setupSteps"] = [dict(step) for step in aiam["setupSteps"]]
    edge.update(
        {
            "importCommands": import_commands,
            "preflightCommands": [],
            "acceptCommands": [],
            "buildCommands": list(downstream["buildCommands"]),
            "verifyCommands": list(downstream["verifyCommands"]),
            "adaptationInstructions": "",
            "allowedFiles": allowed_files,
            "protectedFilesExclude": [],
            "autoMerge": False,
            "immutableGates": {"zeroDiffPaths": []},
        }
    )
    return {"edge": edge, "missing": missing, "baselineSource": baseline_source, "notes": notes}


def _allowed_files_for(provenance_file: str) -> list[str]:
    slash = provenance_file.rfind("/")
    return [provenance_file] if slash == -1 else [f"{provenance_file[:slash]}/**"]


# --- the preset ---------------------------------------------------------------------------------------------------------------


def _bare_inspection(repo: str, default_branch: str) -> dict[str, Any]:
    """What the factory's inspection of a repository holds when nothing of it is known: the upstream, which is not checked out."""
    return {
        "repo": repo,
        "defaultBranch": default_branch,
        "headSha": None,
        "packageManifests": [],
        "scriptNames": [],
        "buildCommands": [],
        "verifyCommands": [],
        "importScripts": [],
        "workflows": [],
        "provenanceFiles": [],
        "codeowners": {"present": False, "individuals": [], "teams": []},
        "warnings": [],
    }


def build_preset(root: Path, *, repo: str, default_branch: str = "main", upstream_branch: str = "main") -> tuple[dict[str, Any], list[str]]:
    """({"projects": [...], "dependencyEdges": [...]}, warnings) for the instance repository at `root`, which is `repo`."""
    inspection = inspect_repository(root, repo=repo, default_branch=default_branch)
    warnings = list(inspection["warnings"])
    own_key = project_key_of(repo)
    if own_key == "":
        raise PresetError(f"no projectKey can be derived from the repository name of {repo}")
    aiam = inspection["aiam"]
    if "upstreamRepo" not in aiam:
        return {"projects": [synthesize_project(inspection, resolve_strategy(inspection))], "dependencyEdges": []}, warnings

    upstream = _bare_inspection(aiam["upstreamRepo"], upstream_branch)
    upstream_key = project_key_of(upstream["repo"])
    if upstream["repo"].lower() == repo.lower():
        raise PresetError(f"the upstream_repository of {UPSTREAM_SYNC} is {repo} itself: an instance cannot be its own upstream")
    if upstream_key == "":
        raise PresetError(f"no projectKey can be derived from the repository name of {upstream['repo']}")
    if upstream_key == own_key:
        raise PresetError(f"{upstream['repo']} and {repo} both give the projectKey {upstream_key!r}, and a fleet manifest keys its projects by it")

    result = synthesize_edge(upstream=upstream, downstream=inspection)
    if result["edge"] is None:
        raise PresetError(
            f"the dependency edge {upstream['repo']} -> {repo} cannot be synthesized: nothing is invented, and none of the files supplies:\n"
            + "\n".join(f"  - {entry}" for entry in result["missing"])
        )
    unusable = [entry for entry in result["edge"]["allowedFiles"] if not _GLOB_ENTRY.fullmatch(entry)]
    if unusable:
        raise PresetError(f"{unusable[0]!r} cannot be an allowedFiles entry of the fleet manifest: it may hold only letters, digits and _ . @ + * / -")
    projects = [
        synthesize_project(upstream, resolve_strategy(upstream)),
        synthesize_project(inspection, resolve_strategy(inspection), enabled=False),
    ]
    return {"projects": projects, "dependencyEdges": [result["edge"]]}, warnings


# --- the command --------------------------------------------------------------------------------------------------------------


def _publish_repository(root: Path) -> str | None:
    try:
        document = load_yaml(root / DESTINATIONS)
    except (OSError, ValueError, yaml.YAMLError):
        return None
    marketplace = document.get("github-copilot-marketplace") if isinstance(document, dict) else None
    value = marketplace.get("publish_repository") if isinstance(marketplace, dict) else None
    return value if isinstance(value, str) and _REPO_SLUG.fullmatch(value) else None


def infer_repository(root: Path) -> str:
    """`<owner>/<repo>` of this repository: its origin remote, else the marketplace's publish repository."""
    try:
        origin = parse_remote_url(git(root, "remote", "get-url", "origin", check=False).strip())
    except OSError:
        origin = None
    found = origin or _publish_repository(root)
    if found is None:
        raise PresetError(
            f"cannot tell which repository this is: it has no origin remote that names <owner>/<repo> and {DESTINATIONS} names no github-copilot-marketplace "
            "publish_repository; pass --repo <owner>/<repo>"
        )
    return found


def cmd_sdlc_preset(args: argparse.Namespace) -> int:
    root = find_root(Path(args.root) if args.root else None)
    try:
        preset, warnings = build_preset(
            root,
            repo=args.repo or infer_repository(root),
            default_branch=args.default_branch,
            upstream_branch=args.upstream_branch,
        )
    except PresetError as exc:
        print(f"sdlc-preset refused: {exc}", file=sys.stderr)
        return 1
    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if args.format == "yaml":
        sys.stdout.write(yaml.safe_dump(preset, sort_keys=False, width=1_000_000, allow_unicode=True))
    else:
        print(json.dumps(preset, indent=2))
    return 0


def _repo_argument(value: str) -> str:
    if not _REPO_SLUG.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{value!r} is not an <owner>/<repo> repository")
    return value


def _branch_argument(value: str) -> str:
    if len(value) > 200 or not _BRANCH.fullmatch(value):
        raise argparse.ArgumentTypeError(f"{value!r} is not a branch name that the fleet manifest accepts")
    return value


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("sdlc-preset", help="print the ai-sdlc-factory sdlc.yaml entries (projects and a mechanical upstream cascade edge) for this repository")
    p.add_argument("--format", choices=["json", "yaml"], default="json", help="output format (default: json)")
    p.add_argument("--repo", type=_repo_argument, help="<owner>/<repo> of this repository (default: the origin remote, else the marketplace publish_repository)")
    p.add_argument("--default-branch", type=_branch_argument, default="main", help="default branch of this repository (default: main)")
    p.add_argument("--upstream-branch", type=_branch_argument, default="main", help="default branch of the upstream repository (default: main)")
    p.set_defaults(func=cmd_sdlc_preset)
