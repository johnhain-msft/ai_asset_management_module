"""`aiam init` and `aiam reconcile`: keep the repository's generated files in step with governance/.

`aiam reconcile` renders six files and writes them (the default), or with `--check` reports the ones that differ:

    .github/workflows/pr-checks.yml, security-gate.yml, release.yml, deploy.yml and drift.yml
    the CODEOWNERS file (`.github/CODEOWNERS`, or the `codeowners_path` set in policy.yaml)

The workflows are the reference workflows. Without an `engine` block in policy.yaml the toolkit is built from
the repository itself (monorepo mode) and the output is byte-for-byte the reference. With
`engine: {package, source, ref, private}` the toolkit is installed from that source instead, pinned to `ref`: the
in-tree `tests` job and the base-commit toolkit checkouts go away, and every job that runs `aiam` installs it
from the engine (with a GitHub App token when the engine repository is private).

`aiam init` first scaffolds what a new library needs (governance/{policy,owners,destinations}.yaml and
assets/{skills,agents,prompts}/), never overwriting a file that exists, then runs the same write pass. A new
library holds assets and governance, not the toolkit (no pyproject.toml, src/ or tests/), so the policy it
scaffolds carries an active `engine` block: a placeholder source pinned to this toolkit's version. Without one
the workflows would build the toolkit from the repository and every install step would fail. The operator points
`engine` at their toolkit and runs `aiam reconcile`.

Exit codes: 0 written or in sync, 1 drift or invalid governance, 2 no repository (find_root raises RepoError).
"""

from __future__ import annotations

import argparse
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from . import __version__
from .catalog import Catalog
from .config import Governance, load_governance
from .repo import WorktreeSource, find_root

WORKFLOWS_DIR = ".github/workflows"
_POLICY = "governance/policy.yaml"


class ReconcileError(ValueError):
    """The governance files cannot be reconciled (a malformed `engine` block, an unsafe path, ...)."""


# --- The `engine` block ---------------------------------------------------------------------------------------

ENGINE_KEYS = ("package", "source", "ref", "private")
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_GITHUB_SOURCE = re.compile(r"github:(?P<owner>[A-Za-z0-9][A-Za-z0-9-]*)/(?P<repo>(?!\.{1,2}$)[A-Za-z0-9._-]+)")
# A tag, branch or commit SHA. It ends up inside a double-quoted shell word and a pip URL, so it is an allow-list.
_GIT_REF = re.compile(r"(?!\.)(?!.*\.\.)(?!.*//)[A-Za-z0-9_][A-Za-z0-9._+/-]*")
_PYPI_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")


@dataclass(frozen=True)
class Engine:
    """Where the generated workflows install the toolkit from: the `engine` block of policy.yaml.

    The values end up in a shell command and a pip URL inside the workflows, so they are checked when the
    object is built (a bad one raises ReconcileError), not where the workflow text is written.
    """

    package: str
    source: str  # "pypi" or "github:<owner>/<repo>"
    ref: str  # a tag, branch or commit SHA; for pypi, the version
    private: bool = False

    def __post_init__(self) -> None:
        package, source, ref, private = self.package, self.source, self.ref, self.private
        if not isinstance(package, str) or not _PACKAGE.fullmatch(package):
            raise ReconcileError(f"{_POLICY}: engine.package must be a package name of letters, digits, '.', '_' and '-' (got {package!r})")
        if source is None:
            raise ReconcileError(f"{_POLICY}: engine.source is required: 'pypi' or 'github:<owner>/<repo>'")
        if not isinstance(source, str) or not (source == "pypi" or _GITHUB_SOURCE.fullmatch(source)) or source.endswith(".git"):
            raise ReconcileError(f"{_POLICY}: engine.source must be 'pypi' or 'github:<owner>/<repo>' without a '.git' suffix (got {source!r})")
        if ref is None:
            raise ReconcileError(f"{_POLICY}: engine.ref is required: a tag, branch or commit SHA (a version for pypi)")
        if not isinstance(ref, str) or not (_PYPI_VERSION if source == "pypi" else _GIT_REF).fullmatch(ref):
            what = "a version" if source == "pypi" else "a tag, branch or commit SHA"
            raise ReconcileError(f"{_POLICY}: engine.ref must be {what}, a quoted string without whitespace or shell metacharacters (got {ref!r})")
        if not isinstance(private, bool):
            raise ReconcileError(f"{_POLICY}: engine.private must be true or false (got {private!r})")
        if private and source == "pypi":
            raise ReconcileError(f"{_POLICY}: engine.private needs a github:<owner>/<repo> source; a PyPI package has no repository to mint a read token for")

    @property
    def repository(self) -> tuple[str, str] | None:
        """(owner, repo) of a `github:<owner>/<repo>` source; None for pypi."""
        match = _GITHUB_SOURCE.fullmatch(self.source)
        return (match["owner"], match["repo"]) if match else None


def parse_engine(policy: Any) -> Engine | None:
    """The validated `engine` block of `policy`, or None when there is none (the toolkit is built from this repository).

    A block that is present but wrong is an error, never a silent fall-back to the in-tree workflows.
    """
    if not isinstance(policy, dict) or "engine" not in policy:
        return None
    raw = policy["engine"]
    if not isinstance(raw, dict):
        raise ReconcileError(f"{_POLICY}: engine must be a mapping with package, source, ref and private (got {type(raw).__name__})")
    unknown = sorted(str(key) for key in raw if key not in ENGINE_KEYS)
    if unknown:
        raise ReconcileError(f"{_POLICY}: engine has unknown key(s) {', '.join(unknown)}; expected {', '.join(ENGINE_KEYS)}")
    # Untyped YAML goes in; Engine.__post_init__ is what checks it.
    fields: dict[str, Any] = {"package": raw.get("package", "aiam"), "source": raw.get("source"), "ref": raw.get("ref"), "private": raw.get("private", False)}
    return Engine(**fields)


# --- Installing the toolkit -----------------------------------------------------------------------------------

_CREATE_APP_TOKEN = "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0"
_ENGINE_TOKEN = "${{ steps.engine_token.outputs.token }}"
_STEP = " " * 6  # a step's `- ` inside a job's `steps:`
_KEY = " " * 8  # a step's keys
_SUB = " " * 10  # the keys of a step's `with:` and `env:`


def _scalar(value: str) -> str:
    """`value` as a YAML plain scalar, double-quoted when a plain scalar would not read back as the same string.

    An owner or repository named `null` would otherwise become an empty `repositories:` input, and
    create-github-app-token scopes an empty list to every repository of the owner.
    """
    try:
        plain = yaml.safe_load(value) == value
    except yaml.YAMLError:
        plain = False
    return value if plain else '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def install_steps(engine: Engine | None, in_tree_target: str = ".") -> str:
    """The workflow step(s), indented for a job's `steps:`, that put `aiam` on the runner.

    In monorepo mode (no engine) that is `pip install` of this repository: `.`, or `./tool` where the
    toolkit was checked out from the PR's base commit. With an engine it is a `pip install` of the pinned
    engine, preceded by a token-minting step and `GIT_CONFIG_*` URL rewrites when the repository is private.
    """
    if engine is None:
        return f"{_STEP}- run: python -m pip install --quiet {in_tree_target}\n"
    repository = engine.repository
    if repository is None:
        requirement = f"{engine.package}=={engine.ref}"
    else:
        requirement = f"{engine.package} @ git+https://github.com/{repository[0]}/{repository[1]}.git@{engine.ref}"
    run = f'{_KEY}run: python -m pip install --quiet "{requirement}"\n'
    if not engine.private:
        return f"{_STEP}- name: Install the aiam toolkit\n{run}"
    if repository is None:  # Engine rejects this combination; fail loudly rather than render an install that cannot work
        raise ReconcileError("a private engine needs a github:<owner>/<repo> source")

    owner, repo = repository
    rewrite = f"url.https://x-access-token:{_ENGINE_TOKEN}@github.com/{owner}/{repo}.insteadOf"
    sources = (f"ssh://git@github.com/{owner}/{repo}", f"git@github.com:{owner}/{repo}", f"https://github.com/{owner}/{repo}")
    lines = [
        f"{_STEP}- name: Mint the engine read token",
        f"{_KEY}id: engine_token",
        f"{_KEY}uses: {_CREATE_APP_TOKEN}",
        f"{_KEY}with:",
        f"{_SUB}client-id: ${{{{ secrets.AIAM_GH_APP_CLIENT_ID || vars.AIAM_GH_APP_CLIENT_ID }}}}",
        f"{_SUB}private-key: ${{{{ secrets.AIAM_GH_APP_PRIVATE_KEY }}}}",
        f"{_SUB}owner: {_scalar(owner)}",
        f"{_SUB}repositories: {_scalar(repo)}",
        f"{_SUB}permission-contents: read",
        f"{_STEP}- name: Install the aiam toolkit",
        f"{_KEY}env:",
        f'{_SUB}GIT_TERMINAL_PROMPT: "0"',
        f'{_SUB}GIT_CONFIG_COUNT: "{len(sources)}"',
    ]
    for index, source in enumerate(sources):
        lines += [f"{_SUB}GIT_CONFIG_KEY_{index}: {rewrite}", f"{_SUB}GIT_CONFIG_VALUE_{index}: {source}"]
    return "\n".join(lines) + "\n" + run


# --- The workflows --------------------------------------------------------------------------------------------
#
# Each template is a reference workflow, verbatim, except for lines that read `@@NAME@@`: the places where
# monorepo mode and engine mode differ. `_fill` replaces those lines, so with no engine the output is the
# reference itself.

_PR_CHECKS = r"""# Checks every contribution PR must pass: toolkit tests, static validation and behavioral evals.
#
# Trust model (docs/architecture.md#trust-boundaries):
# - `pull_request` only, never `pull_request_target`: PR jobs get no deployment secrets.
# - Validation and evals run the aiam toolkit from the PR's *base* commit and treat the PR head
#   as data. This file itself runs from the PR's merge commit, so a PR that edits it changes
#   what runs. GitHub reads CODEOWNERS from the base branch, and that file makes security
#   reviewers the owners of .github/workflows/, so such a PR can't merge without their review.
# - The eval job's only credential is an OIDC login to an eval-only Azure OpenAI resource.
name: PR checks

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: pr-checks-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
@@TESTS_JOB@@
  validate:
    name: Validate assets
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Check out the PR (data)
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          path: head
          fetch-depth: 0
          persist-credentials: false
@@TOOLKIT_CHECKOUT@@
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - name: Static validation
        working-directory: head
        env:
          BASE_REF: ${{ github.event.pull_request.base.ref }}
        run: aiam validate --base "origin/$BASE_REF" --format github
      - name: CODEOWNERS matches owners.yaml and asset owners
        working-directory: head
        run: aiam governance codeowners
      - name: Change assessment
        working-directory: head
        env:
          BASE_REF: ${{ github.event.pull_request.base.ref }}
        run: aiam governance assess --base "origin/$BASE_REF"

  evaluate:
    name: Behavioral evals
    needs: validate
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Fork PRs can't use the eval credential
        if: github.event.pull_request.head.repo.full_name != github.repository
        run: |
          echo "::error::Evals need the eval credential, which pull requests from forks don't get. A maintainer should push this branch to the repository to run them."
          exit 1
      - name: Check out the PR (data)
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          path: head
          fetch-depth: 0
          persist-credentials: false
@@TOOLKIT_CHECKOUT@@
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - name: Sign in to the eval-only Azure OpenAI resource
        uses: azure/login@a641126d1b8aa4d1fa005f4f92df94a3a4c4c906 # v3.1.0
        with:
          client-id: ${{ vars.AIAM_EVAL_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          allow-no-subscriptions: true
      # No response cache: the PR head could commit a forged cache directory.
      - name: Evaluate changed assets, head vs base
        working-directory: head
        env:
          BASE_REF: ${{ github.event.pull_request.base.ref }}
          AZURE_OPENAI_ENDPOINT: ${{ vars.AZURE_OPENAI_ENDPOINT }}
          AZURE_OPENAI_DEPLOYMENT: ${{ vars.AZURE_OPENAI_DEPLOYMENT }}
          AIAM_EVAL_PARAMS: ${{ vars.AIAM_EVAL_PARAMS }}
        run: aiam eval --base "origin/$BASE_REF" --report "$RUNNER_TEMP/eval-report.json"
      - name: Keep the eval report
        if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: eval-report
          path: ${{ runner.temp }}/eval-report.json
          if-no-files-found: ignore
"""

# Monorepo mode only: the toolkit's own tests run in the repository that holds the toolkit.
_PR_CHECKS_TESTS_JOB = r"""  tests:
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

# Monorepo mode only: the toolkit comes from the PR's base commit, so the PR can't change the code that judges it.
# With an engine the toolkit comes from the ref pinned in this (security-owned) file instead.
_TOOLKIT_BASE_CHECKOUT = r"""      - name: Check out the base commit (toolkit)
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: tool
          persist-credentials: false
"""

_SECURITY_GATE = r"""# Blocks merge until a security reviewer approves the PR's latest commit, but only when the
# change adds capabilities, raises data classification, changes scripts or dependencies, or
# touches governance, schemas, workflows or the toolkit. Content-only changes pass straight away.
#
# Re-runs on every review so an approval (or a "request changes") updates the check.
# The rules come from the base branch: editing governance/ can't add a reviewer or switch off a
# trigger. This file runs from the PR's merge commit, so a PR could edit the gate itself; GitHub
# reads CODEOWNERS from the base branch, and it gives .github/workflows/ to security reviewers.
# That binds only if they have write access: GitHub silently drops a code owner who doesn't
# (docs/runbooks/deploy.md has the check).
name: Security review gate

on:
  pull_request:
    branches: [main]
    types: [opened, synchronize, reopened, ready_for_review]
  pull_request_review:
    types: [submitted, dismissed]

permissions:
  contents: read
  pull-requests: read

concurrency:
  group: security-gate-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  security-gate:
    name: Security review gate
    if: github.event.pull_request.base.ref == 'main'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Check out the PR (data)
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          path: head
          fetch-depth: 0
          persist-credentials: false
@@TOOLKIT_CHECKOUT@@
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - name: Evaluate the gate
        working-directory: head
        env:
          GITHUB_TOKEN: ${{ github.token }}
          BASE_REF: ${{ github.event.pull_request.base.ref }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: aiam governance security-gate --base "origin/$BASE_REF" --repo "$GITHUB_REPOSITORY" --pr "$PR_NUMBER"
"""

_RELEASE = r"""# Builds versioned release artifacts for every destination from the merged commit and
# publishes them as a GitHub release. Nothing is deployed here: deploy.yml does that, per
# destination, with its own approval.
name: Release

on:
  push:
    branches: [main]
@@RELEASE_PATHS@@

permissions:
  contents: read

concurrency:
  group: release
  cancel-in-progress: false

jobs:
  build:
    name: Build release
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - name: Fetch the previous release manifest
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          if tag=$(gh release view --json tagName --jq .tagName 2>/dev/null); then
            gh release download "$tag" --pattern release-manifest.json --dir "$RUNNER_TEMP/previous"
            echo "PREVIOUS=$RUNNER_TEMP/previous/release-manifest.json" >> "$GITHUB_ENV"
            echo "Previous release: $tag"
          else
            echo "No previous release; this is the first."
          fi
      - name: Build artifacts
        id: build
        run: aiam release build --out "$RUNNER_TEMP/dist" ${PREVIOUS:+--previous "$PREVIOUS"}
      - name: Publish the GitHub release
        env:
          GH_TOKEN: ${{ github.token }}
          RELEASE_ID: ${{ steps.build.outputs.release_id }}
          RELEASE_DIR: ${{ steps.build.outputs.release_dir }}
        run: |
          if gh release view "$RELEASE_ID" >/dev/null 2>&1; then
            echo "Release $RELEASE_ID already exists for this commit."
            exit 0
          fi
          (cd "$RELEASE_DIR" && zip -qr "$RUNNER_TEMP/$RELEASE_ID.zip" .)
          gh release create "$RELEASE_ID" "$RUNNER_TEMP/$RELEASE_ID.zip" "$RELEASE_DIR/release-manifest.json" \
            --target "$GITHUB_SHA" --title "$RELEASE_ID" --notes-file "$RELEASE_DIR/RELEASE_NOTES.md"
          cat "$RELEASE_DIR/RELEASE_NOTES.md" >> "$GITHUB_STEP_SUMMARY"
      - name: Auto-dispatch destination deployments
        env:
          RELEASE_ID: ${{ steps.build.outputs.release_id }}
          AIAM_GH_REPOSITORY: ${{ github.repository }}
          AIAM_GH_APP_CLIENT_ID: ${{ secrets.AIAM_GH_APP_CLIENT_ID || vars.AIAM_GH_APP_CLIENT_ID }}
          AIAM_GH_APP_INSTALLATION_ID: ${{ secrets.AIAM_GH_APP_INSTALLATION_ID || vars.AIAM_GH_APP_INSTALLATION_ID }}
          AIAM_GH_APP_PRIVATE_KEY: ${{ secrets.AIAM_GH_APP_PRIVATE_KEY }}
        run: |
          if [ -z "$AIAM_GH_APP_CLIENT_ID" ] || [ -z "$AIAM_GH_APP_INSTALLATION_ID" ] || [ -z "$AIAM_GH_APP_PRIVATE_KEY" ]; then
            echo "AIAM GitHub App credentials not configured; skipping automatic deployment dispatch."
            exit 0
          fi
          for dest in github-copilot-marketplace m365-copilot-agent m365-cowork-plugin; do
            aiam release dispatch --release "$RELEASE_ID" --destination "$dest"
          done
"""

# A release is built from assets and governance. The toolkit's own schemas and sources only trigger one in monorepo mode.
_RELEASE_PATHS_IN_TREE = '    paths: ["assets/**", "governance/**", "schemas/**", "src/**"]\n'
_RELEASE_PATHS_ENGINE = '    paths: ["assets/**", "governance/**"]\n'

_DEPLOY = r"""# Deploys one destination of a published release. Every run needs two things a merge doesn't
# give: an approval on the destination's environment, and, when the deployment would put a
# capability live that the destination does not hold now, a security reviewer's approval on the
# `security-review` environment. The marketplace branch is mutable and cannot prove which
# capabilities are live; Microsoft 365 also does not report them. In both cases every capability
# counts as a grant. aiam refuses to apply without both approvals, using the approver logins
# GitHub recorded for this run.
#
# Configure in Settings > Environments (docs/runbooks/deploy.md):
#   github-copilot-marketplace, m365-copilot-agent, m365-prompt-gallery, m365-cowork-plugin
#       required reviewers = destination owners; deployment branches = main
#   security-review
#       required reviewers = governance/owners.yaml security_reviewers
name: Deploy
run-name: Deploy ${{ github.event.client_payload.release }} to ${{ github.event.client_payload.destination }}

on:
  repository_dispatch:
    types: [aiam-deploy]

permissions:
  contents: read

concurrency:
  group: deploy-${{ github.event.client_payload.destination }}
  cancel-in-progress: false

env:
  RELEASE: ${{ github.event.client_payload.release }}
  DEST: ${{ github.event.client_payload.destination }}
  OVERWRITE_DRIFT_JSON: ${{ toJSON(github.event.client_payload.overwrite_drift) }}
  OVERWRITE_DRIFT: ${{ github.event.client_payload.overwrite_drift && '1' || '' }}

jobs:
  plan:
    name: Plan
    runs-on: ubuntu-latest
    timeout-minutes: 10
    outputs:
      grants: ${{ steps.plan.outputs.grants }}
      status: ${{ steps.plan.outputs.status }}
      commit: ${{ steps.commit.outputs.commit }}
    steps:
      - name: Validate the deployment request
        run: |
          [[ "$RELEASE" =~ ^r[0-9]{8}-[0-9a-f]{7}$ ]] || { echo "::error::Invalid release tag."; exit 1; }
          [[ "$DEST" == github-copilot-marketplace || "$DEST" == m365-copilot-agent || "$DEST" == m365-prompt-gallery || "$DEST" == m365-cowork-plugin ]] || {
            echo "::error::Invalid destination."; exit 1;
          }
          [[ "$OVERWRITE_DRIFT_JSON" == true || "$OVERWRITE_DRIFT_JSON" == false || "$OVERWRITE_DRIFT_JSON" == null || -z "$OVERWRITE_DRIFT_JSON" ]] || {
            echo "::error::overwrite_drift must be a Boolean."; exit 1;
          }
      - name: Check out the released commit
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: refs/tags/${{ github.event.client_payload.release }}
          fetch-depth: 0   # all branches, for the check that the tag is on main
          persist-credentials: false
      # Anyone with write access can push a tag. Deploy only commits that reached main, and pin
      # the later jobs to this commit so moving the tag mid-run changes nothing.
      - name: Check the tag is a commit on main
        id: commit
        run: |
          commit=$(git rev-parse HEAD)
          git rev-parse --verify --quiet origin/main > /dev/null || { echo "::error::origin/main was not fetched"; exit 1; }
          git merge-base --is-ancestor "$commit" origin/main || { echo "::error::$RELEASE points at $commit, which is not on main"; exit 1; }
          [[ "$commit" == "${RELEASE##*-}"* ]] || { echo "::error::$RELEASE is not named for its commit $commit"; exit 1; }
          echo "commit=$commit" >> "$GITHUB_OUTPUT"
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - name: Download the release
        env:
          GH_TOKEN: ${{ github.token }}
          COMMIT: ${{ steps.commit.outputs.commit }}
        run: |
          gh release download "$RELEASE" --pattern "$RELEASE.zip" --dir "$RUNNER_TEMP"
          unzip -q "$RUNNER_TEMP/$RELEASE.zip" -d "$RUNNER_TEMP/release"
          aiam release show --release "$RUNNER_TEMP/release" > /dev/null   # verifies every artifact hash
          built_from=$(jq -r .commit "$RUNNER_TEMP/release/release-manifest.json")
          [ "$built_from" = "$COMMIT" ] || { echo "::error::$RELEASE.zip was built from $built_from, not the tagged commit $COMMIT"; exit 1; }
      # The hashes only prove the zip matches its own manifest, and anyone with write access can
      # replace release assets. Builds are reproducible, so rebuild the verified commit and refuse
      # any difference: the capabilities deploy turns into grants then come from reviewed code.
      - name: Check the release is what its commit builds
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          prev=$(jq -r '.changes.previous_release // empty' "$RUNNER_TEMP/release/release-manifest.json")
          if [ -n "$prev" ]; then
            [[ "$prev" =~ ^r[0-9]{8}-[0-9a-f]{7}$ ]] || { echo "::error::'$prev' is not a release tag"; exit 1; }
            gh release download "$prev" --pattern release-manifest.json --dir "$RUNNER_TEMP/previous"
          fi
          aiam release check --release "$RUNNER_TEMP/release" ${prev:+--previous "$RUNNER_TEMP/previous/release-manifest.json"}
      # Read-only copy of what is live, so grants are computed against the deployed state.
      - name: Read the published marketplace branch
        if: github.event.client_payload.destination == 'github-copilot-marketplace'
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh auth setup-git
          url="https://github.com/$GITHUB_REPOSITORY.git"
          if git ls-remote --exit-code --heads "$url" marketplace > /dev/null; then
            git clone --quiet --branch marketplace --single-branch "$url" "$RUNNER_TEMP/publish"
          else
            git init -q -b marketplace "$RUNNER_TEMP/publish"
          fi
          echo "TARGET=$RUNNER_TEMP/publish" >> "$GITHUB_ENV"
      - name: Plan the deployment
        id: plan
        env:
          AIAM_M365_REQUIRES_REVIEW: ${{ vars.AIAM_M365_REQUIRES_REVIEW }}
        run: |
          args=(--release "$RUNNER_TEMP/release" --destination "$DEST" ${TARGET:+--target "$TARGET"} ${OVERWRITE_DRIFT:+--overwrite-drift})
          aiam deploy "${args[@]}" --format json > "$RUNNER_TEMP/plan.json"
          aiam deploy "${args[@]}"
          echo "grants=$(jq '.permission_changes // [] | length' "$RUNNER_TEMP/plan.json")" >> "$GITHUB_OUTPUT"
          echo "status=$(jq -r .status "$RUNNER_TEMP/plan.json")" >> "$GITHUB_OUTPUT"
          # destination problems (hand edits on the publish branch) fail now, before anyone is asked to approve
          if [ "$(jq '.destination_blockers // [] | length' "$RUNNER_TEMP/plan.json")" != "0" ]; then
            jq -r '.destination_blockers[] | "::error::\(.)"' "$RUNNER_TEMP/plan.json"
            exit 1
          fi
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: release
          path: ${{ runner.temp }}/release

  security-review:
    name: Approve permission changes
    needs: plan
    if: needs.plan.outputs.grants != '0' && needs.plan.outputs.status != 'nothing-to-deploy'
    runs-on: ubuntu-latest
    environment: security-review
    steps:
      - run: echo "A security reviewer approved the capabilities $RELEASE grants on $DEST."

  deploy:
    name: Deploy
    needs: [plan, security-review]
    if: >-
      !cancelled() && needs.plan.result == 'success' && needs.plan.outputs.status != 'nothing-to-deploy' &&
      (needs.security-review.result == 'success' || needs.security-review.result == 'skipped')
    runs-on: ubuntu-latest
    timeout-minutes: 20
    environment: ${{ github.event.client_payload.destination }}
    permissions:
      contents: write   # marketplace: push the publish branch
      actions: read     # read who approved this run
      id-token: write   # M365: Entra OIDC assertion for OBO Graph token exchange
    steps:
      - name: Check out the released commit
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ needs.plan.outputs.commit }}
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: release
          path: ${{ runner.temp }}/release
      - name: Read the approvals GitHub recorded for this run
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          approver() {
            ENV_NAME="$1" gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/approvals" \
              --jq '[.[] | select(.state == "approved") | select(any(.environments[]; .name == env.ENV_NAME)) | .user.login] | last // empty'
          }
          echo "APPROVED_BY=$(approver "$DEST")" >> "$GITHUB_ENV"
          echo "PERMISSION_APPROVED_BY=$(approver security-review)" >> "$GITHUB_ENV"

      - name: Publish the marketplace branch
        if: github.event.client_payload.destination == 'github-copilot-marketplace'
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh auth setup-git
          url="https://github.com/$GITHUB_REPOSITORY.git"
          if git ls-remote --exit-code --heads "$url" marketplace > /dev/null; then
            git clone --quiet --branch marketplace --single-branch "$url" "$RUNNER_TEMP/publish"
          else
            git init -q -b marketplace "$RUNNER_TEMP/publish"
            git -C "$RUNNER_TEMP/publish" remote add origin "$url"
          fi
          aiam deploy --release "$RUNNER_TEMP/release" --destination "$DEST" --apply --target "$RUNNER_TEMP/publish" \
            --approved-by "$APPROVED_BY" ${PERMISSION_APPROVED_BY:+--permission-approved-by "$PERMISSION_APPROVED_BY"} \
            ${OVERWRITE_DRIFT:+--overwrite-drift}
          git -C "$RUNNER_TEMP/publish" push origin marketplace

      # Publish directly to the Microsoft 365 app catalog when environment Graph credentials are
      # configured; otherwise record the approved handoff plan for an administrator.
      - name: Deploy and verify in the Microsoft 365 app catalog
        if: github.event.client_payload.destination == 'm365-copilot-agent' || github.event.client_payload.destination == 'm365-cowork-plugin'
        env:
          AIAM_GRAPH_TOKEN: ${{ secrets.AIAM_GRAPH_TOKEN }}
          M365_REFRESH_TOKEN: ${{ secrets.M365_REFRESH_TOKEN }}
          M365_TENANT_ID: ${{ secrets.M365_TENANT_ID || vars.AZURE_TENANT_ID }}
          M365_CLIENT_ID: ${{ secrets.M365_CLIENT_ID }}
          M365_OBO_CLIENT_ID: ${{ secrets.M365_OBO_CLIENT_ID || vars.AIAM_EVAL_CLIENT_ID }}
          M365_CLIENT_SECRET: ${{ secrets.M365_CLIENT_SECRET }}
          AIAM_M365_REQUIRES_REVIEW: ${{ vars.AIAM_M365_REQUIRES_REVIEW }}
        run: |
          if [ -n "$AIAM_GRAPH_TOKEN" ] || [ -n "$M365_REFRESH_TOKEN" ]; then
            aiam deploy --release "$RUNNER_TEMP/release" --destination "$DEST" --apply \
              --approved-by "$APPROVED_BY" ${PERMISSION_APPROVED_BY:+--permission-approved-by "$PERMISSION_APPROVED_BY"}
            status=$(jq -r '.[-1].status' "$RUNNER_TEMP/release/deployments/$DEST.json")
            if [ "$status" = "published" ]; then
              aiam verify --release "$RUNNER_TEMP/release" --destination "$DEST"
            else
              echo "Packages were submitted for admin review ($status); catalog verification completes after admin approval."
            fi
          else
            aiam deploy --release "$RUNNER_TEMP/release" --destination "$DEST" --approved-by "$APPROVED_BY" \
              ${PERMISSION_APPROVED_BY:+--permission-approved-by "$PERMISSION_APPROVED_BY"}
            blocked=$(jq '.[-1].blocked_on | length' "$RUNNER_TEMP/release/deployments/$DEST.json")
            [ "$blocked" = "0" ] || { jq -r '.[-1].blocked_on[]' "$RUNNER_TEMP/release/deployments/$DEST.json"; exit 1; }
          fi

      # Organizational prompts have no API; the admin imports this CSV in the admin center.
      - name: Build the prompt import file
        if: github.event.client_payload.destination == 'm365-prompt-gallery'
        run: |
          aiam deploy --release "$RUNNER_TEMP/release" --destination "$DEST" --apply \
            --approved-by "$APPROVED_BY" ${PERMISSION_APPROVED_BY:+--permission-approved-by "$PERMISSION_APPROVED_BY"}

      - name: Keep the deployment record and handoff files
        if: always()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: deployment-${{ github.event.client_payload.destination }}
          path: ${{ runner.temp }}/release

  verify:
    name: Verify users get the release
    needs: [plan, deploy]
    if: github.event.client_payload.destination == 'github-copilot-marketplace'
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ needs.plan.outputs.commit }}
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: release
          path: ${{ runner.temp }}/release
      - name: Install from the marketplace with the Copilot CLI and compare versions
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          npm install --global --silent @github/copilot
          gh auth setup-git
          aiam verify --release "$RUNNER_TEMP/release" --destination "$DEST" --source "$GITHUB_REPOSITORY#marketplace"
"""

_DRIFT = r"""# Weekly check that the published marketplace still matches the latest release. A hand edit
# on the publish branch is drift: the run fails and lists it, so the change is either brought
# back into the library through a PR or overwritten by the next deploy, never kept silently.
#
# The Microsoft 365 prompt gallery has no API to read from, so its drift check runs from an
# admin-center export instead (docs/runbooks/deploy.md#drift).
name: Drift

on:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  marketplace:
    name: Marketplace drift
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
@@INSTALL@@
      - name: Compare the publish branch with the latest release
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          gh auth setup-git
          url="https://github.com/$GITHUB_REPOSITORY.git"
          if ! git ls-remote --exit-code --heads "$url" marketplace > /dev/null; then
            echo "The marketplace has not been published yet."
            exit 0
          fi
          git clone --quiet --branch marketplace --single-branch "$url" "$RUNNER_TEMP/publish"
          # Compare with the release that was deployed (deploy commits are titled "Release <id>"),
          # walking past any hand-made commits on top of it.
          release=$(git -C "$RUNNER_TEMP/publish" log --format=%s | grep -m1 -oE '^Release r[0-9]{8}-[0-9a-f]{7}$' | cut -d' ' -f2 || true)
          [ -n "$release" ] || { echo "::error::No deploy commit found on the marketplace branch."; exit 1; }
          echo "Deployed release: $release"
          gh release download "$release" --pattern "$release.zip" --dir "$RUNNER_TEMP"
          unzip -q "$RUNNER_TEMP/$release.zip" -d "$RUNNER_TEMP/release"
          aiam drift --release "$RUNNER_TEMP/release" --destination github-copilot-marketplace --target "$RUNNER_TEMP/publish"
"""


def _fill(template: str, **sections: str) -> str:
    """`template` with each `@@NAME@@` line replaced by the text given for NAME."""
    for name, text in sections.items():
        marker = f"@@{name}@@\n"
        if marker not in template:
            raise RuntimeError(f"workflow template has no {name} marker")
        template = template.replace(marker, text)
    unfilled = re.search(r"^@@[A-Z_]+@@$", template, re.MULTILINE)
    if unfilled:
        raise RuntimeError(f"workflow template has an unfilled {unfilled.group(0)} marker")
    return template


def render_workflows(engine: Engine | None = None) -> dict[str, str]:
    """The five workflows, keyed by their path relative to the repository root.

    The result depends on `engine` alone, so the same policy always renders the same bytes.
    """
    in_tree = engine is None
    return {
        f"{WORKFLOWS_DIR}/pr-checks.yml": _fill(
            _PR_CHECKS,
            TESTS_JOB=_PR_CHECKS_TESTS_JOB if in_tree else "",
            TOOLKIT_CHECKOUT=_TOOLKIT_BASE_CHECKOUT if in_tree else "",
            INSTALL=install_steps(engine, "./tool"),
        ),
        f"{WORKFLOWS_DIR}/security-gate.yml": _fill(
            _SECURITY_GATE,
            TOOLKIT_CHECKOUT=_TOOLKIT_BASE_CHECKOUT if in_tree else "",
            INSTALL=install_steps(engine, "./tool"),
        ),
        f"{WORKFLOWS_DIR}/release.yml": _fill(
            _RELEASE,
            RELEASE_PATHS=_RELEASE_PATHS_IN_TREE if in_tree else _RELEASE_PATHS_ENGINE,
            INSTALL=install_steps(engine),
        ),
        f"{WORKFLOWS_DIR}/deploy.yml": _fill(_DEPLOY, INSTALL=install_steps(engine)),
        f"{WORKFLOWS_DIR}/drift.yml": _fill(_DRIFT, INSTALL=install_steps(engine)),
    }


def render_managed_files(gov: Governance, catalog: Catalog) -> dict[str, str]:
    """Every file `aiam reconcile` manages, keyed by repository-relative path: the five workflows, then CODEOWNERS."""
    for name, value in (("policy", gov.policy), ("owners", gov.owners)):
        if not isinstance(value, dict):
            raise ReconcileError(f"governance/{name}.yaml must be a YAML mapping")
    files = render_workflows(parse_engine(gov.policy))
    codeowners = gov.codeowners_path
    norm_co = PurePosixPath(codeowners.replace("\\", "/")).as_posix()
    if norm_co.lower() in {k.lower() for k in files}:
        raise ReconcileError(f"{_POLICY}: codeowners_path {codeowners!r} is one of the generated workflows")
    if norm_co == "governance" or norm_co.startswith("governance/"):
        raise ReconcileError(f"{_POLICY}: codeowners_path {codeowners!r} cannot be inside governance/")

    # Imported here, not at the top: governance pulls in httpx and jsonschema, which `aiam --help` does not need.
    from .governance import generate_codeowners

    try:
        files[codeowners] = generate_codeowners(catalog, gov)
    except (AttributeError, KeyError, TypeError) as exc:
        raise ReconcileError(f"cannot generate {codeowners}: governance/owners.yaml or an asset manifest is malformed ({type(exc).__name__}: {exc})") from exc
    return files


# --- Writing and checking -------------------------------------------------------------------------------------


def _managed_path(root: Path, rel: str) -> Path:
    """Where managed file `rel` lives, refusing a path that leaves the repository (`..`, an absolute path, a symlink out)."""
    base = root.resolve()
    path = (base / rel).resolve()
    if not path.is_relative_to(base):
        raise ReconcileError(f"{rel} resolves outside the repository ({path}); refusing to read or write it")
    if path.is_dir():
        raise ReconcileError(f"{rel} is a directory, not a file")
    return path


def _resolve_targets(root: Path, files: dict[str, str]) -> dict[str, Path]:
    targets = {rel: _managed_path(root, rel) for rel in files}
    gov_dir = (root.resolve() / "governance").resolve()
    seen: dict[str, str] = {}
    for rel, path in targets.items():
        if path == gov_dir or path.is_relative_to(gov_dir):
            raise ReconcileError(f"{_POLICY}: codeowners_path {rel!r} cannot be inside governance/")
        key = str(path).lower()
        if key in seen:
            raise ReconcileError(f"{_POLICY}: codeowners_path {rel!r} is one of the generated workflows")
        seen[key] = rel
    return targets


def _first_difference(expected: str, actual: str) -> int:
    """The 1-based number of the first line on which the two texts differ."""
    want, have = expected.split("\n"), actual.split("\n")
    for number, (a, b) in enumerate(zip(want, have, strict=False), start=1):
        if a != b:
            return number
    return min(len(want), len(have)) + 1


def _check_files(root: Path, files: dict[str, str]) -> int:
    targets = _resolve_targets(root, files)
    drifted: list[str] = []
    for rel, expected in files.items():
        path = targets[rel]
        if not path.exists():
            print(f"drift: {rel} is missing")
            drifted.append(rel)
            continue
        # A Windows checkout may hold CRLF; git stores LF, and so does every file written here.
        actual = path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")
        if actual != expected:
            print(f"drift: {rel} differs from what governance/ renders (first difference at line {_first_difference(expected, actual)})")
            drifted.append(rel)
    if not drifted:
        print(f"In sync: all {len(files)} generated files match governance/.")
        return 0
    print(f"error: {len(drifted)} of {len(files)} generated files out of sync ({', '.join(drifted)}); run `aiam reconcile` to regenerate them", file=sys.stderr)
    return 1


def _write_files(root: Path, files: dict[str, str]) -> int:
    targets = _resolve_targets(root, files)  # every path is checked before the first write
    written = 0
    for rel, text in files.items():
        path = targets[rel]
        if path.is_file() and path.read_bytes() == text.encode("utf-8"):
            print(f"unchanged {rel}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {rel}")
        written += 1
    print(f"Reconciled {len(files)} generated files: {written} written, {len(files) - written} unchanged.")
    return 0


def _reconcile(root: Path, *, check: bool) -> int:
    try:
        gov = load_governance(root)
        catalog = Catalog.load(WorktreeSource(root))
        files = render_managed_files(gov, catalog)
        return _check_files(root, files) if check else _write_files(root, files)
    except (ReconcileError, yaml.YAMLError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


# --- `aiam init` ----------------------------------------------------------------------------------------------

_SCAFFOLD_POLICY = r"""# Governance policy for the AI asset library.
# Owned by the platform team (see .github/CODEOWNERS). Changes here change what
# every pipeline stage enforces, so they always need platform-owner review.

# Where the generated workflows install the aiam toolkit from. Without an `engine` block the
# workflows build the toolkit from this repository (`pip install .`), which fails closed in an
# instance repository that has no pyproject.toml until you uncomment `engine` and point `source`
# at your own toolkit repository (never an untrusted third-party namespace), then run `aiam reconcile`.
# Note: when `private: true`, pull_request runs from forks do not receive `AIAM_GH_APP_PRIVATE_KEY`
# and will fail at the token-minting step by design.
# engine:
#   package: aiam
#   source: github:<your-org>/<your-aiam-repo>   # or: pypi
#   ref: @@ENGINE_REF@@
#   private: true

# Optional keys, each shown with the value it has when the key is left out.
#
# CODEOWNERS: the generated file's path, the patterns the platform owners and the security
# reviewers own, and which changed paths need a security review (governance_changed trigger).
# codeowners_path: .github/CODEOWNERS
# platform_paths: ["/governance/", "/schemas/", "/src/", "/tests/", "/.github/", "/integrations/", "/pyproject.toml"]
# security_owned_paths: ["/.github/workflows/", "/.github/actions/"]
# governance_path_prefixes: ["governance/", ".github/", "schemas/", "src/", "tests/", "integrations/", "pyproject.toml"]
# governance_path_exempt: [".github/CODEOWNERS"]

# Which destinations each asset kind may target.
surfaces_by_kind:
  prompt: [m365-prompt-gallery]
  skill: [github-copilot-marketplace, m365-cowork-plugin]
  agent: [github-copilot-marketplace, m365-copilot-agent, m365-cowork-plugin]

audiences: [all-employees, sales, engineering, customer-success, hr, finance, leadership]

# Ordered from least to most sensitive.
classification_rank: [public, general, confidential, highly-confidential]

# The most sensitive data an asset published to a surface may be designed to handle.
max_classification_by_surface:
  m365-prompt-gallery: general
  github-copilot-marketplace: general
  m365-copilot-agent: confidential
  m365-cowork-plugin: confidential

# Capability registry. An asset may only declare capabilities listed here.
# `surfaces` lists where the capability can be honoured and what it becomes there:
#   m365-copilot-agent         -> declarativeAgent.json capability `name` (v1.9 schema)
#   github-copilot-marketplace -> .agent.md tool alias granted to the agent
# Declaring a capability for a surface that does not support it is a validation error.
capabilities:
  web-search:
    risk: medium
    description: Grounds answers in public web results.
    surfaces:
      m365-copilot-agent: {capability: WebSearch}
      github-copilot-marketplace: {tool: web}
      m365-cowork-plugin: {}
  code-execution:
    risk: high
    description: Runs bundled scripts on the user's machine (skills only).
    surfaces:
      github-copilot-marketplace: {tool: execute}
      m365-cowork-plugin: {}
  network:
    risk: high
    description: Bundled scripts make outbound network calls.
    surfaces:
      github-copilot-marketplace: {}
      m365-cowork-plugin: {}
  graph.calendar.read:
    risk: medium
    data_access: true
    description: Searches the signed-in user's meetings.
    surfaces:
      m365-copilot-agent: {capability: Meetings}
      m365-cowork-plugin: {}
  graph.mail.read:
    risk: high
    data_access: true
    description: Searches the signed-in user's mailbox.
    surfaces:
      m365-copilot-agent: {capability: Email}
      m365-cowork-plugin: {}
  graph.files.read:
    risk: high
    data_access: true
    description: Searches files the signed-in user can access in OneDrive and SharePoint.
    surfaces:
      m365-copilot-agent: {capability: OneDriveAndSharePoint}
      m365-cowork-plugin: {}

# Any of these, detected between the base branch and the PR head, requires an
# approving review from a security reviewer (governance/owners.yaml).
security_review_triggers:
  - capability_added
  - classification_raised
  - scripts_changed
  - dependencies_changed
  - new_asset_with_capabilities
  - governance_changed   # policy, owners, schemas, workflows, the aiam toolkit and its tests, or the intake integration changed

evals:
  required_categories: [representative, missing-information]
  required_categories_with_capabilities: [permission-failure]
  # A PR fails if any required case fails on the head version, or if any case that
  # passed on the base version fails on the head version (regression).
  fail_on_regression: true

# Destination limits enforced at validation time, so a bad asset fails in the PR
# rather than at deployment. Each value is the destination's published limit.
limits:
  m365-prompt-gallery:
    title_max: 35            # CSV "Title"
    description_max: 200     # CSV "Description"
    prompt_max: 8000         # CSV "Prompt Text"
    prompts_per_import: 100  # per CSV file
  m365-copilot-agent:
    name_max: 30             # title -> manifest.json name.short (declarativeAgent name allows 100)
    short_description_max: 80  # manifest.json description.short
    description_max: 1000    # declarativeAgent.json description
    instructions_max: 8000   # declarativeAgent.json instructions
    conversation_starters_max: 12
  github-copilot-marketplace:
    agent_body_max: 30000    # .agent.md prompt body
  skill:
    description_max: 1024    # SKILL.md description (agentskills.io)
  m365-cowork-plugin:
    skills_per_pack_max: 20
    folder_path_max: 256
    companion_files_max: 20
    companion_file_size_max_bytes: 5242880
    companion_total_size_max_bytes: 10485760
    preferences_max_bytes: 20480
    onedrive_skills_max: 50

sensitive_content:
  # Email addresses in these domains are treated as illustrative examples.
  allow_email_domains: [example.com, example.org]
  # Specific owner email addresses allowed in signature templates without opening the whole corporate domain.
  allow_emails: []
  # Extra organisation-specific markers that should block a contribution.
  blocked_markers:
    - "highly confidential"
    - "do not distribute"
    - "attorney-client privileged"
"""

_SCAFFOLD_OWNERS = r"""# Accountable owners. CODEOWNERS is generated from this file plus each asset's
# `owner` field (`aiam reconcile`), and CI fails if they drift.
#
# The handles below are placeholders: replace them with your GitHub users or teams, such as
# @your-org/sales-enablement, and add a domain for every group that owns assets.

platform_owners: ["@example-org/platform-team"]

domains:
  general:
    display_name: General
    owners: ["@example-org/platform-team"]

# GitHub logins whose approving review satisfies the security gate (users, not teams).
security_reviewers: ["example-security-reviewer"]
"""

# `@@APP_ID_NAMESPACE@@` becomes a fresh UUID: it is how the Microsoft 365 app ids of this library are derived.
_SCAFFOLD_DESTINATIONS = r"""# Destination settings used by the release adapters (aiam release build).
# The format of each destination is Microsoft's or GitHub's published one.
# The values below are placeholders: replace them before the first release.

github-copilot-marketplace:
  # Users add it with: copilot plugin marketplace add <owner>/<repo>
  # and install with:  copilot plugin install <asset-id>@<marketplace_name>
  marketplace_name: example-ai-assets
  description: Approved prompts, skills and agents from our AI asset library.
  owner:
    name: AI Platform Team
    email: ai-platform@example.com
  # Tools every published custom agent gets; capabilities add more (governance/policy.yaml).
  agent_base_tools: [read, search]
  # Where the published marketplace lives. The deploy job pushes the built tree here.
  publish_repository: example-org/ai-assets
  publish_branch: marketplace

m365-copilot-agent:
  developer:
    name: AI Platform Team          # max 32 characters
    websiteUrl: https://example.com/ai
    privacyUrl: https://example.com/privacy
    termsOfUseUrl: https://example.com/terms
  accent_color: "#2F5BEA"
  # App ids are uuid5(namespace, asset id), so an asset keeps the same Teams app id
  # across releases. Never change this after the first deployment.
  app_id_namespace: @@APP_ID_NAMESPACE@@
  # Graph: submit for admin review rather than publishing directly.
  requires_review: true

m365-prompt-gallery:
  # The admin center's prompt-import-template.csv defines the accepted values for
  # these three columns; Microsoft does not publish them. Download the template from
  # your tenant (Copilot > Prompts) and set these to match before the first import.
  locale: en-US
  task_type: Create
  products: Microsoft 365 Copilot

m365-cowork-plugin:
  manifest_version: "1.29"
  developer:
    name: AI Platform Team
    websiteUrl: https://example.com/ai
    privacyUrl: https://example.com/privacy
    termsOfUseUrl: https://example.com/terms
  accent_color: "#2F5BEA"
  app_id_namespace: @@APP_ID_NAMESPACE@@
  requires_review: true
"""

ASSET_DIRS = ("assets/skills", "assets/agents", "assets/prompts")


def _create(path: Path, text: str) -> bool:
    """Create `path` with `text` unless something is already there. True when the file was created."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("x", encoding="utf-8", newline="\n") as fh:  # "x": never overwrite, even if the file appears meanwhile
            fh.write(text)
    except FileExistsError:
        return False
    return True


def scaffold(root: Path) -> list[str]:
    """Create what a new library needs and does not have yet; return the paths created, relative to `root`."""
    root.mkdir(parents=True, exist_ok=True)
    files = {
        # Pinned to the version of this toolkit that scaffolds the library, so its CI starts on the release the operator runs.
        "governance/policy.yaml": _SCAFFOLD_POLICY.replace("@@ENGINE_REF@@", f"v{__version__}"),
        "governance/owners.yaml": _SCAFFOLD_OWNERS,
        "governance/destinations.yaml": _SCAFFOLD_DESTINATIONS.replace("@@APP_ID_NAMESPACE@@", str(uuid.uuid4())),
    }
    created = [rel for rel, text in files.items() if _create(root / rel, text)]
    for rel in ASSET_DIRS:
        folder = root / rel
        folder.mkdir(parents=True, exist_ok=True)
        # Git does not keep an empty folder; the catalog ignores a `.gitkeep` at this level.
        if not any(folder.iterdir()) and _create(folder / ".gitkeep", ""):
            created.append(f"{rel}/.gitkeep")
    return created


# --- Commands -------------------------------------------------------------------------------------------------

_NO_TOOLKIT_WARNING = (
    "warning: governance/policy.yaml has no `engine`, so the generated workflows install the toolkit from this repository, "
    "which has no pyproject.toml or setup.py to install it from; add an `engine` block and run `aiam reconcile`"
)


def _next_steps(created: list[str]) -> str:
    """What the operator does after `aiam init`."""
    steps = [
        "Uncomment and point `engine` in governance/policy.yaml at where your workflows install aiam from, then run `aiam reconcile`.",
        "Replace the example handles in governance/owners.yaml and the placeholders in governance/destinations.yaml.",
        "Add assets under assets/.",
    ]
    return "Next:\n" + "\n".join(f"  {number}. {step}" for number, step in enumerate(steps, start=1))


def _in_tree_toolkit_is_missing(root: Path) -> bool:
    """True when the workflows install the toolkit from this repository (the policy has no `engine`) but nothing here can be installed.

    `aiam init` never overwrites governance/policy.yaml, so a policy that already exists and names no engine
    leaves the workflows in monorepo mode, whatever the repository holds. `pip install .` needs one of these files.
    """
    if any((root / name).is_file() for name in ("pyproject.toml", "setup.py")):
        return False
    return parse_engine(load_governance(root).policy) is None


def cmd_init(args: argparse.Namespace) -> int:
    root_arg = getattr(args, "root", None)
    root = Path(root_arg).resolve() if root_arg else Path.cwd()
    try:
        created = scaffold(root)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for rel in created:
        print(f"created {rel}")
    status = _reconcile(root, check=False)
    if status == 0:
        if _in_tree_toolkit_is_missing(root):
            print(_NO_TOOLKIT_WARNING, file=sys.stderr)
        print(_next_steps(created))
    return status


def cmd_reconcile(args: argparse.Namespace) -> int:
    root_arg = getattr(args, "root", None)
    root = find_root(Path(root_arg) if root_arg else None)
    return _reconcile(root, check=bool(getattr(args, "check", False)))


def register(sub: argparse._SubParsersAction) -> None:
    init = sub.add_parser("init", help="scaffold governance/ and assets/ in a new library, then generate its workflows and CODEOWNERS")
    init.set_defaults(func=cmd_init)

    rec = sub.add_parser("reconcile", help="write (default) or check the generated workflows and CODEOWNERS")
    mode = rec.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="write nothing; exit 1 if a generated file is missing or differs from what governance/ renders")
    mode.add_argument("--write", action="store_true", help="write the generated files (the default)")
    rec.set_defaults(func=cmd_reconcile)
