# Architecture

`aiam` is the engine of an AI-assets-as-code pipeline. This page describes how the engine and the
repositories that use it fit together, what is in `src/aiam`, how the generated workflows are kept in step
with governance, and what the leak guard does. The [README](../README.md) has the command reference, and
[installation](installation.md) shows how to install a pinned version.

## The engine and the library repositories

Two kinds of repository take part:

| | Engine (this repository) | Library repository (an *instance*) |
|---|---|---|
| Holds | The Python package `aiam`, its bundled JSON schemas, a small synthetic example library (`examples/`), the tests and the leak guard | The assets (`assets/prompts`, `assets/agents`, `assets/skills`), the governance files (`governance/`) and the files that `aiam reconcile` generates |
| Changes by | Releasing a new engine version | Contribution pull requests, which go through the generated checks and review |
| Runs `aiam` | In its own CI: the tests, `aiam --root examples validate` and the leak guard | In the generated workflows, which install a pinned engine |

A library repository says where its workflows get `aiam` with the optional `engine` block of
`governance/policy.yaml`:

```yaml
engine:
  package: aiam                       # the package name
  source: github:<owner>/<repo>       # or: pypi
  ref: v0.1.1                         # a tag, branch or commit SHA (a version for pypi)
  private: false                      # true when the engine repository is private
```

- **Engine mode** (an `engine` block): every job that runs `aiam` first installs the engine pinned by
  `ref`. The toolkit's own `tests` job and the checkouts of the base commit's toolkit are left out of the
  workflows. With `private: true`, the job first mints a read-only token for the engine repository from a
  GitHub App and uses it for that one `pip install`.
- **Monorepo mode** (no `engine` block): the workflows build `aiam` from the repository they live in, run the
  toolkit's tests there, and run validation and evals with the toolkit from the pull request's base commit.

A library repository needs no schemas of its own: the JSON schemas are read from its `schemas/` directory
when it has one, and from the copies bundled with the package otherwise.

## How a change moves

```
contribution PR -> validation + evals + owner review + security gate -> approved merge
   -> versioned release (artifacts for every destination) -> one approved deployment per destination
   -> verification and drift capture
```

Contribution and publication are separate. A contribution only ever becomes a pull request. A release builds
the artifacts of every destination from one approved commit. A deployment publishes one destination of one
release, and has its own approval.

## Packages and modules under `src/aiam`

| Module or package | What it does |
|---|---|
| `cli.py` | The `aiam` command: the argument parser, and the commands `validate`, `eval`, `governance`, `release`, `deploy`, `verify`, `drift` and `sync-upstream`. It also registers the commands that live in `intake`, `reconcile` and `sdlc_preset`. |
| `repo.py` | Finds the repository root (the nearest directory with `governance/policy.yaml`), wraps `git`, and reads files from the working tree (`WorktreeSource`) or from a Git ref (`GitRefSource`). Working-tree text is read with its line endings normalised, the way Git stores it. |
| `catalog.py` | `Asset` and `Catalog`: every asset under `assets/<kind>s/<id>/`, with its manifest (`asset.yaml`), its evals (`evals.yaml`) and its files. |
| `config.py` | `Governance` (the policy and the owners, with the defaults of the optional policy keys), loading governance from the working tree or from a ref, and loading the JSON schemas. |
| `validate.py` | Static validation: manifest schema, ownership and metadata, entry point, the limits set in the policy, references, scripts, dependencies, evals, sensitive-content screening, version bumps against a base ref, and that CODEOWNERS matches. |
| `screening.py` | Sensitive-content screening of contributed text: secrets, personal data and hidden characters. |
| `findings.py` | The `Finding` type and its renderers for people, GitHub annotations, JSON and a Markdown summary. |
| `semver.py` | Parsing and comparing `MAJOR.MINOR.PATCH[-PRERELEASE]` versions. |
| `governance.py` | Generates and checks CODEOWNERS, classifies a change and lists the security-review triggers it fires, and evaluates the security gate against a pull request's reviews. |
| `evals/` | Behavioral evals of the changed assets, head against base: `runner.py` builds and runs the cases, `graders.py` grades them with deterministic checks (an AI judgement never decides pass or fail), and `providers.py` talks to Azure OpenAI with an Azure CLI sign-in, with an optional response cache. |
| `release.py` | Builds a release from a clean commit: `release-manifest.json`, `RELEASE_NOTES.md` and one directory per destination, with the SHA-256 of every artifact. A release can be verified, and rebuilt from its commit to prove it matches. |
| `deploy.py` | Plans, applies, verifies and drift-checks one destination of a release. Applying needs an approval, and a security reviewer's approval when it would put a capability live that the destination does not hold. |
| `destinations/` | One adapter for each destination: `marketplace.py` (the GitHub Copilot plugin marketplace, served from a Git branch), `m365.py` (Microsoft 365 Copilot declarative agents, as Teams app packages), `prompt_gallery.py` (a CSV for the Microsoft 365 prompt gallery) and `cowork.py` (Microsoft Copilot Cowork plugin packs), plus `icons.py` for deterministic icons. `__init__.py` holds the shared types. |
| `intake/` | Contribution intake: `core.py` turns a submission into a proposed change after validating and screening it, `service.py` holds the submission lifecycle, `providers.py` opens pull requests (a local Git provider for development, and a GitHub App provider), `server.py` is the small HTTP front end with the form in `static/`, and `drift_capture.py` turns production edits into contribution pull requests. |
| `upstream.py` | `aiam sync-upstream`: imports assets from a clean checkout of the upstream named in `governance/upstream-sync.yaml`, without overwriting local work, and records provenance. |
| `reconcile.py` | `aiam init` and `aiam reconcile`: renders the five workflows and CODEOWNERS from `governance/`. See below. |
| `sdlc_preset.py` | `aiam sdlc-preset`: prints the `projects` and `dependencyEdges` entries that describe a library repository for an `sdlc.yaml`. |
| `schemas/` | The JSON schemas. See below. |

## Schemas

`src/aiam/schemas/` holds four schemas of the engine's own formats:

| File | Describes |
|---|---|
| `asset.schema.json` | An asset manifest, `asset.yaml` |
| `evals.schema.json` | An evaluation suite, `evals.yaml` |
| `submission.schema.json` | What the intake service accepts (the form, a maker export or a drift capture) |
| `upstream-sync.schema.json` | `governance/upstream-sync.yaml` |

`config.load_schema` reads a schema from the repository's `schemas/` directory when it has one, and from the
copy bundled in this package otherwise. When a base ref is given, it reads the repository's copy at that
ref, so a pull request is judged by the schemas that are already approved.

`src/aiam/schemas/vendor/` holds two schemas that Microsoft publishes, the Teams app manifest v1.30 and the
declarative agent manifest v1.9. The Microsoft 365 adapters validate the packages they build against them.
A repository can override them with its own `schemas/vendor/` directory. They are copies, with their own MIT
license and a notice that records where they come from: see `NOTICE.md` and `LICENSE` in that directory.

## Reconcile and the generated workflows

`aiam reconcile` renders five workflows and the CODEOWNERS file from `governance/`:

| File | Purpose |
|---|---|
| `.github/workflows/pr-checks.yml` | Validation and behavioral evals for every contribution pull request (and, in monorepo mode, the toolkit's own tests) |
| `.github/workflows/security-gate.yml` | Blocks merge until a security reviewer approves the latest commit, when the change fires a security-review trigger |
| `.github/workflows/release.yml` | On a merge, builds the release artifacts for every destination and publishes them as a GitHub release; it deploys nothing |
| `.github/workflows/deploy.yml` | Deploys one destination of a published release, with the approvals described below |
| `.github/workflows/drift.yml` | A weekly check that the published marketplace still matches the latest release |
| `.github/CODEOWNERS` (or `codeowners_path`) | Generated from `governance/owners.yaml` and each asset's `owner` |

The output depends only on the policy, so the same policy always renders the same bytes. `aiam reconcile`
writes the files (the default); `aiam reconcile --check` writes nothing and exits 1 when a file is missing or
differs, which is how CI fails on drift. `aiam init` first scaffolds the governance files and the asset
directories of a new library, without overwriting anything, and then runs the same write pass. The scaffolded
policy carries a commented `engine` template pinned to the version of the engine that scaffolded it, and
`aiam init` tells the operator to uncomment it and point it at their engine.

## Trust boundaries

- The pull-request workflows run on `pull_request`, never `pull_request_target`, so their jobs get no
  deployment secrets. The only credential of the eval job is a sign-in to an eval-only Azure OpenAI resource,
  and pull requests from forks do not get it.
- The checks treat the pull request's head as data. In monorepo mode the toolkit that validates comes from the
  base commit; in engine mode it comes from the ref pinned in the workflow file.
- The rules come from the base. `validate`, `eval`, `governance assess` and `governance security-gate` take
  `--base` and read the policy, owners and schemas from that ref, so a pull request cannot add a reviewer,
  switch off a trigger or loosen a schema for its own review.
- A pull request runs its own copy of the workflow files, so CODEOWNERS makes the security reviewers the owners
  of `.github/workflows/` by default. That binds only when those reviewers have write access to the repository.
- A release is built only from a clean, committed worktree. Every artifact's SHA-256 is recorded and checked
  whenever the release is loaded, and `aiam release check` rebuilds the release from its commit and fails unless
  the result matches.
- A deployment needs an approval of its own (`--approved-by`, taken from the destination environment's reviewer
  in CI). If it would put a capability live that the destination does not hold, it also needs a security
  reviewer's approval, and the approver must be listed in `governance/owners.yaml`. When the live state is
  unknown, every capability counts as a new grant.
- The intake service never writes a contributor's e-mail address into the repository. It listens on the loopback
  interface unless an API key is set, limits request bodies, and serves its form with a strict
  Content-Security-Policy. The GitHub provider is a GitHub App token limited to one repository, and it opens
  draft pull requests.

## The leak guard

`tools/leak-guard/` is a Node.js scanner (20.12 or newer, no dependencies) that keeps private material out of the
repository and its history.

| File | Role |
|---|---|
| `scan.mjs` | The command line: profiles, the tree and history scans, allow files and output |
| `rules.mjs` | The generic rules |
| `digest.mjs` | Digest matching of terms, the denylist format, and the `digest-exposure` search |
| `decode.mjs` | Decodes percent-encoding, backslash escapes and HTML entities, so that a term spelled that way is still found |
| `allow.json` | The reviewed generic exceptions, each with a reason |

**What it reads.** `--tree` reads every tracked file and every file path (a plain directory is walked, and a
binary file is read for its printable strings). `--history` reads every added and removed line of every commit
reachable from any ref, each commit's message, author and committer, and the name, tagger and message of every
tag. A line is searched as it is, joined to the line before it, and in its decoded spellings.

**Profiles.**

- `--profile public` runs the generic rules only, with an empty denylist that the scanner builds itself and never
  loads from a file. `--denylist` is a usage error with it, and so is a digest waiver in an allow file. CI runs it.
- `--profile private` is the default. It adds a denylist of SHA-256 digests of private terms, and the
  `digest-exposure` rule. `--denylist` is required, the file must resolve to a place outside `--root`, and an
  empty denylist is always an error. Each of these is exit code 2; there is no environment variable or option
  that turns them off. It is the check a maintainer runs before publishing.

**The denylist.** It is a JSON file that holds digests and never the terms:

```json
{
  "version": 1,
  "prefix": "sdlc-leak-v1:",
  "maxWindow": 8,
  "digests": {
    "<sha-256 hex digest>": { "id": "d01", "category": "repo" }
  }
}
```

A term is reduced to its letters and digits, lower-cased (NFKC), and joined; its digest is the SHA-256 of the
prefix and those characters. The scanner hashes the same way every window of up to `maxWindow` consecutive words
in a line, so that `Foo-Bar`, `foo_bar`, `FooBar` and `fooBarState` all find the term `foo bar`. `digestOfTerm`
in `digest.mjs` computes the digest of a term:

```bash
node -e "import('./tools/leak-guard/digest.mjs').then((m) => console.log(m.digestOfTerm(process.argv[1])))" "<term>"
```

The categories are `handle`, `org`, `repo`, `app`, `host`, `person` and `other`. The file is validated strictly,
so a hand-edit that weakens it is an error. It is kept outside the repository: a digest that is committed lets
anyone test guesses against it.

**`digest-exposure`.** When a denylist is loaded, any 12 consecutive hexadecimal characters of any of its digests,
in either case, are a finding wherever the scanner looks: in a file, a file path, a commit message, an author or
committer line, a tag name, in every decoded spelling, and across the break between two lines. It is never skipped,
including under `tests/fixtures/leak-guard/`, and it can never be waived.

**Exceptions.** An allow file is JSON: `{ "version": 1, "entries": [...] }`, where an entry has a `rule`, the
`paths` it applies to (plain repository-relative file paths, or `commit:author`, `commit:committer`,
`commit:subject`, `commit:body`, `tag:name`, `tag:tagger` and `tag:message`), optional `lines`, and a `reason`.
`--allow` may be given several times and the files are merged; with none given, the scanner reads
`tools/leak-guard/allow.json` under `--root`. Two entries that waive the same rule in the same path are an error,
and an entry that waives nothing is reported as stale, so the list cannot keep exceptions that no longer apply.
A waiver of a digest rule (`digest:<id>`) can only come from an allow file outside `--root`, and never for paths
under `src/`, `bin/`, `schemas/`, `prompts/`, `examples/` or `tests/`.

**Output.** A finding prints as `path:line:col-col rule=<id>`, with the digest id and category for a digest hit,
and as `path:line rule=digest-exposure id=<id>` for an exposure. The scanner never prints the text that
matched, and it masks any matched text inside a printed path. Exit codes: 0 clean (or `--report`, which prints
counts only), 1 for a finding or a stale entry, 2 for a usage or configuration error.

**Commit identities.** The generic rules flag every e-mail address except those at `users.noreply.github.com`,
`github.com` and reserved example or local domains. That includes the author, committer and tagger lines of the
history, so commits must use a GitHub no-reply address.
