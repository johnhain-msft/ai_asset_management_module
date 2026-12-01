# Changelog

All notable changes to this project are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-01

### Added

- A public leak-guard profile, `--profile public`. It runs the generic rules only, with an empty denylist that
  the scanner builds itself. It needs no secret, rejects `--denylist` and any digest waiver, and is what CI runs
  over the tracked tree and the whole history.
- A private pre-publication leak-guard profile, `--profile private`. It adds a digest denylist that is kept
  outside the repository, and it fails closed with exit code 2 when the denylist is missing, empty, unreadable or
  inside `--root`. No environment variable or option turns that off.
- A `digest-exposure` rule, active whenever a denylist is loaded. Any 12 consecutive hexadecimal characters of a
  digest, in either case, in a file, a file path, a commit message, an author, committer or tag line, a decoded
  spelling, or across a line break, are a finding. It is never skipped (fixtures included), never waived, and
  reports only the path, the line, the digest id and the rule.
- `--allow` may be given several times. The files are merged, an entry that repeats another is an error, and stale
  entries are reported across the merged set. With none given, the scanner reads
  `tools/leak-guard/allow.json` under `--root`.
- Digest waivers may only come from an allow file outside `--root`; the private profile rejects one in an allow
  file inside it.
- `docs/installation.md`, `docs/architecture.md`, `SECURITY.md` and this changelog.
- The upstream MIT license and a notice (`NOTICE.md`) for the vendored Microsoft schemas, shipped in the wheel
  with them.
- Package metadata: `readme` and `[project.urls]`.

### Changed

- The version is 0.1.1.
- A scan without `--profile` is a private run, so the old bare invocation, `scan.mjs --tree --history`, now exits
  2 unless it is given a denylist. CI runs `node tools/leak-guard/scan.mjs --profile public --tree --history`.
- The README installs the engine from its GitHub location, and its `engine` example names that repository and
  version. The leak-guard section describes the two profiles and says that commits must use a GitHub no-reply
  address.
- The repository tests no longer hold a digest. They check that no denylist is tracked, that the public allow
  file holds generic waivers only, that every commit reachable from `HEAD` has a GitHub identity, and that the
  README names the repository that `pyproject.toml` names.

### Removed

- `tools/leak-guard/denylist.json`: the denylist is not part of the repository.
- The `SDLC_LEAK_ALLOW_EMPTY` environment override and the default denylist path.

## [0.1.0] - 2026-11-24

The initial version of the engine. It was distributed privately and is not available from the public repository.
