"""Command-line entry point: `aiam <command>`."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from . import repo as repo_mod
from .catalog import Catalog
from .config import load_governance
from .findings import has_errors, markdown_summary, render
from .repo import GitRefSource, WorktreeSource, find_root


def _append_summary(markdown: str, path: str | None) -> None:
    target = path or os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")


def _write(path: str | None, text: str) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")


def cmd_validate(args: argparse.Namespace) -> int:
    from .validate import validate_repo

    root = find_root(Path(args.root) if args.root else None)
    findings = validate_repo(root, args.base)
    print(render(findings, args.format))
    _append_summary(markdown_summary("Static validation", findings), args.summary)
    errors = sum(f.severity == "error" for f in findings)
    warnings = sum(f.severity == "warning" for f in findings)
    assets = len(Catalog.load(WorktreeSource(root)).assets)
    print(f"\nValidated {assets} assets: {errors} error(s), {warnings} warning(s).", file=sys.stderr if args.format == "json" else sys.stdout)
    return 1 if has_errors(findings) else 0


def cmd_sync_upstream(args: argparse.Namespace) -> int:
    from .upstream import UpstreamError, synchronize

    root = find_root(Path(args.root) if args.root else None)
    try:
        result = synchronize(root, Path(args.source))
    except (OSError, UpstreamError) as exc:
        print(f"upstream synchronization refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .evals.providers import CachingProvider, make_provider
    from .evals.runner import changed_or_selected, evaluate_assets, render_markdown, render_text, to_json

    root = find_root(Path(args.root) if args.root else None)
    gov = load_governance(root, args.base)
    head = Catalog.load(WorktreeSource(root))
    base = Catalog.load(GitRefSource(root, args.base)) if args.base else None
    ids = changed_or_selected(head, base, args.asset)
    if not ids:
        print("No changed assets to evaluate.")
        _append_summary(render_markdown([]), args.summary)
        return 0
    provider = make_provider(args.provider, args.model)
    if args.cache_dir:
        provider = CachingProvider(provider, Path(args.cache_dir))
    print(f"Evaluating {', '.join(ids)} with {provider.describe()}" + (f" against base {args.base}" if args.base else "") + "\n")
    results = evaluate_assets(head, base, ids, provider, gov.policy.get("evals", {}).get("fail_on_regression", True), args.workers)
    print(render_text(results))
    _write(args.report, to_json(results))
    _append_summary(render_markdown(results), args.summary)
    return 0 if all(r.passed for r in results) else 1


def cmd_governance(args: argparse.Namespace) -> int:
    from .governance import assess_changes, codeowners_findings, evaluate_security_gate, fetch_pr_reviews, generate_codeowners

    root = find_root(Path(args.root) if args.root else None)
    gov = load_governance(root)
    head = Catalog.load(WorktreeSource(root))

    if args.gov_cmd == "codeowners":
        expected = generate_codeowners(head, gov)
        if args.write:
            target = root / gov.codeowners_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(expected, encoding="utf-8", newline="\n")
            print(f"Wrote {target.relative_to(root)}")
            return 0
        findings = codeowners_findings(root, head, gov)
        print(render(findings, "text"))
        return 1 if findings else 0

    gov = load_governance(root, args.base)  # judge the change by the rules already approved
    base = Catalog.load(GitRefSource(root, args.base))
    changed_paths = [p for p in repo_mod.git(root, "diff", "--name-only", f"{args.base}...HEAD").splitlines() if p]
    changed_paths += [line[3:] for line in repo_mod.git(root, "status", "--porcelain").splitlines() if line]
    assessments = assess_changes(base, head, gov, changed_paths)

    if args.gov_cmd == "assess":
        if args.format == "json":
            print(json.dumps([a.__dict__ for a in assessments], indent=2))
        else:
            if not assessments:
                print("No asset changes.")
            for a in assessments:
                flag = "SECURITY REVIEW" if a.triggers else "owner review"
                print(f"{a.asset_id:28} {a.change:9} {flag:16} {'; '.join(a.details)}")
        return 0

    if args.gov_cmd == "security-gate":
        if args.reviews_file:
            data = json.loads(Path(args.reviews_file).read_text(encoding="utf-8"))
            reviews, head_sha, author = data.get("reviews", []), data.get("head_sha") or repo_mod.head_sha(root), data.get("author")
        else:
            token = os.environ.get("GITHUB_TOKEN")
            if not (args.repo and args.pr and token):
                print("security-gate needs --reviews-file, or --repo, --pr and GITHUB_TOKEN", file=sys.stderr)
                return 2
            reviews, head_sha, author = fetch_pr_reviews(args.repo, args.pr, token)
        result = evaluate_security_gate(assessments, reviews, head_sha, gov, author)
        for reason in result.reasons:
            print(f"  trigger: {reason}")
        print(("PASS: " if result.satisfied else "BLOCKED: ") + result.message)
        md = f"### Security review gate: {'✅' if result.satisfied else '⛔'} {result.message}\n" + "".join(f"\n- {r}" for r in result.reasons)
        _append_summary(md, args.summary)
        return 0 if result.satisfied else 1
    return 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aiam", description="AI assets as code pipeline tooling")
    p.add_argument("--root", help="repository root (default: search upwards from cwd)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sync = sub.add_parser("sync-upstream", help="synchronize assets from a clean upstream Git checkout")
    sync.add_argument("--from", dest="source", required=True, help="path to the upstream checkout root")
    sync.set_defaults(func=cmd_sync_upstream)

    v = sub.add_parser("validate", help="static validation of every asset")
    v.add_argument("--base", help="base git ref for version-bump checks, e.g. origin/main")
    v.add_argument("--format", choices=["text", "github", "json"], default="text")
    v.add_argument("--summary", help="append a Markdown summary to this file (default: $GITHUB_STEP_SUMMARY)")
    v.set_defaults(func=cmd_validate)

    e = sub.add_parser("eval", help="behavioral evaluation of changed assets, head vs base")
    e.add_argument("--base", help="base git ref; cases also run against the base version to detect regressions")
    e.add_argument("--asset", action="append", help="evaluate this asset id (repeatable); default: changed assets")
    e.add_argument("--provider", default=os.environ.get("AIAM_EVAL_PROVIDER", "azure-openai"), choices=["azure-openai"])
    e.add_argument("--model", help="Azure OpenAI deployment name (default: $AZURE_OPENAI_DEPLOYMENT)")
    e.add_argument("--workers", type=int, default=6)
    e.add_argument("--cache-dir", help="cache model responses here")
    e.add_argument("--report", help="write the JSON report here")
    e.add_argument("--summary")
    e.set_defaults(func=cmd_eval)

    g = sub.add_parser("governance", help="ownership and approval gates")
    gsub = g.add_subparsers(dest="gov_cmd", required=True)
    co = gsub.add_parser("codeowners", help="check (default) or --write CODEOWNERS")
    co.add_argument("--write", action="store_true")
    a = gsub.add_parser("assess", help="classify changes and list security-review triggers")
    a.add_argument("--base", required=True)
    a.add_argument("--format", choices=["text", "json"], default="text")
    sg = gsub.add_parser("security-gate", help="fail unless required security approval is present")
    sg.add_argument("--base", required=True)
    sg.add_argument("--repo", help="owner/name")
    sg.add_argument("--pr", type=int)
    sg.add_argument("--reviews-file", help="JSON {head_sha, author, reviews:[...]} instead of the GitHub API")
    sg.add_argument("--summary")
    g.set_defaults(func=cmd_governance)

    from .destinations import DESTINATIONS

    r = sub.add_parser("release", help="build or inspect versioned release artifacts")
    rsub = r.add_subparsers(dest="release_cmd", required=True)
    rb = rsub.add_parser("build", help="build artifacts for every destination from HEAD (clean worktree required)")
    rb.add_argument("--out", default="dist", help="parent directory for the release (default: dist)")
    rb.add_argument("--previous", help="previous release directory or release-manifest.json, for change and permission diffs")
    rb.add_argument("--github-output", help="append release_id and release_dir to this file (default: $GITHUB_OUTPUT)")
    rs = rsub.add_parser("show", help="verify artifact hashes and print the release summary")
    rs.add_argument("--release", required=True)
    rc = rsub.add_parser("check", help="rebuild from HEAD (the release's commit) and fail unless the release matches")
    rc.add_argument("--release", required=True)
    rc.add_argument("--previous", help="release-manifest.json of the release this one was built against, if any")
    dispatch = rsub.add_parser("dispatch", help="request a trusted deployment from the default-branch workflow")
    dispatch.add_argument("--release", required=True, help="published release tag, for example r20261101-abcdef0")
    dispatch.add_argument("--destination", required=True, choices=list(DESTINATIONS))
    dispatch.add_argument("--overwrite-drift", action="store_true", help="allow a marketplace deploy to replace hand edits")
    dispatch.set_defaults(func=cmd_dispatch_deploy)
    r.set_defaults(func=cmd_release)

    d = sub.add_parser("deploy", help="plan (default) or --apply one destination of a release")
    _release_args(d, DESTINATIONS)
    d.add_argument("--apply", action="store_true", help="perform the deployment; without it only the plan is produced")
    d.add_argument("--approved-by", help="who approved this deployment (CI: the environment reviewer)")
    d.add_argument("--permission-approved-by", help="security reviewer approving new capabilities in this release")
    d.add_argument("--target", help="marketplace: git checkout of the publish branch")
    d.add_argument("--overwrite-drift", action="store_true", help="marketplace: replace hand edits on the publish branch (recorded in the deployment)")
    d.set_defaults(func=cmd_deploy)

    vf = sub.add_parser("verify", help="confirm users get the released version on a destination")
    _release_args(vf, DESTINATIONS)
    vf.add_argument("--source", help="marketplace: owner/repo#branch or a local checkout to install from")
    vf.add_argument("--target", help="cowork: local or OneDrive directory synced by deploy")
    vf.add_argument("--export", help="prompt gallery: CSV exported from the Microsoft 365 admin center")
    vf.set_defaults(func=cmd_verify)

    dr = sub.add_parser("drift", help="detect production changes made outside the pipeline")
    _release_args(dr, DESTINATIONS)
    dr.add_argument("--target", help="marketplace: checkout of the publish branch")
    dr.add_argument("--export", help="prompt gallery: CSV exported from the Microsoft 365 admin center")
    dr.add_argument("--capture", action="store_true", help="open a contribution PR that brings production edits back into the library")
    dr.set_defaults(func=cmd_drift)

    from .intake.cli import register as register_intake

    register_intake(sub)

    # `init` and `reconcile` (aiam.reconcile) and `sdlc-preset` (aiam.sdlc_preset) are optional
    # modules, so this parser works with or without them. Only a missing module is tolerated:
    # a module that is present but fails to import must not silently drop its subcommand.
    try:
        from .reconcile import register as register_reconcile
    except ModuleNotFoundError as exc:
        if exc.name != f"{__package__}.reconcile":
            raise
        register_reconcile = None
    if register_reconcile is not None:
        register_reconcile(sub)
    try:
        from .sdlc_preset import register as register_sdlc_preset
    except ModuleNotFoundError as exc:
        if exc.name != f"{__package__}.sdlc_preset":
            raise
        register_sdlc_preset = None
    if register_sdlc_preset is not None:
        register_sdlc_preset(sub)
    return p


def _release_args(parser: argparse.ArgumentParser, destinations) -> None:
    parser.add_argument("--release", required=True, help="release directory (contains release-manifest.json)")
    parser.add_argument("--destination", required=True, choices=list(destinations))
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--summary")


def _load_release(args: argparse.Namespace):
    from .release import Release

    root = find_root(Path(args.root) if args.root else None)
    return root, Release.load(Path(args.release), root)


def cmd_release(args: argparse.Namespace) -> int:
    from .release import NOTES_NAME, Release, ReleaseError, build_release, rebuild_mismatches

    root = find_root(Path(args.root) if args.root else None)
    try:
        if args.release_cmd == "build":
            release = build_release(root, Path(args.out), Path(args.previous) if args.previous else None)
            out = os.environ.get("GITHUB_OUTPUT") if args.github_output is None else args.github_output
            if out:
                with open(out, "a", encoding="utf-8") as fh:
                    fh.write(f"release_id={release.release_id}\nrelease_dir={release.dir.as_posix()}\n")
        elif args.release_cmd == "check":
            release = Release.load(Path(args.release), root)
            with tempfile.TemporaryDirectory() as scratch:
                problems = rebuild_mismatches(root, release, Path(args.previous) if args.previous else None, Path(scratch))
            for problem in problems:
                print(f"  {problem}", file=sys.stderr)
            if problems:
                print(f"release {release.release_id} does not match a rebuild of {release.commit}; refusing to use it", file=sys.stderr)
                return 1
            print(f"Release {release.release_id} matches a rebuild of {release.commit}.")
            return 0
        else:
            release = Release.load(Path(args.release), root)
    except ReleaseError as exc:
        print(f"release failed: {exc}", file=sys.stderr)
        return 1
    print((release.dir / NOTES_NAME).read_text(encoding="utf-8"))
    print(f"Release directory: {release.dir}")
    return 0


def cmd_dispatch_deploy(args: argparse.Namespace) -> int:
    from .intake.providers import GitHubProvider, ProviderError, make_provider

    if not re.fullmatch(r"r\d{8}-[0-9a-f]{7}", args.release):
        print("deployment dispatch refused: release must be a tag like rYYYYMMDD-<sha7>", file=sys.stderr)
        return 2
    env = os.environ
    missing = [
        key
        for key in ("AIAM_GH_APP_CLIENT_ID", "AIAM_GH_APP_INSTALLATION_ID", "AIAM_GH_REPOSITORY")
        if not env.get(key)
    ]
    if not env.get("AIAM_GH_APP_PRIVATE_KEY") and not env.get("AIAM_GH_APP_PRIVATE_KEY_PATH"):
        missing.append("AIAM_GH_APP_PRIVATE_KEY or AIAM_GH_APP_PRIVATE_KEY_PATH")
    if missing:
        print("deployment dispatch needs GitHub App configuration: " + ", ".join(missing), file=sys.stderr)
        return 2
    try:
        provider = make_provider(find_root(Path(args.root) if args.root else None))
        if not isinstance(provider, GitHubProvider):
            print("deployment dispatch requires the GitHub App provider", file=sys.stderr)
            return 2
        provider.dispatch(
            "aiam-deploy",
            {
                "release": args.release,
                "destination": args.destination,
                "overwrite_drift": args.overwrite_drift,
            },
        )
    except (OSError, ProviderError) as exc:
        print(f"deployment dispatch failed: {exc}", file=sys.stderr)
        return 1
    print(f"Deployment request sent for {args.release} to {args.destination}.")
    return 0


def cmd_deploy(args: argparse.Namespace) -> int:
    from .deploy import DeployError, deploy, plan_text
    from .destinations import DestinationError
    from .release import ReleaseError

    try:
        root, release = _load_release(args)
        record = deploy(
            release,
            args.destination,
            load_governance(root),
            apply=args.apply,
            approved_by=args.approved_by,
            permission_approved_by=args.permission_approved_by,
            options={"target": args.target, "overwrite_drift": args.overwrite_drift},
        )
    except (DeployError, DestinationError, ReleaseError) as exc:
        print(f"deploy refused: {exc}", file=sys.stderr)
        return 1
    text = plan_text(record)
    print(json.dumps(record, indent=2) if args.format == "json" else text)
    _append_summary(f"### Deploy {args.destination}\n\n```\n{text}\n```\n", args.summary)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from dataclasses import asdict

    from .deploy import check_text, verify
    from .destinations import DestinationError
    from .release import ReleaseError

    try:
        _, release = _load_release(args)
        check = verify(release, args.destination, {"source": args.source, "target": args.target, "export": args.export})
    except (DestinationError, ReleaseError) as exc:
        print(f"verify failed: {exc}", file=sys.stderr)
        return 1
    text = check_text(check)
    print(json.dumps(asdict(check), indent=2) if args.format == "json" else text)
    _append_summary(f"### Verify {args.destination}\n\n```\n{text}\n```\n", args.summary)
    return 0 if check.ok else 1


def cmd_drift(args: argparse.Namespace) -> int:
    from dataclasses import asdict

    from .deploy import check_text, drift
    from .destinations import DestinationError
    from .release import ReleaseError

    try:
        root, release = _load_release(args)
        check = drift(release, args.destination, {"target": args.target, "export": args.export})
    except (DestinationError, ReleaseError) as exc:
        print(f"drift check failed: {exc}", file=sys.stderr)
        return 1
    text = check_text(check)
    print(json.dumps(asdict(check), indent=2) if args.format == "json" else text)
    _append_summary(f"### Drift {args.destination}\n\n```\n{text}\n```\n", args.summary)
    if args.capture and not check.ok:
        from .intake.drift_capture import capture_drift

        out = sys.stderr if args.format == "json" else sys.stdout
        for line in capture_drift(root, release, check, target=args.target):
            print(line, file=out)
    return 0 if check.ok else 1


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except repo_mod.RepoError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
