"""Microsoft 365 Copilot organisational prompts (Prompt Gallery).

Microsoft documents no API for organisational prompts: an AI Administrator imports a CSV in
the Microsoft 365 admin center (Copilot > Prompts). This adapter therefore builds the CSV and
import instructions, records the deployment as awaiting admin import, and verifies or
drift-checks against a CSV the administrator exports from the same page.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import ArtifactRecord, BuildContext, Check, DestinationError, Plan, PlanItem, write_artifact

if TYPE_CHECKING:
    from ..release import Release

NAME = "m365-prompt-gallery"
COLUMNS = ["Title", "Display Prompt", "Prompt Text", "Locale", "Task Type", "Department", "Products", "Description"]
CATALOG = f"{NAME}/catalog.csv"
INSTRUCTIONS = f"{NAME}/IMPORT.md"


def _row(ctx: BuildContext, asset) -> dict[str, str]:
    m = asset.manifest
    s = ctx.settings
    return {
        "Title": m["title"],
        "Display Prompt": m["display_prompt"],
        "Prompt Text": (asset.entry_text or "").strip(),
        "Locale": s["locale"],
        "Task Type": s["task_type"],
        "Department": ctx.domain_name(m["domain"])[:120],
        "Products": s["products"],
        "Description": m["description"],
    }


def to_csv(rows: list[dict[str, str]]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8-sig")  # "Save it as a UTF-8 CSV"


def read_csv(path: Path) -> list[dict[str, str]]:
    text = path.read_bytes().decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    by_lower = {c.lower(): c for c in COLUMNS}
    rows = []
    for raw in reader:
        rows.append({by_lower[k.strip().lower()]: (v or "") for k, v in raw.items() if k and k.strip().lower() in by_lower})
    if rows and "Title" not in rows[0]:
        raise DestinationError(f"{path.name} has no Title column; export the prompts from Copilot > Prompts")
    return rows


def _norm(text: str) -> str:
    return "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").strip().split("\n"))


def build(ctx: BuildContext) -> list[ArtifactRecord]:
    rows = [(_row(ctx, a), a.id) for a in sorted(ctx.assets, key=lambda a: a.id)]
    seen: dict[str, str] = {}
    for row, asset_id in rows:
        key = row["Title"].casefold()
        if key in seen:
            raise DestinationError(f"Prompt Gallery titles must be unique: '{row['Title']}' is used by {seen[key]} and {asset_id}")
        seen[key] = asset_id

    per_import = ctx.gov.limit(NAME, "prompts_per_import") or 100
    pending = set(ctx.changes.get("added", [])) | set(ctx.changes.get("updated", []))
    to_import = [(r, i) for r, i in rows if i in pending]
    artifacts = [write_artifact(ctx, CATALOG, to_csv([r for r, _ in rows]), NAME, [i for _, i in rows])]
    import_files = []
    for n, start in enumerate(range(0, len(to_import), per_import), 1):
        chunk = to_import[start : start + per_import]
        rel = f"{NAME}/import-{n:03}.csv"
        artifacts.append(write_artifact(ctx, rel, to_csv([r for r, _ in chunk]), NAME, [i for _, i in chunk]))
        import_files.append((rel, chunk))
    artifacts.append(write_artifact(ctx, INSTRUCTIONS, _instructions(ctx, rows, import_files).encode("utf-8"), NAME, [i for _, i in rows]))
    return artifacts


def _instructions(ctx: BuildContext, rows, import_files) -> str:
    titles = {i: r["Title"] for r, i in rows}
    updated = set(ctx.changes.get("updated", []))
    out = [
        f"# Prompt Gallery import — release {ctx.release_id}",
        "",
        "Microsoft documents no API for organisational prompts, so an AI Administrator or Search Editor",
        "completes this step in the Microsoft 365 admin center: **Copilot > Prompts > Import**.",
        "New prompts can take about three hours to appear for users.",
        "",
    ]
    if import_files:
        out.append("## Import these files")
        out.append("")
        for rel, chunk in import_files:
            out.append(f"- `{Path(rel).name}`: " + ", ".join(f"{r['Title']}{' (updated)' if i in updated else ''}" for r, i in chunk))
        out.append("")
    else:
        out += ["Nothing to import: no prompt was added or changed in this release.", ""]
    if updated:
        out += [
            "## Updated prompts",
            "",
            "Microsoft does not document whether an import replaces a prompt with the same title. Delete the",
            "existing prompt first (or edit it in place to match `catalog.csv`) so users do not see duplicates.",
            "",
        ]
    retired = ctx.changes.get("retired", [])
    if retired:
        out += ["## Remove these retired prompts by hand", ""] + [f"- {a}" for a in retired] + [""]
    out += [
        "## Check before the first import",
        "",
        f"`Locale` ({ctx.settings['locale']}), `Task Type` ({ctx.settings['task_type']}) and `Products` ({ctx.settings['products']})",
        "must match the values in your tenant's `prompt-import-template.csv`; Microsoft does not publish them.",
        "",
        "## After importing",
        "",
        "Export the prompts from the same page and run:",
        "",
        "```",
        f"aiam verify --release <release-dir> --destination {NAME} --export <exported.csv>",
        "```",
        "",
        f"`catalog.csv` is the full approved state ({len(titles)} prompts) used for verification and drift checks; do not import it again.",
    ]
    return "\n".join(out) + "\n"


def plan(release: "Release", options: dict[str, Any]) -> Plan:
    changes = release.changes(NAME)
    pending = set(changes.get("added", [])) | set(changes.get("updated", []))
    result = Plan(NAME)
    for a in release.assets_for(NAME):
        if a["id"] in pending:
            action = "add" if a["id"] in changes.get("added", []) else "update"
            result.items.append(PlanItem(a["id"], action, f"admin imports '{a['title']}' from the release CSV", a["version"]))
        else:
            result.items.append(PlanItem(a["id"], "unchanged", "", a["version"]))
    for asset_id in changes.get("retired", []):
        result.items.append(PlanItem(asset_id, "manual", "retired: admin removes it in Copilot > Prompts"))
    result.notes.append("No Microsoft API exists for organisational prompts; the import is a manual admin step (see IMPORT.md).")
    return result


def apply(release: "Release", plan_: Plan, options: dict[str, Any]) -> dict[str, Any]:
    files = [a["path"] for a in release.artifacts_for(NAME) if Path(a["path"]).name.startswith("import-")]
    return {
        "status": "awaiting-admin-import" if files else "unchanged",
        "import_files": files,
        "instructions": INSTRUCTIONS,
        "note": "Hand the import files to an AI Administrator; run `aiam verify` with their export once imported.",
    }


def compare(release: "Release", export_path: Path) -> dict[str, list]:
    exported = {r["Title"].strip().casefold(): r for r in read_csv(export_path)}
    expected = {a["title"].strip().casefold(): a for a in release.assets_for(NAME)}
    approved_rows = {r["Title"].strip().casefold(): r for r in read_csv(release.artifact_path(CATALOG))}
    modified, missing = [], []
    for key, a in expected.items():
        got = exported.get(key)
        want = approved_rows.get(key, {})
        if got is None:
            missing.append(a["id"])
            continue
        diffs = [col for col in ("Prompt Text", "Display Prompt") if _norm(got.get(col, "")) != _norm(want.get(col, ""))]
        if diffs:
            modified.append({"asset": a["id"], "title": a["title"], "columns": diffs, "exported": got})
    unmanaged = sorted(r["Title"] for k, r in exported.items() if k not in expected)
    return {"modified": modified, "missing": missing, "unmanaged": unmanaged}


def verify(release: "Release", options: dict[str, Any]) -> Check:
    export = options.get("export")
    if not export:
        return Check(NAME, False, "awaiting-admin-import", ["Provide --export with the CSV exported from Copilot > Prompts after the import."])
    diff = compare(release, Path(export))
    details = [f"missing: {a}" for a in diff["missing"]] + [f"modified: {m['asset']} ({', '.join(m['columns'])})" for m in diff["modified"]]
    ok = not diff["missing"] and not diff["modified"]
    if ok:
        details.append(f"All {len(release.assets_for(NAME))} approved prompts are published with the released text.")
    return Check(NAME, ok, "verified" if ok else "mismatch", details, diff)


def drift(release: "Release", options: dict[str, Any]) -> Check:
    export = options.get("export")
    if not export:
        raise DestinationError("--export is required: the CSV exported from Copilot > Prompts")
    diff = compare(release, Path(export))
    details = (
        [f"modified in production: {m['asset']} ({', '.join(m['columns'])})" for m in diff["modified"]]
        + [f"missing from production: {a}" for a in diff["missing"]]
        + [f"unmanaged prompt (not in the library): {t}" for t in diff["unmanaged"]]
    )
    ok = not details
    return Check(NAME, ok, "in-sync" if ok else "drift", details, diff)
