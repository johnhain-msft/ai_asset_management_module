"""Behavioral coverage for the ported guard, using real files and disposable Git objects.

Every digest and term here is synthetic: the probe builds its denylists at test time from an invented term, and no test reads a
real denylist."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PROBE = REPO / "tests" / "fixtures" / "leak-guard" / "probe.mjs"


def guard_case(name: str, tmp_path: Path) -> dict:
    guard = Path(os.environ.get("AIAM_QA_GUARD_ROOT", REPO / "tools" / "leak-guard"))
    proc = subprocess.run(
        ["node", str(PROBE), name, str(tmp_path / "repo"), str(guard)],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=dict(os.environ),
        timeout=90,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def test_digest_normalization_glue_boundaries_and_cache(tmp_path):
    result = guard_case("digest-normalization", tmp_path)
    assert all(any(hit["id"] == "d01" for hit in hits) for hits in result["hits"])
    assert result["cached"][0]["id"] == "d01"
    assert result["normalized"] == ["marigold", "bay"]
    assert result["tooNarrow"] == []
    assert result["wideEnough"]
    assert result["longHex"] == []
    assert result["changedLength"] == [{"id": "d01", "category": "other", "start": 0, "end": 4}]
    assert result["blank"] == []
    assert result["split"] and result["notCrossing"] == []


def test_denylist_schema_and_empty_fail_closed(tmp_path):
    result = guard_case("denylist-contract", tmp_path)
    assert result["prefix"] == "sdlc-leak-v1:"
    assert result["maxWindow"] == 8 and result["ids"] == ["d01"]
    assert all(len(key) == 64 and int(key, 16) >= 0 for key in result["keys"])
    assert result["emptyRejected"] and result["emptyLoadRejected"]
    assert result["developmentEmpty"] == 0
    assert result["invalidWindowRejected"]
    assert result["duplicateIdRejected"] and result["unexpectedFieldRejected"]


def test_decoding_two_layers_unicode_and_invalid_sequences(tmp_path):
    result = guard_case("decode-layers", tmp_path)
    for key in ("percent", "twice", "escapes", "entities"):
        assert result[key][-1] == "marigold-bay"
    assert len(result["twice"]) == 2
    assert result["combined"] == ["M"]
    assert result["unicode"] == ["😀"]
    assert result["invalidPercent"] == ["%FFA"]
    assert result["invalidCodepoint"] == result["invalidEntity"] == result["ordinary"] == []


def test_generic_rules_positive_and_exempt_controls(tmp_path):
    result = guard_case("generic-rules", tmp_path)
    for vector in result["found"]:
        hits = [hit for hit in vector["hits"] if hit["rule"] == vector["expected"]]
        assert hits, vector["expected"]
        assert all(hit["kind"] == "hard" and hit["end"] > hit["start"] for hit in hits)
        assert all(set(hit) == {"rule", "kind", "start", "end"} for hit in hits)
    assert all(hits == [] for hits in result["safe"])
    assert result["pathOnly"] == []
    assert result["soft"][0]["kind"] == "soft"


def test_allowlist_protects_shipping_paths_and_exact_scope(tmp_path):
    result = guard_case("allow-protected", tmp_path)
    assert all(result["protected"])
    assert result["allowedMetadata"][0]["scope"] == "history"
    assert result["allowedGeneric"][0]["scope"] == "tree"
    for key in ("unknownId", "mixed", "duplicate", "wildcard", "traversal", "reportOnly"):
        assert result[key], key


def test_line_waivers_and_staleness_are_not_broad_exemptions(tmp_path):
    result = guard_case("allow-lines-stale", tmp_path)
    assert [hit["line"] for hit in result["narrow"]["failing"]] == [2]
    assert result["narrow"]["stale"] == []
    assert result["unusedLine"]["stale"][0]["unusedLines"] == [3]
    assert len(result["unusedPath"]["stale"]) == 1
    assert result["otherScope"]["stale"] == []
    assert result["secretNeedsLines"] and result["historyRejectsLines"]


def test_tree_uses_tracked_worktree_bytes_and_repeatable_results(tmp_path):
    result = guard_case("tree-tracked-worktree", tmp_path)
    assert result["head"] == "ordinary text"
    assert result["clean"]["failing"] == []
    assert [hit["path"] for hit in result["dirty"]["failing"]] == ["tracked.md"]
    assert result["dirty"]["findings"] == result["repeated"]["findings"]
    assert result["restored"]["failing"] == []
    assert result["missing"]["missing"] == 1


def test_paths_and_fixture_digest_leaks_are_scanned(tmp_path):
    result = guard_case("tree-path-fixtures", tmp_path)
    assert any(hit["line"] == 0 and hit["key"] == "digest:d01" for hit in result["failing"])
    fixture = [hit for hit in result["findings"] if hit["path"].startswith("tests/fixtures/")]
    assert fixture and all(hit["rule"] == "digest" for hit in fixture)
    assert any(hit["rule"] == "microsoft-email" and hit["path"] == "docs/vector.txt" for hit in result["failing"])


def test_wrapped_encoded_and_oversized_lines_are_scanned(tmp_path):
    result = guard_case("tree-boundaries", tmp_path)
    hits = result["failing"]
    assert any(hit["path"] == "split.txt" and hit["line"] == 2 and hit["id"] == "d01" for hit in hits)
    assert not any(hit["path"] == "blank-wall.txt" for hit in hits)
    assert len([hit for hit in hits if hit["path"] == "whole.txt"]) == 1
    assert any(hit["path"] == "generic-wrap.txt" and hit["rule"] == "microsoft-email" for hit in hits)
    assert any(hit["path"] == "encoded.txt" and hit["id"] == "d01" for hit in hits)
    assert any(hit["path"] == "long-line.txt" and hit["id"] == "d01" for hit in hits)


def test_utf_boms_and_binary_strings_cannot_hide_terms(tmp_path):
    result = guard_case("binary-encodings", tmp_path)
    assert result["decoded"] == ["marigold-bay"] * 3
    assert "marigold-bay" in result["strings"]
    assert result["binary"] is None and result["empty"] == []
    assert result["result"]["binary"] == 2
    assert {hit["path"] for hit in result["result"]["failing"]} == {
        "le.txt", "be.txt", "utf8.txt", "ascii.bin", "utf16.bin",
    }


def test_history_detects_removed_text_paths_and_binary_blobs(tmp_path):
    result = guard_case("history-deleted-text-binary", tmp_path)
    assert result["tree"]["failing"] == []
    history = result["history"]
    assert history["commits"] == 2
    assert {hit["side"] for hit in history["failing"] if "side" in hit} == {"added", "removed"}
    assert any(hit["line"] == 0 for hit in history["failing"])
    assert {hit["commit"] for hit in history["failing"] if hit["path"] == "payload.bin"} == {
        result["first"], result["second"],
    }
    assert any(hit["line"] == 2 for hit in history["failing"] if hit["path"].endswith(".txt"))


def test_history_includes_commits_on_non_head_refs(tmp_path):
    result = guard_case("history-all-refs", tmp_path)
    assert result["tree"]["failing"] == []
    assert any(hit["commit"] == result["feature"] and hit["path"] == "other-branch.txt" for hit in result["history"]["failing"])


def test_identity_waiver_contains_only_the_identity_span(tmp_path):
    result = guard_case("history-identity-containment", tmp_path)
    assert result["accepted"]["failing"] == result["accepted"]["stale"] == []
    failures = result["rejected"]["failing"]
    assert any(hit["path"] == "commit:subject" and hit["id"] == "d02" for hit in failures)
    assert any(hit["path"] == "commit:body" and hit["id"] == "d02" for hit in failures)
    assert any(hit["path"] == "commit:author" and hit["id"] == "d02" for hit in failures)
    assert not any(hit["id"] == "d01" for hit in failures)


def test_lightweight_and_nested_annotated_tag_metadata(tmp_path):
    result = guard_case("history-tags", tmp_path)
    assert result["lightweight"]["tags"] == 0
    assert len(result["lightweight"]["stale"]) == 1
    assert any(hit["path"] == "tag:name" for hit in result["lightweight"]["failing"])
    assert result["annotated"]["tags"] == 2
    assert result["annotated"]["stale"] == []
    assert any(hit["path"] == "tag:message" for hit in result["annotated"]["failing"])
    assert any(hit["path"] == "tag:tagger" and hit["status"] == "allowed" for hit in result["annotated"]["findings"])


def test_history_message_text_after_a_unit_separator_is_still_scanned(tmp_path):
    # Git keeps U+001F in a commit message; the scanner once split its log on it and dropped the text that followed.
    result = guard_case("history-message-framing", tmp_path)
    assert result["stored"]
    for scan in (result["control"], result["history"]):
        assert scan["commits"] == 1
        assert [(hit["path"], hit["line"], hit["id"]) for hit in scan["failing"]] == [("commit:body", 1, "d01")]
    assert result["cli"]["code"] == 1
    assert "commit:body:1:" in result["cli"]["stdout"] and "rule=digest" in result["cli"]["stdout"]


def test_multiline_commit_framing_keeps_body_lines_and_following_diffs(tmp_path):
    result = guard_case("history-multiline-framing", tmp_path)
    assert result["stored"] and result["emptyBody"]
    history = result["history"]
    assert history["commits"] == 3 and history["stale"] == []
    failures = history["failing"]
    body_hits = {(hit["commit"], hit["line"], hit["id"]) for hit in failures if hit["path"] == "commit:body"}
    assert body_hits == {(result["changed"], 3, "d01"), (result["changed"], 6, "d01")}
    patch_hits = {
        (hit["commit"], hit["side"], hit["line"], hit["id"])
        for hit in failures if hit["path"] == "docs/public.txt"
    }
    assert patch_hits == {(result["changed"], "added", 1, "d01"), (result["empty"], "removed", 1, "d01")}
    assert len(failures) == 4
    assert not any(hit["commit"] == result["baseline"] for hit in failures)


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("subject", {("commit:subject", 1, "d01")}),
        ("body", {("commit:body", 1, "d01")}),
        ("identity", {("commit:author", 1, "d01"), ("commit:committer", 1, "d01")}),
    ],
)
def test_history_fields_stay_put_around_control_characters_that_git_keeps(tmp_path, field, expected):
    result = guard_case(f"history-control-{field}", tmp_path)
    assert [entry["label"] for entry in result["found"]] == ["U+001D", "U+001E", "U+001F"]
    failing = result["history"]["failing"]
    for entry in result["found"]:
        assert entry["stored"], entry
        found = {(hit["path"], hit["line"], hit["id"]) for hit in failing if hit["commit"] == entry["sha"]}
        assert found == expected, entry
    assert len(failing) == len(result["found"]) * len(expected)


def test_commit_records_are_delimited_by_nul_alone(tmp_path):
    result = guard_case("history-record-contract", tmp_path)
    names = ["sha", "author", "committer", "subject", "message"]
    assert result["plain"] == dict(zip(names, result["fields"], strict=True))
    # Every control character from U+0001 to U+001F stays in the field that holds it.
    assert result["controls"] == dict(zip(names, result["noisy"], strict=True))
    assert all("\u001f" in field and "\u001d" in field for field in result["noisy"])
    for malformed in ("shortRejected", "longRejected", "trailingRejected", "separatorRejected"):
        assert result[malformed], malformed


def test_cli_default_combined_report_and_stale_exit_codes(tmp_path):
    result = guard_case("cli-exit-modes", tmp_path)
    assert result["clean"]["code"] == 0
    assert result["dirty"]["code"] == 1
    assert "leak-guard tree:" in result["dirty"]["stdout"]
    assert "leak-guard history:" in result["dirty"]["stdout"]
    assert result["report"]["code"] == 0 and "digest" in result["report"]["stdout"]
    assert [item["code"] for item in result["concurrent"]] == [1, 1]
    assert result["concurrent"][0]["stdout"] == result["concurrent"][1]["stdout"]
    assert result["stale"]["code"] == 1 and "waived nothing" in result["stale"]["stdout"]


def test_cli_usage_corrupt_empty_config_and_real_git_error(tmp_path):
    result = guard_case("cli-configuration-errors", tmp_path)
    assert result["help"]["code"] == 0
    for key in ("unknown", "missingValue", "missingRoot", "nonGitHistory", "empty", "malformed"):
        assert result[key]["code"] == 2, key
        assert result[key]["stderr"], key


def test_cli_findings_redact_matched_paths_and_content(tmp_path):
    result = guard_case("cli-redaction", tmp_path)
    assert result["code"] == 1
    assert result["term"] not in result["stdout"] + result["stderr"]
    assert "@microsoft.com" not in result["stdout"] + result["stderr"]
    assert "rule=digest" in result["stdout"] and "*" in result["stdout"]


def directory_rows(report: str) -> list[str]:
    """The labels of the top-level directory table that a --report run prints."""
    lines = report.splitlines()
    rows = []
    for line in lines[lines.index("findings by top-level directory (allowed findings excluded):") + 1 :]:
        if not line.strip():
            break
        rows.append(re.split(r"(?=[a-z][a-z-]*=\d)", line, maxsplit=1)[0].strip())
    return rows


def test_report_masks_a_top_level_directory_that_the_denylist_names(tmp_path):
    result = guard_case("cli-report-redaction", tmp_path)
    assert result["code"] == 0 and result["stderr"] == ""
    assert result["term"] not in result["stdout"]
    assert directory_rows(result["stdout"]) == ["*" * len(result["term"])]
    assert "digest" in result["stdout"]


def test_report_masks_directory_names_cut_by_a_separator_in_every_mode(tmp_path):
    result = guard_case("cli-report-directories", tmp_path)
    for mode in ("tree", "history"):
        report = result[mode]
        assert report["code"] == 0 and report["stderr"] == "", mode
        assert not re.search(r"marigold|\bbay\b", report["stdout"]), mode
        # The whole name, the part of a name that is before the separator that cuts it, and a directory that no list names.
        assert sorted(directory_rows(report["stdout"])) == sorted(["*" * len(result["term"]), "*" * len("marigold"), "docs"]), mode
        assert "microsoft-email=1" in report["stdout"] and "digest=1" in report["stdout"], mode


def test_report_redaction_keeps_counts_and_excludes_allowed_directories(tmp_path):
    result = guard_case("report-summary-accounting", tmp_path)
    report = result["report"]
    assert report["code"] == 0 and report["stderr"] == ""
    assert all(label not in report["stdout"] for label in result["sensitiveLabels"])
    first, second, generic = result["sensitiveLabels"]
    assert len(first) == len(second)
    assert result["directoryCounts"] == {
        "*" * len(first): {"digest": 2},
        "*" * len(generic): {"microsoft-email": 1},
        "(root)": {"digest": 1},
    }
    assert sorted(directory_rows(report["stdout"])) == sorted(result["directoryCounts"])
    assert sorted(result["unmaskedDirectories"]) == sorted([first, second, generic, "(root)"])
    assert result["digestRow"] == {"fail": 3, "allowed": 1, "files": 3, "lines": 3}
    assert result["stale"] == []


PUBLIC_LINE = "leak-guard: profile=public (generic rules only; no digest denylist)"
PRIVATE_LINE = "leak-guard: profile=private (denylist: 1 digests)"


def leaks(text: str, digest: str, size: int = 12) -> bool:
    """True when `text` holds `size` consecutive characters of `digest`, in either case."""
    lowered = text.lower()
    return any(digest[at : at + size] in lowered for at in range(len(digest) - size + 1))


def test_public_profile_runs_the_generic_rules_and_ignores_synthetic_terms(tmp_path):
    result = guard_case("cli-profile-public", tmp_path)
    quiet = result["ignoresTerms"]
    assert quiet["code"] == 0 and quiet["stderr"] == ""
    assert quiet["stdout"].splitlines()[0] == PUBLIC_LINE
    assert "leak-guard tree: 0 failing finding(s)" in quiet["stdout"]
    assert "leak-guard history: 0 failing finding(s)" in quiet["stdout"]
    assert result["term"] not in quiet["stdout"]
    # The same tree is a finding for the private profile, so the public run ignores the term rather than missing it.
    control = result["privateControl"]
    assert control["code"] == 1 and control["stdout"].splitlines()[0] == PRIVATE_LINE
    assert "term.txt:1:1-12 rule=digest id=d01" in control["stdout"]
    # The generic rules still run, over the tree and over the history.
    generic = result["generic"]
    assert generic["code"] == 1 and generic["stdout"].splitlines()[0] == PUBLIC_LINE
    assert generic["stdout"].count("rule=microsoft-email") == 2
    assert "rule=digest" not in generic["stdout"]
    assert result["report"]["code"] == 0 and result["report"]["stdout"].splitlines()[0] == PUBLIC_LINE


def test_public_profile_refuses_a_denylist_a_digest_waiver_and_unclear_arguments(tmp_path):
    result = guard_case("cli-profile-public-rejections", tmp_path)
    for key in ("withDenylist", "digestWaiver", "exposureWaiver", "unknownProfile", "profileTwice", "profileWithoutValue"):
        assert result[key]["code"] == 2, key
        assert result[key]["stdout"] == "", key
        assert result[key]["stderr"], key
    assert "--denylist cannot be used with --profile public" in result["withDenylist"]["stderr"]
    assert "waives a digest rule, but no denylist is loaded" in result["digestWaiver"]["stderr"]
    assert "digest-exposure" in result["exposureWaiver"]["stderr"]
    assert "--profile must be public or private" in result["unknownProfile"]["stderr"]


def test_private_profile_needs_a_denylist_and_a_bare_invocation_fails_closed(tmp_path):
    result = guard_case("cli-profile-private", tmp_path)
    for key in ("withoutDenylist", "bare", "legacy"):
        assert result[key]["code"] == 2, key
        assert result[key]["stdout"] == "", key
        assert "--profile public" in result[key]["stderr"], key
    # Without --profile the profile is private: that is what makes the old bare invocation fail closed.
    assert "(the default" in result["bare"]["stderr"] and "(the default" in result["legacy"]["stderr"]
    assert result["denylistTwice"]["code"] == 2
    explicit, implicit = result["explicit"], result["implicit"]
    assert implicit == explicit
    assert explicit["code"] == 1 and explicit["stdout"].splitlines()[0] == PRIVATE_LINE
    assert "term.txt:1:1-12 rule=digest id=d01 category=repo" in explicit["stdout"]


def test_private_profile_refuses_a_denylist_that_is_inside_the_root(tmp_path):
    result = guard_case("cli-private-denylist-location", tmp_path)
    refused = ["inside", "insideExplicit", "relative"]
    if sys.platform == "win32":
        # A path that is the same file in another case is the same file.
        assert result["caseVariant"] is not None
    refused += [key for key in ("caseVariant", "linked") if result[key] is not None]
    for key in refused:
        assert result[key]["code"] == 2, key
        assert result[key]["stdout"] == "", key
        assert "outside --root" in result[key]["stderr"], key
    assert result["missing"]["code"] == 2 and "cannot read the denylist file" in result["missing"]["stderr"]
    # A denylist outside the root is accepted. The root of this run holds a copy of the denylist, which the digest-exposure rule reports.
    outside = result["outside"]
    assert outside["stderr"] == "" and outside["stdout"].splitlines()[0] == PRIVATE_LINE
    assert "tools/inside/deny.json:1 rule=digest-exposure id=d01" in outside["stdout"]


def test_private_profile_rejects_an_empty_denylist_even_when_the_old_override_is_set(tmp_path):
    result = guard_case("cli-private-empty-denylist", tmp_path)
    for key in ("plain", "withOverride", "explicitWithOverride"):
        assert result[key]["code"] == 2, key
        assert result[key]["stdout"] == "", key
        assert "denylist is empty" in result[key]["stderr"], key
    # The variable does nothing in the library either; only the explicit option of a unit test allows an empty list.
    assert result["library"] is True
    assert result["unitOption"] == 0


def test_denylist_errors_never_quote_a_digest(tmp_path):
    result = guard_case("cli-private-denylist-errors", tmp_path)
    digest = result["digest"]
    for key in ("corrupt", "notAnObject", "extraKey", "noId", "badKey"):
        run = result[key]
        assert run["code"] == 2 and run["stdout"] == "", key
        assert run["stderr"].startswith("leak-guard: denylist: "), key
        # Not even a short stretch of the digest is in a message: an entry is named by its place in the file.
        assert not leaks(run["stderr"], digest, size=8), key
    assert "not valid JSON" in result["corrupt"]["stderr"]
    assert "digests entry 1 must be an object" in result["notAnObject"]["stderr"]


def test_digest_exposure_finds_digests_in_files_paths_decoded_text_binaries_and_fixtures(tmp_path):
    result = guard_case("digest-exposure-tree", tmp_path)
    stretch = result["stretch"]
    failing = result["result"]["failing"]
    assert {hit["rule"] for hit in failing} == {"digest-exposure"}
    assert all(hit["id"] == "d01" and hit["kind"] == "hard" and "category" not in hit for hit in failing)
    # A whole digest is one finding, whatever its windows; 11 characters of it and another hexadecimal string are none.
    assert sorted((hit["path"], hit["line"]) for hit in failing) == sorted([
        ("docs/full.txt", 1), ("docs/part.txt", 1), ("docs/upper.txt", 1), ("docs/glued.txt", 1),
        (f"docs/{stretch}.txt", 0), ("docs/entities.txt", 1), ("docs/percent.txt", 1), ("docs/blob.bin", 1),
        ("tests/fixtures/leak-guard/vector.txt", 1),
    ])
    columns = {hit["path"]: (hit["start"], hit["end"]) for hit in failing if hit["line"] == 1}
    assert columns["docs/full.txt"] == (8, 71) and columns["docs/glued.txt"] == (11, 74)
    assert columns["docs/part.txt"] == columns["docs/upper.txt"] == (10, 21)
    assert result["withoutDenylist"]["failing"] == []
    hits = result["hits"]
    assert hits["whole"] == [{"id": "d01", "start": 0, "end": 64}]
    assert hits["stretch"] == [{"id": "d01", "start": 1, "end": 13}]
    assert hits["eleven"] == []
    assert hits["twice"] == [{"id": "d01", "start": 0, "end": 12}, {"id": "d01", "start": 17, "end": 29}]
    assert hits["fullWidth"] == [{"id": "d01", "start": 0, "end": 12}]


def test_digest_exposure_in_history_covers_messages_identities_tags_and_removed_lines(tmp_path):
    result = guard_case("digest-exposure-history", tmp_path)
    failing = result["history"]["failing"]
    assert {(hit["rule"], hit["id"]) for hit in failing} == {("digest-exposure", "d01")}
    assert {
        (hit["path"], hit.get("side"), hit["commit"]) for hit in failing if "commit" in hit
    } == {
        ("commit:body", None, result["body"]),
        ("commit:subject", None, result["subject"]),
        ("commit:author", None, result["identity"]),
        ("commit:committer", None, result["identity"]),
        ("docs/removed.txt", "added", result["added"]),
        ("docs/removed.txt", "removed", result["removed"]),
    }
    assert {hit["path"] for hit in failing if "tag" in hit} == {"tag:name", "tag:tagger", "tag:message"}
    assert not any(hit.get("commit") == result["baseline"] for hit in failing)


def test_digest_exposure_finds_a_digest_that_a_line_break_cuts(tmp_path):
    result = guard_case("digest-exposure-lines", tmp_path)
    failing = result["result"]["failing"]
    assert {(hit["rule"], hit["id"]) for hit in failing} == {("digest-exposure", "d01")}
    # A digest wrapped over two lines is one finding on each line (each holds a window of it), not a third for the break; a stretch that the
    # break cuts in two, whatever the line ending, is one finding on the second line; 11 characters, or a blank line between, are none.
    assert sorted((hit["path"], hit["line"]) for hit in failing) == [
        ("docs/crlf.txt", 2), ("docs/split.txt", 2), ("docs/wrapped.txt", 1), ("docs/wrapped.txt", 2),
    ]
    history = result["history"]["failing"]
    assert [(hit["path"], hit["line"], hit["commit"], hit["id"]) for hit in history] == [("commit:body", 2, result["body"], "d01")]
    assert result["across"] == {"split": ["d01"], "whole": [], "eleven": [], "empty": []}


def test_digest_exposure_output_never_contains_the_hex(tmp_path):
    result = guard_case("digest-exposure-cli", tmp_path)
    digest, stretch = result["digest"], result["stretch"]
    assert [result[key]["code"] for key in ("tree", "history", "report", "real")] == [1, 1, 0, 1]
    for key in ("tree", "history", "report", "real"):
        output = result[key]["stdout"] + result[key]["stderr"]
        assert not leaks(output, digest), key
        assert stretch not in output.lower(), key
        assert "digest-exposure" in output, key
    masked = "docs/" + "*" * len(stretch) + ".txt"
    tree = result["tree"]["stdout"].splitlines()
    assert f"{masked}:0 rule=digest-exposure id=d01" in tree
    assert f"{masked}:1 rule=digest-exposure id=d01" in tree
    assert "docs/percent.txt:1 rule=digest-exposure id=d01" in tree
    # A finding is a path, a line, an id and the rule (and which commit or tag): no columns and no category.
    shape = re.compile(r"\S+:\d+ rule=digest-exposure id=d\d+(?: commit=[0-9a-f]+| tag=[0-9a-f]+| side=\w+)*")
    for key in ("tree", "history"):
        lines = [line for line in result[key]["stdout"].splitlines() if "rule=digest-exposure" in line]
        assert lines and all(shape.fullmatch(line) for line in lines), key
    assert re.search(r"^digest-exposure\s+hard\s+3\s", result["report"]["stdout"], re.MULTILINE)


def test_digest_exposure_cannot_be_waived(tmp_path):
    result = guard_case("digest-exposure-unwaivable", tmp_path)
    assert result["fileWaiverRejected"] and result["historyWaiverRejected"]
    for key in ("termWaived", "handBuilt"):
        exposures = [hit for hit in result[key]["failing"] if hit["rule"] == "digest-exposure"]
        assert [(hit["path"], hit["id"], hit["status"]) for hit in exposures] == [("docs/leak.txt", "d01", "fail")], key
    # A waiver of the term on the same line works, and leaves the digest next to it a failure.
    assert [hit["status"] for hit in result["termWaived"]["findings"] if hit["rule"] == "digest"] == ["allowed"]
    assert [hit["status"] for hit in result["handBuilt"]["findings"] if hit["rule"] == "digest"] == ["fail"]
    assert result["cli"]["code"] == 2
    assert "waives digest-exposure, which is never waived" in result["cli"]["stderr"]


def test_allow_files_are_repeatable_merged_and_checked_for_duplicates_and_stale_entries(tmp_path):
    result = guard_case("cli-allow-files", tmp_path)
    assert result["merged"]["code"] == 0 and "2 allowed, 0 stale allow entries" in result["merged"]["stdout"]
    # Exactly the files given: naming only the first leaves the entry of the second unused.
    assert result["onlyFirst"]["code"] == 1 and "b.txt:1:1-36 rule=guid" in result["onlyFirst"]["stdout"]
    for key in ("duplicate", "sameFileTwice"):
        assert result[key]["code"] == 2, key
        assert result[key]["stdout"] == "", key
        assert "repeats a rule and path that --allow #1 (first.json): entry 1 already waives" in result[key]["stderr"], key
    assert "--allow #2 (duplicate.json): entry 1" in result["duplicate"]["stderr"]
    # An entry that waives nothing is reported whichever file it is in, and names that file.
    for key, label in (("stale", "--allow #3 (unused.json)"), ("staleFirst", "--allow #1 (unused.json)")):
        stale = result[key]
        assert stale["code"] == 1, key
        assert f"{label}: entry 1 (rule=guid paths=absent.txt) waived nothing: remove it" in stale["stdout"], key
        assert "2 allowed, 1 stale allow entry" in stale["stdout"], key
    assert result["missingFile"]["code"] == 2 and "cannot read --allow #2 (absent.json)" in result["missingFile"]["stderr"]
    # With no --allow the file of the scanned repository is the default, and naming a file replaces it.
    assert result["noAllowFile"]["code"] == 2 and "give --allow <file>" in result["noAllowFile"]["stderr"]
    assert result["defaultFile"]["code"] == 0 and "2 allowed, 0 stale allow entries" in result["defaultFile"]["stdout"]
    assert result["defaultReplaced"]["code"] == 1 and "b.txt:1:1-36 rule=guid" in result["defaultReplaced"]["stdout"]


def test_digest_waivers_may_not_come_from_an_allow_file_inside_the_root(tmp_path):
    result = guard_case("cli-allow-digest-location", tmp_path)
    accepted = result["accepted"]
    assert accepted["code"] == 0 and "1 allowed, 0 stale allow entries" in accepted["stdout"]
    refused = ["inRootDefault", "inRootExplicit", "inRootWithOutside"]
    if sys.platform == "win32":
        assert result["inRootCaseVariant"] is not None
    refused += [key for key in ("inRootCaseVariant",) if result[key] is not None]
    for key in refused:
        assert result[key]["code"] == 2, key
        assert result[key]["stdout"] == "", key
        assert "lies inside --root and waives a digest rule" in result[key]["stderr"], key
    # The generic entries of the repository's own allow file are untouched by this.
    assert result["inRootGeneric"]["code"] == 0 and "2 allowed, 0 stale allow entries" in result["inRootGeneric"]["stdout"]
