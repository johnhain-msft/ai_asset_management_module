// Executable fixtures for the Python test suite. Only invented terms and identities are used.
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const [name, root, guard] = process.argv.slice(2);
fs.mkdirSync(root, { recursive: true });
const [scan, digest, decode, rules] = await Promise.all(
  ["scan", "digest", "decode", "rules"].map((module) => import(pathToFileURL(path.join(guard, `${module}.mjs`)))),
);
const TERM = "marigold-bay";
const document = (terms = [[TERM, "repo"]], maxWindow = 8) => ({
  version: 1,
  prefix: "sdlc-leak-v1:",
  maxWindow,
  digests: Object.fromEntries(terms.map(([term, category], index) => [
    digest.digestOfTerm(term), { id: `d${String(index + 1).padStart(2, "0")}`, category },
  ])),
});
const deny = (terms, maxWindow) => digest.parseDenylist(document(terms, maxWindow));
const write = (relative, contents) => {
  const target = path.join(root, relative);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, contents);
  return target;
};
const git = (...args) => execFileSync(
  "git", ["--no-pager", "-c", "maintenance.auto=false", "-c", "core.autocrlf=false", ...args],
  { cwd: root, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"], windowsHide: true },
).trim();
const init = (identity = "Synthetic Maintainer") => {
  const template = path.join(path.dirname(root), "empty-template");
  fs.mkdirSync(template, { recursive: true });
  git("init", "-q", "-b", "main", `--template=${template}`);
  git("config", "user.name", identity);
  git("config", "user.email", "ci@example.com");
  git("config", "core.autocrlf", "false");
};
const commit = (subject = "fixture", body) => {
  git("add", "--all");
  git("commit", "--allow-empty", "-q", "-m", subject, ...(body === undefined ? [] : ["-m", body]));
  return git("rev-parse", "HEAD");
};
const allow = (entries, denylist) => scan.parseAllow({ version: 1, entries }, { denylist });
const waiver = (rule, paths, extra = {}) => ({ rule, paths, reason: "Synthetic fixture exception", ...extra });
const rejected = (callback) => {
  try {
    callback();
    return false;
  } catch {
    return true;
  }
};
const inspect = (result) => ({
  ...result, root: undefined,
  failing: result.findings.filter((finding) => finding.status === "fail"),
});
const settings = (contents = document(), entries = []) => {
  const folder = path.join(path.dirname(root), "settings");
  fs.mkdirSync(folder, { recursive: true });
  const denylist = path.join(folder, "deny.json");
  const exceptions = path.join(folder, "allow.json");
  fs.writeFileSync(denylist, typeof contents === "string" ? contents : JSON.stringify(contents));
  fs.writeFileSync(exceptions, JSON.stringify({ version: 1, entries }));
  return ["--root", root, "--denylist", denylist, "--allow", exceptions];
};
const invoke = async (args) => {
  let stdout = "";
  let stderr = "";
  const code = await scan.main(args, {
    stdout: { write: (value) => { stdout += value; } },
    stderr: { write: (value) => { stderr += value; } },
  });
  return { code, stdout, stderr };
};
// A real process, so that the exit code, the streams and the environment are those of the command line.
const cli = (args, env = {}) => {
  const done = spawnSync(process.execPath, [path.join(guard, "scan.mjs"), ...args], {
    encoding: "utf8", env: { ...process.env, ...env }, windowsHide: true, timeout: 60_000,
  });
  return { code: done.status, stdout: done.stdout, stderr: done.stderr };
};
const settingsFolder = () => {
  const folder = path.join(path.dirname(root), "settings");
  fs.mkdirSync(folder, { recursive: true });
  return folder;
};
const denyFile = (contents = document(), name = "deny.json") => {
  const file = path.join(settingsFolder(), name);
  fs.writeFileSync(file, typeof contents === "string" ? contents : JSON.stringify(contents));
  return file;
};
const allowFile = (entries = [], name = "allow.json") => {
  const file = path.join(settingsFolder(), name);
  fs.writeFileSync(file, JSON.stringify({ version: 1, entries }));
  return file;
};
// The digest of the synthetic term, 64 hexadecimal characters built here and never stored. A stretch of 12 of them is a leak; 11 are not.
const SYNTHETIC_DIGEST = Object.keys(document().digests)[0];
const STRETCH = SYNTHETIC_DIGEST.slice(9, 21);
const spelled = (characters, encode) => [...characters].map(encode).join("");

// The control characters that the log framing once used, put before the term in one field of a commit, which git keeps as it is: no field may move or end early.
const CONTROL_CHARACTERS = [["U+001D", "\u001d"], ["U+001E", "\u001e"], ["U+001F", "\u001f"]];
const controlCharacters = (field) => async () => {
  init();
  write("ordinary.txt", "ordinary text");
  commit("baseline");
  const creators = {
    subject: (text) => commit(text),
    body: (text) => commit("fixture", text),
    identity: (text) => {
      git("add", "--all");
      git("-c", `user.name=${text}`, "commit", "--allow-empty", "-q", "-m", "identity fixture");
      return git("rev-parse", "HEAD");
    },
  };
  const found = CONTROL_CHARACTERS.map(([label, character]) => {
    const text = `public-note${character}${TERM}`;
    const sha = creators[field](text);
    return { label, sha, stored: git("cat-file", "-p", sha).includes(text) };
  });
  return { field, found, history: inspect(await scan.scanHistory({ root, denylist: deny() })) };
};

const cases = {
  async "digest-normalization"() {
    const list = deny();
    const spellings = [
      TERM, "MARIGOLD_BAY", "MarigoldBayState", "xmarigoldbayz", "xmarigold-bayz",
      "ＭＡＲＩＧＯＬＤ－ＢＡＹ",
    ];
    const hits = spellings.map((text) => digest.digestHits(text, list));
    const first = digest.digestHits(TERM, list);
    first[0].id = "modified-copy";
    return {
      hits, cached: digest.digestHits(TERM, list),
      normalized: digest.tokens("ＭＡＲＩＧＯＬＤ－ＢＡＹ"),
      tooNarrow: digest.digestHits("marigold bay", deny(undefined, 1)),
      wideEnough: digest.digestHits("marigold bay", deny(undefined, 2)),
      longHex: digest.digestHits("0123456789abcdef".repeat(2), deny([["abcdef", "other"]])),
      changedLength: digest.digestHits("oﬃce", deny([["office", "other"]])),
      blank: digest.digestHits(" \t", list),
      split: digest.digestHits("marigoldbay", list, { split: 8 }),
      notCrossing: digest.digestHits("marigoldbay", list, { split: 0 }),
    };
  },
  async "denylist-contract"() {
    const valid = document();
    const parsed = digest.parseDenylist(valid);
    const empty = { ...valid, digests: {} };
    const file = write("empty.json", JSON.stringify(empty));
    return {
      prefix: parsed.prefix, maxWindow: parsed.maxWindow, ids: [...parsed.ids],
      keys: Object.keys(valid.digests),
      emptyRejected: rejected(() => digest.parseDenylist(empty)),
      emptyLoadRejected: rejected(() => digest.loadDenylist(file, { allowEmpty: false })),
      developmentEmpty: digest.loadDenylist(file, { allowEmpty: true }).byDigest.size,
      invalidWindowRejected: rejected(() => digest.parseDenylist({ ...valid, maxWindow: 17 })),
      duplicateIdRejected: rejected(() => digest.parseDenylist({
        ...valid, digests: { ...valid.digests, [digest.digestOfTerm("sable-otter")]: { id: "d01", category: "repo" } },
      })),
      unexpectedFieldRejected: rejected(() => digest.parseDenylist({ ...valid, plaintext: TERM })),
    };
  },
  async "decode-layers"() {
    const encoded = [...Buffer.from(TERM)].map((byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");
    const twice = encoded.replaceAll("%", "%25");
    const escapes = [...TERM].map((letter) => `\\u${letter.charCodeAt(0).toString(16).padStart(4, "0")}`).join("");
    const entities = [...TERM].map((letter) => `&#${letter.charCodeAt(0)};`).join("");
    return {
      percent: decode.decodedVariants(encoded),
      twice: decode.decodedVariants(twice),
      escapes: decode.decodedVariants(escapes),
      entities: decode.decodedVariants(entities),
      combined: decode.decodedVariants(String.raw`\x25` + "4d"),
      unicode: decode.decodedVariants(String.raw`\uD83D\uDE00`),
      invalidPercent: decode.decodedVariants("%FF%41"),
      invalidCodepoint: decode.decodedVariants(String.raw`\u{110000}`),
      invalidEntity: decode.decodedVariants("&#0;"),
      ordinary: decode.decodedVariants("ordinary text"),
    };
  },
  async "generic-rules"() {
    const vectors = [
      ["home-path-win", "C:\\" + String.raw`Users\personal-operator\project`],
      ["home-path-posix", "/home/" + "personal-operator/project"],
      ["microsoft-email", "qa.user@microsoft.com"],
      ["email-any", "qa.user@business.invalid"],
      ["internal-host", "https://team.sharepoint.com/site"],
      ["session-state-path", ".copilot/session-state/12345678-1234"],
      ["run-id-in-comment", "// workflow run 1234567890"],
      ["issue-or-pr-number", "PR #12"],
      ["plan-md-reference", "plan.md"],
      ["guid", "12345678-1234-4123-8123-123456789abc"],
      ["secret-shape", "ghp_" + "AbCdEf123".repeat(4)],
      ["lock-registry", '{"resolved":"https://private.invalid/package.tgz"}'],
    ];
    const found = vectors.map(([expected, text]) => ({
      expected, hits: rules.findRuleHits(text, { path: "package-lock.json" }),
    }));
    const safe = [
      "C:\\" + String.raw`Users\runneradmin\project`, "/home/" + "runner/project",
      "$HOME/.copilot/tool", "qa.user@example.com", "qa.user@users.noreply.github.com",
      "https://user:credential@github.com/repo", "logo@2x.png", "ghp_" + "A".repeat(36),
    ];
    return {
      found, safe: safe.map((text) => rules.findRuleHits(text)),
      pathOnly: rules.findRuleHits("// workflow run 1234567890", { isPath: true }),
      soft: rules.findRuleHits("AC12"),
    };
  },
  async "allow-protected"() {
    const list = deny();
    const prefixes = ["src/", "bin/", "schemas/", "prompts/", "examples/", "tests/"];
    return {
      protected: prefixes.map((prefix) => rejected(() => allow([waiver("digest:d01", [`${prefix}file.md`])], list))),
      allowedMetadata: allow([waiver("digest:d01", ["commit:author", "commit:committer"])], list),
      allowedGeneric: allow([waiver("guid", ["src/settings.py"])], list),
      unknownId: rejected(() => allow([waiver("digest:d99", ["README.md"])], list)),
      mixed: rejected(() => allow([waiver("digest:d01", ["commit:author", "README.md"])], list)),
      duplicate: rejected(() => allow([waiver("guid", ["README.md"]), waiver("guid", ["README.md"])], list)),
      wildcard: rejected(() => allow([waiver("guid", ["src/*.py"])], list)),
      traversal: rejected(() => allow([waiver("guid", ["../README.md"])], list)),
      reportOnly: rejected(() => allow([waiver("soft:spec-ac-reference", ["README.md"])], list)),
    };
  },
  async "allow-lines-stale"() {
    const list = deny();
    write("docs/identifier.md", `${TERM}\n${TERM}\n`);
    const narrow = allow([waiver("digest:d01", ["docs/identifier.md"], { lines: [1] })], list);
    const unusedLine = allow([waiver("digest:d01", ["docs/identifier.md"], { lines: [1, 3] })], list);
    const unusedPath = allow([waiver("guid", ["docs/absent.md"])], list);
    const historyOnly = allow([waiver("digest:d01", ["commit:author"])], list);
    return {
      narrow: inspect(scan.scanTree({ root, denylist: list, allow: narrow })),
      unusedLine: inspect(scan.scanTree({ root, denylist: list, allow: unusedLine })),
      unusedPath: inspect(scan.scanTree({ root, denylist: list, allow: unusedPath })),
      otherScope: inspect(scan.scanTree({ root, denylist: list, allow: historyOnly })),
      secretNeedsLines: rejected(() => allow([waiver("secret-shape", ["README.md"])], list)),
      historyRejectsLines: rejected(() => allow([waiver("digest:d01", ["commit:author"], { lines: [1] })], list)),
    };
  },
  async "tree-tracked-worktree"() {
    init();
    write("tracked.md", "ordinary text\n");
    commit();
    write("untracked.md", TERM);
    const clean = inspect(scan.scanTree({ root, denylist: deny() }));
    write("tracked.md", TERM);
    const dirty = inspect(scan.scanTree({ root, denylist: deny() }));
    const repeated = inspect(scan.scanTree({ root, denylist: deny() }));
    write("tracked.md", "ordinary text again\n");
    const restored = inspect(scan.scanTree({ root, denylist: deny() }));
    fs.unlinkSync(path.join(root, "tracked.md"));
    const missing = inspect(scan.scanTree({ root, denylist: deny() }));
    return { clean, dirty, repeated, restored, missing, head: git("show", "HEAD:tracked.md") };
  },
  async "tree-path-fixtures"() {
    write(`${TERM}/payload.txt`, "ordinary text");
    write("tests/fixtures/leak-guard/vector.txt", `qa.user@microsoft.com\n${TERM}`);
    write("docs/vector.txt", "qa.user@microsoft.com");
    return inspect(scan.scanTree({ root, denylist: deny() }));
  },
  async "tree-boundaries"() {
    write("split.txt", "marigold\r\nbay\r\n");
    write("blank-wall.txt", "marigold\n\nbay\n");
    write("whole.txt", `${TERM}\nordinary text\n`);
    write("generic-wrap.txt", "qa.user@micro-\nsoft.com\n");
    write("encoded.txt", [...Buffer.from(TERM)].map((byte) => `%${byte.toString(16)}`).join(""));
    write("long-line.txt", " ".repeat(20_000) + TERM);
    return inspect(scan.scanTree({ root, denylist: deny() }));
  },
  async "binary-encodings"() {
    const le = Buffer.from(TERM, "utf16le");
    const be = Buffer.from(le).swap16();
    write("le.txt", Buffer.concat([Buffer.from([0xff, 0xfe]), le]));
    write("be.txt", Buffer.concat([Buffer.from([0xfe, 0xff]), be]));
    write("utf8.txt", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(TERM)]));
    write("ascii.bin", Buffer.concat([Buffer.from([0, 1]), Buffer.from(TERM), Buffer.from([0, 2])]));
    write("utf16.bin", Buffer.concat([Buffer.from([0, 1]), le, Buffer.from([0, 2])]));
    return {
      result: inspect(scan.scanTree({ root, denylist: deny() })),
      decoded: [
        scan.decodeText(Buffer.concat([Buffer.from([0xff, 0xfe]), le])),
        scan.decodeText(Buffer.concat([Buffer.from([0xfe, 0xff]), be])),
        scan.decodeText(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(TERM)])),
      ],
      strings: scan.extractStrings(Buffer.concat([Buffer.from([0, 1]), Buffer.from(TERM), Buffer.from([0])])),
      empty: scan.extractStrings(Buffer.from([0, 1, 2])),
      binary: scan.decodeText(Buffer.from([0, 1, 2])),
    };
  },
  async "history-deleted-text-binary"() {
    init();
    write(`${TERM}.txt`, "marigold\nbay\n");
    write("payload.bin", Buffer.concat([Buffer.from([0, 1]), Buffer.from(TERM), Buffer.from([0])]));
    const first = commit("add fixtures");
    fs.unlinkSync(path.join(root, `${TERM}.txt`));
    fs.unlinkSync(path.join(root, "payload.bin"));
    const second = commit("remove fixtures");
    return {
      first, second, tree: inspect(scan.scanTree({ root, denylist: deny() })),
      history: inspect(await scan.scanHistory({ root, denylist: deny() })),
    };
  },
  async "history-all-refs"() {
    init();
    write("ordinary.txt", "ordinary text");
    commit();
    git("checkout", "-q", "-b", "feature");
    write("other-branch.txt", TERM);
    const feature = commit("branch fixture");
    git("checkout", "-q", "main");
    return {
      feature, tree: inspect(scan.scanTree({ root, denylist: deny() })),
      history: inspect(await scan.scanHistory({ root, denylist: deny() })),
    };
  },
  async "history-identity-containment"() {
    init("Marigold Maintainer");
    const list = deny([["marigold-maintainer", "handle"], ["marigold", "person"]]);
    write("ordinary.txt", "ordinary text");
    commit("ordinary");
    const entries = allow([waiver("digest:d01", ["commit:author", "commit:committer"])], list);
    const accepted = inspect(await scan.scanHistory({ root, denylist: list, allow: entries }));
    commit("marigold", "mari\ngold");
    git("config", "user.name", "Marigold Maintainer marigold");
    commit("outside the identity span");
    return {
      accepted,
      rejected: inspect(await scan.scanHistory({ root, denylist: list, allow: entries })),
    };
  },
  async "history-message-framing"() {
    init();
    write("ordinary.txt", "ordinary text");
    commit("metadata fixture", TERM);
    const control = inspect(await scan.scanHistory({ root, denylist: deny() }));
    const body = `public-note\u001f${TERM}`;
    git("commit", "--amend", "-q", "-m", "metadata fixture", "-m", body);
    return {
      control,
      stored: git("cat-file", "-p", "HEAD").includes(body),
      history: inspect(await scan.scanHistory({ root, denylist: deny() })),
      cli: await invoke([...settings(), "--history"]),
    };
  },
  async "history-multiline-framing"() {
    init();
    write("docs/public.txt", "ordinary text\n");
    const baseline = commit("baseline");
    const body = [
      "ordinary opening",
      "\u001e not a commit record",
      `+ public-note\u001f${TERM}`,
      "\u001d not a record ending",
      "marigold-",
      "bay",
    ].join("\n");
    write("docs/public.txt", `${TERM}\n`);
    const changed = commit("multiline message fixture", body);
    write("docs/public.txt", "ordinary text\n");
    const empty = commit("empty body fixture");
    return {
      baseline, changed, empty,
      stored: git("cat-file", "-p", changed).includes(body),
      emptyBody: git("show", "-s", "--format=%b", empty) === "",
      history: inspect(await scan.scanHistory({ root, denylist: deny() })),
    };
  },
  "history-control-subject": controlCharacters("subject"),
  "history-control-body": controlCharacters("body"),
  "history-control-identity": controlCharacters("identity"),
  async "history-record-contract"() {
    const fields = ["0123abcd", "A <a@example.com>", "B <b@example.com>", "subject", "body"];
    const noisy = fields.map((field) => `${field}${Array.from({ length: 31 }, (_, index) => String.fromCharCode(index + 1)).join("")}${field}`);
    const framed = (parts) => `\0${parts.join("\0")}\0`;
    return {
      fields, noisy,
      plain: scan.parseCommitRecord(framed(fields)),
      controls: scan.parseCommitRecord(framed(noisy)),
      shortRejected: rejected(() => scan.parseCommitRecord(framed(fields.slice(1)))),
      longRejected: rejected(() => scan.parseCommitRecord(framed([...fields, "extra"]))),
      trailingRejected: rejected(() => scan.parseCommitRecord(`${framed(fields)}text`)),
      separatorRejected: rejected(() => scan.parseCommitRecord(fields.join("\u001f"))),
    };
  },
  async "history-tags"() {
    init();
    write("ordinary.txt", "ordinary text");
    commit();
    git("tag", TERM);
    const list = deny();
    const entries = allow([waiver("digest:d01", ["tag:tagger"])], list);
    const lightweight = inspect(await scan.scanHistory({ root, denylist: list, allow: entries }));
    git("tag", "-a", "v0.2.0", "-m", TERM);
    git("config", "user.name", TERM);
    git("tag", "-a", "outer-tag", "v0.2.0", "-m", "ordinary");
    return {
      lightweight, annotated: inspect(await scan.scanHistory({ root, denylist: list, allow: entries })),
    };
  },
  async "cli-exit-modes"() {
    init();
    write("ordinary.txt", "ordinary text");
    commit();
    const args = settings();
    const clean = await invoke(args);
    write("ordinary.txt", TERM);
    commit("fixture changes");
    const dirty = await invoke([...args, "--tree", "--history"]);
    const report = await invoke([...args, "--report"]);
    const concurrent = await Promise.all([invoke(args), invoke(args)]);
    fs.writeFileSync(args[5], JSON.stringify({ version: 1, entries: [waiver("guid", ["absent.txt"])] }));
    write("ordinary.txt", "ordinary text");
    const stale = await invoke(args);
    return { clean, dirty, report, concurrent, stale };
  },
  async "cli-configuration-errors"() {
    const args = settings();
    const help = await invoke(["--help"]);
    const unknown = await invoke(["--not-an-option"]);
    const missingValue = await invoke(["--root"]);
    const missingRoot = await invoke(["--root", path.join(root, "absent")]);
    const nonGitHistory = await invoke([...args, "--history"]);
    const empty = await invoke(settings({ ...document(), digests: {} }));
    const malformed = await invoke(settings("{ not json"));
    return { help, unknown, missingValue, missingRoot, nonGitHistory, empty, malformed };
  },
  async "cli-redaction"() {
    write(`${TERM}/payload.txt`, `${TERM}\nqa.user@microsoft.com\n`);
    const args = settings();
    const result = await invoke(args);
    return { ...result, term: TERM };
  },
  async "cli-report-redaction"() {
    init();
    write(`${TERM}/payload.txt`, TERM);
    commit("report fixture");
    return { ...(await invoke([...settings(), "--report"])), term: TERM };
  },
  async "cli-report-directories"() {
    init();
    write(`${TERM}/payload.txt`, "ordinary text");
    write("marigold/bay/payload.txt", "ordinary text");
    write("docs/vector.txt", "qa.user@microsoft.com");
    commit("report fixture");
    const args = settings();
    return {
      term: TERM,
      tree: await invoke([...args, "--tree", "--report"]),
      history: await invoke([...args, "--history", "--report"]),
    };
  },
  async "report-summary-accounting"() {
    const terms = [[TERM, "repo"], ["juniper-cove", "repo"]];
    const genericDirectory = "qa.user@microsoft.com";
    init();
    write(`${TERM}/first.txt`, "ordinary text");
    write("juniper-cove/second.txt", "ordinary text");
    write(`${genericDirectory}/public.txt`, "ordinary text");
    write("root.txt", TERM);
    write("docs/approved.txt", TERM);
    commit("report accounting fixture");
    const entries = [waiver("digest:d01", ["docs/approved.txt"], { lines: [1] })];
    const list = deny(terms);
    const result = scan.scanTree({ root, denylist: list, allow: allow(entries, list) });
    const summary = scan.summarize(result, scan.createMasker(list));
    const row = summary.byRule.get("digest");
    return {
      sensitiveLabels: [...terms.map(([term]) => term), genericDirectory],
      directoryCounts: Object.fromEntries([...summary.byDir].map(([dir, counts]) => [dir, Object.fromEntries(counts)])),
      unmaskedDirectories: [...scan.summarize(result).byDir.keys()],
      digestRow: { fail: row.fail, allowed: row.allowed, files: row.files.size, lines: row.lines.size },
      stale: result.stale,
      report: await invoke([...settings(document(terms), entries), "--tree", "--report"]),
    };
  },
  async "cli-profile-public"() {
    init();
    write("ordinary.txt", "ordinary text\n");
    write("term.txt", `${TERM}\n`);
    commit(`note about ${TERM}`);
    const base = ["--profile", "public", "--root", root, "--allow", allowFile()];
    const ignoresTerms = cli([...base, "--tree", "--history"]);
    // The same tree under the private profile: the term is a finding there, so the public run above is ignoring it, not missing it.
    const privateControl = cli(["--profile", "private", "--root", root, "--denylist", denyFile(), "--allow", allowFile(), "--tree"]);
    write("vector.txt", "qa.user@microsoft.com\n");
    commit("add a generic vector");
    const generic = cli([...base, "--tree", "--history"]);
    const report = cli([...base, "--report"]);
    return { term: TERM, ignoresTerms, privateControl, generic, report };
  },
  async "cli-profile-public-rejections"() {
    const plain = ["--profile", "public", "--root", root];
    return {
      withDenylist: cli([...plain, "--denylist", denyFile(), "--allow", allowFile()]),
      digestWaiver: cli([...plain, "--allow", allowFile([waiver("digest:d01", ["docs/readme.md"])], "digest.json")]),
      exposureWaiver: cli([...plain, "--allow", allowFile([waiver("digest-exposure", ["docs/readme.md"])], "exposure.json")]),
      unknownProfile: cli(["--profile", "internal", "--root", root, "--allow", allowFile()]),
      profileTwice: cli(["--profile", "public", "--profile", "private", "--root", root, "--allow", allowFile()]),
      profileWithoutValue: cli(["--root", root, "--allow", allowFile(), "--profile"]),
    };
  },
  async "cli-profile-private"() {
    write("ordinary.txt", "ordinary text\n");
    const exceptions = allowFile();
    const withoutDenylist = cli(["--profile", "private", "--root", root, "--allow", exceptions]);
    // No --profile: the private profile, so the bare invocation fails closed instead of scanning with nothing.
    const bare = cli(["--root", root, "--allow", exceptions]);
    const legacy = cli(["--tree", "--history"]);
    write("term.txt", `${TERM}\n`);
    const denylist = denyFile();
    const explicit = cli(["--profile", "private", "--root", root, "--denylist", denylist, "--allow", exceptions]);
    const implicit = cli(["--root", root, "--denylist", denylist, "--allow", exceptions]);
    return { withoutDenylist, bare, legacy, explicit, implicit, denylistTwice: cli(["--root", root, "--denylist", denylist, "--denylist", denylist, "--allow", exceptions]) };
  },
  async "cli-private-denylist-location"() {
    const inside = write("tools/inside/deny.json", JSON.stringify(document()));
    const exceptions = allowFile();
    const run = (denylist, ...profile) => invoke([...profile, "--root", root, "--denylist", denylist, "--allow", exceptions]);
    // A link that lies outside the root and points into it must not bring the denylist in.
    let linked = null;
    try {
      const link = path.join(settingsFolder(), "linked");
      fs.symlinkSync(path.dirname(inside), link, "junction");
      linked = await run(path.join(link, "deny.json"));
    } catch {
      linked = null;
    }
    return {
      inside: await run(inside),
      insideExplicit: await run(inside, "--profile", "private"),
      // Windows paths do not care about case, so a root written in another case is the same root.
      caseVariant: process.platform === "win32" ? await run(inside.toUpperCase()) : null,
      linked,
      relative: await run(path.relative(process.cwd(), inside)),
      outside: await run(denyFile()),
      missing: await run(path.join(settingsFolder(), "absent.json")),
    };
  },
  async "cli-private-empty-denylist"() {
    const empty = denyFile({ ...document(), digests: {} }, "empty.json");
    const exceptions = allowFile();
    const args = ["--root", root, "--denylist", empty, "--allow", exceptions];
    process.env.SDLC_LEAK_ALLOW_EMPTY = "1";
    let library;
    try {
      library = rejected(() => digest.loadDenylist(empty));
    } finally {
      delete process.env.SDLC_LEAK_ALLOW_EMPTY;
    }
    return {
      plain: cli(args),
      withOverride: cli(args, { SDLC_LEAK_ALLOW_EMPTY: "1" }),
      explicitWithOverride: cli(["--profile", "private", ...args], { SDLC_LEAK_ALLOW_EMPTY: "1" }),
      library,
      unitOption: digest.loadDenylist(empty, { allowEmpty: true }).byDigest.size,
    };
  },
  async "cli-private-denylist-errors"() {
    const base = ["--root", root, "--allow", allowFile()];
    const text = JSON.stringify(document());
    const at = text.indexOf(SYNTHETIC_DIGEST);
    // Break the JSON in the middle of the digest: the parser's own message would then quote a stretch of the digest around the break.
    const corrupt = `${text.slice(0, at + 30)}"${text.slice(at + 30)}`;
    const entry = (value) => JSON.stringify({ ...document(), digests: { [SYNTHETIC_DIGEST]: value } });
    const run = (contents, name) => cli([...base, "--denylist", denyFile(contents, name)]);
    return {
      digest: SYNTHETIC_DIGEST,
      corrupt: run(corrupt, "corrupt.json"),
      notAnObject: run(entry(5), "not-an-object.json"),
      extraKey: run(entry({ id: "d01", category: "repo", term: "synthetic" }), "extra-key.json"),
      noId: run(entry({ category: "repo" }), "no-id.json"),
      badKey: run(JSON.stringify({ ...document(), digests: { [SYNTHETIC_DIGEST.slice(0, 40)]: { id: "d01", category: "repo" } } }), "bad-key.json"),
    };
  },
  async "cli-allow-files"() {
    write("a.txt", "qa.user@microsoft.com\n");
    write("b.txt", "12345678-1234-4123-8123-123456789abc\n");
    const first = allowFile([waiver("microsoft-email", ["a.txt"])], "first.json");
    const second = allowFile([waiver("guid", ["b.txt"])], "second.json");
    const base = ["--profile", "public", "--root", root];
    const merged = await invoke([...base, "--allow", first, "--allow", second]);
    const result = {
      merged,
      // Exactly the files given: the entry of the second file is not picked up when only the first is named.
      onlyFirst: await invoke([...base, "--allow", first]),
      duplicate: await invoke([...base, "--allow", first, "--allow", allowFile([waiver("microsoft-email", ["a.txt"])], "duplicate.json")]),
      sameFileTwice: await invoke([...base, "--allow", first, "--allow", first]),
      stale: await invoke([...base, "--allow", first, "--allow", second, "--allow", allowFile([waiver("guid", ["absent.txt"])], "unused.json")]),
      staleFirst: await invoke([...base, "--allow", allowFile([waiver("guid", ["absent.txt"])], "unused.json"), "--allow", first, "--allow", second]),
      missingFile: await invoke([...base, "--allow", first, "--allow", path.join(settingsFolder(), "absent.json")]),
      noAllowFile: await invoke(base),
    };
    // With no --allow the file of the scanned repository is the default.
    write("tools/leak-guard/allow.json", JSON.stringify({ version: 1, entries: [waiver("microsoft-email", ["a.txt"]), waiver("guid", ["b.txt"])] }));
    result.defaultFile = await invoke(base);
    // Naming a file replaces the default: the in-repository file is not read as well.
    result.defaultReplaced = await invoke([...base, "--allow", first]);
    return result;
  },
  async "cli-allow-digest-location"() {
    write("docs/term.md", `${TERM}\n`);
    const entries = [waiver("digest:d01", ["docs/term.md"])];
    const denylist = denyFile();
    const args = ["--root", root, "--denylist", denylist];
    const outside = allowFile(entries);
    const result = { accepted: await invoke([...args, "--allow", outside]) };
    const inRoot = write("tools/leak-guard/allow.json", JSON.stringify({ version: 1, entries }));
    result.inRootDefault = await invoke(args);
    result.inRootExplicit = await invoke([...args, "--allow", inRoot]);
    result.inRootWithOutside = await invoke([...args, "--allow", inRoot, "--allow", allowFile([], "empty.json")]);
    result.inRootCaseVariant = process.platform === "win32" ? await invoke([...args, "--allow", inRoot.toUpperCase()]) : null;
    // An in-root file may still carry the generic entries.
    write("b.txt", "12345678-1234-4123-8123-123456789abc\n");
    fs.writeFileSync(inRoot, JSON.stringify({ version: 1, entries: [waiver("guid", ["b.txt"])] }));
    result.inRootGeneric = await invoke([...args, "--allow", inRoot, "--allow", outside]);
    return result;
  },
  async "digest-exposure-tree"() {
    write("docs/full.txt", `digest ${SYNTHETIC_DIGEST}\n`);
    write("docs/part.txt", `fragment ${STRETCH} inside a sentence\n`);
    write("docs/upper.txt", `FRAGMENT ${STRETCH.toUpperCase()}\n`);
    write("docs/glued.txt", `0xdeadbeef${SYNTHETIC_DIGEST}cafe\n`);
    write("docs/short.txt", `fragment ${SYNTHETIC_DIGEST.slice(9, 20)}\n`);
    write("docs/other.txt", `${"0123456789ab".repeat(6)}\n`);
    write(`docs/${STRETCH}.txt`, "ordinary text\n");
    write("docs/entities.txt", `value=${spelled(STRETCH, (letter) => `&#${letter.charCodeAt(0)};`)}\n`);
    write("docs/percent.txt", `value=${spelled(STRETCH, (letter) => `%${letter.charCodeAt(0).toString(16)}`)}\n`);
    write("docs/blob.bin", Buffer.concat([Buffer.from([0, 1]), Buffer.from(STRETCH), Buffer.from([0, 2])]));
    write("tests/fixtures/leak-guard/vector.txt", `${SYNTHETIC_DIGEST}\n`);
    const list = deny();
    return {
      digest: SYNTHETIC_DIGEST, stretch: STRETCH,
      result: inspect(scan.scanTree({ root, denylist: list })),
      // The same tree without a denylist, as the public profile scans it: nothing to find.
      withoutDenylist: inspect(scan.scanTree({ root, denylist: digest.emptyDenylist() })),
      hits: {
        whole: digest.exposureHits(SYNTHETIC_DIGEST, list),
        stretch: digest.exposureHits(`x${STRETCH}y`, list),
        eleven: digest.exposureHits(SYNTHETIC_DIGEST.slice(9, 20), list),
        twice: digest.exposureHits(`${STRETCH} and ${STRETCH.toUpperCase()}`, list),
        fullWidth: digest.exposureHits([...STRETCH].map((letter) => String.fromCharCode(letter.charCodeAt(0) + 0xfee0)).join(""), list),
      },
    };
  },
  async "digest-exposure-history"() {
    init();
    write("ordinary.txt", "ordinary text\n");
    const baseline = commit("baseline");
    const body = commit("note", `reference ${STRETCH}`);
    const subject = commit(`subject ${STRETCH}`);
    write("docs/removed.txt", `${SYNTHETIC_DIGEST}\n`);
    const added = commit("add a file");
    fs.unlinkSync(path.join(root, "docs", "removed.txt"));
    const removed = commit("remove the file");
    git("config", "user.name", `Name ${STRETCH}`);
    const identity = commit("identity");
    git("tag", `release-${STRETCH}`);
    git("tag", "-a", "annotated", "-m", `message ${STRETCH}`);
    return {
      digest: SYNTHETIC_DIGEST, stretch: STRETCH, baseline, body, subject, added, removed, identity,
      history: inspect(await scan.scanHistory({ root, denylist: deny() })),
    };
  },
  async "digest-exposure-lines"() {
    const front = STRETCH.slice(0, 6);
    const back = STRETCH.slice(6);
    write("docs/wrapped.txt", `${SYNTHETIC_DIGEST.slice(0, 40)}\n${SYNTHETIC_DIGEST.slice(40)}\n`);
    write("docs/split.txt", `see ${front}\n${back} and more\n`);
    write("docs/crlf.txt", `see ${front}\r\n${back}\r\n`);
    write("docs/eleven.txt", `see ${STRETCH.slice(0, 5)}\n${STRETCH.slice(5, 11)} and more\n`);
    write("docs/blank-wall.txt", `see ${front}\n\n${back}\n`);
    const list = deny();
    const result = inspect(scan.scanTree({ root, denylist: list }));
    fs.rmSync(path.join(root, "docs"), { recursive: true });
    init();
    write("ordinary.txt", "ordinary text\n");
    commit("baseline");
    const body = commit("note", `reference ${front}\n${back} here`);
    return {
      digest: SYNTHETIC_DIGEST, stretch: STRETCH, body, result,
      history: inspect(await scan.scanHistory({ root, denylist: list })),
      across: {
        split: digest.exposureAcrossBreak(`x ${front}`, `${back} y`, list),
        whole: digest.exposureAcrossBreak(`${STRETCH}`, `${back}`, list),
        eleven: digest.exposureAcrossBreak(STRETCH.slice(0, 5), STRETCH.slice(5, 11), list),
        empty: digest.exposureAcrossBreak(`x ${front}`, `${back} y`, digest.emptyDenylist()),
      },
    };
  },
  async "digest-exposure-cli"() {
    init();
    write(`docs/${STRETCH}.txt`, `${SYNTHETIC_DIGEST}\n`);
    write("docs/percent.txt", `value=${spelled(STRETCH, (letter) => `%${letter.charCodeAt(0).toString(16)}`)}\n`);
    commit(`subject ${STRETCH}`);
    git("tag", `release-${STRETCH}`);
    const args = settings();
    return {
      digest: SYNTHETIC_DIGEST, stretch: STRETCH,
      tree: await invoke([...args, "--tree"]),
      history: await invoke([...args, "--history"]),
      report: await invoke([...args, "--tree", "--history", "--report"]),
      real: cli(["--profile", "private", ...args, "--tree", "--history"]),
    };
  },
  async "digest-exposure-unwaivable"() {
    write("docs/leak.txt", `${TERM} ${SYNTHETIC_DIGEST}\n`);
    const list = deny();
    const waived = allow([waiver("digest:d01", ["docs/leak.txt"])], list);
    // An entry that is built by hand, around parseAllow, does not waive it either.
    const handBuilt = [{ rule: "digest-exposure", paths: ["docs/leak.txt"], lines: undefined, reason: "synthetic", scope: "tree", source: "", number: 1 }];
    return {
      fileWaiverRejected: rejected(() => allow([waiver("digest-exposure", ["docs/leak.txt"])], list)),
      historyWaiverRejected: rejected(() => allow([waiver("digest-exposure", ["commit:author", "commit:committer"])], list)),
      termWaived: inspect(scan.scanTree({ root, denylist: list, allow: waived })),
      handBuilt: inspect(scan.scanTree({ root, denylist: list, allow: handBuilt })),
      cli: cli([...settings(document(), [waiver("digest-exposure", ["docs/leak.txt"])]), "--tree"]),
    };
  },
};

if (!Object.hasOwn(cases, name)) throw new Error(`Unknown fixture case: ${name}`);
process.stdout.write(JSON.stringify(await cases[name]()) + "\n");
