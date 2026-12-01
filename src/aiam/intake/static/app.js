"use strict";

const $ = (id) => document.getElementById(id);
let options = { domains: [], assets: [] };

function headers() {
  const h = { "Content-Type": "application/json" };
  const key = $("api_key").value;
  if (key) h["X-API-Key"] = key;
  return h;
}

function option(value, label) {
  const o = document.createElement("option");
  o.value = value;
  o.textContent = label;
  return o;
}

async function loadOptions() {
  const resp = await fetch("/api/options", { headers: headers() });
  if (resp.status === 401) {
    $("key_row").hidden = false;
    return;
  }
  options = await resp.json();
  $("domain").replaceChildren(...options.domains.map((d) => option(d.id, d.name)));
  $("audience").replaceChildren(...options.audiences.map((a) => option(a, a)));
  refresh();
}

function refresh() {
  const kind = $("kind").value;
  const improving = $("submission_type").value === "improvement";
  $("display_prompt_row").hidden = kind !== "prompt";
  $("short_description_row").hidden = kind !== "agent";
  $("content_label").textContent = kind === "prompt" ? "Prompt text" : "Agent instructions";
  $("asset_row").hidden = !improving;
  const assets = options.assets.filter((a) => a.kind === kind);
  $("asset_id").replaceChildren(...assets.map((a) => option(a.id, `${a.title} (${a.id} v${a.version})`)));
  prefill();
}

let prefillSeq = 0;

async function prefill() {
  const id = $("asset_id").value;
  const seq = ++prefillSeq;
  if ($("submission_type").value !== "improvement" || !id) return;
  const resp = await fetch(`/api/assets/${encodeURIComponent(id)}`, { headers: headers() });
  if (!resp.ok || seq !== prefillSeq) return;
  const a = await resp.json();
  if (seq !== prefillSeq) return; // a later selection's response owns the fields
  for (const key of ["title", "purpose", "display_prompt", "short_description", "audience", "domain", "data_classification", "content"]) {
    if (a[key] !== undefined && $(key)) $(key).value = a[key];
  }
}

function value(id) {
  const v = $(id).value.trim();
  return v === "" ? undefined : v;
}

function collect() {
  const kind = $("kind").value;
  const s = {
    submission_type: $("submission_type").value,
    kind,
    title: value("title"),
    purpose: value("purpose"),
    audience: value("audience"),
    domain: value("domain"),
    content: value("content"),
    data_classification: $("data_classification").value,
    change_summary: value("change_summary"),
    example_input: value("example_input"),
    expected_output: value("expected_output"),
    source: "teams-form",
    contributor: { name: value("contributor_name"), email: value("contributor_email"), github: value("contributor_github") },
  };
  if (s.submission_type === "improvement") s.asset_id = $("asset_id").value;
  if (kind === "prompt") s.display_prompt = value("display_prompt");
  else s.short_description = value("short_description");
  return JSON.parse(JSON.stringify(s)); // drop undefined fields
}

function render(record, ok) {
  const box = $("result");
  box.hidden = false;
  box.className = ok ? "ok" : "rejected";
  box.replaceChildren();
  const h = document.createElement("h2");
  const p = document.createElement("p");
  if (ok) {
    h.textContent = `Thanks — your ${record.change === "new" ? "new" : "improved"} ${record.kind} is in review`;
    p.textContent = `Pull request #${record.pr.number} proposes ${record.asset_id} version ${record.version}. The owning team will review it; you'll get updates by email.`;
    const a = document.createElement("code");
    a.textContent = record.pr.url;
    p.append(" ", a);
  } else {
    h.textContent = "Not submitted yet";
    p.textContent = record.message || record.error || "The submission could not be accepted.";
  }
  box.append(h, p);
  const issues = (record.problems || []).concat(record.warnings || []);
  if (issues.length) {
    const ul = document.createElement("ul");
    for (const i of issues) {
      const li = document.createElement("li");
      li.textContent = `${i.field}: ${i.message}`;
      ul.append(li);
    }
    box.append(ul);
  }
  box.scrollIntoView({ behavior: "smooth" });
}

async function onSubmit(event) {
  event.preventDefault();
  $("submit").disabled = true;
  try {
    const resp = await fetch("/api/submissions", { method: "POST", headers: headers(), body: JSON.stringify(collect()) });
    const record = await resp.json();
    render(record, resp.status === 201);
  } catch (err) {
    render({ message: String(err) }, false);
  } finally {
    $("submit").disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("kind").addEventListener("change", refresh);
  $("submission_type").addEventListener("change", refresh);
  $("asset_id").addEventListener("change", prefill);
  $("api_key").addEventListener("change", loadOptions);
  $("submission").addEventListener("submit", onSubmit);
  loadOptions();
});
