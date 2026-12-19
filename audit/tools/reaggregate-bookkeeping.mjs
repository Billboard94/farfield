#!/usr/bin/env node
// Re-aggregate bookkeeping/{candidates-index,hardening,uncovered}.json from all agents/*/scratch/result-summary.json.
// Idempotent: rebuilds the three files from scratch on every run.
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const RUN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const base = path.join(RUN, "agents");

const summaries = [];
for (const agent of fs.readdirSync(base).sort()) {
  const p = path.join(base, agent, "scratch", "result-summary.json");
  if (fs.existsSync(p)) summaries.push({ agent, data: JSON.parse(fs.readFileSync(p, "utf8")) });
}

const candidates = [];
const hardening = [];
const uncovered = [];

for (const { agent, data } of summaries) {
  for (const c of data.candidates || []) {
    const rec = c.record || c;
    candidates.push({ agent, proposed_verdict: c.proposed_verdict ?? rec.verdict, fingerprint: rec.fingerprint, title: rec.title });
  }
  for (const h of data.hardening || []) {
    if (typeof h === "string") hardening.push({ agent, note: h });
    else if (h && typeof h === "object") hardening.push({ agent, note: h.note ?? JSON.stringify(h) });
    else hardening.push({ agent, note: String(h) });
  }
  for (const u of data.uncovered || []) uncovered.push({ ...u, agent });
}

fs.writeFileSync(path.join(RUN, "bookkeeping", "candidates-index.json"), JSON.stringify(candidates, null, 1) + "\n");
fs.writeFileSync(path.join(RUN, "bookkeeping", "hardening.json"), JSON.stringify(hardening, null, 1) + "\n");
fs.writeFileSync(path.join(RUN, "bookkeeping", "uncovered.json"), JSON.stringify(uncovered, null, 1) + "\n");

console.log(`agents=${summaries.length} candidates=${candidates.length} hardening=${hardening.length} uncovered=${uncovered.length}`);
const fpCount = {};
for (const c of candidates) fpCount[c.fingerprint] = (fpCount[c.fingerprint] || 0) + 1;
const dups = Object.entries(fpCount).filter(([, n]) => n > 1);
console.log("duplicate fingerprints:", dups.length ? JSON.stringify(dups) : "none");