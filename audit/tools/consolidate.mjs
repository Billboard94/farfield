#!/usr/bin/env node
// Validate a hunter result JSON per-unit and fold valid units into the ledger.
// Malformed units are left as-is (planned) for reassignment; valid units are folded.
// Usage: node consolidate.mjs <run-dir> <result.json> <agent-id>
import fs from "fs";
import path from "path";

const RUN = process.argv[2];
const resultPath = process.argv[3];
const agentId = process.argv[4];

const ledgerPath = path.join(RUN, "coverage-ledger.json");
const ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
let result;
try { result = JSON.parse(fs.readFileSync(resultPath, "utf8")); }
catch (e) { console.error("FATAL: result is not valid JSON: " + e.message); process.exit(2); }

const FP_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$/;
const AGENT_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const fatal = [];
const perUnit = {}; // coverage_id -> [errors]

if (!AGENT_RE.test(agentId)) fatal.push("bad agent id: " + agentId);
for (const k of ["units", "candidates", "hardening", "uncovered"]) {
  if (!Array.isArray(result[k])) fatal.push("result missing array: " + k);
}
if (fatal.length) { console.error("FATAL:\n" + fatal.map((e) => "  - " + e).join("\n")); process.exit(2); }

const byCid = new Map(ledger.map((u) => [u.coverage_id, u]));
const assigned = ledger.filter((u) => u.agent_id === agentId).map((u) => u.coverage_id);
const seen = new Set();
const folded = [];
const skipped = [];

for (const u of result.units || []) {
  const cid = u.coverage_id;
  const errs = [];
  const unit = byCid.get(cid);
  if (!unit) { errs.push("unknown coverage_id"); }
  else if (seen.has(cid)) { errs.push("duplicate coverage_id in result"); }
  else if (unit.agent_id !== agentId) { errs.push(`assigned to ${unit.agent_id}, not ${agentId}`); }
  if (!["covered", "candidate", "blocked"].includes(u.disposition)) errs.push("bad disposition: " + u.disposition);
  if (!Array.isArray(u.reviewed_paths) || u.reviewed_paths.length === 0) errs.push("empty reviewed_paths");
  if (!Array.isArray(u.checks) || u.checks.length === 0) errs.push("empty checks");

  const checkPaths = new Set();
  for (const c of u.checks || []) {
    if (c.agent_id !== agentId) errs.push("check agent_id mismatch: " + c.agent_id);
    if (!["source", "local"].includes(c.method)) errs.push("bad check method: " + c.method);
    if (c.method === "source" && c.artifact !== null && c.artifact !== undefined) errs.push("source check must have null artifact");
    if (c.method === "local") {
      if (!c.artifact) errs.push("local check missing artifact");
      else if (!String(c.artifact).startsWith(`agents/${agentId}/artifacts/`)) errs.push("local artifact outside owner subtree: " + c.artifact);
    }
    if (!Array.isArray(c.reviewed_paths)) errs.push("check reviewed_paths not an array");
    else c.reviewed_paths.forEach((p) => checkPaths.add(p));
    if (typeof c.invariant !== "string" || !c.invariant.trim()) errs.push("check missing invariant");
    if (typeof c.result !== "string" || !c.result.trim()) errs.push("check missing result");
  }
  if (u.disposition === "candidate") {
    if (!Array.isArray(u.candidate_fingerprints) || u.candidate_fingerprints.length === 0) errs.push("candidate disposition requires candidate_fingerprints");
    for (const fp of u.candidate_fingerprints || []) if (!FP_RE.test(fp)) errs.push("bad fingerprint: " + fp);
  }
  if (checkPaths.size === 0) errs.push("no check reviewed_paths");

  if (errs.length) { perUnit[cid || "(no id)"] = errs; skipped.push(cid); continue; }

  // fold
  unit.status = u.disposition;
  unit.agent_id = agentId;
  unit.reviewed_paths = Array.from(checkPaths);
  unit.local_checks = (u.checks || []).map((c) => ({
    agent_id: c.agent_id, reviewed_paths: c.reviewed_paths || [], invariant: c.invariant,
    method: c.method, result: c.result, artifact: c.artifact ?? null,
  }));
  unit.result_fingerprints = u.candidate_fingerprints || [];
  unit.unresolved = u.unresolved || [];
  folded.push(cid);
  seen.add(cid);
}

for (const cid of assigned) if (!seen.has(cid)) skipped.push(cid + " (no result returned)");

ledger.sort((a, b) => (a.coverage_id < b.coverage_id ? -1 : a.coverage_id > b.coverage_id ? 1 : 0));
fs.writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2) + "\n");

console.log(`Folded ${folded.length} units from ${agentId}.`);
if (skipped.length) console.log("Skipped (left planned / reassign):\n" + skipped.map((s) => "  - " + s).join("\n"));
for (const [cid, errs] of Object.entries(perUnit)) console.log(`  ${cid}: ${errs.join("; ")}`);
console.log(`candidates=${(result.candidates || []).length} hardening=${(result.hardening || []).length} uncovered=${(result.uncovered || []).length}`);

const summaryPath = path.join(RUN, "agents", agentId, "scratch", "result-summary.json");
fs.writeFileSync(summaryPath, JSON.stringify({ agent_id: agentId, candidates: result.candidates || [], hardening: result.hardening || [], uncovered: result.uncovered || [] }, null, 2) + "\n");
console.log("wrote " + summaryPath);