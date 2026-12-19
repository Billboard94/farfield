#!/usr/bin/env node
// Patch coverage-ledger.json by unit bookkeeping.label. Applies state transitions that
// keep the skill validator's state table satisfied, re-sorts by coverage_id, writes back.
// Usage: node ledger-patch.mjs <ledger.json> <patch.json>
// patch.json is an array of ops:
//   {op:"assign", label, agent_id}                      -> status=in_progress, evidence cleared
//   {op:"result", label, agent_id, disposition, reviewed_paths, checks, fingerprints, unresolved}
//   {op:"defer",  label, reason}                         -> status=deferred, unresolved=[reason]
//   {op:"cover",  label, agent_id, reviewed_paths, checks} -> status=covered
//   {op:"note",   label, bookkeeping}                    -> merge bookkeeping fields
import fs from "fs";

const [, , ledgerPath, patchPath] = process.argv;
const ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
const patch = JSON.parse(fs.readFileSync(patchPath, "utf8"));
const byLabel = new Map(ledger.map((u) => [u.bookkeeping && u.bookkeeping.label, u]));

const clearEvidence = (u) => { u.reviewed_paths = []; u.local_checks = []; u.result_fingerprints = []; u.unresolved = []; };

for (const p of patch) {
  const u = byLabel.get(p.label);
  if (!u) { console.error("unknown label: " + p.label); process.exit(1); }
  if (p.op === "assign") {
    u.status = "in_progress"; u.agent_id = p.agent_id; clearEvidence(u);
  } else if (p.op === "result") {
    u.status = p.disposition; // covered | candidate | blocked
    u.agent_id = p.agent_id;
    u.reviewed_paths = p.reviewed_paths || [];
    u.local_checks = p.checks || [];
    u.result_fingerprints = p.fingerprints || [];
    u.unresolved = p.unresolved || [];
  } else if (p.op === "defer") {
    u.status = "deferred"; u.agent_id = null; clearEvidence(u); u.unresolved = [p.reason];
  } else if (p.op === "cover") {
    u.status = "covered"; u.agent_id = p.agent_id;
    u.reviewed_paths = p.reviewed_paths || []; u.local_checks = p.checks || [];
    u.result_fingerprints = []; u.unresolved = [];
  } else if (p.op === "note") {
    u.bookkeeping = Object.assign(u.bookkeeping || {}, p.bookkeeping || {});
  } else { console.error("unknown op: " + p.op); process.exit(1); }
}

ledger.sort((a, b) => (a.coverage_id < b.coverage_id ? -1 : a.coverage_id > b.coverage_id ? 1 : 0));
fs.writeFileSync(ledgerPath, JSON.stringify(ledger, null, 2) + "\n");
console.log("patched " + patch.length + " units");