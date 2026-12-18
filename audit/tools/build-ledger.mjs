#!/usr/bin/env node
// Parent-side ledger builder. Reads a compact spec JSON and emits a validated
// coverage-ledger.json with canonical coverage_ids (same encoding as the skill validator).
// Usage: node build-ledger.mjs <spec.json> <out-ledger.json>
import fs from "fs";

const UNRESERVED = new Set(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~".split("")
);
function encodeRef(value) {
  if (typeof value !== "string" || value.length === 0) throw new Error("empty canonical ref");
  if (value.normalize("NFC") !== value) throw new Error("non-NFC ref: " + value);
  let out = "";
  for (const byte of Buffer.from(value, "utf8")) {
    const ch = String.fromCharCode(byte);
    out += UNRESERVED.has(ch) ? ch : "%" + byte.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}
function coverageId(refs) {
  const fields = refs.lifecycle !== undefined && refs.lifecycle !== null
    ? ["surface", "boundary", "subsystem", "attack_class", "lifecycle"]
    : ["surface", "boundary", "subsystem", "attack_class"];
  return fields.map((f) => encodeRef(refs[f])).join("::");
}

const [, , specPath, outPath] = process.argv;
const specs = JSON.parse(fs.readFileSync(specPath, "utf8"));
const units = specs.map((s) => {
  const refs = {
    surface: s.surface,
    boundary: s.boundary,
    subsystem: s.subsystem,
    attack_class: s.attack_class,
  };
  if (s.lifecycle !== undefined && s.lifecycle !== null) refs.lifecycle = s.lifecycle;
  const unit = {
    coverage_id: coverageId(refs),
    canonical_refs: refs,
    surface: s.surface,
    boundary: s.boundary,
    subsystem: s.subsystem,
    attack_class: s.attack_class,
    ...(s.lifecycle !== undefined && s.lifecycle !== null ? { lifecycle: s.lifecycle } : {}),
    starting_paths: s.starting_paths || [],
    ordinary_attack_class_block: s.ordinary_attack_class_block ?? null,
    selected_companion_blocks: s.selected_companion_blocks || [],
    excluded_blocks: s.excluded_blocks || [],
    prior_status: s.prior_status || "none",
    attempts: s.attempts || [],
    wave: s.wave ?? 1,
    status: s.status || "planned",
    agent_id: s.agent_id ?? null,
    reviewed_paths: s.reviewed_paths || [],
    local_checks: s.local_checks || [],
    result_fingerprints: s.result_fingerprints || [],
    unresolved: s.unresolved || [],
  };
  if (s.bookkeeping) unit.bookkeeping = s.bookkeeping;
  return unit;
});
// duplicate id / semantic-tuple guard
const seenId = new Map();
for (const u of units) {
  if (seenId.has(u.coverage_id)) throw new Error("duplicate coverage_id: " + u.coverage_id);
  seenId.set(u.coverage_id, true);
}
units.sort((a, b) => (a.coverage_id < b.coverage_id ? -1 : a.coverage_id > b.coverage_id ? 1 : 0));
fs.writeFileSync(outPath, JSON.stringify(units, null, 2) + "\n");
console.log("wrote " + units.length + " units to " + outPath);