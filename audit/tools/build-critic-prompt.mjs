#!/usr/bin/env node
// Build the post-wave coverage-critic prompt from architecture + ledger + candidate summaries.
// Usage: node build-critic-prompt.mjs <run-dir> <out.txt>
import fs from "fs";
import path from "path";

const RUN = process.argv[2];
const OUT = process.argv[3];
const arch = fs.readFileSync(path.join(RUN, "architecture.md"), "utf8");
const ledger = JSON.parse(fs.readFileSync(path.join(RUN, "coverage-ledger.json"), "utf8"));

const candidates = [];
const agentsDir = path.join(RUN, "agents");
if (fs.existsSync(agentsDir)) {
  for (const a of fs.readdirSync(agentsDir)) {
    const sp = path.join(agentsDir, a, "scratch", "result-summary.json");
    if (fs.existsSync(sp)) {
      const s = JSON.parse(fs.readFileSync(sp, "utf8"));
      for (const c of s.candidates || []) candidates.push({ agent: s.agent_id || a, proposed_verdict: c.proposed_verdict, fingerprint: c.record?.fingerprint, title: c.record?.title });
    }
  }
}

let p = "";
p += `# Post-wave coverage critic — farfield run-1 (deep profile)\n\n`;
p += `You are a FRESH coverage critic. You did not hunt these units. You read source but do NOT write files or run/build/test any target. You assess COVERAGE gaps, not findings — do not report vulnerabilities.\n\n`;
p += `## Architecture and trust boundaries (verbatim)\n\n${arch}\n`;
p += `## Complete coverage ledger (each unit carries its assignment block map: ordinary_attack_class_block, selected_companion_blocks, excluded_blocks)\n\n${JSON.stringify(ledger, null, 1)}\n`;
p += `## Current candidate fingerprints and proposed states\n\n${JSON.stringify(candidates, null, 1)}\n`;

let uncovered = [];
try { uncovered = JSON.parse(fs.readFileSync(path.join(RUN, "bookkeeping", "uncovered.json"), "utf8")); } catch (e) {}
p += `## Hunter-reported uncovered surfaces (assess each: a real source-backed coverage gap needing its own unit, or already covered / out of scope)\n\n${JSON.stringify(uncovered, null, 1)}\n`;
p += `## Prior-ledger gap summary\n\nNo prior skill-format coverage-ledger.json exists for this repository, so there are no prior gaps to carry. AUDIT.md is prior external evidence (not a skill ledger) and is not a gap source.\n\n`;
p += `## Your task\nCompare the architecture's entry surfaces, trust boundaries, parallel paths, lifecycle modes, and every selected companion attack class against the ledger. Look specifically for: unmapped entry points; unchecked parallel paths (e.g. multiple ways to reach the same enforcement effect); missing lifecycle modes (startup/recovery, restart, reconnect, cancel/shutdown); selected companion classes with no unit; unjustified exclusions; units closed without paths/checks; and any prior needs_validation or changed-source gaps no unit addresses.\n\n`;
p += `## Required output — exactly this JSON, no prose, no fences\n${JSON.stringify({
  missing_units: [{ surface: "...", boundary: "...", subsystem: "...", attack_class: "...", starting_paths: ["repo/relative/path"], selected_companion_blocks: ["FILE.md#section"], excluded_blocks: [{ block: "FILE.md#section", reason: "..." }], reason: "source-backed coverage gap" }],
  reassign_ids: ["existing-coverage-id-that-did-not-close"],
  resolved_prior_leads: ["fingerprint"],
  stop: false,
}, null, 1)}\n\n`;
p += `Rules: every missing_unit must be a source-backed coverage gap inside the review scope (source/local boundary), with repo-relative starting paths. reassign_ids name existing coverage_ids whose live evidence did not close the unit and that need a fresh owner. resolved_prior_leads is empty here (no prior ledger). stop=true ONLY if you accept zero missing_units AND zero reassign_ids. You propose coverage, never findings.\n`;

fs.writeFileSync(OUT, p);
console.log("wrote " + OUT + " (" + p.length + " bytes); candidates visible:", candidates.length, "; ledger units:", ledger.length);