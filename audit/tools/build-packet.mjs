#!/usr/bin/env node
// Build a fully self-contained hunter packet per agent from the ledger + block files + schema.
// Usage: node build-packet.mjs <run-dir> <hunter-config.json>
// hunter-config.json: [{"agent_id":"hunter-x","labels":["label-a","label-b"], "peers":["other labels"]}]
import fs from "fs";
import path from "path";

const RUN = process.argv[2];
const configs = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const SKILL = "/Users/valmirganiu/.agents/skills/security-audit";

const ledger = JSON.parse(fs.readFileSync(path.join(RUN, "coverage-ledger.json"), "utf8"));
const byLabel = new Map(ledger.map((u) => [u.bookkeeping && u.bookkeeping.label, u]));
const arch = fs.readFileSync(path.join(RUN, "architecture.md"), "utf8");
const method = fs.readFileSync(path.join(RUN, "prompts/static/method.txt"), "utf8");
const promotion = fs.readFileSync(path.join(RUN, "prompts/static/promotion.txt"), "utf8");
const valrules = fs.readFileSync(path.join(RUN, "prompts/static/validation-rules.txt"), "utf8");
const contract = fs.readFileSync(path.join(RUN, "prompts/static/hunter-result-contract.txt"), "utf8");
const schema = JSON.parse(fs.readFileSync(path.join(SKILL, "report-schema.json"), "utf8"));
const confirmedBranch = schema.items.oneOf[0];
const needsValBranch = schema.items.oneOf[1];

const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80);
function blockFile(ref) {
  const hash = ref.indexOf("#");
  const fileBase = ref.slice(0, hash).replace(/\.md$/, "");
  const section = ref.slice(hash + 1);
  return path.join(RUN, "blocks", slug(fileBase), slug(section) + ".txt");
}
function readBlock(ref) {
  const f = blockFile(ref);
  if (!fs.existsSync(f)) return `[MISSING BLOCK FILE: ${ref} -> ${f}]`;
  return fs.readFileSync(f, "utf8");
}

for (const cfg of configs) {
  const units = cfg.labels.map((l) => byLabel.get(l)).filter(Boolean);
  if (units.length !== cfg.labels.length) { console.error("missing labels for " + cfg.agent_id); process.exit(1); }
  const scratch = path.join(RUN, "agents", cfg.agent_id, "scratch");
  const artifacts = path.join(RUN, "agents", cfg.agent_id, "artifacts");

  let p = "";
  p += `# Hunter packet — ${cfg.agent_id}\n\n`;
  p += `## Role\nYou are a vulnerability hunter for a defensive security audit of the farfield repository. Your goal is to find source-grounded security invariant failures in your assigned coverage units and the smallest effective fix. You must return exactly one JSON object matching the structured hunter result contract at the end of this packet — no surrounding prose.\n\n`;
  p += `## Execution policy (strict)\nThis is a SOURCE-FIRST audit. Do NOT run, build, test, or execute any target code, binaries, or fixtures yourself. Do not use network access. Do not contact deployed endpoints or shared services. Read source only. If a claim's decisive fact is a runtime/platform/race behavior you cannot settle from source, return it as a \`needs_validation\` candidate with the exact blocker and a safe owner-observed or local plan — do NOT execute to resolve it. Trusted parent-side code may run bounded sandboxed harnesses separately; you do not.\n\n`;
  p += `## Write isolation\nYou may write ONLY under your scratch directory: ${scratch}\nNever write to retained artifacts, the target source, architecture.md, coverage-ledger.json, findings.json, or another agent's files. Do not create retained evidence files; return your findings in the structured JSON result. If you write scratch notes, they are yours alone and are not promoted as evidence unless the parent allowlists them.\n\n`;
  p += `## Architecture (verbatim)\n\n${arch}\n`;
  p += `## Your assigned coverage units\n`;
  for (const u of units) {
    p += `\n### ${u.bookkeeping.label}  (coverage_id: ${u.coverage_id})\n`;
    p += `- surface: ${u.surface}\n- boundary: ${u.boundary}\n- subsystem: ${u.subsystem}\n- attack_class: ${u.attack_class}\n`;
    if (u.lifecycle) p += `- lifecycle: ${u.lifecycle}\n`;
    p += `- starting_paths: ${u.starting_paths.join(", ")}\n`;
    p += `- ordinary_attack_class_block: ${u.ordinary_attack_class_block || "null"}\n`;
    p += `- selected_companion_blocks: ${u.selected_companion_blocks.join(", ")}\n`;
  }
  p += `\n## Verbatim selected attack-class and companion blocks (apply these disciplines)\n`;
  for (const u of units) {
    if (u.ordinary_attack_class_block) {
      p += `\n### Ordinary block: ${u.ordinary_attack_class_block}\n\n${readBlock(u.ordinary_attack_class_block)}\n`;
    }
    for (const ref of u.selected_companion_blocks) {
      p += `\n### Companion block: ${ref}\n\n${readBlock(ref)}\n`;
    }
  }
  p += `\n## Excluded blocks (do not hunt these here; they are owned elsewhere or inapplicable)\n`;
  const seenEx = new Set();
  for (const u of units) for (const e of u.excluded_blocks) {
    if (seenEx.has(e.block)) continue; seenEx.add(e.block);
    p += `- ${e.block}: ${e.reason}\n`;
  }
  p += `\n## Peer-owned coverage (do NOT duplicate these; if you find something here, return it under \`uncovered\`)\n`;
  p += (cfg.peers || []).length ? cfg.peers.map((x) => `- ${x}`).join("\n") + "\n" : "- (none in this wave)\n";
  p += `\n## Carried same-source prior confirmations (exclusions)\n- None. There is no prior skill-format ledger for this repository; hunt fresh. Do not anchor on any pre-existing report.\n`;
  p += `\n## Core hunting method\n\n${method}\n`;
  p += `\n## Core validation rules (candidate gate)\n\n${valrules}\n`;
  p += `\n## Artifact promotion procedure (reference only; the parent performs these steps, you never do)\n\n${promotion}\n`;
  p += `\n## Your scratch / artifact paths and promotion allowlist\n- scratch (your only writable dir): ${scratch}\n- artifacts (parent-owned; you never write): ${artifacts}\n- Promotion allowlist: EMPTY for this run (source-only audit; no local-check artifacts are predeclared). If you believe a bounded local check is decisive, do NOT run it — return \`needs_validation\` naming the exact check the parent would run.\n- Per-file byte limit: n/a (no promoted files). Cumulative limit: n/a.\n\n`;
  p += `## Structured hunter result contract (return EXACTLY this JSON shape, no prose)\n\n${contract}\n`;
  p += `\n## Findings record schema — \`confirmed\` branch (use for proposed_verdict:"confirmed")\n\n${JSON.stringify(confirmedBranch, null, 2)}\n`;
  p += `\n## Findings record schema — \`needs_validation\` branch (use for proposed_verdict:"needs_validation")\n\n${JSON.stringify(needsValBranch, null, 2)}\n`;
  p += `\nRemember: every assigned coverage_id appears exactly once in \`units\`. A \`covered\` unit needs nonempty reviewed_paths and checks and no candidate. A \`candidate\` unit carries linked fingerprints. All paths repository-relative. Source checks use artifact:null. Return the single JSON object now.\n`;

  const out = path.join(RUN, "prompts", `${cfg.agent_id}-packet.txt`);
  fs.writeFileSync(out, p);
  console.log(`wrote ${out} (${p.length} bytes, ${units.length} units)`);
}