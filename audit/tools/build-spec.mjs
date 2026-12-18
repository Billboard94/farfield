#!/usr/bin/env node
// Expand a compact unit table into full coverage-ledger unit specs.
// Usage: node build-spec.mjs <units-table.json> <out-spec.json>
import fs from "fs";

const DEFAULT_EXCLUSION = {
  "DESKTOP-MOBILE-AND-LOCAL-IPC.md": "No local IPC socket, privileged helper, exported component, or desktop device-lifecycle boundary in this unit.",
  "MEMORY-SAFETY-AND-BINARY.md": "No unsafe FFI, native parsing, kernel interface, or memory-lifetime boundary in this unit.",
  "RESOURCE-EXHAUSTION-AND-AVAILABILITY.md": "Bounded inputs and no shared availability/cost amplification path in this unit.",
  "PROTOCOLS-RPC-AND-MESSAGING.md": "No custom message protocol, broker, or delivery-semantics boundary in this unit.",
  "SUPPLY-CHAIN-AND-RELEASE.md": "No dependency resolution, CI, release, signing, or update boundary in this unit.",
};
const ALL_COMPANIONS = Object.keys(DEFAULT_EXCLUSION);

const [, , tablePath, outPath] = process.argv;
const table = JSON.parse(fs.readFileSync(tablePath, "utf8"));

const units = table.map((t) => {
  const selected = [];
  const companions = t.companions || {};
  for (const [file, classes] of Object.entries(companions)) {
    selected.push(`${file}#Core discipline`);
    for (const c of classes) selected.push(`${file}#${c}`);
    selected.push(`${file}#Universal moves`);
    selected.push(`${file}#Validation rules`);
  }
  const excluded = [];
  const excludeMap = t.exclude || {};
  for (const file of ALL_COMPANIONS) {
    if (companions[file]) continue;
    excluded.push({ block: `${file}#all sections`, reason: excludeMap[file] || DEFAULT_EXCLUSION[file] });
  }
  if (t.excluded_ordinary) {
    for (const [block, reason] of Object.entries(t.excluded_ordinary)) excluded.push({ block, reason });
  }
  const ordinary = t.ordinary !== undefined
    ? t.ordinary
    : (String(t.attack_class).startsWith("ATTACK-CLASSES.md#") ? t.attack_class : null);
  const unit = {
    surface: t.surface,
    boundary: t.boundary,
    subsystem: t.subsystem,
    attack_class: t.attack_class,
    starting_paths: t.starting_paths || [],
    ordinary_attack_class_block: ordinary,
    selected_companion_blocks: selected,
    excluded_blocks: excluded,
    prior_status: t.prior_status || "none",
    wave: t.wave ?? 1,
    status: t.status || "planned",
    agent_id: t.agent_id ?? null,
  };
  if (t.lifecycle) unit.lifecycle = t.lifecycle;
  if (t.id) unit.bookkeeping = { label: t.id };
  return unit;
});

fs.writeFileSync(outPath, JSON.stringify(units, null, 2) + "\n");
console.log("wrote " + units.length + " unit specs to " + outPath);