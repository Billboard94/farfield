#!/usr/bin/env node
// Extract named blocks from a skill markdown file into <outdir>/<baseslug>/<keyslug>.txt.
// Blocks: bold class headings (**Name** ...) and ## / #### section headings.
// A block runs from its heading line to the next heading line or a `---` rule or EOF.
import fs from "fs";
import path from "path";

const [, , file, outdir] = process.argv;
const base = path.basename(file, ".md");
const lines = fs.readFileSync(file, "utf8").split("\n");
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80);

const isBoldHeading = (l) => /^\*\*.+?\*\*\s*(?:\(.*\))?\s*$/.test(l);
const isH = (l) => /^(#{2,4})\s+/.test(l);
const isRule = (l) => /^---\s*$/.test(l);

let blocks = [];
let cur = null;
for (const line of lines) {
  if (isBoldHeading(line) || isH(line) || isRule(line)) {
    if (cur) { blocks.push(cur); cur = null; }
    if (isRule(line)) continue;
    const m = line.match(/^\*\*(.+?)\*\*/) || line.match(/^#{2,4}\s+(.+)/);
    if (m) {
      const title = m[1].trim();
      const key = title.replace(/\s*\(.*\)\s*$/, "").trim();
      cur = { title, key, lines: [line] };
    }
  } else if (cur) {
    cur.lines.push(line);
  }
}
if (cur) blocks.push(cur);

const dir = path.join(outdir, slug(base));
fs.mkdirSync(dir, { recursive: true });
const written = [];
for (const b of blocks) {
  while (b.lines.length && b.lines[b.lines.length - 1].trim() === "") b.lines.pop();
  if (b.lines.length === 0) continue;
  const f = path.join(dir, `${slug(b.key)}.txt`);
  fs.writeFileSync(f, b.lines.join("\n") + "\n");
  written.push({ key: b.key, ref: `${base}.md#${b.key}`, file: f, lines: b.lines.length });
}
console.log(JSON.stringify(written, null, 2));