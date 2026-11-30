// Writes internal/console/ui/dist/source-hash.txt: the lowercase hex SHA-256
// of web/console's sources, so a Go test can tell when the committed build
// no longer matches them. The Go test recomputes it the same way:
//
//   files: every regular file under web/console whose path relative to it is
//   index.html, package.json, package-lock.json, vite.config.ts, a
//   tsconfig*.json at the top, or starts with src/ or scripts/; never under
//   node_modules/ or dist/, and never a dotfile (any segment starting ".").
//   order: relative paths with forward slashes, sorted byte-wise ascending.
//   hash: one SHA-256 over relpath + "\n" + bytes + "\n" for each file.

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "..", "..", "internal", "console", "ui", "dist", "source-hash.txt");

function included(rel) {
  const parts = rel.split("/");
  if (parts.some((p) => p.startsWith("."))) return false;
  if (parts[0] === "node_modules" || parts[0] === "dist") return false;
  if (parts.length === 1) {
    return ["index.html", "package.json", "package-lock.json", "vite.config.ts"].includes(rel) ||
      (rel.startsWith("tsconfig") && rel.endsWith(".json"));
  }
  return parts[0] === "src" || parts[0] === "scripts";
}

function walk(dir, rel, acc) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const r = rel ? rel + "/" + e.name : e.name;
    if (e.name.startsWith(".") || (!rel && (e.name === "node_modules" || e.name === "dist"))) continue;
    if (e.isDirectory()) walk(join(dir, e.name), r, acc);
    else if (e.isFile() && included(r)) acc.push(r);
  }
  return acc;
}

const files = walk(root, "", []).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
const h = createHash("sha256");
for (const rel of files) {
  h.update(rel + "\n");
  h.update(readFileSync(join(root, ...rel.split("/"))));
  h.update("\n");
}
const sum = h.digest("hex");
mkdirSync(dirname(out), { recursive: true });
// No trailing newline: the file is exactly the 64 hex digits.
writeFileSync(out, sum);
console.log(`source-hash: ${sum} over ${files.length} files`);
