import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const ROOTS = ["src", "test", "examples"];
const EXTENSIONS = new Set([".ts", ".mjs", ".js", ".jsonc"]);
const ERRORS = [];

function walk(dir) {
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const entry of entries) {
    const fullPath = join(dir, entry);
    const stat = statSync(fullPath);
    if (stat.isDirectory()) {
      walk(fullPath);
      continue;
    }
    const ext = entry.slice(entry.lastIndexOf("."));
    if (!EXTENSIONS.has(ext)) continue;
    const text = readFileSync(fullPath, "utf8");
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/\bconsole\.log\(/.test(line) && !fullPath.startsWith("examples")) {
        ERRORS.push(`${fullPath}:${i + 1}: avoid console.log in library or test code`);
      }
      if (/\bany\b/.test(line) && /:\s*any\b|\bas\s+any\b/.test(line) && ext === ".ts") {
        ERRORS.push(`${fullPath}:${i + 1}: avoid explicit 'any' type`);
      }
      if (/\beval\(|\bnew\s+Function\(/.test(line)) {
        ERRORS.push(`${fullPath}:${i + 1}: dynamic code execution is disallowed`);
      }
      if (/\t/.test(line)) {
        ERRORS.push(`${fullPath}:${i + 1}: use spaces instead of tabs`);
      }
    }
  }
}

for (const root of ROOTS) {
  walk(root);
}

if (ERRORS.length > 0) {
  console.error(ERRORS.join("\n"));
  process.exit(1);
}

process.stdout.write("lint passed\n");
