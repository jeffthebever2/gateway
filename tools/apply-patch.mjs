// Usage: node tools/apply-patch.mjs <patch-module> [file]
// Applies a list of exact find/replace pairs. Fails without writing if any `find` does not occur exactly once.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const [patchPath, file = "src/worker.js"] = process.argv.slice(2);
if (!patchPath) { console.error("usage: node tools/apply-patch.mjs <patch-module> [file]"); process.exit(2); }
const edits = (await import(pathToFileURL(resolve(patchPath)).href)).default;
let code = readFileSync(file, "utf8");
edits.forEach(([find, replace], i) => {
  const n = code.split(find).length - 1;
  if (n !== 1) { console.error(`edit ${i}: expected 1 match, found ${n}: ${JSON.stringify(find.slice(0, 80))}`); process.exit(1); }
  code = code.replace(find, () => replace);
});
writeFileSync(file, code);
console.log(`applied ${edits.length} edits to ${file}`);
