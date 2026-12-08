// Canonical form and SHA-256 of each example record, computed in JavaScript,
// so Python and TypeScript implementations can be checked against one reference.
// Run from the repo root: node spec/vectors/records/gen_records.mjs > spec/vectors/records/vectors.json
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
function canon(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
}
const dir = "spec/examples/v1";
const cases = readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => {
  const value = JSON.parse(readFileSync(`${dir}/${f}`, "utf8"));
  const expected = canon(value);
  return { file: `${dir}/${f}`, expected, sha256: createHash("sha256").update(expected, "utf8").digest("hex") };
});
process.stdout.write(JSON.stringify({ cases }, null, 1) + "\n");
