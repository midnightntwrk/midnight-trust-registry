import { readFileSync } from "node:fs";

const required = ["reference-receipt.json", "key-regeneration.json", "npm-release.manifest.json", "SHA256SUMS"];
const paths = readFileSync(0, "utf8").trimEnd().split("\n");
const packs = paths.filter((p) => /^[a-z0-9][a-z0-9.-]*\.tgz$/u.test(p));
if (paths.length !== 14 || packs.length !== 10 || new Set(paths).size !== paths.length
  || !required.every((file) => paths.includes(file))) {
  throw new Error("Unexpected keyless release archive entries");
}
