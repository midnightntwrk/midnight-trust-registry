import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

test("the publish downloader accepts the Prepare receipt and rejects alternate archive layouts", () => {
  const check = (entries) => spawnSync(process.execPath,
    [fileURLToPath(new URL("./check-keyless-npm-archive-list.mjs", import.meta.url))],
    { input: `${entries.join("\n")}\n`, encoding: "utf8" });
  const prepare = readFileSync(new URL("../.github/workflows/prepare-keyless-release.yaml", import.meta.url), "utf8");
  const producer = prepare.match(/tee artifacts\/keyless-prepare\/([\w.-]+\.json)/u)?.[1];
  assert.ok(producer);
  const paths = [...Array.from({ length: 10 }, (_, i) => `package-${i}.tgz`),
    producer, "key-regeneration.json", "npm-release.manifest.json", "SHA256SUMS"];
  assert.equal(check(paths).status, 0);
  for (const alternate of ["cache-receipt.json", "../reference-receipt.json", "package-extra.tgz", paths[0]]) {
    const invalid = check(paths.map((path) => path === producer ? alternate : path));
    assert.notEqual(invalid.status, 0);
    assert.match(invalid.stderr, /Unexpected keyless release archive entries/u);
  }
});
