import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { selectPublishContext, selectPublishVersion } from "./select-publish-version.mjs";

test("only approved committed release versions enter npm publication", () => {
  for (const version of ["0.1.0-rc1", "0.1.0-rc12", "1.0.0-rc1", "1.0.0-rc20"]) {
    assert.deepEqual(selectPublishContext(version), { version, distTag: "next", ref: "refs/heads/develop" });
    assert.equal(selectPublishVersion(version), version);
  }
  assert.deepEqual(selectPublishContext("1.0.0"), { version: "1.0.0", distTag: "latest", ref: "refs/heads/main" });
  for (const value of ["0.1.0", "0.1.0-rc0", "0.1.0-rc01", "0.1.1-rc1", "1.0.0-rc01",
    "1.0.0-beta.1", "1.0.0+metadata", "1.0.1", "2.0.0", "1.0.0\n", "1.0.0-rc1\n",
    "0.1.0-rc1; echo injected", undefined]) {
    assert.throws(() => selectPublishVersion(value), /Package publication requires a committed/u);
  }
});

test("GitHub outputs bind the version and tag from the source manifest", () => {
  const root = mkdtempSync(join(tmpdir(), "tr-release-context-"));
  try {
    const script = join(root, "scripts", "select-publish-version.mjs");
    const output = join(root, "github-output");
    mkdirSync(join(root, "scripts"));
    copyFileSync(new URL("./select-publish-version.mjs", import.meta.url), script);
    for (const [version, distTag, branch] of [
      ["0.1.0-rc3", "next", "develop"], ["1.0.0-rc1", "next", "develop"], ["1.0.0", "latest", "main"],
    ]) {
      writeFileSync(join(root, "package.json"), JSON.stringify({ version }));
      writeFileSync(output, "");
      const run = (ref) => spawnSync(process.execPath, [realpathSync(script), "--github-output"], {
        env: { ...process.env, GITHUB_OUTPUT: output, GITHUB_REF: ref }, encoding: "utf8",
      });
      for (const ref of [`refs/heads/${branch === "main" ? "develop" : "main"}`,
        `refs/tags/${branch}`, "refs/heads/feature/main", ""]) {
        const rejected = run(ref);
        assert.equal(rejected.status, 1);
        assert.match(rejected.stderr, new RegExp(`requires refs/heads/${branch}`, "u"));
        assert.equal(readFileSync(output, "utf8"), "");
      }
      const result = run(`refs/heads/${branch}`);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(readFileSync(output, "utf8"), `version=${version}\ndist_tag=${distTag}\nrelease_ref=refs/heads/${branch}\n`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
