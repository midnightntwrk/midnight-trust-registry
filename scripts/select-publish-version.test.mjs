import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { selectPublishContext, selectPublishVersion } from "./select-publish-version.mjs";

test("only approved committed release versions enter npm publication", () => {
  for (const version of ["0.1.0-rc1", "0.1.0-rc12", "1.0.0-rc1", "1.0.0-rc20"]) {
    assert.deepEqual(selectPublishContext(version), { version, distTag: "next" });
    assert.equal(selectPublishVersion(version), version);
  }
  assert.deepEqual(selectPublishContext("1.0.0"), { version: "1.0.0", distTag: "latest" });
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
    for (const [version, distTag] of [["1.0.0-rc1", "next"], ["1.0.0", "latest"]]) {
      writeFileSync(join(root, "package.json"), JSON.stringify({ version }));
      writeFileSync(output, "");
      execFileSync(process.execPath, [realpathSync(script), "--github-output"], {
        env: { ...process.env, GITHUB_OUTPUT: output },
      });
      assert.equal(readFileSync(output, "utf8"), `version=${version}\ndist_tag=${distTag}\n`);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
