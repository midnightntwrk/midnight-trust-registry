import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFile, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const publisher = join(root, "scripts/publish-npm-packages.sh");

const fakeNode = `#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  scripts/select-publish-version.mjs) exec "$REAL_NODE" "$@" ;;
  scripts/release-candidate-manifest.mjs) exit 0 ;;
  scripts/trust-registry-workspace-catalog.mjs)
    printf 'catalog\\n' >> "$FAKE_LOG"
    if [[ "$FAKE_CATALOG" == failure ]]; then exit 17; fi
    if [[ "$FAKE_CATALOG" == populated ]]; then printf 'workspace-a\\n'; fi
    ;;
  --input-type=module)
    if [[ "$*" == *workspace-a* ]]; then printf '%s' "$FAKE_PACKAGE_NAME"; else exec "$REAL_NODE" "$@"; fi
    ;;
  -e) exec "$REAL_NODE" "$@" ;;
  scripts/check-publish-tarball.mjs) printf 'manifest-check\\n' >> "$FAKE_LOG" ;;
  scripts/check-published-package-integrity.mjs) exec "$REAL_NODE" "$@" ;;
  *) printf 'unexpected node call: %s\\n' "$1" >&2; exit 30 ;;
esac
`;

const fakeNpm = `#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  view)
    if [[ "$3" == dist-tags ]]; then
      printf 'tag-check\\n' >> "$FAKE_LOG"
      cat "$FAKE_NPM_TAGS"
      exit 0
    fi
    printf 'view\\n' >> "$FAKE_LOG"
    case "$FAKE_NPM_VIEW" in
      existing) cat "$FAKE_NPM_DIST" ;;
      missing) printf 'npm error code E404\\n' >&2; exit 1 ;;
      failure) printf 'npm error code E503\\n' >&2; exit 1 ;;
    esac
    ;;
  publish) printf 'publish:%s\\n' "\${!#}" >> "$FAKE_LOG" ;;
  *) printf 'unexpected npm call: %s\\n' "$1" >&2; exit 30 ;;
esac
`;

// Stub registry I/O and catalog generation only; the published-byte integrity helper runs for real.
async function runPublisher({ catalog = "populated", lookup = "missing", integrityBytes,
  sourceVersion = "1.0.0-rc1", version = sourceVersion, distTag = "next",
  ref = sourceVersion === "1.0.0" ? "refs/heads/main" : "refs/heads/develop",
  packageName = "@midnightntwrk/trust-registry-client", observedTags = { [distTag]: version },
} = {}) {
  const temp = await mkdtemp(join(tmpdir(), "tr-publish-runner-"));
  try {
    const bin = join(temp, "bin");
    const tarballDir = join(temp, "tarballs");
    await mkdir(bin);
    await mkdir(tarballDir);
    await mkdir(join(temp, "scripts"));
    await copyFile(join(root, "scripts/select-publish-version.mjs"), join(temp, "scripts/select-publish-version.mjs"));
    await copyFile(join(root, "scripts/check-published-package-integrity.mjs"),
      join(temp, "scripts/check-published-package-integrity.mjs"));
    await writeFile(join(temp, "package.json"), JSON.stringify({ version: sourceVersion }));
    const tarball = Buffer.from("reviewed tarball bytes");
    await writeFile(join(tarballDir, `${packageName.slice(1).replace("/", "-")}-${version}.tgz`), tarball);
    await writeFile(join(temp, "manifest.json"), JSON.stringify({ packageVersion: sourceVersion }));
    await writeFile(join(bin, "node"), fakeNode, { mode: 0o755 });
    await writeFile(join(bin, "npm"), fakeNpm, { mode: 0o755 });
    const digest = createHash("sha512").update(integrityBytes ?? tarball).digest("base64");
    await writeFile(join(temp, "dist.json"), JSON.stringify({ integrity: `sha512-${digest}` }));
    await writeFile(join(temp, "tags.json"), JSON.stringify(observedTags));
    const result = spawnSync("bash", [publisher], {
      cwd: temp,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        REAL_NODE: process.execPath,
        FAKE_LOG: join(temp, "calls.log"),
        FAKE_CATALOG: catalog,
        FAKE_NPM_VIEW: lookup,
        FAKE_NPM_DIST: join(temp, "dist.json"),
        FAKE_NPM_TAGS: join(temp, "tags.json"),
        FAKE_PACKAGE_NAME: packageName,
        VERSION: version,
        GITHUB_REF: ref,
        NPM_TAG: distTag,
        MANIFEST_PATH: join(temp, "manifest.json"),
        TARBALL_DIR: tarballDir,
        REGISTRY: "https://registry.invalid",
      },
    });
    let calls = "";
    try { calls = await readFile(join(temp, "calls.log"), "utf8"); } catch { /* No calls. */ }
    return { result, calls: calls.trim().split("\n").filter(Boolean) };
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

test("catalog failure or empty catalog cannot succeed without publishing", async () => {
  for (const catalog of ["failure", "empty"]) {
    const { result, calls } = await runPublisher({ catalog });
    assert.notEqual(result.status, 0);
    assert.deepEqual(calls, ["catalog"]);
  }
});

test("a missing version publishes only after a manifest recheck", async () => {
  const { result, calls } = await runPublisher();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(calls, ["catalog", "view", "manifest-check", "publish:next", "tag-check"]);
});

test("only the committed final release can publish to latest", async () => {
  const final = await runPublisher({ sourceVersion: "1.0.0", distTag: "latest" });
  assert.equal(final.result.status, 0, final.result.stderr);
  assert.deepEqual(final.calls, ["catalog", "view", "manifest-check", "publish:latest", "tag-check"]);
  for (const options of [{ distTag: "latest" }, { sourceVersion: "1.0.0" },
    { sourceVersion: "1.0.0", version: "1.0.0-rc1", distTag: "latest" }, { distTag: "" }]) {
    const { result, calls } = await runPublisher(options);
    assert.notEqual(result.status, 0);
    assert.deepEqual(calls, []);
    assert.match(result.stderr, /differs from (?:the committed release context|committed source)/u);
  }
});

test("publisher refuses legacy or unrelated package coordinates before npm lookup", async () => {
  for (const packageName of ["@midnight-ntwrk/trust-registry-client", "@midnightntwrk/midnight-did"]) {
    const { result, calls } = await runPublisher({ packageName });
    assert.notEqual(result.status, 0);
    assert.deepEqual(calls, ["catalog"]);
    assert.match(result.stderr, /not an official-scope Trust Registry package/u);
  }
});

test("publisher refuses a release from its opposite channel ref before npm lookup", async () => {
  for (const options of [
    { sourceVersion: "1.0.0", distTag: "latest", ref: "refs/heads/develop" },
    { ref: "refs/heads/main" },
  ]) {
    const { result, calls } = await runPublisher(options);
    assert.notEqual(result.status, 0);
    assert.deepEqual(calls, []);
    assert.match(result.stderr, /requires refs\/heads\/(main|develop)/u);
  }
});

test("an identical existing version is skipped after byte verification", async () => {
  const { result, calls } = await runPublisher({ lookup: "existing" });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(calls, ["catalog", "view", "manifest-check", "tag-check"]);
  assert.match(result.stdout, /already exists with matching bytes/u);
});

test("resume refuses stale or missing dist-tags without retagging", async () => {
  for (const observedTags of [{}, { latest: "0.1.0-rc3" }]) {
    const { result, calls } = await runPublisher({
      sourceVersion: "1.0.0", distTag: "latest", lookup: "existing", observedTags,
    });
    assert.notEqual(result.status, 0);
    assert.deepEqual(calls, ["catalog", "view", "manifest-check", "tag-check"]);
    assert.match(result.stderr, /latest does not resolve to 1\.0\.0; no retag attempted/u);
  }
});

test("changed registry bytes or an uncertain lookup fail closed", async () => {
  const changed = await runPublisher({ lookup: "existing", integrityBytes: Buffer.from("other bytes") });
  assert.notEqual(changed.result.status, 0);
  assert.deepEqual(changed.calls, ["catalog", "view", "manifest-check"]);
  assert.match(changed.result.stderr, /integrity differs/u);
  const uncertain = await runPublisher({ lookup: "failure" });
  assert.notEqual(uncertain.result.status, 0);
  assert.deepEqual(uncertain.calls, ["catalog", "view"]);
  assert.match(uncertain.result.stderr, /refusing publish/u);
});
