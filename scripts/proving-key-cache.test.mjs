import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";

import { findZkirBinary, synchronizeProvingKeys } from "./proving-key-cache.mjs";

test("finds the pinned Ledger 9 ZKIR binary and rejects ambiguous installs", () => {
  const root = mkdtempSync(join(tmpdir(), "tr-zkir-binary-"));
  try {
    const platform = join(root, "versions", "0.36.0", "x86_64-linux");
    mkdirSync(platform, { recursive: true });
    const binary = join(platform, "zkir-v3");
    writeFileSync(binary, "fixture");
    assert.equal(findZkirBinary("0.36.0", root), binary);
    writeFileSync(join(platform, "zkir"), "ambiguous");
    assert.throws(() => findZkirBinary("0.36.0", root), /Expected one pinned zkir binary/u);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Quality covers every proving-key shard exactly once", () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const workflow = yaml.load(readFileSync(join(root, ".github/workflows/quality.yaml"), "utf8"));
  const job = workflow.jobs["proving-keys"];
  const shards = job.strategy.matrix.shard;
  assert.ok(shards.length >= 2);
  assert.deepEqual(shards, Array.from({ length: shards.length }, (_, index) => index));
  const verify = job.steps.find((step) => step.name === "Verify and complete shard proving keys");
  assert.equal(verify.run, `node scripts/proving-key-cache.mjs \${{ matrix.shard }} ${shards.length}`);
  assert.equal(job.needs, "quality");
  assert.equal(job.if, "needs.quality.outputs.proving_required == 'true' && !inputs.keyless_linux");
  const keyless = workflow.jobs["keyless-linux"];
  assert.equal(keyless.needs, "quality");
  assert.equal(keyless.if, "github.event_name == 'workflow_dispatch' && inputs.keyless_linux");
  const generate = keyless.steps.find((step) => step.name === "Create and verify keyless candidate");
  assert.match(generate.run, /keyless-zkir-bundle\.mjs create-streaming/u);
  assert.equal(generate.env.COMPACT_VERSION, "${{ steps.compact-version.outputs.version }}");
  assert.ok(generate.run.includes('"$COMPACT_VERSION"'));
  assert.ok(!generate.run.includes("${{"));
});

test("keyless retention compares full release refs case-sensitively", () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const { steps } = yaml.load(readFileSync(join(root, ".github/workflows/quality.yaml"), "utf8"))
    .jobs["keyless-linux"];
  const policy = steps.find((step) => step.id === "reference-retention");
  const upload = steps.find((step) => step.name === "Upload keyless reference candidate for independent comparison");
  assert.equal(upload.with["retention-days"], "${{ steps.reference-retention.outputs.days }}");
  assert.ok(steps.indexOf(policy) < steps.indexOf(upload));
  const dir = mkdtempSync(join(tmpdir(), "tr-keyless-retention-"));
  const output = join(dir, "output");
  try {
    for (const [ref, days] of [
      ["refs/heads/develop", 30], ["refs/heads/main", 30],
      ["refs/heads/Develop", 7], ["refs/heads/MAIN", 7],
      ["refs/heads/topic/main", 7], ["refs/tags/main", 7], ["", 7],
    ]) {
      writeFileSync(output, "");
      execFileSync("bash", ["-c", policy.run], {
        env: { ...process.env, GITHUB_REF: ref, GITHUB_OUTPUT: output },
      });
      assert.equal(readFileSync(output, "utf8"), `days=${days}\n`, ref);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("reuses matching circuits and regenerates only changed or corrupted keys", () => {
  const root = mkdtempSync(join(tmpdir(), "tr-proving-cache-"));
  try {
    const zkirDir = join(root, "zkir");
    const keyDir = join(root, "keys");
    const distKeyDir = join(root, "dist-keys");
    mkdirSync(zkirDir);
    writeFileSync(join(zkirDir, "first.zkir"), "first-v1");
    writeFileSync(join(zkirDir, "second.zkir"), "second-v1");
    const compiled = [];
    const input = {
      zkirDir, keyDir, distKeyDir, compactVersion: "0.31.1", zkirVersion: "zkir 0.31.1",
      compile: (path, prover, verifier) => {
        compiled.push(path);
        const data = readFileSync(path, "utf8");
        writeFileSync(prover, `prover:${data}`);
        writeFileSync(verifier, `verifier:${data}`);
      },
    };
    assert.deepEqual(synchronizeProvingKeys(input), { total: 2, reused: 0, generated: 2 });
    assert.deepEqual(synchronizeProvingKeys(input), { total: 2, reused: 2, generated: 0 });
    assert.equal(readFileSync(join(distKeyDir, "first.prover"), "utf8"), "prover:first-v1");

    writeFileSync(join(zkirDir, "first.zkir"), "first-v2");
    assert.deepEqual(synchronizeProvingKeys(input), { total: 2, reused: 1, generated: 1 });
    assert.equal(compiled.length, 3);

    writeFileSync(join(keyDir, "second.verifier"), "corrupted");
    assert.deepEqual(synchronizeProvingKeys(input), { total: 2, reused: 1, generated: 1 });
    assert.equal(readFileSync(join(keyDir, "second.verifier"), "utf8"), "verifier:second-v1");

    assert.deepEqual(synchronizeProvingKeys({ ...input, zkirVersion: "zkir 0.31.2" }),
      { total: 2, reused: 0, generated: 2 });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("fails closed when no ZKIR circuits are available", () => {
  const root = mkdtempSync(join(tmpdir(), "tr-proving-empty-"));
  try {
    assert.throws(() => synchronizeProvingKeys({
      zkirDir: root, keyDir: join(root, "keys"), compactVersion: "0.31.1", zkirVersion: "zkir 0.31.1",
      compile: () => assert.fail("no circuit should compile"),
    }), /No generated ZKIR/u);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("shards cover every circuit once and reuse only matching key pairs", () => {
  const root = mkdtempSync(join(tmpdir(), "tr-proving-shards-"));
  try {
    const zkirDir = join(root, "zkir");
    mkdirSync(zkirDir);
    for (const name of ["alpha", "beta", "gamma", "delta", "epsilon"]) {
      writeFileSync(join(zkirDir, `${name}.zkir`), name);
    }
    const compiled = [];
    const input = {
      zkirDir, compactVersion: "0.31.1", zkirVersion: "zkir 0.31.1", shardCount: 2,
      compile: (path, prover, verifier) => {
        compiled.push(path);
        const data = readFileSync(path, "utf8");
        writeFileSync(prover, `prover:${data}`);
        writeFileSync(verifier, `verifier:${data}`);
      },
    };
    assert.deepEqual(synchronizeProvingKeys({ ...input, shardIndex: 0, keyDir: join(root, "shard-0") }),
      { total: 3, reused: 0, generated: 3 });
    assert.deepEqual(synchronizeProvingKeys({ ...input, shardIndex: 1, keyDir: join(root, "shard-1") }),
      { total: 2, reused: 0, generated: 2 });
    assert.equal(new Set(compiled).size, 5);
    assert.deepEqual(synchronizeProvingKeys({ ...input, shardIndex: 0, keyDir: join(root, "shard-0") }),
      { total: 3, reused: 3, generated: 0 });
    writeFileSync(join(zkirDir, "delta.zkir"), "delta-v2");
    assert.deepEqual(synchronizeProvingKeys({ ...input, shardIndex: 0, keyDir: join(root, "shard-0") }),
      { total: 3, reused: 2, generated: 1 });
    assert.throws(() => synchronizeProvingKeys({ ...input, shardIndex: 2, keyDir: join(root, "bad") }),
      /Invalid proving-key shard/u);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
