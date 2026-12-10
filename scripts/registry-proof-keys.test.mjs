import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import test from "node:test";
import { pathToFileURL } from "node:url";

const digest = (data) => createHash("sha256").update(data).digest("hex");
const source = new URL("../contracts/trust-registry/src/proof-keys.ts", import.meta.url);

test("lazily generates, verifies, and reuses a complete proof-key pair", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "tr-proof-keys-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const module = join(root, "proof-keys.mts");
  await copyFile(source, module);
  const bundle = join(root, "managed", "trust-registry");
  await mkdir(join(bundle, "zkir"), { recursive: true });
  const input = join(bundle, "zkir", "readState.zkir");
  await writeFile(input, "text-zkir");
  const generatorPath = join(root, "generator");
  const count = join(root, "generator-invocations");
  const generator = `#!/usr/bin/env node
const fs = require('node:fs');
const [, , cmd, input, prover, verifier] = process.argv;
if (cmd !== 'compile') process.exit(1);
fs.appendFileSync(${JSON.stringify(count)}, 'run\\n');
fs.writeFileSync(input.replace(/\\.zkir$/, '.bzkir'), 'binary-zkir');
fs.writeFileSync(prover, 'prover');
fs.writeFileSync(verifier, 'verifier');
`;
  await writeFile(generatorPath, generator);
  const manifest = JSON.stringify({ format: "tr-keyless-zkir-v1", platform: `${process.platform}/${process.arch}`,
    keygenSha256: digest(generator), assets: { "zkir/readState.zkir": digest("text-zkir"),
      "zkir/readState.bzkir": digest("binary-zkir") },
    keys: { "readState.prover": digest("prover"), "readState.verifier": digest("verifier") } });
  await writeFile(join(bundle, "keyless-manifest.json"), manifest);
  const { materializeRegistryProofKeys: get } = await import(pathToFileURL(module).href);
  const options = { cacheDirectory: join(root, "cache"), manifestSha256: digest(manifest), generatorPath };

  await assert.rejects(get("../readState", options), /Invalid Registry circuit/u);
  await assert.rejects(get("unknown", options), /not in the trusted/u);
  await assert.rejects(get("readState", { ...options, manifestSha256: "a".repeat(64) }), /trusted digest/u);
  const untrusted = join(root, "untrusted-generator");
  await writeFile(untrusted, "not the pinned generator");
  await assert.rejects(get("readState", { ...options, generatorPath: untrusted }), /digest mismatch/u);
  await writeFile(input, "wrong-zkir");
  await assert.rejects(get("readState", options), /digest mismatch/u);
  assert.deepEqual(await readdir(join(options.cacheDirectory, options.manifestSha256)), []);
  await assert.rejects(readFile(count), { code: "ENOENT" });
  await writeFile(input, "text-zkir");

  const [first, second] = await Promise.all([get("readState", options), get("readState", options)]);
  assert.deepEqual(first, second);
  assert.equal(await readFile(first.proverKeyPath, "utf8"), "prover");
  assert.equal(await readFile(first.verifierKeyPath, "utf8"), "verifier");
  assert.equal(await readFile(first.binaryZkirPath, "utf8"), "binary-zkir");
  const mismatched = manifest.replace(digest("verifier"), digest("different-verifier"));
  await writeFile(join(bundle, "keyless-manifest.json"), mismatched);
  await assert.rejects(get("readState", { ...options, manifestSha256: digest(mismatched) }), /digest mismatch/u);
  assert.deepEqual(await readdir(join(options.cacheDirectory, digest(mismatched))), []);
  await writeFile(join(bundle, "keyless-manifest.json"), manifest);
  await rm(generatorPath);
  assert.deepEqual(await get("readState", options), first);
  assert.equal(await readFile(count, "utf8"), "run\nrun\n");
  await writeFile(first.verifierKeyPath, "tampered");
  await assert.rejects(get("readState", options), /digest mismatch/u);
});
