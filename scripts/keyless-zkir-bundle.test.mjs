import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createKeylessZkirBundle, createKeylessZkirBundleStreaming, materializeKeylessZkirBundle,
  reuseKeylessZkirReference, verifyKeylessZkirAgainstFullSource,
  verifyKeylessZkirBundle, verifyKeylessZkirStreaming } from "./keyless-zkir-bundle.mjs";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const revision = "a".repeat(40);

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), "tr-keyless-test-"));
  t.after(() => rm(root, { recursive: true }));
  const full = join(root, "full");
  const keyless = join(root, "keyless");
  const restored = join(root, "restored");
  const generator = join(root, "zkir");
  for (const part of ["compiler", "contract", "zkir", "keys"]) {
    await mkdir(join(full, part), { recursive: true });
  }
  await writeFile(join(full, "compiler/contract-info.json"), JSON.stringify({
    "compiler-version": "0.31.1", circuits: [{ name: "demoCircuit", proof: true }],
  }));
  await writeFile(join(full, "compiler/contract-manifest.json"), "{\"manifest-version\":\"1\"}\n");
  await writeFile(join(full, "contract/index.js"), "export const demo = true;\n");
  await writeFile(join(full, "contract/index.js.map"), "{}\n");
  await writeFile(join(full, "contract/index.d.ts"), "export declare const demo: boolean;\n");
  await writeFile(join(full, "zkir/demoCircuit.zkir"), "sample-zkir\n");
  await writeFile(join(full, "zkir/demoCircuit.bzkir"), "sample-bzkir\n");
  await writeFile(join(full, "keys/demoCircuit.prover"), "sample-zkir\n");
  await writeFile(join(full, "keys/demoCircuit.verifier"), "sample-zkir\n");
  await writeFile(generator, "#!/bin/sh\n[ \"$1\" = compile ] || exit 2\ncp \"$2\" \"$3\"\ncp \"$2\" \"$4\"\n");
  await chmod(generator, 0o700);
  return { root, full, keyless, restored, generator };
}

test("keyless bundle excludes keys and regenerates only verified outputs", async (t) => {
  const paths = await fixture(t);
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  assert.equal(created.circuitCount, 1);
  assert.equal((await readdir(paths.keyless)).includes("keys"), false);
  assert.equal((await readdir(join(paths.keyless, "zkir"))).length, 2);
  const verified = await verifyKeylessZkirBundle(paths.keyless, created.manifestSha256);
  assert.equal(verified.manifest.keys["demoCircuit.prover"], sha256("sample-zkir\n"));
  assert.equal(verified.manifest.assets["compiler/contract-manifest.json"],
    sha256("{\"manifest-version\":\"1\"}\n"));
  await materializeKeylessZkirBundle(paths.keyless, paths.restored, paths.generator,
    created.manifestSha256);
  assert.equal((await readFile(join(paths.restored, "keys/demoCircuit.prover"), "utf8")),
    "sample-zkir\n");
  assert.equal((await readFile(join(paths.restored, "keys/demoCircuit.verifier"), "utf8")),
    "sample-zkir\n");
});

test("the packaged bootstrap materializes keys outside the installed package", async (t) => {
  const paths = await fixture(t);
  const { manifestSha256 } = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  const installed = join(paths.root, "installed");
  const scripts = join(installed, "scripts");
  const managed = join(installed, "dist/managed");
  await mkdir(managed, { recursive: true });
  await mkdir(scripts);
  await rename(paths.keyless, join(managed, "trust-registry"));
  for (const name of ["bootstrap-keys.mjs", "keyless-zkir-bundle.mjs", "proof-circuit-names.mjs"]) {
    await copyFile(new URL(`../contracts/trust-registry/scripts/${name}`, import.meta.url), join(scripts, name));
  }
  const packagePath = join(installed, "package.json");
  const digest = () => spawnSync(process.execPath, [join(scripts, "bootstrap-keys.mjs"), "manifest-sha256"],
    { encoding: "utf8" });
  await writeFile(packagePath, JSON.stringify({ trustRegistryKeylessManifestSha256: "b".repeat(64) }));
  assert.match(digest().stderr, /differs from the trusted release digest/u);
  await writeFile(packagePath, JSON.stringify({ trustRegistryKeylessManifestSha256: manifestSha256 }));
  const metadata = digest();
  assert.equal(metadata.status, 0, metadata.stderr);
  assert.equal(metadata.stdout.trim(), manifestSha256);
  const bootstrap = () => spawnSync(process.execPath, [join(scripts, "bootstrap-keys.mjs"), "materialize",
    paths.restored, paths.generator, metadata.stdout.trim()], { encoding: "utf8" });
  const result = bootstrap();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).circuitCount, 1);
  assert.equal(await readFile(join(paths.restored, "keys/demoCircuit.verifier"), "utf8"), "sample-zkir\n");
  assert.ok(!(await readdir(join(managed, "trust-registry"))).includes("keys"));
  assert.match(bootstrap().stderr, /Output already exists/u);
});

const lightJs = "export const expectedVk = {};\n";
const sourceMapComment = "//# sourceMappingURL=index.js.map\n";
const sourceMap = (mappings) => `{\n  "mappings": "${mappings}"\n}\n`;
const streamingInfo = (names) => JSON.stringify({
  "compiler-version": "0.36.0", circuits: names.map((name) => ({ name, proof: true })),
});

async function writeCompactInventory(root, zkir, keys) {
  const inventory = async (part, files) => {
    const result = { type: "directory" };
    for (const name of files) {
      const file = await readFile(join(root, part, name));
      const bytes = part === "contract" && name === "index.js"
        ? Buffer.concat([file, Buffer.from(sourceMapComment)]) : file;
      result[name] = { type: "file", size: bytes.length, hash: sha256(bytes) };
    }
    return result;
  };
  const manifest = {
    "manifest-version": "1", "compiler-version": "0.36.0",
    compiler: await inventory("compiler", ["contract-info.json"]),
    contract: await inventory("contract", ["index.d.ts", "index.js", "index.js.map"]),
    zkir: await inventory("zkir", zkir),
    ...(keys ? { keys: await inventory("keys", keys) } : {}),
  };
  await writeFile(join(root, "compiler/contract-manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
}

test("streaming output matches an independent two-circuit full-build inventory", async (t) => {
  const paths = await fixture(t);
  await assert.rejects(createKeylessZkirBundleStreaming(paths.full, paths.keyless, revision,
    paths.generator, sha256(await readFile(paths.generator))), /retained proving keys/u);
  const light = join(paths.root, "light");
  await mkdir(light);
  for (const part of ["compiler", "contract", "zkir"]) {
    await mkdir(join(light, part));
  }
  await writeFile(join(paths.full, "compiler/contract-info.json"), streamingInfo(["laterCircuit", "demoCircuit"]));
  await writeFile(join(paths.full, "zkir/laterCircuit.zkir"), "later-zkir\n");
  for (const name of ["compiler/contract-info.json", "contract/index.d.ts",
    "zkir/demoCircuit.zkir", "zkir/laterCircuit.zkir"]) {
    await writeFile(join(light, name), await readFile(join(paths.full, name)));
  }
  await writeFile(join(light, "contract/index.js"), lightJs);
  await writeFile(join(light, "contract/index.js.map"), sourceMap("AAAA;"));
  await writeCompactInventory(light, ["demoCircuit.zkir", "laterCircuit.zkir"]);
  await writeFile(join(paths.full, "contract/index.js"), [
    "export const expectedVk = {",
    `  'demoCircuit': '${sha256("sample-zkir\n")}',`,
    `  'laterCircuit': '${sha256("later-zkir\n")}',`,
    "};", "",
  ].join("\n"));
  await writeFile(join(paths.full, "contract/index.js.map"), sourceMap("AAAA;;;;"));
  await writeFile(join(paths.full, "zkir/laterCircuit.bzkir"), "sample-bzkir\n");
  await writeFile(join(paths.full, "keys/laterCircuit.prover"), "later-zkir\n");
  await writeFile(join(paths.full, "keys/laterCircuit.verifier"), "later-zkir\n");
  await writeCompactInventory(paths.full,
    ["demoCircuit.bzkir", "demoCircuit.zkir", "laterCircuit.bzkir", "laterCircuit.zkir"],
    ["demoCircuit.prover", "demoCircuit.verifier", "laterCircuit.prover", "laterCircuit.verifier"]);
  const script = "#!/bin/sh\n[ \"$1\" = compile ] || exit 2\ncp \"$2\" \"$3\"\ncp \"$2\" \"$4\"\nprintf 'sample-bzkir\\n' > \"${2%.zkir}.bzkir\"\n";
  await writeFile(paths.generator, script);
  await chmod(paths.generator, 0o700);
  const result = await createKeylessZkirBundleStreaming(light, paths.keyless, revision,
    paths.generator, sha256(script));
  assert.equal(result.circuitCount, 2);
  assert.equal((await readdir(paths.keyless)).includes("keys"), false);
  await verifyKeylessZkirAgainstFullSource(paths.keyless, paths.full, result.manifestSha256, revision);
  const streamed = await verifyKeylessZkirStreaming(paths.keyless, result.manifestSha256,
    paths.generator, sha256(script), revision);
  assert.equal(streamed.matched, true);
  const rebound = join(paths.root, "rebound");
  const nextRevision = "b".repeat(40);
  const digest = await reuseKeylessZkirReference(light, paths.keyless, result.manifestSha256,
    rebound, nextRevision);
  await verifyKeylessZkirAgainstFullSource(rebound, paths.full, digest, nextRevision);
  await writeFile(join(light, "contract/index.d.ts"), "stale declaration\n");
  await assert.rejects(reuseKeylessZkirReference(light, paths.keyless, result.manifestSha256,
    join(paths.root, "bad-rebound"), nextRevision), /does not match its manifest/u);
  assert.deepEqual((await readdir(paths.root)).filter((name) => name.startsWith("keyless.partial-")), []);
});

test("streaming builder rejects wrong generator and incomplete later circuit atomically", async (t) => {
  const paths = await fixture(t);
  await writeFile(join(paths.full, "compiler/contract-info.json"), streamingInfo(["demoCircuit", "laterCircuit"]));
  await writeFile(join(paths.full, "zkir/laterCircuit.zkir"), "later-zkir\n");
  await rm(join(paths.full, "keys"), { recursive: true });
  await rm(join(paths.full, "zkir/demoCircuit.bzkir"));
  await writeFile(join(paths.full, "contract/index.js"), lightJs);
  await writeFile(join(paths.full, "contract/index.js.map"), sourceMap("AAAA;"));
  await writeCompactInventory(paths.full, ["demoCircuit.zkir", "laterCircuit.zkir"]);
  const script = "#!/bin/sh\ncase \"$2\" in *laterCircuit*) exit 4;; esac\ncp \"$2\" \"$3\"\ncp \"$2\" \"$4\"\nprintf 'sample-bzkir\\n' > \"${2%.zkir}.bzkir\"\n";
  await writeFile(paths.generator, script);
  await chmod(paths.generator, 0o700);
  await assert.rejects(createKeylessZkirBundleStreaming(paths.full, paths.keyless, revision,
    paths.generator, "b".repeat(64)), /trusted binary digest/u);
  await assert.rejects(createKeylessZkirBundleStreaming(paths.full, paths.keyless, revision,
    paths.generator, sha256(script)));
  await assert.rejects(lstat(paths.keyless), { code: "ENOENT" });
  const emptyScript = "#!/bin/sh\n: > \"$3\"\ncp \"$2\" \"$4\"\nprintf 'sample-bzkir\\n' > \"${2%.zkir}.bzkir\"\n";
  await writeFile(paths.generator, emptyScript);
  await assert.rejects(createKeylessZkirBundleStreaming(paths.full, paths.keyless, revision,
    paths.generator, sha256(emptyScript)), /Generated output is empty/u);
  await assert.rejects(lstat(paths.keyless), { code: "ENOENT" });
  assert.deepEqual((await readdir(paths.root)).filter((name) => name.startsWith("keyless.partial-")), []);
});

test("streaming builder rejects stale compiler assets before invoking the generator", async (t) => {
  const paths = await fixture(t);
  await rm(join(paths.full, "keys"), { recursive: true });
  await rm(join(paths.full, "zkir/demoCircuit.bzkir"));
  await writeFile(join(paths.full, "compiler/contract-info.json"), streamingInfo(["demoCircuit"]));
  await writeFile(join(paths.full, "contract/index.js"), lightJs);
  await writeFile(join(paths.full, "contract/index.js.map"), sourceMap("AAAA;"));
  await writeCompactInventory(paths.full, ["demoCircuit.zkir"]);
  const keygenHash = sha256(await readFile(paths.generator));
  for (const path of ["compiler/contract-info.json", "contract/index.d.ts", "contract/index.js.map",
    "zkir/demoCircuit.zkir"]) {
    const file = join(paths.full, path);
    const original = await readFile(file, "utf8");
    await writeFile(file, `${original} `);
    await assert.rejects(createKeylessZkirBundleStreaming(paths.full, paths.keyless, revision,
      paths.generator, keygenHash), { message: `Light Compact asset does not match its manifest: ${path}` });
    await assert.rejects(lstat(paths.keyless), { code: "ENOENT" });
    await writeFile(file, original);
  }
});

test("streaming verifier checks a pinned generator and discards per-circuit keys", async (t) => {
  const paths = await fixture(t);
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  const script = "#!/bin/sh\n[ \"$1\" = compile ] || exit 2\ncp \"$2\" \"$3\"\ncp \"$2\" \"$4\"\nprintf 'sample-bzkir\\n' > \"${2%.zkir}.bzkir\"\n";
  await writeFile(paths.generator, script);
  const generatorHash = sha256(script);
  const result = await verifyKeylessZkirStreaming(paths.keyless, created.manifestSha256,
    paths.generator, generatorHash, revision);
  assert.equal(result.circuitCount, 1);
  assert.equal(result.matched, true);
  assert.equal(result.sourceRevision, revision);
  assert.equal(result.keygenSha256, generatorHash);
  assert.deepEqual(await readdir(join(paths.keyless, "zkir")), ["demoCircuit.bzkir", "demoCircuit.zkir"]);
  await assert.rejects(verifyKeylessZkirStreaming(paths.keyless, created.manifestSha256,
    paths.generator, "b".repeat(64), revision), /trusted binary digest/u);
  await assert.rejects(verifyKeylessZkirStreaming(paths.keyless, created.manifestSha256,
    paths.generator, generatorHash, "b".repeat(40)), /source revision/u);
  const corrupted = script.replace("cp \"$2\" \"$4\"", "printf wrong > \"$4\"");
  await writeFile(paths.generator, corrupted);
  await assert.rejects(verifyKeylessZkirStreaming(paths.keyless, created.manifestSha256,
    paths.generator, sha256(corrupted), revision), /Regenerated key or binary ZKIR hash mismatch/u);
});

test("streaming verifier executes its pinned snapshot after the original generator changes", async (t) => {
  const paths = await fixture(t);
  await writeFile(join(paths.full, "compiler/contract-info.json"), JSON.stringify({
    "compiler-version": "0.31.1", circuits: [
      { name: "demoCircuit", proof: true }, { name: "laterCircuit", proof: true },
    ],
  }));
  await writeFile(join(paths.full, "zkir/laterCircuit.zkir"), "later-zkir\n");
  await writeFile(join(paths.full, "zkir/laterCircuit.bzkir"), "later-bzkir\n");
  await writeFile(join(paths.full, "keys/laterCircuit.prover"), "later-zkir\n");
  await writeFile(join(paths.full, "keys/laterCircuit.verifier"), "later-zkir\n");
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  const script = `#!/bin/sh
[ "$1" = compile ] || exit 2
cp "$2" "$3"
cp "$2" "$4"
case "$2" in
  *demoCircuit*)
    printf 'sample-bzkir\\n' > "\${2%.zkir}.bzkir"
    printf '#!/bin/sh\\nexit 7\\n' > ${JSON.stringify(paths.generator)}
    ;;
  *laterCircuit*) printf 'later-bzkir\\n' > "\${2%.zkir}.bzkir" ;;
esac
`;
  await writeFile(paths.generator, script);
  const result = await verifyKeylessZkirStreaming(paths.keyless, created.manifestSha256,
    paths.generator, sha256(script), revision);
  assert.equal(result.circuitCount, 2);
  assert.match(await readFile(paths.generator, "utf8"), /exit 7/u);
});

test("trusted digest and ZKIR mutations fail before materialization", async (t) => {
  const paths = await fixture(t);
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  await assert.rejects(verifyKeylessZkirBundle(paths.keyless, "b".repeat(64)), /trusted release digest/u);
  await writeFile(join(paths.keyless, "zkir/demoCircuit.zkir"), "different\n");
  await assert.rejects(materializeKeylessZkirBundle(paths.keyless, paths.restored,
    paths.generator, created.manifestSha256), /asset hash mismatch/u);
  await assert.rejects(lstat(paths.restored), { code: "ENOENT" });
});

test("a changed Compact contract manifest fails before key regeneration", async (t) => {
  const paths = await fixture(t);
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  await writeFile(join(paths.keyless, "compiler/contract-manifest.json"), "{}\n");
  await assert.rejects(materializeKeylessZkirBundle(paths.keyless, paths.restored,
    paths.generator, created.manifestSha256), /asset hash mismatch/u);
  await assert.rejects(lstat(paths.restored), { code: "ENOENT" });
});

test("Ledger 9 source without a Compact contract manifest cannot become keyless", async (t) => {
  const paths = await fixture(t);
  await rm(join(paths.full, "compiler/contract-manifest.json"));
  await assert.rejects(createKeylessZkirBundle(paths.full, paths.keyless, revision,
    paths.generator), /Compiler assets/u);
  await assert.rejects(lstat(paths.keyless), { code: "ENOENT" });
});

test("builder rejects a keyless manifest that differs from signed-source outputs", async (t) => {
  const paths = await fixture(t);
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  await verifyKeylessZkirAgainstFullSource(paths.keyless, paths.full, created.manifestSha256,
    revision);
  await assert.rejects(verifyKeylessZkirAgainstFullSource(paths.keyless, paths.full,
    created.manifestSha256, "b".repeat(40)), /source revision/u);
  await writeFile(join(paths.full, "keys/demoCircuit.verifier"), "changed\n");
  await assert.rejects(verifyKeylessZkirAgainstFullSource(paths.keyless, paths.full,
    created.manifestSha256, revision), /Expected key differs from full source/u);
});

test("wrong generator and wrong regenerated keys fail closed", async (t) => {
  const paths = await fixture(t);
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  await writeFile(paths.generator, "#!/bin/sh\nexit 0\n");
  await assert.rejects(materializeKeylessZkirBundle(paths.keyless, paths.restored,
    paths.generator, created.manifestSha256), /binary digest/u);
  await writeFile(paths.generator, "#!/bin/sh\n[ \"$1\" = compile ] || exit 2\ncp \"$2\" \"$3\"\ncp \"$2\" \"$4\"\n");
  const manifestPath = join(paths.keyless, "keyless-manifest.json");
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  manifest.keys["demoCircuit.prover"] = "c".repeat(64);
  const bytes = `${JSON.stringify(manifest, null, 2)}\n`;
  await writeFile(manifestPath, bytes);
  await assert.rejects(materializeKeylessZkirBundle(paths.keyless, paths.restored,
    paths.generator, sha256(bytes)), /Regenerated key hash mismatch/u);
  assert.deepEqual((await readdir(paths.root)).filter((name) => name.startsWith("restored")), []);
});

test("extra files and symlinks cannot enter the source or release bundle", async (t) => {
  const paths = await fixture(t);
  await writeFile(join(paths.full, "zkir/forged.zkir"), "forged");
  await assert.rejects(createKeylessZkirBundle(paths.full, paths.keyless, revision,
    paths.generator), /ZKIR assets/u);
  await rm(join(paths.full, "zkir/forged.zkir"));
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  await symlink(join(paths.full, "keys/demoCircuit.prover"), join(paths.keyless, "leaked.prover"));
  await assert.rejects(verifyKeylessZkirBundle(paths.keyless, created.manifestSha256),
    /Non-regular bundle entry/u);
});

test("a failed later circuit leaves no accepted cache or partial destination", async (t) => {
  const paths = await fixture(t);
  await writeFile(join(paths.full, "compiler/contract-info.json"), JSON.stringify({
    "compiler-version": "0.31.1", circuits: [
      { name: "demoCircuit", proof: true }, { name: "laterCircuit", proof: true },
    ],
  }));
  await writeFile(join(paths.full, "zkir/laterCircuit.zkir"), "later-zkir\n");
  await writeFile(join(paths.full, "zkir/laterCircuit.bzkir"), "later-bzkir\n");
  await writeFile(join(paths.full, "keys/laterCircuit.prover"), "later-zkir\n");
  await writeFile(join(paths.full, "keys/laterCircuit.verifier"), "later-zkir\n");
  await writeFile(paths.generator, "#!/bin/sh\ncase \"$2\" in *laterCircuit*) exit 4;; esac\ncp \"$2\" \"$3\"\ncp \"$2\" \"$4\"\n");
  const created = await createKeylessZkirBundle(paths.full, paths.keyless, revision, paths.generator);
  await assert.rejects(materializeKeylessZkirBundle(paths.keyless, paths.restored,
    paths.generator, created.manifestSha256, 2), /Key generation failed for circuit laterCircuit/u);
  assert.deepEqual((await readdir(paths.root)).filter((name) => name.startsWith("restored")), []);
});
