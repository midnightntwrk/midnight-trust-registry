#!/usr/bin/env node

import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { KEYLESS_MANIFEST_DIGEST_FIELD, materializeKeylessZkirBundle, verifyKeylessZkirBundle,
  verifyKeylessZkirStreaming } from "./keyless-zkir-bundle.mjs";

const bundle = fileURLToPath(new URL("../dist/managed/trust-registry/", import.meta.url));
const [command, ...args] = process.argv.slice(2);
try {
  if (command === "manifest-sha256" && args.length === 0) {
    const metadata = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
    const digest = metadata[KEYLESS_MANIFEST_DIGEST_FIELD];
    if (typeof digest !== "string") throw new Error("This package has no published keyless manifest digest");
    await verifyKeylessZkirBundle(bundle, digest);
    console.log(digest);
  } else if (command === "materialize" && (args.length === 3 || args.length === 4)) {
    const [destination, generator, digest, jobs] = args;
    const result = await materializeKeylessZkirBundle(bundle, destination, generator, digest,
      jobs === undefined ? 1 : Number(jobs));
    console.log(JSON.stringify(result));
  } else if (command === "verify" && args.length >= 3) {
    const [generator, digest, ...circuits] = args;
    const { manifest } = await verifyKeylessZkirBundle(bundle, digest);
    if (manifest.platform !== `${process.platform}/${process.arch}`) {
      throw new Error(`Key generation requires the release toolchain for ${manifest.platform}`);
    }
    const result = await verifyKeylessZkirStreaming(bundle, digest, generator,
      manifest.keygenSha256, manifest.sourceRevision, circuits);
    console.log(JSON.stringify(result));
  } else {
    throw new Error("Usage: trust-registry-bootstrap-keys manifest-sha256 | materialize <output> <zkir-v3> <trusted-manifest-sha256> [jobs] | verify <zkir-v3> <trusted-manifest-sha256> <circuit>...");
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : "Proof-key bootstrap failed");
  process.exitCode = 1;
}
