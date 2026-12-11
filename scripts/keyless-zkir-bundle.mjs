#!/usr/bin/env node

import { resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { runKeylessBundleCommand } from "../contracts/trust-registry/scripts/keyless-zkir-bundle.mjs";

export * from "../contracts/trust-registry/scripts/keyless-zkir-bundle.mjs";

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await runKeylessBundleCommand(process.argv.slice(2));
}
