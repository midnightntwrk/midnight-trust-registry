#!/usr/bin/env node

import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));

export function selectPublishContext(value) {
  if (value === "1.0.0") return { version: value, distTag: "latest", ref: "refs/heads/main" };
  if (typeof value === "string" && /^(?:0\.1\.0|1\.0\.0)-rc[1-9][0-9]*$/u.test(value)) {
    return { version: value, distTag: "next", ref: "refs/heads/develop" };
  }
  throw new Error("Package publication requires a committed 0.1.0-rcN, 1.0.0-rcN, or 1.0.0 version");
}

export const selectPublishVersion = (value) => selectPublishContext(value).version;

function requireReleaseRef(context) {
  if (process.env.GITHUB_REF !== context.ref) {
    throw new Error(`Release ${context.version} requires ${context.ref}`);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const args = process.argv.slice(2);
    const context = selectPublishContext(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version);
    const { version, distTag, ref } = context;
    if (args.length === 1 && args[0] === "--github-output") {
      requireReleaseRef(context);
      if (!process.env.GITHUB_OUTPUT) throw new Error("GITHUB_OUTPUT is required");
      appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\ndist_tag=${distTag}\nrelease_ref=${ref}\n`, { encoding: "utf8" });
    } else if (args.length === 2 && args[0] === "--dist-tag") {
      requireReleaseRef(context);
      if (args[1] !== version) throw new Error("Requested release version differs from committed source");
      process.stdout.write(`${distTag}\n`);
    } else if (args.length === 0) {
      process.stdout.write(`${version}\n`);
    } else {
      throw new Error("Usage: select-publish-version.mjs [--github-output | --dist-tag <version>]");
    }
  } catch (error) {
    console.error(`Publish version selection failed: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
