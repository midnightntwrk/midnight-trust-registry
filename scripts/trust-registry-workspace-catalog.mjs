#!/usr/bin/env node

import { stdout } from "node:process";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const artifactDirectory = "artifacts/npm";
export const repositoryUrl =
  "git+https://github.com/midnightntwrk/midnight-trust-registry.git";

export const workspaceCatalog = [
  {
    workspace: "contracts/trust-registry",
    artifactPackage: true,
    publishPackage: true,
    compactManagedDirectory: "trust-registry",
    manifest: {
      name: "@midnightntwrk/trust-registry-contract",
      files: [
        "dist/**",
        "src/**/*.compact",
        "README.md",
        "scripts/*.mjs",
        "package.json",
        "tsconfig.json",
        "tsconfig.build.json",
      ],
      exports: [
        ".",
        "./contract",
        "./signing",
        "./testing",
        "./proof-keys",
        "./resources/zkir/*",
        "./resources/keyless-manifest.json",
        "./managed/trust-registry/contract/index.js",
      ],
      requiredPackedPaths: [
        "README.md",
        "package.json",
        "src/trust-registry.compact",
        "dist/index.js",
        "dist/contract.js",
        "dist/signing.js",
        "dist/testing.js",
        "dist/proof-keys.js",
        "dist/managed/trust-registry/contract/index.js",
      ],
      smokeImports: [
        "@midnightntwrk/trust-registry-contract",
        "@midnightntwrk/trust-registry-contract/contract",
        "@midnightntwrk/trust-registry-contract/signing",
        "@midnightntwrk/trust-registry-contract/testing",
        "@midnightntwrk/trust-registry-contract/proof-keys",
        "@midnightntwrk/trust-registry-contract/managed/trust-registry/contract/index.js",
      ],
    },
  },
  {
    workspace: "packages/trust-registry-domain",
    artifactPackage: true,
    publishPackage: true,
    manifest: {
      name: "@midnightntwrk/trust-registry-domain",
      files: ["dist/**", "README.md"],
      exports: [".", "./browser"],
      requiredPackedPaths: ["README.md", "package.json", "dist/index.js", "dist/browser.js"],
      smokeImports: ["@midnightntwrk/trust-registry-domain", "@midnightntwrk/trust-registry-domain/browser"],
    },
  },
  {
    workspace: "packages/trust-registry-client",
    artifactPackage: true,
    publishPackage: true,
    manifest: {
      name: "@midnightntwrk/trust-registry-client",
      files: ["dist/**", "README.md"],
      exports: [".", "./simulator", "./browser-authentication"],
      requiredPackedPaths: ["README.md", "package.json", "dist/index.js", "dist/simulator-client.js", "dist/browser-authentication.js"],
      smokeImports: ["@midnightntwrk/trust-registry-client", "@midnightntwrk/trust-registry-client/simulator", "@midnightntwrk/trust-registry-client/browser-authentication"],
    },
  },
  {
    workspace: "packages/trust-registry-integration",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-integration",
      files: ["dist/**", "src/compact/vc-authority-consumer.compact", "README.md"],
      exports: [".", "./local-pinned-submission-provider", "./reviewer-signature-status",
        "./reviewer-signature-verifier",
        "./fixtures/vc-authority-consumer.compact"],
      requiredPackedPaths: [
        "README.md", "package.json", "dist/index.js", "dist/local-pinned-submission-provider.js",
        "dist/reviewer-signature-status.js",
        "dist/reviewer-signature-verifier.js",
        "src/compact/vc-authority-consumer.compact",
      ],
      smokeImports: [
        "@midnightntwrk/trust-registry-integration",
        "@midnightntwrk/trust-registry-integration/local-pinned-submission-provider",
        "@midnightntwrk/trust-registry-integration/reviewer-signature-status",
        "@midnightntwrk/trust-registry-integration/reviewer-signature-verifier",
      ],
    },
  },
  {
    workspace: "packages/trust-registry-cli",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-cli",
      files: ["bin/trust-registry.mjs", "dist/**", "README.md"],
      exports: [".", "./cli"],
      bin: ["trust-registry"],
      requiredPackedPaths: [
        "README.md",
        "package.json",
        "bin/trust-registry.mjs",
        "dist/index.js",
        "dist/cli.js",
      ],
      smokeImports: [
        "@midnightntwrk/trust-registry-cli",
        "@midnightntwrk/trust-registry-cli/cli",
      ],
    },
  },
  {
    workspace: "adapters/trqp",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-trqp-adapter",
      files: ["dist/**", "README.md"],
      exports: ["."],
      requiredPackedPaths: ["README.md", "package.json", "dist/index.js"],
      smokeImports: ["@midnightntwrk/trust-registry-trqp-adapter"],
    },
  },
  {
    workspace: "packages/trust-registry-api",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-api",
      files: ["bin/trust-registry-api.mjs", "dist/**", "README.md"],
      exports: [".", "./cli", "./server", "./browser-schemas"],
      bin: ["trust-registry-api"],
      requiredPackedPaths: [
        "README.md",
        "package.json",
        "bin/trust-registry-api.mjs",
        "dist/index.js",
        "dist/cli.js",
        "dist/server.js",
        "dist/browser-schemas.js",
      ],
      smokeImports: [
        "@midnightntwrk/trust-registry-api",
        "@midnightntwrk/trust-registry-api/cli",
        "@midnightntwrk/trust-registry-api/server",
        "@midnightntwrk/trust-registry-api/browser-schemas",
      ],
    },
  },
  {
    workspace: "adapters/openid-federation",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-openid-federation-adapter",
      files: ["dist/**", "README.md"],
      exports: ["."],
      requiredPackedPaths: ["README.md", "package.json", "dist/index.js"],
      smokeImports: ["@midnightntwrk/trust-registry-openid-federation-adapter"],
    },
  },
  {
    workspace: "packages/trust-registry-admin-console",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-admin-console",
      files: ["dist/**", "README.md"],
      exports: ["./api"],
      requiredPackedPaths: ["README.md", "package.json", "dist/api.js", "dist/api.d.ts"],
      smokeImports: ["@midnightntwrk/trust-registry-admin-console/api"],
    },
  },
  {
    workspace: "packages/trust-registry-applicant-portal",
    artifactPackage: true,
    publishPackage: false,
    manifest: {
      name: "@midnightntwrk/trust-registry-applicant-portal",
      files: ["dist/**", "README.md"],
      exports: ["./api"],
      requiredPackedPaths: ["README.md", "package.json", "dist/api.js", "dist/api.d.ts"],
      smokeImports: ["@midnightntwrk/trust-registry-applicant-portal/api"],
    },
  },
  {
    workspace: "docs-site",
    artifactPackage: false,
    publishPackage: false,
  },
];

export const expectedWorkspaces = ["contracts/*", "packages/*", "adapters/*", "docs-site"];

export const artifactWorkspaces = workspaceCatalog
  .filter(({ artifactPackage }) => artifactPackage)
  .map(({ workspace }) => workspace);

export const compactContractArtifactCatalog = workspaceCatalog
  .filter(({ compactManagedDirectory }) => compactManagedDirectory !== undefined)
  .map(({ workspace, compactManagedDirectory }) => ({ workspace, compactManagedDirectory }));

export const publishWorkspaces = workspaceCatalog
  .filter(({ publishPackage }) => publishPackage)
  .map(({ workspace }) => workspace);

export const localOnlyArtifactWorkspaces = workspaceCatalog
  .filter(({ artifactPackage, publishPackage }) => artifactPackage && !publishPackage)
  .map(({ workspace }) => workspace);

export const packageManifestCatalog = new Map(
  workspaceCatalog
    .filter(({ artifactPackage }) => artifactPackage)
    .map(({ workspace, manifest }) => [workspace, manifest]),
);

const isDirectExecution =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
const [command] = process.argv.slice(2);

if (isDirectExecution) {
  switch (command) {
    case "--artifact-workspaces":
      stdout.write(`${artifactWorkspaces.join("\n")}\n`);
      break;
    case "--publish-workspaces":
      stdout.write(`${publishWorkspaces.join("\n")}\n`);
      break;
    case "--package-names":
      stdout.write(
        `${publishWorkspaces
          .map((workspace) => packageManifestCatalog.get(workspace)?.name ?? "")
          .filter(Boolean)
          .join("\n")}\n`,
      );
      break;
    case undefined:
    case "--help":
      stdout.write(
        [
          "Usage: node scripts/trust-registry-workspace-catalog.mjs <command>",
          "",
          "Commands:",
          "  --artifact-workspaces  Print artifact workspaces.",
          "  --publish-workspaces   Print artifact workspaces in pack/smoke order.",
          "  --package-names        Print artifact package names in pack/smoke order.",
        ].join("\n"),
      );
      stdout.write("\n");
      break;
    default:
      console.error(`[trust-registry-workspace-catalog] Unknown command: ${command}`);
      process.exit(2);
  }
}
