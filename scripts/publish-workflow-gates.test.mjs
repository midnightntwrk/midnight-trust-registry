import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import yaml from "js-yaml";
import { workspaceCatalog } from "./trust-registry-workspace-catalog.mjs";
import { validatePrepareRun } from "./resolve-keyless-prepare-run.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const workflow = readFileSync(join(root, ".github/workflows/publish.yml"), "utf8");
const smokeWorkflow = readFileSync(join(root, ".github/workflows/release-smoke.yml"), "utf8");
const publisher = readFileSync(join(root, "scripts/publish-npm-packages.sh"), "utf8");
const version = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;

function run(script, args) {
  return spawnSync("node", [join(root, "scripts", script), ...args], {
    cwd: root, encoding: "utf8",
  });
}

test("release version gate validates committed metadata without rewriting it", () => {
  const matching = run("release-set-version.mjs", ["--version", version, "--check"]);
  assert.equal(matching.status, 0, matching.stderr);
  const mismatched = run("release-set-version.mjs", ["--version", "999.0.0", "--check"]);
  assert.notEqual(mismatched.status, 0);
  assert.match(mismatched.stderr, /committed version differs/u);
});

test("release version update keeps root script links while pinning package dependencies", () => {
  const directory = mkdtempSync(join(tmpdir(), "tr-release-version-"));
  const releaseVersion = "0.1.0-rc1";
  try {
    mkdirSync(join(directory, "scripts"));
    for (const script of ["release-set-version.mjs", "trust-registry-workspace-catalog.mjs"]) {
      copyFileSync(join(root, "scripts", script), join(directory, "scripts", script));
    }
    const scriptDependencies = Object.fromEntries(workspaceCatalog.filter(({ artifactPackage }) => artifactPackage)
      .map(({ manifest }) =>
      [manifest.name, "workspace:*"]));
    writeFileSync(join(directory, "package.json"), JSON.stringify({
      version: "0.1.0", devDependencies: scriptDependencies,
    }));
    for (const { workspace, manifest } of workspaceCatalog) {
      const packagePath = join(directory, workspace, "package.json");
      mkdirSync(dirname(packagePath), { recursive: true });
      writeFileSync(packagePath, JSON.stringify({ name: manifest?.name ?? "@midnightntwrk/trust-registry-docs", version: "0.1.0",
        dependencies: workspace === "packages/trust-registry-client"
          ? { "@midnightntwrk/trust-registry-domain": "workspace:*" } : {},
      }));
    }
    const update = spawnSync(process.execPath,
      [join(directory, "scripts/release-set-version.mjs"), "--version", releaseVersion],
      { cwd: directory, encoding: "utf8" });
    assert.equal(update.status, 0, update.stderr);
    const updatedRoot = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
    assert.equal(updatedRoot.devDependencies["@midnightntwrk/trust-registry-domain"], "workspace:*");
    const client = JSON.parse(readFileSync(join(directory, "packages/trust-registry-client/package.json"), "utf8"));
    assert.equal(client.dependencies["@midnightntwrk/trust-registry-domain"], `workspace:${releaseVersion}`);
    const check = spawnSync(process.execPath,
      [join(directory, "scripts/release-set-version.mjs"), "--version", releaseVersion, "--check"],
      { cwd: directory, encoding: "utf8" });
    assert.equal(check.status, 0, check.stderr);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("local clean-consumer smoke refuses tarballs without a manifest", () => {
  const result = run("smoke-published-artifacts.mjs", ["--tarball-dir", "/nonexistent"]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /requires --tarball-dir and --manifest together/u);
});

test("publish workflow binds signed source, manifest verification and tested tarballs", () => {
  const required = [
    "select-publish-version.mjs --github-output",
    "release-set-version.mjs --version \"$VERSION\" --check",
    "Require green exact-source CI, Quality, and Scan",
    "Download previously tested release tarballs",
    "Verify manifest and exact release tarballs",
    "Record manifest digest for release review",
    "Publish packages to npm",
  ];
  let previous = -1;
  for (const step of required) {
    const position = workflow.indexOf(step, previous + 1);
    assert.ok(position > previous, `Publish gate is missing or out of order: ${step}`);
    previous = position;
  }
  assert.doesNotMatch(workflow, /run: node scripts\/release-set-version\.mjs --version "\$VERSION"\s*$/mu);
  assert.match(workflow, /export MANIFEST_PATH="\$TARBALL_DIR\/npm-release\.manifest\.json"/u);
  assert.match(workflow, /KEYLESS_NPM_REQUIRED: "true"/u);
  assert.match(publisher, /node scripts\/check-publish-tarball\.mjs "\$\{manifest_path\}" "\$\{tarball\}"/u);
  assert.match(publisher, /npm view "\$\{package_name\}@\$\{version\}" dist --json/u);
  assert.match(publisher, /node scripts\/check-published-package-integrity\.mjs "\$\{tarball\}" "\$\{published_dist\}"/u);
});

test("release bytes are prepared before the protected publish approval", () => {
  const parsed = yaml.load(workflow);
  const prepare = parsed.jobs.prepare;
  const publish = parsed.jobs.publish;
  assert.equal(prepare.environment, undefined);
  assert.equal(publish.needs, "prepare");
  assert.equal(publish.environment.name, "${{ github.ref == 'refs/heads/main' && 'npm-publish-stable' || 'npm-publish-canary' }}");
  assert.match(prepare.outputs.manifest_sha256, /steps\.manifest\.outputs\.sha256/u);
  const preparedSteps = prepare.steps.map((step) => step.name);
  assert.ok(preparedSteps.indexOf("Verify manifest and exact release tarballs")
    < preparedSteps.indexOf("Record manifest digest for release review"));
  const publishSteps = publish.steps.map((step) => step.name);
  const required = [
    "Download reviewed release tarballs",
    "Match reviewed manifest digest",
    "Verify manifest and exact release tarballs after approval",
    "Publish packages to npm",
  ];
  let previous = -1;
  for (const name of required) {
    const position = publishSteps.indexOf(name);
    assert.ok(position > previous, `Protected publish step is missing or out of order: ${name}`);
    previous = position;
  }
  assert.match(publish.steps.find((step) => step.name === "Match reviewed manifest digest").run,
    /check-reviewed-manifest-digest\.mjs "\$RUNNER_TEMP\/npm-release\/npm-release\.manifest\.json"/u);
  assert.match(publish.steps.find((step) => step.name === "Verify manifest and exact release tarballs after approval").run,
    /keyless-npm-release\.mjs verify/u);
  assert.ok([...prepare.steps, ...publish.steps].every((step) =>
    !/pnpm (?:run|exec|install)|compact:light|npm (?:install|pack)/u.test(step.run ?? "")));
  assert.ok(prepare.steps.some((step) => step.name === "Require green exact-source CI, Quality, and Scan"));
});

test("protected publish rejects a changed reviewed manifest digest", () => {
  const parsed = yaml.load(workflow);
  const check = parsed.jobs.publish.steps.find((step) => step.name === "Match reviewed manifest digest");
  assert.match(check.run, /check-reviewed-manifest-digest\.mjs/u);
  const directory = mkdtempSync(join(tmpdir(), "tr-reviewed-manifest-"));
  try {
    mkdirSync(join(directory, "artifacts"));
    const manifest = join(directory, "artifacts/npm-release.manifest.json");
    const original = Buffer.from('{"format":"tr-release-candidate-manifest-v2"}\n');
    writeFileSync(manifest, original);
    const digest = createHash("sha256").update(original).digest("hex");
    const verify = (expected) => spawnSync(process.execPath,
      [join(root, "scripts/check-reviewed-manifest-digest.mjs"), manifest, expected],
      { cwd: directory, encoding: "utf8" });
    assert.equal(verify(digest).status, 0);
    writeFileSync(manifest, Buffer.from(original.toString().replace("v2", "v3")));
    assert.notEqual(verify(digest).status, 0, "same-length manifest mutation must fail");
    assert.notEqual(verify("not-a-digest").status, 0, "malformed job output must fail");
    writeFileSync(manifest, original);
    const linked = join(directory, "artifacts/linked-manifest.json");
    symlinkSync(manifest, linked);
    assert.notEqual(spawnSync(process.execPath,
      [join(root, "scripts/check-reviewed-manifest-digest.mjs"), linked, digest],
      { encoding: "utf8" }).status, 0, "symlinked manifest must fail");
    rmSync(linked);
    linkSync(manifest, linked);
    assert.notEqual(verify(digest).status, 0, "hard-linked manifest must fail");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("manual package workflows cannot redirect credentials or select uncommitted release bytes", () => {
  for (const source of [workflow, smokeWorkflow]) {
    assert.ok(yaml.load(source).on.workflow_dispatch);
    assert.doesNotMatch(source, /github\.event\.inputs|registry:\s*\$\{\{/u);
    assert.match(source, /select-publish-version\.mjs --github-output/u);
    assert.match(source, /REGISTRY: https:\/\/registry\.npmjs\.org/u);
  }
  const { prepare, publish } = yaml.load(workflow).jobs;
  assert.equal(prepare.outputs.dist_tag, "${{ steps.release.outputs.dist_tag }}");
  assert.equal(prepare.outputs.release_ref, "${{ steps.release.outputs.release_ref }}");
  const review = prepare.steps.find((step) => step.name === "Record manifest digest for release review");
  assert.equal(review.env.DIST_TAG, "${{ steps.release.outputs.dist_tag }}");
  assert.match(review.run, /Dist-tag:.*\$DIST_TAG/su);
  const publishStep = publish.steps.find((step) => step.name === "Publish packages to npm");
  assert.equal(publishStep.env.NPM_TAG, "${{ needs.prepare.outputs.dist_tag }}");
  assert.equal(publishStep.env.VERSION, "${{ needs.prepare.outputs.version }}");
  assert.match(workflow, /registry-url: https:\/\/registry\.npmjs\.org/u);
});

test("publication is opt-in and preparation cannot obtain npm credentials", () => {
  const parsed = yaml.load(workflow);
  assert.deepEqual(Object.keys(parsed.on.workflow_dispatch.inputs), ["prepare_run_id", "publish"]);
  assert.equal(parsed.on.workflow_dispatch.inputs.prepare_run_id.required, true);
  assert.equal(parsed.on.workflow_dispatch.inputs.publish.type, "boolean");
  assert.equal(parsed.on.workflow_dispatch.inputs.publish.default, false);
  assert.equal(parsed.jobs.prepare.if, "github.ref == 'refs/heads/develop' || github.ref == 'refs/heads/main'");
  assert.equal(parsed.jobs.publish.if,
    "inputs.publish == true && github.ref == needs.prepare.outputs.release_ref && (github.ref == 'refs/heads/develop' || github.ref == 'refs/heads/main')");
  assert.equal(parsed.permissions["id-token"], undefined);
  assert.equal(parsed.jobs.prepare.permissions?.["id-token"], undefined);
  const prepare = JSON.stringify(parsed.jobs.prepare);
  assert.doesNotMatch(prepare, /NODE_AUTH_TOKEN|secrets\.|npm publish|publish-npm-packages/u);
  const policy = parsed.jobs.prepare.steps.find((step) => step.name === "Require npm environment reviewers and release branch policy");
  assert.equal(policy.if, "inputs.publish == true");
  assert.equal(policy.env.PUBLISH_ENVIRONMENT, parsed.jobs.publish.environment.name);
  assert.match(policy.run, /\.deployment_branch_policy == \{protected_branches: false, custom_branch_policies: true\}/u);
  assert.match(policy.run, /\.type == "required_reviewers"[\s\S]*\(\.reviewers \| length\) > 0/u);
  assert.doesNotMatch(policy.run, /can_admins_bypass|prevent_self_review/u);
  assert.match(policy.run, /\.branch_policies\[0\]\.type == "branch" and \.branch_policies\[0\]\.name == \$branch/u);
});

test("release gate queries trusted workflows and CI covers docs-only release branch pushes", () => {
  const ci = yaml.load(readFileSync(join(root, ".github/workflows/ci.yaml"), "utf8"));
  assert.ok(["develop", "main"].every((branch) => ci.on.push.branches.includes(branch)));
  assert.equal(ci.on.push.paths, undefined);
  assert.equal(ci.on.push["paths-ignore"], undefined);
  const command = yaml.load(workflow).jobs.prepare.steps
    .find((step) => step.name === "Require green exact-source CI, Quality, and Scan").run;
  assert.match(command, /set -euo pipefail/u);
  assert.match(command, /for workflow in ci\.yaml quality\.yaml scan\.yaml/u);
  assert.match(command, /--workflow "\$workflow" --branch "\$GITHUB_REF_NAME"/u);
  assert.match(command, /--event push --commit "\$GITHUB_SHA"/u);
  for (const job of Object.values(yaml.load(workflow).jobs)) {
    const download = job.steps.find((step) => step.run?.includes("download-keyless-npm-artifact.sh"));
    assert.match(download.run, /"\$GITHUB_SHA" "\$GITHUB_REF_NAME"/u);
  }
});

test("release gate requires a successful push for the exact branch and commit", () => {
  const revision = "a".repeat(40);
  const matching = { event: "push", headBranch: "develop", headSha: revision, conclusion: "success" };
  const check = (input, branch = "develop") => spawnSync(process.execPath,
    [join(root, "scripts/check-release-push-run.mjs"), revision, "ci.yaml", branch],
    { encoding: "utf8", input });
  assert.equal(check(JSON.stringify([matching])).status, 0);
  assert.equal(check(JSON.stringify([{ ...matching, headBranch: "main" }]), "main").status, 0);
  assert.equal(check(JSON.stringify([matching]), "main").status, 1);
  assert.equal(check(JSON.stringify([matching]), "feature/main").status, 1);
  for (const runs of [
    [],
    [{ ...matching, headSha: "b".repeat(40) }],
    [{ ...matching, event: "workflow_dispatch" }],
    [{ ...matching, event: "pull_request" }],
    [{ ...matching, headBranch: "main" }],
    [{ ...matching, conclusion: "failure" }],
  ]) {
    const result = check(JSON.stringify(runs));
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Successful ci\.yaml push run on develop/u);
  }
  assert.equal(check("{malformed").status, 1);
});

test("keyless prepare verifies twelve exact cache hits and has no publish job", () => {
  const candidate = yaml.load(readFileSync(join(root, ".github/workflows/prepare-keyless-release.yaml"), "utf8"));
  assert.deepEqual(Object.keys(candidate.jobs), ["restore", "prepare"]);
  assert.deepEqual(candidate.permissions, { contents: "read", actions: "read" });
  assert.deepEqual(candidate.jobs.restore.strategy.matrix.shard, Array.from({ length: 12 }, (_, i) => i));
  const restore = candidate.jobs.restore.steps.find((step) => step.id === "proving-cache");
  const context = candidate.jobs.restore.steps.find((step) => step.name === "Require committed version on the release ref");
  assert.equal(context.if, "github.event_name == 'workflow_dispatch'");
  assert.equal(context.run, "node scripts/select-publish-version.mjs --github-output");
  assert.ok(candidate.jobs.restore.steps.indexOf(context) < candidate.jobs.restore.steps.indexOf(restore));
  assert.equal(restore.with["fail-on-cache-miss"], true);
  assert.equal(restore.with["restore-keys"], undefined);
  assert.deepEqual(candidate.on.pull_request.branches, ["develop", "main"]);
  assert.match(restore.with.key, /\(github\.ref == 'refs\/heads\/main' \|\| github\.base_ref == 'main'\) && '[a-f0-9]{40}' \|\| '[a-f0-9]{40}'/u);
  assert.equal(candidate.jobs.prepare.needs, "restore");
  assert.ok(candidate.jobs.restore.steps.some((step) => step.name === "Upload shard receipt only"));
  const workflowText = JSON.stringify(candidate);
  assert.doesNotMatch(workflowText, /secrets\.|id-token|npm publish|proving-key-cache\.mjs/u);
  assert.match(workflowText, /--keyless-manifest-sha256/u);
  assert.match(workflowText, /--keyless-regeneration/u);
  assert.match(workflowText, /keyless-npm-release\.mjs create/u);
});

test("GitHub signature verification allows only exact same-repository release PR heads", () => {
  const directory = mkdtempSync(join(tmpdir(), "tr-release-pr-"));
  const repository = "midnightntwrk/midnight-trust-registry";
  const revision = "a".repeat(40);
  const eventPath = join(directory, "event.json");
  const env = { ...process.env, PATH: `${directory}:${process.env.PATH}`, GITHUB_ACTIONS: "true",
    GITHUB_EVENT_NAME: "pull_request", GITHUB_REPOSITORY: repository,
    GITHUB_EVENT_PATH: eventPath, GITHUB_SHA: "b".repeat(40), GH_TOKEN: "test-token",
    TR_MANIFEST_GITHUB_VERIFIED_COMMIT: "true" };
  try {
    writeFileSync(join(directory, "gh"), `#!/bin/sh\n[ "$2" = 'repos/${repository}/commits/${revision}' ] || exit 1\necho '{"verified":true,"reason":"valid"}'\n`, { mode: 0o700 });
    const verify = (base, head = repository, sha = revision, baseRepo = repository) => {
      writeFileSync(eventPath, JSON.stringify({ pull_request: {
        base: { ref: base, repo: { full_name: baseRepo } }, head: { sha, repo: { full_name: head } },
      } }));
      return spawnSync(process.execPath, ["--input-type=module", "-e",
        `import { verifySignedHead } from './scripts/release-candidate-manifest.mjs'; verifySignedHead('${revision}', true);`],
      { cwd: root, env, encoding: "utf8" });
    };
    for (const base of ["main", "develop"]) {
      const result = verify(base);
      assert.equal(result.status, 0, result.stderr);
    }
    assert.match(verify("other").stderr, /Only same-repository/u);
    assert.match(verify("main", "fork/registry").stderr, /Only same-repository/u);
    assert.match(verify("main", repository, revision, "fork/registry").stderr, /Only same-repository/u);
    assert.match(verify("main", repository, "c".repeat(40)).stderr, /exact Actions checkout/u);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("publish only accepts a successful exact-source manual preparation and an immutable artifact digest", () => {
  const repository = "midnightntwrk/midnight-trust-registry";
  const revision = "a".repeat(40);
  const run = { id: 123, path: ".github/workflows/prepare-keyless-release.yaml",
    repository: { full_name: repository }, head_repository: { full_name: repository },
    event: "workflow_dispatch", head_branch: "develop", head_sha: revision,
    status: "completed", conclusion: "success" };
  const artifact = { id: 234, name: "trust-registry-keyless-prepare-only",
    expired: false, digest: `sha256:${"b".repeat(64)}` };
  const check = (input, list = [artifact], branch = "develop") =>
    validatePrepareRun(input, { artifacts: list }, repository, "123", revision, branch);
  assert.deepEqual(check(run), { id: 234, sha256: "b".repeat(64) });
  assert.deepEqual(check({ ...run, head_branch: "main" }, [artifact], "main"), { id: 234, sha256: "b".repeat(64) });
  assert.throws(() => check(run, [artifact], "main"), /successful manual/u);
  for (const changes of [{ id: 122 }, { path: ".github/workflows/ci.yaml" }, { event: "pull_request" },
    { head_branch: "main" }, { head_sha: "b".repeat(40) }, { conclusion: "failure" },
    { head_repository: { full_name: "fork/registry" } }]) {
    assert.throws(() => check({ ...run, ...changes }), /successful manual/u);
  }
  for (const list of [[], [artifact, artifact], [{ ...artifact, expired: true }],
    [{ ...artifact, digest: "missing" }]]) {
    assert.throws(() => check(run, list), /unexpired, digest-pinned/u);
  }
});
