# Dependency update policy

Trust Registry uses the pinned pnpm version in `package.json` and resolves new
dependencies with these workspace policies:

The root `packageManager` pin selects the reviewed development/CI toolchain.
Published workspace packages retain `engines.pnpm: >=10`; a toolchain security
update must not silently narrow their consumer compatibility.

- `blockExoticSubdeps: true` rejects transitive Git, URL, and other exotic
  sources outside the configured registries.
- `trustPolicy: no-downgrade` rejects a version whose publication trust is
  weaker than an earlier version.
- `minimumReleaseAge: 10080` waits seven days before resolving a newly
  published version. A frozen install of an already reviewed lockfile remains
  reproducible.

Renovate separately waits 14 days for routine third-party updates. Major,
minor, and patch updates for Midnight npm packages wait at least seven days
under both Renovate and pnpm. Renovate keeps the preset's exceptions for
security alerts, scheduled lockfile maintenance, and update types without
release timestamps (such as npm pins). Those exceptions do not disable pnpm's
resolution policy.

For an urgent security update, propose an exact `package@version` entry in
`minimumReleaseAgeExclude` in a reviewed PR. Link the advisory, identify the
release owner, explain why waiting is unsafe, and record when the exception
will be removed. Do not exclude an entire package family or disable the
workspace policy. A `trustPolicyExclude` entry needs separate evidence for the
exact artifact and a documented owner; an age exception does not waive trust
checks. Re-run frozen install, audit, package tests, and applicable CI after
any exception or dependency change.

This pnpm resolution policy is separate from npm CLI publication. Do not set a
global npm `min-release-age` for the release job: its smoke test must install
the exact prerelease immediately after publication. npm publication still
requires the protected workflow and release approval described in #271.

## Official npm scope migration

Publish Registry packages only as `@midnightntwrk`. On Ledger 9, move the
Midnight JS and testkit `5.0.1` cohort together so provider types and their
runtime use the same dependency graph. The SDK scope change does not change
the pinned protocol runtime. Its legacy `compact-js@3.0.2`,
`compact-runtime@0.21.0`, `platform-js@3.0.0`, and
`onchain-runtime-v3@3.0.0` edges have no exact official-scope equivalent.
Do not substitute a different major version or alias a package merely to
remove a literal from the lockfile.

Treat DID and VC as a separately verified cohort. Before migrating it, compare
each published artifact and make sure the VC bridge depends on the same
official DID packages. Keep historical Ledger 8 release records and actual
dependency names intact until their successor is qualified.

Before moving the DID/VC overrides, update and test proving-input detection
for the official scope as a separate reviewed gate change. It currently
matches legacy-scope overrides; this SDK-only migration does not change it.
