# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- migrate Registry's direct DID and VC dependencies to the published official-scope
  1.0.0 cohort, keeping exact workspace overrides, the Ledger 9 Compact
  composition, installed-runtime verification, and runtime image proof-artifact
  stripping aligned. The 0.1.0 Ledger 8 bundle remains unchanged; this change
  does not publish Trust Registry 1.0.0 or qualify a deployed VP journey.

## [0.1.0]

### Release scope

- First self-hosted, local/offline Ledger 8 reference release. This is a
  non-production developer distribution, not a deployed-registry security or
  end-to-end qualification. Preview, Preprod, Mainnet, and Ledger 9 are out of
  scope.
- Ship the Compact registry contract, domain/client and adapter packages,
  local API and portals, and a source-bound standalone bundle with pinned
  images and proof inputs. The contract package carries keyless ZKIR inputs,
  not prover or verifier key bytes; operators regenerate keys privately.
- Keep npm and GHCR publication separate from the GitHub bundle. The first
  release does not claim public npm packages or published application images.
- The local genesis reported by a node is configuration evidence, not an
  independent signed approval. Contract deployment, finalized readback,
  egress-denied actor journeys, deployed restore, and human security review
  remain open for a deployable release.

### Changed

- scope guided-demo browser votes to a persisted local workspace instance ID,
  so recreating the fixture cannot inherit votes from an earlier run
- render guided-demo API text and attribute values through DOM assignment
  instead of a hand-written HTML escaping chain; cover hostile labels, IDs,
  and API errors in the browser
- add an operator-only `decide` command for standalone acceptance cases. It
  records each explicit verdict and referenced evidence hashes in a private
  decision file instead of requiring manual manifest edits; it never verifies
  receipt truth, reviewer identity, finality, or release readiness
- require an injected trusted-time source for the opt-in local issuer proposal
  port, pass its reading to live evidence verification, and reject expired or
  not-yet-valid accepted evidence before provider use and again at the pinned
  transport send boundary after journal reservation. The signed-plan CLI remains
  read-only; this is not deployed actor evidence
- add an experimental Node-only local issuer submitter that checks node and
  indexer genesis, binds the SDK provider pair, and owns a non-reconnecting
  Polkadot transport with bounded connection/submission attempts. Bound the
  SDK's later indexer transaction read on the same provider instance; an
  expired read or uncertain broadcast quarantines its approved deployment
  target across provider instances until journal reconciliation and process
  restart. A pending broadcast reserves that target, and the private proposal
  journal blocks new proposals after restart while any ambiguous reservation
  remains. Audited recovery of never-observed attempts remains open in #220;
  live qualification still blocks API write-path wiring
- exercise local issuer submission with the real private journal across
  restart and ambiguous SDK responses; this remains mocked-network evidence
- require the local issuer circuit-call helper to check the private journal's
  deployment binding, finalized reader's genesis, and submitting providers'
  asserted identity before reservation; SDK-mocked tests remain
  non-qualification evidence until an authenticated provider adapter exists
- bind an empty local proposal journal to the signed genesis, registry, and
  contract before submissions; enforce that binding for embedded local-ledger
  proposal routes, read local resolutions through the bound source rather than
  a port callback, return sanitized 503s for unavailable local evidence or
  invalid private journal files, reject cross-deployment reconciliation, and
  distinguish absent readback from observed attempts without permitting retry
- prepare a private first-run standalone Compose environment from a verified
  install bundle and record explicit ledger-bridge topology/egress observations
  without advancing deployment or release approvals
- document a nonconflicting, selected-project installation relay for concurrent
  local stacks; it must be removed before offline runtime qualification
- retain pre-genesis stack observation history and stop interactive setup when
  local stack preparation is deferred
- require a prepared stack's live observation before its genesis pin can be
  recorded, including through the explicit wizard command
- derive private unsigned genesis and release-committee approval drafts from
  observed setup pins and public reviewer inputs without auto-approving them
- require live stack observation for v3 genesis paths, recheck bundled Compose
  bytes, and require reviewer-supplied approval time in unsigned drafts
- pin both base and offline Compose bytes in v3 install bundles; new wizard
  stacks require those verified bytes and matching archived image references
- verify wizard-prepared indexer credentials and proof-cache bind source against
  running containers without persisting secrets; reject extra mounts and
  elevated container privileges
- allow a separate named local qualification Compose project with distinct
  loopback ports and volumes, while topology and egress checks verify the
  selected project and reject public or unexpected port bindings
- require a second, detached governance approval that binds the release
  maintenance roster to the staged deployment receipt, contract address,
  reserved plan, and pinned release manifest after finalized bootstrap readback
  and before preparing the
  committee transition; missing or ambiguous receipts remain blocked, while
  pre-existing attempts retain read-only reconciliation without retrospective
  approval
- add a read-only local deployment-attempt scanner that pins indexed block
  ancestry to the approved genesis and a captured finalized node head, reports
  public deployment candidates and pending-extrinsic count, and never treats
  an empty scan as recovery approval
- require signed governance approval before retrying a local maintenance
  transition after a crash with no journal; bind the decision to the expired
  attempt and an independently reviewed finalized checkpoint, retain the
  recovered attempt in history, and block retry if later reconciliation
  contradicts the absence finding. Intent expiry is not part of the signed
  maintenance update, so the original signature remains sensitive until the
  bootstrap authority counter advances
- expose a production canonical maintainer-bundle builder and use it in the
  simulator; duplicate IDs now fail before Compact execution with a specific
  error, while direct Compact callers still face strict signer ordering.
  Epoch evidence rejects noncanonical signer sets before Schnorr verification.
- reject all-member maintainer thresholds and removals that would strand the
  remaining quorum; add a single old-quorum-authorized action that updates
  policy and suspends a maintainer atomically, without an intermediate
  reduced-quorum ledger state. Recovery requires the larger of the old default
  and emergency thresholds. The existing active-target self-vote rejection
  also applies to this recovery action
- require governed maintainer signer bundles to use a unique, ascending
  little-endian key-ID order with zero padding. Signer-set and event hashes are
  canonical for a quorum; the epoch record's first signer is the lowest key ID,
  not the transaction submitter. Pre-release order-dependent evidence must be
  regenerated for the new contract build
- bootstrap registry identity, policy, and the first maintainer atomically in
  the Compact constructor; govern later actions with signatures bound to the
  declared network commitment, deployed contract address, active policy, and
  action sequence. Governed API prepare responses expose the same signing
  domain, and submit routes precheck votes against freshly prepared context
- moved pre-release contract fixture and client simulator exports to explicit
  `/testing` and `/simulator` subpaths instead of shipping them from production
  package roots; packaged smoke checks enforce those boundaries
- require canonical role-specific scope preimages and matching commitments at
  application-challenge issue and consume boundaries
- restricted generic maintainer audit events to a fixed action kind so raw
  authorization cannot emit a lifecycle or epoch event without its transition
- reject incompatible contract formats before simulator evidence, status, and
  raw client record reads
- bound the issuer status-registry, authority-method, and status-policy choice
  to a governed ledger commitment and epoch-authenticated issuer evidence;
  reject missing or substituted preimages without claiming live VC status
- require exactly one epoch maintainer signature in the pre-release evidence
  bundle schema, matching the signature persisted by the format-one contract;
  multi-signature prototype bundles are not accepted. Malformed encoding now
  produces an epoch-specific error on client and simulator verification
  surfaces; cardinality remains a schema error for clients and a domain error
  for direct simulator calls
- bound the process-local application challenge store to a finite live-entry
  capacity with idle expiry and same-binding supersession; challenge consumption
  now returns canonical lowercase hashes and reports invalid clocks or capacity
  exhaustion as operational errors
- bound recognition authorization and activation to the proposed evidence
  commitment, rejecting silent evidence replacement between governance steps
- selected contract format 1 for the first 0.1.0 deployment rather than
  migrating unreleased prototype formats; old policy roots, signatures, and
  event evidence require a fresh deployment and are not reinterpreted
- tightened policy-record versions to monotonic `vN` notation and required an
  explicit `effectiveUntil` for superseded records (pre-release API change)
- pinned Compact runtime exactly across contract, client, and VC probe packages;
  light validation now rejects published DID/VC runtime-version drift
- replaced the simulator's application-evidence hash stand-in with a
  domain-separated, key-bound JubJub signature; application evidence validation
  now requires the expected `applicationId` and rejects invalid or future
  evaluation times
- bound governed action signatures and governance event hashes to the active
  policy snapshot in the pre-release contract format, with separate epoch
  publication-policy commitments; earlier prototype state is not compatible
- selected the checked-in Compact compiler version for contract builds and
  validated the active compiler default during the light gate
- bound governance policy snapshot digests and versions to signed threshold
  revisions, historical epoch roots, and client evidence verification in the
  initial contract-format-1 reference profile
- upgraded published Midnight DID packages to `0.7.0` and replaced retired
  vendored VC tarballs with published VC core and DID-binding packages at `0.2.0`
- moved clean-consumer artifact smoke tests to npm-resolved identity dependencies
- removed Turbo cache restore from the fork-capable CI lane and limited cache
  publication to trusted pushes
- prevented OpenID Federation statements from re-signing unanchored issuer
  status-registry hints and added DID/VC integration scenarios to CI
- upgraded the published `midnight-did` package chain and contract Schnorr
  helper from `0.5.0-rc1` to `0.5.0-rc2`
- added protected, develop-only npm publishing with local artifact and
  published-package smoke validation
- upgraded published `midnight-did` dependencies consumed by trust-registry from
  `0.4.0` to the `0.5.0-rc2` package baseline
- aligned the repo with the pnpm `10.34.1` baseline used by the current DID
  repository
- pinned repository workflows, added Scorecard coverage, and aligned Dependabot
  grouping and cooldown policy with the public `midnight-did` repository
- added pi.dev project settings and public contribution, security, and release
  policy checks

### Removed

- removed the public first-call registry initializer and the pre-release
  policy-only maintainer signing helpers; existing prototype signatures and
  event hashes are not accepted by this unreleased contract format
- removed the pre-release `authorizeMaintainerAction` circuit and simulator
  wrapper with caller-supplied action kinds; use `authorizeMaintainerAuditEvent`
  for a fixed-kind generic audit event
- removed pre-release direct-create verifier, auditor, and recognition
  circuits and simulator wrappers; all four roles use the governed
  proposal, authorization, and activation state machine
- removed pre-release unbound maintainer action signing/digest exports; callers
  must sign and verify against the active policy commitment

### Added

- added a loopback-only guided role demo with issuer, verifier, auditor, and
  maintainer personas; its dedicated labeled workspace and role-limited inbox
  prevent accidental actions against other local operator workspaces, while
  unknown API statuses fail closed before rendering. Browser votes remain
  unauthenticated fixture controls, not governed approvals
- defined a canonical V1 issuer status-policy binding preimage and fixed digest
  vector; ledger anchoring and supported status verification remain pending
- added a five-minute, one-use off-ledger application challenge service with
  context binding, exact evidence-envelope matching, and an in-memory
  reference store for local testing
- defined the 0.1.0 actor/use-case profile, executable milestone issue plan,
  and current VC signer-authorization anchor delivery boundary
- public-repo hardening with PR-title/body validation and a quality workflow
- root demo commands for preparing a seeded operator workspace and booting the
  API, admin console, and applicant portal from the repo root
- issue-backed backlog tracking for the next 20 trust-registry implementation
  slices
