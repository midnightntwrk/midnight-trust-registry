import { MidnightNetwork } from "@midnightntwrk/midnight-did";
import { Buffer } from "node:buffer";
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createOperatorWorkspace } from "@midnightntwrk/trust-registry-cli";
import { TrustRegistrySimulatorClient } from "@midnightntwrk/trust-registry-client/simulator";
import { deriveJubjubPublicKeyFromSeed, encodeJubjubSignature, signJubjubDigest, signJubjubPayloadFromSeed } from "@midnightntwrk/midnight-did-jubjub-schnorr";
import { bytes32Commitment } from "@midnightntwrk/trust-registry-client";
import {
  computeAuthorizationScopeCommitment,
  computeApplicationEvidenceCommitment,
  computeIssuerStatusPolicyBindingCommitment,
  computePendingApplicationPayloadCommitment,
  createScopedIdentifier,
  mutationIntentDigestBytes,
  sha256Hex,
  type ApplicationEvidenceSignatureVerifier,
  type ApplicationEvidenceSubmission,
  type MutationIntent,
} from "@midnightntwrk/trust-registry-domain";
import { decodeCanonicalJubjubSignatureHex, verifyApplicationEvidenceCommitmentSignature } from "@midnightntwrk/trust-registry-contract";
import { createMaintainerFixture } from "@midnightntwrk/trust-registry-contract/testing";
import {
  applicationStatusAttestationDigest,
  createIssuerAuthorizationScopeFixture,
  capturePrivateApplicationStatusWitness,
  createApplicationVpScenarioFixture,
  createAttestedApplicationStatusSource,
  createIssuerScenarioFixture,
  createMidnightDid,
  createMidnightDidLedgerFixture,
  createMidnightDidResolver,
  LocalTrustRegistryIntegrationHarness,
  VP_FIXTURE_TIME_MS,
  VP_FIXTURE_NONCE,
} from "@midnightntwrk/trust-registry-integration";
import { afterEach, describe, expect, it } from "vitest";

import { FileApplicationAdmissionStore } from "../file-application-admission.js";
import type { FinalizedIssuerSnapshot } from "../local-issuer-proposal-port.js";
import type { LocalIssuerProposalTerms } from "../local-issuer-proposal-terms.js";
import { createCapturedIssuerLiveEvidenceVerifier, verifyCapturedIssuerStatus } from "../private-issuer-status.js";
import { computeOperatorWorkspaceCommitment } from "../workspace-commitment.js";

const label = "file-admission";
const harness = new LocalTrustRegistryIntegrationHarness(label);
const workspace = await createOperatorWorkspace({ label });
const issuer = createIssuerScenarioFixture(label);
const scope = createIssuerAuthorizationScopeFixture(issuer);
const governedResource = { type: "credentialFamily" as const, id: issuer.resourceId };
const applicationId = createScopedIdentifier("application", "issuer", issuer.authorizationId);
const seed = new Uint8Array(32).fill(47);
const now = new Date(VP_FIXTURE_TIME_MS);
const resolver = createMidnightDidResolver([
  createMidnightDidLedgerFixture(issuer.subjectDid, {
    verificationMethodId: "authentication-1",
    schnorrJubjubPublicKey: deriveJubjubPublicKeyFromSeed(seed),
  }),
]);
const signedApplication = (
  nonceByte = "22",
  ids: { applicationId: string; authorizationId: string } = { applicationId, authorizationId: issuer.authorizationId },
) => {
  const intent: MutationIntent = {
    version: "tr-mutation-intent-v1",
    registryId: harness.registryId,
    actorDid: issuer.subjectDid,
    actorKeyId: `${issuer.subjectDid}#authentication-1`,
    actorRole: "applicant",
    action: "apply",
    target: "issuer",
    targetId: ids.applicationId,
    scopeCommitment: computeAuthorizationScopeCommitment(scope),
    payloadCommitment: computePendingApplicationPayloadCommitment({
      applicationId: ids.applicationId, authorizationId: ids.authorizationId, scope, governedResource,
    }),
    nonce: `0x${nonceByte.repeat(32)}`,
    expectedWorkspaceCommitment: computeOperatorWorkspaceCommitment(workspace),
    expectedEpochId: workspace.snapshot.currentEpoch.epochId,
    issuedAt: new Date(VP_FIXTURE_TIME_MS - 60_000).toISOString(),
    expiresAt: new Date(VP_FIXTURE_TIME_MS + 60_000).toISOString(),
  };
  return {
    applicationId: ids.applicationId, authorizationId: ids.authorizationId, scope, governedResource, intent,
    signature: {
      keyId: intent.actorKeyId,
      algorithm: "jubjub-schnorr" as const,
      value: `0x${Buffer.from(encodeJubjubSignature(signJubjubPayloadFromSeed(
        seed, mutationIntentDigestBytes(intent),
      ))).toString("hex")}`,
    },
  };
};

const directories: string[] = [];
const storePath = async () => {
  const directory = await mkdtemp(join(tmpdir(), "tr-file-admission-"));
  directories.push(directory);
  return join(directory, "admission.json");
};
const store = (path: string, loadWorkspace = async () => workspace) =>
  new FileApplicationAdmissionStore(path, harness.evidenceVerifier.did, resolver, loadWorkspace);
const evidence = () => harness.createApplicationEvidence({
  applicationId: issuer.authorizationId,
  subjectDid: issuer.subjectDid,
  role: "issuer",
  scope,
  governedResource,
});

afterEach(async () => {
  await Promise.all(directories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })));
});

describe("file application admission store", () => {
  it("reconciles a verified Compact archive across instances before a fresh scoped application", async () => {
    const path = await storePath();
    const first = store(path);
    const second = store(path);
    const pending = await first.register(signedApplication(), now);
    expect(await second.listForSubjectDid(issuer.subjectDid)).toEqual([{
      subjectDid: issuer.subjectDid,
      summary: {
        applicationId, authorizationId: issuer.authorizationId, role: "issuer",
        status: "pending", createdAt: now.toISOString(),
      },
    }]);
    expect(await second.listForSubjectDid(createMidnightDid("other-applicant"))).toEqual([]);
    expect(await second.readForSubjectDid(issuer.subjectDid, applicationId)).toEqual(pending);
    expect(await second.readForSubjectDid(createMidnightDid("other-applicant"), applicationId)).toBeNull();
    expect(await second.readForSubjectDid(issuer.subjectDid, "application:unknown:v1")).toBeNull();
    const archiveHarness = new LocalTrustRegistryIntegrationHarness(label);
    await archiveHarness.proposeIssuer(issuer);
    const eventHash = await archiveHarness.archiveIssuer(issuer);
    const bundle = await archiveHarness.buildIssuerHistoricalEvidence(issuer);
    const observation = {
      authorizationId: pending.authorizationId,
      binding: pending.binding,
      status: "archived" as const,
      archiveEventHash: `0x${Buffer.from(eventHash).toString("hex")}`,
    };
    const verify = async () => {
      await new TrustRegistrySimulatorClient(archiveHarness.simulator).verifyIssuerAuthorizationBundle(
        bundle, { expectedRegistryId: archiveHarness.registryId, requireActive: false },
      );
      return bundle.authorization?.status === "archived"
        && bundle.authorization.authorizationId === observation.authorizationId
        && bundle.authorization.subjectDid === observation.binding.subjectDid
        ? bundle.authorization.lifecycleEventRoot : null;
    };
    await expect(first.recordArchived({ ...observation, authorizationId: "auth:substituted" }, verify))
      .rejects.toMatchObject({ reason: "archive-mismatch" });
    expect(await second.readPending(applicationId)).not.toBeNull();
    const archived = await first.recordArchived(observation, verify);
    expect(archived.status).toBe("archived");
    expect((await second.listForSubjectDid(issuer.subjectDid))[0]?.summary.status).toBe("archived");
    expect(await second.readForSubjectDid(issuer.subjectDid, applicationId)).toEqual(archived);
    expect(await second.readPending(applicationId)).toBeNull();
    await expect(second.acceptEvidence(applicationId, await evidence(), now))
      .rejects.toMatchObject({ reason: "unknown-application" });
    const replacement = signedApplication("23", {
      applicationId: `${applicationId}:replacement`,
      authorizationId: `${issuer.authorizationId}:replacement`,
    });
    expect((await second.register(replacement, now)).status).toBe("pending");
    await expect(first.register(signedApplication("24"), now))
      .rejects.toMatchObject({ reason: "duplicate-application" });
  });

  it("persists signed pending records and redacted accepted evidence across instances", async () => {
    const path = await storePath();
    const first = store(path);
    const second = store(path);
    const pending = await first.register(signedApplication(), now);
    expect(await second.readPending(applicationId)).toEqual(pending);
    const signedEvidence = await evidence();
    const receipt = await second.acceptEvidence(applicationId, signedEvidence, now);
    expect(await first.resolveAcceptedEvidence(applicationId)).toEqual({ evidence: signedEvidence, receipt });
    const captured = await first.readCapturedAdmission(applicationId);
    expect(captured).toEqual({ pending, accepted: { evidence: signedEvidence, receipt } });
    expect(captured.pending).not.toBe(pending);
    expect(captured.accepted?.evidence).not.toBe(signedEvidence);
    expect(await second.readCapturedAdmission("application:missing")).toEqual({ pending: null, accepted: null });
    expect(receipt.evidenceCommitment).toBe(signedEvidence.commitment);
    await expect(first.acceptEvidence(applicationId, signedEvidence, now))
      .rejects.toMatchObject({ reason: "already-accepted" });
    await expect(second.register(signedApplication(), now))
      .rejects.toMatchObject({ reason: "nonce-used" });
    const raw = await readFile(path, "utf8");
    expect(raw).not.toContain('"presentation":');
    expect(raw).not.toContain("private-vp-body");
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  it("stores a bounded status witness privately with its accepted evidence", async () => {
    const path = await storePath();
    const admission = store(path);
    await admission.register(signedApplication(), now);
    const scenario = await createApplicationVpScenarioFixture();
    const witness = capturePrivateApplicationStatusWitness({
      material: scenario.material,
      nonce: VP_FIXTURE_NONCE,
      signed: scenario.signedStatusAttestation,
    });
    const source = createAttestedApplicationStatusSource({ expectedNetwork: MidnightNetwork.Undeployed,
      resolver: scenario.input.resolver,
      fetchAttestation: async () => scenario.signedStatusAttestation,
    });
    const status = await source({
      material: scenario.material,
      binding: scenario.fixtureStatusPolicyBinding,
      nonce: VP_FIXTURE_NONCE,
      evaluatedAtMs: VP_FIXTURE_TIME_MS,
    });
    const original = await evidence();
    const envelope = {
      ...original.envelope,
      challengeHash: witness.signed.statement.challengeHash,
      statusDecisionCommitment: status.statusDecisionCommitment,
    };
    const commitment = computeApplicationEvidenceCommitment(envelope);
    const signedEvidence = { envelope, commitment, signature: harness.signApplicationEvidenceCommitment(commitment) };
    await expect(admission.acceptEvidence(applicationId, signedEvidence, now, {
      ...witness, nonce: `0x${"22".repeat(32)}`,
    })).rejects.toThrow(/differs/u);
    expect(await admission.readCapturedPrivateAdmission(applicationId, commitment)).toBeNull();
    await admission.acceptEvidence(applicationId, signedEvidence, now, witness);
    const reopened = store(path);
    const privateCapture = await reopened.readCapturedPrivateAdmission(applicationId, commitment);
    expect(privateCapture).toEqual({
      pending: await reopened.readPending(applicationId),
      accepted: await reopened.resolveAcceptedEvidence(applicationId),
      privateStatusWitness: witness,
    });
    expect(privateCapture).not.toBeNull();
    const freshNonce = `0x${"44".repeat(32)}`;
    const freshStatement = {
      ...scenario.signedStatusAttestation.statement,
      challengeHash: sha256Hex(Buffer.from(freshNonce.slice(2), "hex")),
    };
    const freshSigned = {
      statement: freshStatement,
      proof: {
        ...scenario.signedStatusAttestation.proof,
        signature: `0x${Buffer.from(encodeJubjubSignature(signJubjubDigest(
          19n, applicationStatusAttestationDigest(freshStatement),
        ))).toString("hex")}`,
      },
    };
    const verifierPublicKey = deriveJubjubPublicKeyFromSeed(createMaintainerFixture("evidence-verifier", 41).seed);
    const verifyEvidenceSignature: ApplicationEvidenceSignatureVerifier = (value, signature, verifier) => {
      if (signature.algorithm !== "jubjub-schnorr" || verifier.did !== harness.evidenceVerifier.did
        || !verifier.keyIds.includes(signature.keyId)) return false;
      try {
        return verifyApplicationEvidenceCommitmentSignature(
          verifierPublicKey,
          bytes32Commitment(signature.keyId),
          Buffer.from(value.slice(2), "hex"),
          decodeCanonicalJubjubSignatureHex(signature.value),
        );
      } catch {
        return false;
      }
    };
    const refreshInput = {
      captured: privateCapture!,
      expectedAdmission: await reopened.readCapturedAdmission(applicationId),
      submittedEvidence: signedEvidence,
      authorizationId: issuer.authorizationId,
      authorizedVerifiers: [harness.evidenceVerifier],
      verifyEvidenceSignature,
      statusPolicyBinding: scenario.fixtureStatusPolicyBinding,
      resolver: scenario.input.resolver,
      expectedNetwork: MidnightNetwork.Undeployed,
      fetchFreshAttestation: async () => freshSigned,
      freshNonce,
      trustedTimeMs: VP_FIXTURE_TIME_MS,
    };
    const refreshed = await verifyCapturedIssuerStatus(refreshInput);
    expect(refreshed.statusDecisionCommitment).toMatch(/^0x[0-9a-f]{64}$/u);
    expect(JSON.stringify(refreshed)).not.toContain("privateStatusWitness");
    const terms: LocalIssuerProposalTerms = {
      format: "tr-local-issuer-proposal-terms-v1",
      networkId: "undeployed",
      contractAddress: `0x${"ab".repeat(32)}`,
      expectedGenesisHash: `0x${"cd".repeat(32)}`,
      applicationId,
      authorizationId: issuer.authorizationId,
      evidenceCommitment: commitment,
      trustLevel: "approved",
      statusPolicyBinding: scenario.fixtureStatusPolicyBinding,
    };
    const snapshot = { finalizedBlockHash: `0x${"ef".repeat(32)}` } as FinalizedIssuerSnapshot;
    const verifierDependencies = {
      sourceRevision: "a".repeat(40),
      readCapturedPrivateAdmission: (id, evidenceCommitment) =>
        reopened.readCapturedPrivateAdmission(id, evidenceCommitment),
      readAuthorizedVerifiers: async () => [harness.evidenceVerifier],
      verifyEvidenceSignature,
      resolver: scenario.input.resolver,
      expectedNetwork: MidnightNetwork.Undeployed,
      fetchFreshAttestation: async () => freshSigned,
      readFreshNonce: async () => freshNonce,
    } satisfies Parameters<typeof createCapturedIssuerLiveEvidenceVerifier>[0];
    const verifier = createCapturedIssuerLiveEvidenceVerifier(verifierDependencies);
    const verificationInput = {
      terms,
      ...refreshInput.expectedAdmission,
      submittedEvidence: signedEvidence,
      snapshot,
      trustedTimeMs: VP_FIXTURE_TIME_MS,
    };
    await expect(verifier(verificationInput)).resolves.toMatchObject({
      format: "tr-live-issuer-evidence-verification-v1",
      sourceRevision: "a".repeat(40),
      contractAddress: terms.contractAddress,
      finalizedBlockHash: snapshot.finalizedBlockHash,
      evidenceCommitment: commitment,
      statusPolicyBindingCommitment: computeIssuerStatusPolicyBindingCommitment(terms.statusPolicyBinding),
    });
    await expect(verifier({ ...verificationInput, submittedEvidence: original })).rejects
      .toThrow(/private status witness is unavailable/u);
    await expect(createCapturedIssuerLiveEvidenceVerifier({
      ...verifierDependencies,
      fetchFreshAttestation: async () => { throw new Error("VC status authority unavailable"); },
    })(verificationInput)).rejects.toThrow(/VC status authority unavailable/u);
    await expect(verifyCapturedIssuerStatus({
      ...refreshInput, verifyEvidenceSignature: () => false,
    })).rejects.toThrow(/signature/u);
    await expect(verifyCapturedIssuerStatus({
      ...refreshInput,
      expectedAdmission: { ...refreshInput.expectedAdmission, accepted: null },
    })).rejects.toThrow(/differs from the proposal/u);
    await expect(verifyCapturedIssuerStatus({
      ...refreshInput,
      statusPolicyBinding: {
        ...scenario.fixtureStatusPolicyBinding,
        statusPolicyContentCommitment: sha256Hex("substituted-status-policy"),
      },
    })).rejects.toThrow(/private witness/u);
    privateCapture!.privateStatusWitness.nonce = `0x${"33".repeat(32)}`;
    expect((await reopened.readCapturedPrivateAdmission(applicationId, commitment))?.privateStatusWitness).toEqual(witness);
    expect(await reopened.readCapturedPrivateAdmission(applicationId, original.commitment)).toBeNull();
    expect(await reopened.resolveAcceptedEvidence(applicationId)).toEqual({
      evidence: signedEvidence,
      receipt: expect.any(Object),
    });
    expect(JSON.stringify(await reopened.readCapturedAdmission(applicationId))).not.toContain(witness.nonce);
    expect((await stat(path)).mode & 0o777).toBe(0o600);
  });

  it("admits only one concurrent cross-instance registration", async () => {
    const path = await storePath();
    const outcomes = await Promise.allSettled([
      store(path).register(signedApplication(), now),
      store(path).register(signedApplication(), now),
    ]);
    expect(outcomes.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect(outcomes.filter((result) => result.status === "rejected")).toHaveLength(1);
    expect(await store(path).readPending(applicationId)).not.toBeNull();
  });

  it("rejects mismatched evidence and stale workspace without persisting either", async () => {
    const path = await storePath();
    let currentWorkspace = workspace;
    const admission = store(path, async () => currentWorkspace);
    const changed = { ...workspace, updatedAt: new Date(VP_FIXTURE_TIME_MS + 1_000).toISOString() };
    currentWorkspace = changed;
    await expect(admission.register(signedApplication(), now))
      .rejects.toMatchObject({ reason: "stale-workspace" });
    expect(await admission.readPending(applicationId)).toBeNull();
    currentWorkspace = workspace;
    await admission.register(signedApplication(), now);
    currentWorkspace = {
      ...workspace,
      snapshot: {
        ...workspace.snapshot,
        policy: { ...workspace.snapshot.policy, version: "v2" },
      },
    };
    await expect(admission.acceptEvidence(applicationId, await evidence(), now))
      .rejects.toMatchObject({ reason: "stale-policy" });
    currentWorkspace = workspace;
    await expect(admission.acceptEvidence(applicationId, {
      ...await evidence(), presentation: "private-vp-body",
    } as ApplicationEvidenceSubmission, now)).rejects.toThrow();
    const signedEvidence = await evidence();
    const tampered = { ...signedEvidence, envelope: { ...signedEvidence.envelope, subjectDid: harness.maintainerDid } };
    await expect(admission.acceptEvidence(applicationId, tampered, now))
      .rejects.toMatchObject({ reason: "mismatched-evidence" });
    expect(await admission.resolveAcceptedEvidence(applicationId)).toBeNull();
  });

  it("rechecks the live workspace after signature verification before committing", async () => {
    const path = await storePath();
    let reads = 0;
    const changed = { ...workspace, updatedAt: new Date(VP_FIXTURE_TIME_MS + 1_000).toISOString() };
    const admission = store(path, async () => (++reads === 1 ? workspace : changed));
    await expect(admission.register(signedApplication(), now))
      .rejects.toMatchObject({ reason: "stale-workspace" });
    expect(reads).toBe(2);
    expect(await admission.readPending(applicationId)).toBeNull();
  });

  it("fails closed for malformed, public-readable, and symlinked state files", async () => {
    const path = await storePath();
    await writeFile(path, "{bad-json", { mode: 0o600 });
    await expect(store(path).readPending(applicationId)).rejects.toMatchObject({
      name: "InvalidApplicationAdmissionFileError",
    });
    await writeFile(path, "{}", { mode: 0o600 });
    await chmod(path, 0o644);
    await expect(store(path).readPending(applicationId)).rejects.toMatchObject({
      name: "InvalidApplicationAdmissionFileError",
    });
    await rm(path);
    const target = join(join(path, ".."), "target.json");
    await writeFile(target, "{}", { mode: 0o600 });
    await symlink(target, path);
    await expect(store(path).readPending(applicationId)).rejects.toMatchObject({
      name: "InvalidApplicationAdmissionFileError",
    });
  });
});
