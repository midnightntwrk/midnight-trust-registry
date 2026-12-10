import { Buffer } from "node:buffer";

import { MidnightNetwork, type MidnightDIDResolverInterface } from "@midnightntwrk/midnight-did";

import {
  compareMaintainerKeyIds,
  computeCreateAuditorAuthorizationPayloadHash,
  computeAuditorEvidenceBoundProposalPayloadHash,
  computeMaintainerEvidenceBoundProposalPayloadHash,
  computeCreateEpochCommitmentPayloadHash,
  computeCreateMaintainerMembershipPayloadHash,
  computeCreateRecognitionPayloadHash,
  computeRecognitionEvidenceBoundProposalPayloadHash,
  computeCreateIssuerAuthorizationPayloadHash,
  computeCreateEvidenceVerifierKeyPayloadHash,
  computeRotateEvidenceVerifierKeyPayloadHash,
  computeUpdateEvidenceVerifierKeyPayloadHash,
  computeUpdateVcAuthorityKeyPayloadHash,
  computeCreateVerifierAuthorizationPayloadHash,
  computeUpdateAuditorAuthorizationPayloadHash,
  computeUpdateMaintainerMembershipPayloadHash,
  computeUpdateMaintainerThresholdPolicyPayloadHash,
  computeRecoverMaintainerMembershipPayloadHash,
  computeUpdateRecognitionPayloadHash,
  computeUpdateIssuerAuthorizationPayloadHash,
  computeUpdateVerifierAuthorizationPayloadHash,
  decodeCanonicalJubjubSignatureHex,
  deriveJubjubPublicKeyFromSeed,
  encodeJubjubSignature,
  encodeCompactActionKind,
  computeIssuerEvidenceBoundProposalPayloadHash,
  computeVerifierEvidenceBoundProposalPayloadHash,
  signApplicationEvidenceCommitmentFromSeed,
  signAuditorProposalEvidenceFromSeed,
  signMaintainerProposalEvidenceFromSeed,
  signIssuerProposalEvidenceFromSeed,
  signRecognitionProposalEvidenceFromSeed,
  signVerifierProposalEvidenceFromSeed,
  signDeploymentBoundMaintainerActionFromSeed,
  type TrustRegistryJubjubSignature,
  verifyApplicationEvidenceCommitmentSignature,
  verifyDeploymentBoundMaintainerAction,
} from "@midnightntwrk/trust-registry-contract";
import {
  createMaintainerFixture,
  labelToBytes32,
  type MaintainerCoAuthorizer,
  TrustRegistrySimulator,
} from "@midnightntwrk/trust-registry-contract/testing";
import {
  AuthorizationStatus as ContractAuthorizationStatus,
  EvidenceVerifierKeyStatus,
  type AuditorAuthorizationRecord as ContractAuditorAuthorizationRecord,
  type EpochCommitmentRecord as ContractEpochCommitmentRecord,
  IssuerResourceType,
  pureCircuits,
  type IssuerAuthorizationRecord as ContractIssuerAuthorizationRecord,
  type RecognitionRecord as ContractRecognitionRecord,
  type VerifierAuthorizationRecord as ContractVerifierAuthorizationRecord,
} from "@midnightntwrk/trust-registry-contract/managed/trust-registry/contract/index.js";
import {
  AuthorizationRecordSchema,
  AuthorizationScopeSchema,
  assertValidApplicationEvidence,
  computeApplicationEvidenceCommitment,
  computeAuthorizationScopeCommitment,
  computeGovernancePolicySnapshotCommitment,
  computeIssuerStatusPolicyBindingCommitment,
  EpochCommitmentSchema,
  type ApplicationEvidenceSubmission,
  type ApplicationEvidenceSignature,
  type AuthorizationScope,
  type ApplicationEvidenceRole,
  type AuthorizedEvidenceVerifier,
  type EpochCommitment,
  GovernancePolicyRecordSchema,
  RecognitionAccreditorAnchorSchema,
  RecognitionRecordSchema,
  type RegistryRecord,
  RegistryRecordSchema,
  TrustRegistryEvidenceBundleSchema,
  type AuthorizationRecord,
  type IssuerStatusPolicyBinding,
  type GovernancePolicyRecord,
  type GovernedResource,
  type RecognitionRecord,
  type RecognitionAccreditorAnchor,
  type SignedRecognitionAuthorityAssertion,
  type TrustRegistryEvidenceBundle,
  assertGovernancePolicyRevision,
  computeAuthorizationStatementLeafHash,
  computeRecognitionStatementLeafHash,
  computeRegistryStatementLeafHash,
  computeSingleStatementStateRoot,
  createScopedIdentifier,
  deriveGovernancePolicySnapshot,
  governedResourceInScope,
  requestGovernedResourceId,
  resolveGovernedRecognitionAccreditorAnchor,
  sha256Hex,
} from "@midnightntwrk/trust-registry-domain";
import {
  type AuditorScenarioFixture,
  bytes32Commitment,
  createAuditorAuthorizationScopeFixture,
  createIssuerAuthorizationScopeFixture,
  createMaintainerAuthorizationScopeFixture,
  createMidnightDid,
  createVerifierAuthorizationScopeFixture,
  type IssuerScenarioFixture,
  issuerResourceTypeDetails,
  type MaintainerScenarioFixture,
  type RecognitionScenarioFixture,
  type VerifierScenarioFixture,
} from "./fixtures.js";
import { prepareVcAuthorityKeyRegistration } from "./vc-authority-registration.js";
import { verifyEvidenceVerifierDidKeyBinding } from "./evidence-verifier-did-key.js";
import type { VcAuthorityDomain } from "./vc-signer-authorization.js";
import {
  recognitionAuthorityEvidenceBytes,
  verifyRecognitionAuthorityAssertion,
} from "./recognition-authority-assertion.js";

const PROPOSE_ISSUER_ACTION_KIND = encodeCompactActionKind("tr:issuer:propose");
const REGISTER_EVIDENCE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:evidence-verifier:register");
const ROTATE_EVIDENCE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:evidence-verifier:rotate");
const SUSPEND_EVIDENCE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:evidence-verifier:suspend");
const REVOKE_EVIDENCE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:evidence-verifier:revoke");
const REGISTER_VC_AUTHORITY_KEY_ACTION_KIND = encodeCompactActionKind("tr:vc-authority:key:register");
const SUSPEND_VC_AUTHORITY_KEY_ACTION_KIND = encodeCompactActionKind("tr:vc-authority:key:suspend");
const AUTHORIZE_ISSUER_ACTION_KIND = encodeCompactActionKind("tr:issuer:authorize");
const ACTIVATE_ISSUER_ACTION_KIND = encodeCompactActionKind("tr:issuer:activate");
const SUSPEND_ISSUER_ACTION_KIND = encodeCompactActionKind("tr:issuer:suspend");
const REVOKE_ISSUER_ACTION_KIND = encodeCompactActionKind("tr:issuer:revoke");
const ARCHIVE_ISSUER_ACTION_KIND = encodeCompactActionKind("tr:issuer:archive");
const PROPOSE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:verifier:propose");
const AUTHORIZE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:verifier:authorize");
const ACTIVATE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:verifier:activate");
const SUSPEND_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:verifier:suspend");
const REVOKE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:verifier:revoke");
const ARCHIVE_VERIFIER_ACTION_KIND = encodeCompactActionKind("tr:verifier:archive");
const PROPOSE_RECOGNITION_ACTION_KIND = encodeCompactActionKind("tr:recognition:propose");
const AUTHORIZE_RECOGNITION_ACTION_KIND = encodeCompactActionKind("tr:recognition:authorize");
const ACTIVATE_RECOGNITION_ACTION_KIND = encodeCompactActionKind("tr:recognition:activate");
const SUSPEND_RECOGNITION_ACTION_KIND = encodeCompactActionKind("tr:recognition:suspend");
const REVOKE_RECOGNITION_ACTION_KIND = encodeCompactActionKind("tr:recognition:revoke");
const ARCHIVE_RECOGNITION_ACTION_KIND = encodeCompactActionKind("tr:recognition:archive");
const PROPOSE_AUDITOR_ACTION_KIND = encodeCompactActionKind("tr:auditor:propose");
const AUTHORIZE_AUDITOR_ACTION_KIND = encodeCompactActionKind("tr:auditor:authorize");
const ACTIVATE_AUDITOR_ACTION_KIND = encodeCompactActionKind("tr:auditor:activate");
const SUSPEND_AUDITOR_ACTION_KIND = encodeCompactActionKind("tr:auditor:suspend");
const REVOKE_AUDITOR_ACTION_KIND = encodeCompactActionKind("tr:auditor:revoke");
const ARCHIVE_AUDITOR_ACTION_KIND = encodeCompactActionKind("tr:auditor:archive");
const PROPOSE_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:propose");
const AUTHORIZE_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:authorize");
const ACTIVATE_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:activate");
const SUSPEND_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:suspend");
const REVOKE_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:revoke");
const ARCHIVE_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:archive");
const UPDATE_MAINTAINER_THRESHOLD_POLICY_ACTION_KIND = encodeCompactActionKind(
  "tr:policy:thresholds:update",
);
const RECOVER_MAINTAINER_ACTION_KIND = encodeCompactActionKind("tr:maintainer:recover");
const CREATE_EPOCH_ACTION_KIND = encodeCompactActionKind("tr:epoch:publish");

const BASE_TIMESTAMP_MS = Date.parse("2026-05-20T00:00:00Z");

export type SimulatorApplicationEvidenceExpectation = {
  scope: AuthorizationScope;
  challengeHash: string;
  governedResource: GovernedResource;
};

export type IssuerDecisionAction = "approve" | "activate" | "suspend" | "revoke" | "archive";

export type PreparedIssuerDecisionAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  authorizationId: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  previousLifecycleEventHash: Uint8Array;
  evidenceHash: Uint8Array;
};

export type PreparedIssuerProposalAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  authorizationId: Uint8Array;
  policyCommitment: Uint8Array;
  policyVersion: bigint;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  evidenceHash: Uint8Array;
  statusPolicyBindingCommitment: Uint8Array;
  evidenceVerifierAuthorizationId: Uint8Array;
  evidenceVerifierKeyIdCommitment: Uint8Array;
};

type PreparedRequestProposalAction = Pick<PreparedIssuerDecisionAction,
  "registryId" | "networkIdCommitment" | "contractAddress" | "authorizationId" | "policyCommitment" | "actionKind" |
  "actionPayloadHash" | "actionSequence" | "evidenceHash">;

export type PreparedAuditorProposalAction = PreparedRequestProposalAction & {
  policyVersion: bigint;
  evidenceVerifierAuthorizationId: Uint8Array;
  evidenceVerifierKeyIdCommitment: Uint8Array;
};

export type PreparedVerifierProposalAction = PreparedRequestProposalAction & {
  policyVersion: bigint;
  evidenceVerifierAuthorizationId: Uint8Array;
  evidenceVerifierKeyIdCommitment: Uint8Array;
};

export type PreparedRecognitionAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  recognitionId: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  evidenceHash: Uint8Array;
  previousLifecycleEventHash?: Uint8Array;
};

export type PreparedRecognitionProposalAction = PreparedRecognitionAction & {
  evidenceVerifierAuthorizationId: Uint8Array;
  evidenceVerifierKeyIdCommitment: Uint8Array;
};

export type PreparedMaintainerAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  maintainerId: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  evidenceHash: Uint8Array;
  previousLifecycleEventHash?: Uint8Array;
};

export type PreparedMaintainerProposalAction = PreparedMaintainerAction & {
  policyVersion: bigint;
  evidenceVerifierAuthorizationId: Uint8Array;
  evidenceVerifierKeyIdCommitment: Uint8Array;
};

export type PreparedRegistryEpochPublicationAction = {
  epochId: string;
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  epochIdCommitment: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  stateRoot: Uint8Array;
  eventRoot: Uint8Array;
  policyRoot: Uint8Array;
  validFromSequence: bigint;
  validUntilSequence: bigint;
};

export type PreparedThresholdPolicyRevisionAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  nextPolicyCommitment: Uint8Array;
  nextPolicyVersion: bigint;
};

export type PreparedAtomicMaintainerRecoveryAction = PreparedThresholdPolicyRevisionAction & {
  maintainerId: Uint8Array;
  evidenceHash: Uint8Array;
  previousLifecycleEventHash: Uint8Array;
};

export class AtomicMaintainerRecoveryPrecheckError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AtomicMaintainerRecoveryPrecheckError";
  }
}

export type PreparedEvidenceVerifierRegistrationAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  authorizationId: Uint8Array;
  keyIdCommitment: Uint8Array;
  policyVersion: bigint;
};

export type PreparedEvidenceVerifierTransitionAction = {
  registryId: Uint8Array;
  networkIdCommitment: Uint8Array;
  contractAddress: Uint8Array;
  policyCommitment: Uint8Array;
  actionKind: Uint8Array;
  actionPayloadHash: Uint8Array;
  actionSequence: bigint;
  authorizationId: Uint8Array;
  previousLifecycleEventHash: Uint8Array;
  reasonHash: Uint8Array;
  policyVersion?: bigint;
  newAuthorizationId?: Uint8Array;
  newKeyIdCommitment?: Uint8Array;
  newPublicKey?: ReturnType<typeof deriveJubjubPublicKeyFromSeed>;
};

const defaultGovernedResource = (scope: AuthorizationScope): GovernedResource => {
  if (scope.role === "issuer") throw new Error("Issuer application evidence requires an explicit governed resource");
  if (scope.role === "maintainer") return { type: "registry", id: scope.registryId };
  return { type: "requestProfile", id: requestGovernedResourceId(scope) };
};

const issuerGovernedResource = (fixture: IssuerScenarioFixture): GovernedResource => {
  const type = issuerResourceTypeDetails[fixture.resourceType]?.governedType;
  if (type === undefined) throw new Error("Issuer resource type is invalid");
  return { type, id: fixture.resourceId };
};

const defaultIssuerEvidenceExpectation = (
  fixture: IssuerScenarioFixture,
): SimulatorApplicationEvidenceExpectation => ({
  scope: createIssuerAuthorizationScopeFixture(fixture),
  challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
  governedResource: issuerGovernedResource(fixture),
});

const bytes32Hex = (value: Uint8Array): string =>
  `0x${Buffer.from(value).toString("hex")}`;

const hashHexToBytes32 = (value: string): Uint8Array =>
  Buffer.from(value.replace(/^0x/, ""), "hex");

const sameBytes = (left: Uint8Array, right: Uint8Array): boolean =>
  Buffer.from(left).equals(Buffer.from(right));

const thresholdToPolicyNumber = (threshold: bigint): number => {
  if (threshold > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("Maintainer threshold exceeds Number.MAX_SAFE_INTEGER");
  }

  return Number(threshold);
};

const timestampForSequence = (sequence: bigint): string =>
  new Date(BASE_TIMESTAMP_MS + Number(sequence) * 60_000).toISOString();

const optionalSequenceTimestamp = (
  sequence: bigint,
  fieldName: string,
): Partial<Record<string, string>> =>
  sequence > 0n ? { [fieldName]: timestampForSequence(sequence) } : {};

const assertUnreachable = (value: never): never => {
  throw new Error(`unexpected enum value: ${String(value)}`);
};

const issuerResourceTypeName = (
  resourceType: IssuerResourceType,
): AuthorizationRecord["resourceType"] => issuerResourceTypeDetails[resourceType].recordType;

const contractStatusName = (
  status: ContractAuthorizationStatus,
): AuthorizationRecord["status"] => {
  switch (status) {
    case ContractAuthorizationStatus.proposed:
      return "proposed";
    case ContractAuthorizationStatus.authorized:
      return "authorized";
    case ContractAuthorizationStatus.active:
      return "active";
    case ContractAuthorizationStatus.suspended:
      return "suspended";
    case ContractAuthorizationStatus.revoked:
      return "revoked";
    case ContractAuthorizationStatus.archived:
      return "archived";
  }

  return assertUnreachable(status);
};

export class LocalTrustRegistryIntegrationHarness {
  readonly simulator: TrustRegistrySimulator;
  readonly ready: Promise<void>;
  readonly registryId: string;
  readonly registryDid: string;
  readonly registryIdCommitment: Uint8Array;
  readonly registryDidCommitment: Uint8Array;
  readonly policyId: string;
  governancePolicyCommitment: Uint8Array;
  registryRecord: RegistryRecord;
  readonly maintainerId: string;
  readonly maintainerIdCommitment: Uint8Array;
  readonly maintainerDid: string;
  readonly maintainerDidCommitment: Uint8Array;
  readonly evidenceVerifier: AuthorizedEvidenceVerifier;
  private currentEvidenceVerifierAuthorizationId!: Uint8Array;
  private currentEvidenceVerifierKeyIdCommitment!: Uint8Array;

  private readonly bootstrapMaintainer = createMaintainerFixture("bootstrap", 17);
  private evidenceVerifierKey = createMaintainerFixture("evidence-verifier", 41);
  private evidenceVerifierPublicKey = deriveJubjubPublicKeyFromSeed(
    this.evidenceVerifierKey.seed,
  );
  private evidenceVerifierRotationCount = 0;
  private readonly bootstrapPublicKey = deriveJubjubPublicKeyFromSeed(
    this.bootstrapMaintainer.seed,
  );
  private readonly knownMaintainers = new Map<string, MaintainerScenarioFixture>();
  private readonly epochPublicationWitnesses = new Map<string, {
    eventHash: string;
    signatures: Array<{ keyId: string; algorithm: "jubjub-schnorr"; signature: string }>;
  }>();
  private readonly acceptedApplicationEvidence = new Map<string, {
    evidence: ApplicationEvidenceSubmission;
    challengeHash: string;
  }>();
  private policyRecordValue: GovernancePolicyRecord;
  private evidenceTimeMs = BASE_TIMESTAMP_MS;
  private readonly policyRevisions: Array<{
    effectiveFromSequence: bigint;
    commitment: Uint8Array;
    record: GovernancePolicyRecord;
  }> = [];

  get policyRecord(): GovernancePolicyRecord {
    return this.policyRecordValue;
  }

  advanceEvidenceTimeBy(milliseconds: number): void {
    if (!Number.isSafeInteger(milliseconds) || milliseconds < 0) {
      throw new RangeError("Evidence clock advance must be a nonnegative safe integer");
    }
    const nextEvidenceTimeMs = this.evidenceTimeMs + milliseconds;
    if (
      !Number.isSafeInteger(nextEvidenceTimeMs)
      || Number.isNaN(new Date(nextEvidenceTimeMs).getTime())
    ) {
      throw new RangeError("Evidence clock exceeds the supported timestamp range");
    }
    this.evidenceTimeMs = nextEvidenceTimeMs;
  }

  private evidenceTime(): string {
    return new Date(this.evidenceTimeMs).toISOString();
  }

  constructor(label = "midnight") {
    this.registryId = createScopedIdentifier("registry", label, "trusted");
    this.registryDid = createMidnightDid(`registry:${label}`);
    this.registryIdCommitment = bytes32Commitment(this.registryId);
    this.registryDidCommitment = bytes32Commitment(this.registryDid);
    this.policyId = createScopedIdentifier("policy", label, "v1");
    this.maintainerId = createScopedIdentifier(
      "participant",
      "maintainer",
      label,
      "bootstrap",
    );
    this.maintainerIdCommitment = bytes32Commitment(this.maintainerId);
    this.maintainerDid = createMidnightDid(`maintainer:${label}:bootstrap`);
    this.maintainerDidCommitment = bytes32Commitment(this.maintainerDid);
    this.bootstrapMaintainer.keyId = bytes32Commitment(`${this.maintainerDid}#key-1`);
    this.evidenceVerifier = {
      did: createMidnightDid(`evidence-verifier:${label}`),
      keyIds: [createMidnightDid(`evidence-verifier:${label}`) + "#assertion-1"],
      algorithms: ["jubjub-schnorr"],
    };
    this.registryRecord = RegistryRecordSchema.parse({
      registryId: this.registryId,
      registryDid: this.registryDid,
      name: "Midnight Trust Registry",
      description: "Simulator-first trust registry integration environment",
      controllerDids: [this.maintainerDid],
      maintainerDids: [this.maintainerDid],
      policyUri: "https://registry.example/policies/midnight-v1",
      serviceEndpoint: "https://registry.example/query",
      logoUri: "https://registry.example/logo.svg",
      status: "active",
      createdAt: timestampForSequence(0n),
      updatedAt: timestampForSequence(0n),
      lifecycleEventRoot: sha256Hex(this.registryId),
    });
    this.policyRecordValue = this.buildPolicyRecord(1n, 1n, 1n);
    this.governancePolicyCommitment = hashHexToBytes32(
      computeGovernancePolicySnapshotCommitment(
        deriveGovernancePolicySnapshot(this.policyRecordValue),
      ),
    );
    this.policyRevisions.push({
      effectiveFromSequence: 0n,
      commitment: this.governancePolicyCommitment,
      record: this.policyRecordValue,
    });
    this.knownMaintainers.set(bytes32Hex(this.maintainerIdCommitment), {
      maintainerId: this.maintainerId,
      maintainerIdCommitment: this.maintainerIdCommitment,
      subjectDid: this.maintainerDid,
      subjectDidCommitment: this.maintainerDidCommitment,
      keyId: this.bootstrapMaintainer.keyId,
      seed: this.bootstrapMaintainer.seed,
      trustLevel: "bootstrap-maintainer",
    });

    this.simulator = new TrustRegistrySimulator({
      registryId: this.registryIdCommitment,
      networkIdCommitment: bytes32Commitment("undeployed"),
      contractAddress: sha256Hex(`trust-registry:simulator:${this.registryId}`).slice(2),
      registryDidCommitment: this.registryDidCommitment,
      governancePolicyCommitment: this.governancePolicyCommitment,
      maintainerId: this.maintainerIdCommitment,
      maintainerDidCommitment: this.maintainerDidCommitment,
      maintainerKeyId: this.bootstrapMaintainer.keyId,
      maintainerPublicKey: this.bootstrapPublicKey,
      maintainerThreshold: 1n,
    });
    this.ready = this.authorizeEvidenceVerifierForCurrentPolicy();
  }

  private async authorizeEvidenceVerifierForCurrentPolicy(): Promise<void> {
    const prepared = await this.prepareEvidenceVerifierRegistrationActionInternal();
    await this.registerEvidenceVerifierKeyWithSignatures([
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ]);
  }

  async verifyCurrentEvidenceVerifierDidKey(
    resolver: Pick<MidnightDIDResolverInterface, "resolveResult">,
    expectedNetwork: MidnightNetwork,
  ): Promise<{ didStateVersion: bigint }> {
    await this.ready;
    const record = await this.simulator.getEvidenceVerifierKey(this.currentEvidenceVerifierAuthorizationId);
    if (record.status !== EvidenceVerifierKeyStatus.active) {
      throw new Error("Evidence verifier key is not active");
    }
    const methodId = this.evidenceVerifier.keyIds[0];
    if (methodId === undefined) throw new Error("Evidence verifier assertion method is missing");
    return verifyEvidenceVerifierDidKeyBinding({
      resolver, expectedNetwork, did: this.evidenceVerifier.did,
      verificationMethodId: methodId, registered: record,
    });
  }

  async prepareEvidenceVerifierRegistrationAction(): Promise<PreparedEvidenceVerifierRegistrationAction> {
    await this.ready;
    return this.prepareEvidenceVerifierRegistrationActionInternal();
  }

  private async prepareEvidenceVerifierRegistrationActionInternal(): Promise<PreparedEvidenceVerifierRegistrationAction> {
    const ledger = await this.simulator.getLedger();
    const version = ledger.governancePolicyVersion;
    const keyId = `${this.evidenceVerifier.did}#assertion-${version.toString()}`;
    const authorizationId = bytes32Commitment(
      createScopedIdentifier("evidence-verifier-key", this.registryId, `v${version.toString()}`),
    );
    const didCommitment = bytes32Commitment(this.evidenceVerifier.did);
    const keyIdCommitment = bytes32Commitment(keyId);
    const actionPayloadHash = computeCreateEvidenceVerifierKeyPayloadHash(
      authorizationId,
      didCommitment,
      keyIdCommitment,
      this.evidenceVerifierPublicKey,
      labelToBytes32("jubjub-schnorr"),
      this.governancePolicyCommitment,
      version,
    );
    const actionSequence = ledger.governanceActionCount;
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      policyCommitment: Uint8Array.from(this.governancePolicyCommitment),
      actionKind: Uint8Array.from(REGISTER_EVIDENCE_VERIFIER_ACTION_KIND),
      actionPayloadHash,
      actionSequence,
      authorizationId,
      keyIdCommitment,
      policyVersion: version,
    };
  }

  /** Registration is a distinct governance action after a policy revision. */
  async executeEvidenceVerifierRegistrationWithSignatures(
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    await this.ready;
    return this.registerEvidenceVerifierKeyWithSignatures(signers);
  }

  private async registerEvidenceVerifierKeyWithSignatures(
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Evidence-verifier registration requires a maintainer signature");
    const prepared = await this.prepareEvidenceVerifierRegistrationActionInternal();
    const keyId = `${this.evidenceVerifier.did}#assertion-${prepared.policyVersion.toString()}`;
    const eventHash = await this.simulator.registerEvidenceVerifierKey(
      primary.keyId,
      primary.publicKey,
      primary.signature,
      prepared.authorizationId,
      bytes32Commitment(this.evidenceVerifier.did),
      prepared.keyIdCommitment,
      this.evidenceVerifierPublicKey,
      labelToBytes32("jubjub-schnorr"),
      this.governancePolicyCommitment,
      prepared.policyVersion,
      signers.slice(1),
    );
    this.currentEvidenceVerifierAuthorizationId = prepared.authorizationId;
    this.currentEvidenceVerifierKeyIdCommitment = prepared.keyIdCommitment;
    this.evidenceVerifier.keyIds = [keyId];
    return eventHash;
  }

  async prepareEvidenceVerifierRotationAction(label: string): Promise<PreparedEvidenceVerifierTransitionAction> {
    await this.ready;
    if (!/^[a-z][a-z0-9-]*$/.test(label)) {
      throw new Error("Evidence-verifier rotation label must be lowercase ASCII");
    }
    const nextRotation = this.evidenceVerifierRotationCount + 1;
    if (nextRotation > 200) throw new Error("Evidence-verifier fixture rotation limit reached");
    const replacement = createMaintainerFixture(`evidence-verifier-${label}`, 41 + nextRotation);
    const publicKey = deriveJubjubPublicKeyFromSeed(replacement.seed);
    const keyId = `${this.evidenceVerifier.did}#assertion-rotation-${nextRotation}`;
    const keyIdCommitment = bytes32Commitment(keyId);
    const authorizationId = bytes32Commitment(createScopedIdentifier(
      "evidence-verifier-key", this.registryId, `rotation-${nextRotation}`,
    ));
    const oldAuthorizationId = this.currentEvidenceVerifierAuthorizationId;
    const oldRecord = await this.simulator.getEvidenceVerifierKey(oldAuthorizationId);
    if (oldRecord.status !== EvidenceVerifierKeyStatus.active) {
      throw new Error("Evidence verifier key must be active to rotate");
    }
    const ledger = await this.simulator.getLedger();
    const newPayloadHash = computeCreateEvidenceVerifierKeyPayloadHash(
      authorizationId,
      oldRecord.verifierDidCommitment,
      keyIdCommitment,
      publicKey,
      oldRecord.suite,
      ledger.governancePolicyCommitment,
      ledger.governancePolicyVersion,
    );
    const reasonHash = bytes32Commitment(`evidence-verifier-key:rotation:${nextRotation}:${label}`);
    const payloadHash = computeRotateEvidenceVerifierKeyPayloadHash(
      oldAuthorizationId, oldRecord.lifecycleEventHash, newPayloadHash, reasonHash,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(ROTATE_EVIDENCE_VERIFIER_ACTION_KIND),
      actionPayloadHash: payloadHash,
      actionSequence: ledger.governanceActionCount,
      authorizationId: oldAuthorizationId,
      previousLifecycleEventHash: Uint8Array.from(oldRecord.lifecycleEventHash),
      reasonHash,
      policyVersion: ledger.governancePolicyVersion,
      newAuthorizationId: authorizationId,
      newKeyIdCommitment: keyIdCommitment,
      newPublicKey: publicKey,
    };
  }

  async executeEvidenceVerifierRotationWithSignatures(
    label: string,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Evidence-verifier rotation requires a maintainer signature");
    const prepared = await this.prepareEvidenceVerifierRotationAction(label);
    const nextRotation = this.evidenceVerifierRotationCount + 1;
    const replacement = createMaintainerFixture(`evidence-verifier-${label}`, 41 + nextRotation);
    const eventHash = await this.simulator.rotateEvidenceVerifierKey(
      primary.keyId, primary.publicKey, primary.signature,
      prepared.authorizationId, prepared.newAuthorizationId!, prepared.newKeyIdCommitment!,
      prepared.newPublicKey!, prepared.reasonHash, signers.slice(1),
    );
    this.currentEvidenceVerifierAuthorizationId = prepared.newAuthorizationId!;
    this.currentEvidenceVerifierKeyIdCommitment = prepared.newKeyIdCommitment!;
    this.evidenceVerifierKey = replacement;
    this.evidenceVerifierPublicKey = prepared.newPublicKey!;
    this.evidenceVerifierRotationCount = nextRotation;
    this.evidenceVerifier.keyIds = [`${this.evidenceVerifier.did}#assertion-rotation-${nextRotation}`];
    return eventHash;
  }

  async rotateEvidenceVerifierKey(label: string): Promise<Uint8Array> {
    const prepared = await this.prepareEvidenceVerifierRotationAction(label);
    return this.executeEvidenceVerifierRotationWithSignatures(label, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ]);
  }

  async prepareEvidenceVerifierStatusAction(
    action: "suspend" | "revoke", label: string,
  ): Promise<PreparedEvidenceVerifierTransitionAction> {
    await this.ready;
    if (!/^[a-z][a-z0-9-]*$/.test(label)) {
      throw new Error("Evidence-verifier status reason must be lowercase ASCII");
    }
    const authorizationId = this.currentEvidenceVerifierAuthorizationId;
    const record = await this.simulator.getEvidenceVerifierKey(authorizationId);
    if (action === "suspend" && record.status !== EvidenceVerifierKeyStatus.active) {
      throw new Error("Evidence verifier key must be active to suspend");
    }
    if (action === "revoke" && record.status !== EvidenceVerifierKeyStatus.active
      && record.status !== EvidenceVerifierKeyStatus.suspended) {
      throw new Error("Evidence verifier key must be active or suspended to revoke");
    }
    const reasonHash = bytes32Commitment(`evidence-verifier-key:${action}:${label}`);
    const payloadHash = computeUpdateEvidenceVerifierKeyPayloadHash(
      authorizationId, record.lifecycleEventHash, reasonHash,
    );
    const actionKind = action === "suspend"
      ? SUSPEND_EVIDENCE_VERIFIER_ACTION_KIND : REVOKE_EVIDENCE_VERIFIER_ACTION_KIND;
    const ledger = await this.simulator.getLedger();
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(actionKind),
      actionPayloadHash: payloadHash,
      actionSequence: ledger.governanceActionCount,
      authorizationId,
      previousLifecycleEventHash: Uint8Array.from(record.lifecycleEventHash),
      reasonHash,
    };
  }

  async executeEvidenceVerifierStatusWithSignatures(
    action: "suspend" | "revoke", label: string,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Evidence-verifier status change requires a maintainer signature");
    const prepared = await this.prepareEvidenceVerifierStatusAction(action, label);
    const circuit = action === "suspend"
      ? this.simulator.suspendEvidenceVerifierKey.bind(this.simulator)
      : this.simulator.revokeEvidenceVerifierKey.bind(this.simulator);
    return circuit(
      primary.keyId, primary.publicKey, primary.signature,
      prepared.authorizationId, prepared.reasonHash, signers.slice(1),
    );
  }

  private async changeEvidenceVerifierKeyStatus(action: "suspend" | "revoke", label: string): Promise<Uint8Array> {
    const prepared = await this.prepareEvidenceVerifierStatusAction(action, label);
    return this.executeEvidenceVerifierStatusWithSignatures(action, label, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ]);
  }

  suspendEvidenceVerifierKey(label: string): Promise<Uint8Array> {
    return this.changeEvidenceVerifierKeyStatus("suspend", label);
  }

  revokeEvidenceVerifierKey(label: string): Promise<Uint8Array> {
    return this.changeEvidenceVerifierKeyStatus("revoke", label);
  }

  async registerVcAuthorityKey(input: {
    domain: VcAuthorityDomain;
    keyIdCommitment: Uint8Array;
    publicKey: ReturnType<typeof deriveJubjubPublicKeyFromSeed>;
  }): Promise<void> {
    await this.ready;
    const ledger = await this.simulator.getLedger();
    const policyCommitment = ledger.governancePolicyCommitment;
    const policyVersion = ledger.governancePolicyVersion;
    const prepared = prepareVcAuthorityKeyRegistration({
      domain: input.domain,
      registryId: this.registryId,
      registryContractAddress: `0x${this.simulator.contractAddress}`,
      keyIdCommitment: input.keyIdCommitment,
      publicKey: input.publicKey,
      policyCommitment,
      policyVersion,
    });
    const actionSequence = ledger.governanceActionCount;
    await this.simulator.registerVcAuthorityKey(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      await this.bootstrapActionSignature(REGISTER_VC_AUTHORITY_KEY_ACTION_KIND, prepared.payloadHash, actionSequence),
      prepared.keyIdCommitment,
      prepared.authorityDidCommitment,
      prepared.authorityMethodIdCommitment,
      prepared.publicKey,
      prepared.networkIdCommitment,
      prepared.consumerContractAddress,
      prepared.policyCommitment,
      prepared.policyVersion,
      await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        REGISTER_VC_AUTHORITY_KEY_ACTION_KIND,
        prepared.payloadHash,
        actionSequence,
      ),
    );
  }

  async suspendVcAuthorityKey(keyIdCommitment: Uint8Array, reasonHash: Uint8Array): Promise<void> {
    await this.ready;
    const previous = await this.simulator.getVcAuthorityKey(keyIdCommitment);
    const payload = computeUpdateVcAuthorityKeyPayloadHash(
      keyIdCommitment,
      previous.lifecycleEventHash,
      reasonHash,
    );
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    await this.simulator.suspendVcAuthorityKey(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      await this.bootstrapActionSignature(SUSPEND_VC_AUTHORITY_KEY_ACTION_KIND, payload, actionSequence),
      keyIdCommitment,
      reasonHash,
      await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        SUSPEND_VC_AUTHORITY_KEY_ACTION_KIND,
        payload,
        actionSequence,
      ),
    );
  }

  async createApplicationEvidence(input: {
    applicationId: string;
    subjectDid: string;
    role: ApplicationEvidenceRole;
    scope: AuthorizationScope;
    governedResource?: GovernedResource;
  }): Promise<ApplicationEvidenceSubmission> {
    await this.ready;
    const scope = AuthorizationScopeSchema.parse(input.scope);
    if (scope.role !== input.role) throw new Error("Application evidence scope role does not match applicant role");
    const governedResource = input.governedResource ?? defaultGovernedResource(scope);
    if (governedResourceInScope(scope, governedResource.type) !== governedResource.id) {
      throw new Error("Application evidence governed resource is outside the scope");
    }
    await this.assertSupportedContractFormat();
    const verifiedAt = this.evidenceTime();
    const expiresAt = new Date(Date.parse(verifiedAt) + 24 * 60 * 60 * 1000).toISOString();
    const envelope = {
      version: "tr-application-evidence-v1" as const,
      registryId: this.registryId,
      applicationId: createScopedIdentifier("application", input.role, input.applicationId),
      subjectDid: input.subjectDid,
      role: input.role,
      policyId: this.policyId,
      policyVersion: this.policyRecord.version,
      scopeCommitment: computeAuthorizationScopeCommitment(scope),
      governedResource,
      evidenceVerifierDid: this.evidenceVerifier.did,
      verifiedAt,
      expiresAt,
      challengeHash: sha256Hex(`challenge:${input.applicationId}`),
      presentationHash: sha256Hex(`presentation:${input.applicationId}`),
      claimsCommitment: sha256Hex(`claims:${input.applicationId}`),
      statusDecisionCommitment: sha256Hex(`status-decision:${input.applicationId}`),
    };
    const commitment = computeApplicationEvidenceCommitment(envelope);
    return {
      envelope,
      commitment,
      signature: this.signApplicationEvidenceCommitment(commitment),
    };
  }

  signApplicationEvidenceCommitment(commitment: string) {
    const keyId = this.evidenceVerifier.keyIds[0]!;
    const signature = signApplicationEvidenceCommitmentFromSeed(
      this.evidenceVerifierKey.seed,
      bytes32Commitment(keyId),
      hashHexToBytes32(commitment),
    );
    return {
      keyId,
      algorithm: "jubjub-schnorr" as const,
      value: `0x${Buffer.from(encodeJubjubSignature(signature)).toString("hex")}`,
    };
  }

  async verifyApplicationEvidenceSignature(
    commitment: string,
    signature: ApplicationEvidenceSignature,
    verifier: AuthorizedEvidenceVerifier,
  ): Promise<boolean> {
    await this.ready;
    try {
      const key = await this.simulator.getEvidenceVerifierKey(this.currentEvidenceVerifierAuthorizationId);
      const ledger = await this.simulator.getLedger();
      return this.verifyApplicationEvidenceSignatureWithState(commitment, signature, verifier, key, ledger);
    } catch {
      return false;
    }
  }

  private verifyApplicationEvidenceSignatureWithState(
    commitment: string,
    signature: ApplicationEvidenceSignature,
    verifier: AuthorizedEvidenceVerifier,
    key: Awaited<ReturnType<TrustRegistrySimulator["getEvidenceVerifierKey"]>>,
    ledger: Awaited<ReturnType<TrustRegistrySimulator["getLedger"]>>,
  ): boolean {
    if (
      verifier.did !== this.evidenceVerifier.did ||
      signature.keyId !== this.evidenceVerifier.keyIds[0]
    ) return false;
    try {
      if (
        key.status !== EvidenceVerifierKeyStatus.active
        || !sameBytes(key.verifierDidCommitment, bytes32Commitment(verifier.did))
        || !sameBytes(key.keyIdCommitment, bytes32Commitment(signature.keyId))
        || !sameBytes(key.suite, labelToBytes32("jubjub-schnorr"))
        || !sameBytes(key.policyCommitment, ledger.governancePolicyCommitment)
        || key.policyVersion !== ledger.governancePolicyVersion
        || key.publicKey.x !== this.evidenceVerifierPublicKey.x
        || key.publicKey.y !== this.evidenceVerifierPublicKey.y
      ) return false;
      // Invalid curve points can trap in the Compact runtime; reject untrusted signatures.
      return verifyApplicationEvidenceCommitmentSignature(
        this.evidenceVerifierPublicKey,
        bytes32Commitment(signature.keyId),
        hashHexToBytes32(commitment),
        decodeCanonicalJubjubSignatureHex(signature.value),
      );
    } catch {
      return false;
    }
  }

  async assertApplicationEvidence(input: {
    evidence: ApplicationEvidenceSubmission;
    applicationId: string;
    subjectDid: string;
    role: ApplicationEvidenceRole;
    scope: AuthorizationScope;
    challengeHash?: string;
    governedResource?: GovernedResource;
  }): Promise<Uint8Array> {
    await this.ready;
    const scope = AuthorizationScopeSchema.parse(input.scope);
    if (scope.role !== input.role) throw new Error("Application evidence scope role does not match applicant role");
    const governedResource = input.governedResource ?? defaultGovernedResource(scope);
    if (governedResourceInScope(scope, governedResource.type) !== governedResource.id) {
      throw new Error("Application evidence governed resource is outside the scope");
    }
    await this.assertSupportedContractFormat();
    const key = await this.simulator.getEvidenceVerifierKey(this.currentEvidenceVerifierAuthorizationId);
    const ledger = await this.simulator.getLedger();
    const parsed = assertValidApplicationEvidence(
      input.evidence,
      {
        registryId: this.registryId,
        applicationId: createScopedIdentifier("application", input.role, input.applicationId),
        subjectDid: input.subjectDid,
        role: input.role,
        policyId: this.policyId,
        policyVersion: this.policyRecord.version,
        scopeCommitment: computeAuthorizationScopeCommitment(scope),
        governedResource,
        challengeHash: input.challengeHash ?? sha256Hex(`challenge:${input.applicationId}`),
        evaluatedAt: this.evidenceTime(),
      },
      [this.evidenceVerifier],
      (commitment, signature, verifier) =>
        this.verifyApplicationEvidenceSignatureWithState(commitment, signature, verifier, key, ledger),
    );
    return hashHexToBytes32(parsed.commitment);
  }

  private acceptedEvidenceKey(role: ApplicationEvidenceRole, applicationId: string): string {
    return `${role}\0${applicationId}`;
  }

  private retainAcceptedApplicationEvidence(
    role: ApplicationEvidenceRole,
    applicationId: string,
    accepted: {
      evidence: ApplicationEvidenceSubmission;
      challengeHash: string;
    },
  ): void {
    this.acceptedApplicationEvidence.set(this.acceptedEvidenceKey(role, applicationId), accepted);
  }

  private snapshotAcceptedApplicationEvidence(
    evidence: ApplicationEvidenceSubmission,
    expected: SimulatorApplicationEvidenceExpectation,
  ): { evidence: ApplicationEvidenceSubmission; challengeHash: string } {
    return {
      evidence: structuredClone(evidence),
      challengeHash: structuredClone(expected).challengeHash,
    };
  }

  private async recheckAcceptedApplicationEvidence(input: {
    role: ApplicationEvidenceRole;
    applicationId: string;
    subjectDid: string;
    scope: AuthorizationScope;
    governedResource: GovernedResource;
    proposalCommitment: Uint8Array;
  }): Promise<void> {
    const accepted = this.acceptedApplicationEvidence.get(
      this.acceptedEvidenceKey(input.role, input.applicationId),
    );
    if (accepted === undefined) {
      throw new Error(`${input.role} application evidence is unavailable for approval or activation`);
    }
    const commitment = await this.assertApplicationEvidence({
      evidence: accepted.evidence,
      applicationId: input.applicationId,
      subjectDid: input.subjectDid,
      role: input.role,
      scope: input.scope,
      challengeHash: accepted.challengeHash,
      governedResource: input.governedResource,
    });
    if (!Buffer.from(commitment).equals(Buffer.from(input.proposalCommitment))) {
      throw new Error(`${input.role} application evidence no longer matches the governed proposal`);
    }
  }

  private buildPolicyRecord(
    defaultThreshold: bigint,
    emergencyThreshold: bigint,
    archivalThreshold: bigint,
    version = 1n,
    effectiveFromSequence = 0n,
    recognitionAccreditorAnchors: readonly RecognitionAccreditorAnchor[] = [],
  ): GovernancePolicyRecord {
    return GovernancePolicyRecordSchema.parse({
      policyId: this.policyId,
      registryId: this.registryId,
      version: `v${version.toString()}`,
      policyUri: `https://registry.example/policies/midnight-v${version.toString()}`,
      status: "active",
      effectiveFrom: timestampForSequence(effectiveFromSequence),
      recognitionAccreditorAnchors,
      policyTemplates: [
        {
          templateId: createScopedIdentifier("policy-template", "maintainer", "v1"),
          family: "maintainer",
          name: "Maintainer Governance",
          description: "Maintainer onboarding and membership changes",
          requiredMaintainerThreshold: thresholdToPolicyNumber(defaultThreshold),
          applicableRoles: ["maintainer"],
          applicableActionKinds: [
            "tr:maintainer:propose",
            "tr:maintainer:authorize",
            "tr:maintainer:activate",
            "tr:maintainer:recover",
            "tr:policy:thresholds:update",
          ],
          evidenceRules: ["governance evidence hash", "maintainer quorum signatures"],
        },
        {
          templateId: createScopedIdentifier("policy-template", "member", "v1"),
          family: "member",
          name: "Member Governance",
          description: "Issuer, verifier, and recognition onboarding decisions",
          requiredMaintainerThreshold: thresholdToPolicyNumber(defaultThreshold),
          applicableRoles: ["issuer", "verifier", "authority"],
          applicableActionKinds: [
            "tr:issuer:propose",
            "tr:issuer:authorize",
            "tr:issuer:activate",
            "tr:evidence-verifier:register",
            "tr:evidence-verifier:rotate",
            "tr:verifier:propose",
            "tr:verifier:authorize",
            "tr:verifier:activate",
            "tr:recognition:propose",
            "tr:recognition:authorize",
            "tr:recognition:activate",
          ],
          evidenceRules: ["application evidence", "maintainer quorum signatures"],
        },
        {
          templateId: createScopedIdentifier("policy-template", "emergency", "v1"),
          family: "emergency",
          name: "Emergency Governance",
          description: "Emergency suspension and revocation decisions",
          requiredMaintainerThreshold: thresholdToPolicyNumber(emergencyThreshold),
          applicableRoles: ["issuer", "verifier", "maintainer", "authority", "auditor"],
          applicableActionKinds: [
            "tr:issuer:suspend",
            "tr:issuer:revoke",
            "tr:evidence-verifier:suspend",
            "tr:evidence-verifier:revoke",
            "tr:verifier:suspend",
            "tr:verifier:revoke",
            "tr:maintainer:suspend",
            "tr:maintainer:revoke",
            "tr:maintainer:recover",
            "tr:recognition:suspend",
            "tr:recognition:revoke",
            "tr:auditor:suspend",
            "tr:auditor:revoke",
          ],
          evidenceRules: ["incident evidence", "maintainer quorum signatures"],
        },
        {
          templateId: createScopedIdentifier("policy-template", "archival", "v1"),
          family: "archival",
          name: "Archival Governance",
          description: "Historical archival and closure decisions",
          requiredMaintainerThreshold: thresholdToPolicyNumber(archivalThreshold),
          applicableRoles: ["issuer", "verifier", "maintainer", "authority", "auditor"],
          applicableActionKinds: [
            "tr:issuer:archive",
            "tr:verifier:archive",
            "tr:maintainer:archive",
            "tr:recognition:archive",
            "tr:auditor:archive",
          ],
          evidenceRules: ["archival justification", "maintainer quorum signatures"],
        },
        {
          templateId: createScopedIdentifier("policy-template", "auditor", "v1"),
          family: "auditor",
          name: "Auditor Governance",
          description: "Auditor onboarding and oversight decisions",
          requiredMaintainerThreshold: thresholdToPolicyNumber(defaultThreshold),
          applicableRoles: ["auditor"],
          applicableActionKinds: [
            "tr:auditor:propose",
            "tr:auditor:authorize",
            "tr:auditor:activate",
          ],
          evidenceRules: ["audit mandate evidence", "maintainer quorum signatures"],
        },
      ],
      decisionBindings: [
        {
          bindingId: createScopedIdentifier("policy-binding", "maintainer", "v1"),
          family: "maintainer",
          templateId: createScopedIdentifier("policy-template", "maintainer", "v1"),
          actionScopes: ["maintainer-membership", "threshold-policy"],
        },
        {
          bindingId: createScopedIdentifier("policy-binding", "member", "v1"),
          family: "member",
          templateId: createScopedIdentifier("policy-template", "member", "v1"),
          actionScopes: ["issuer-authorization", "verifier-authorization", "recognition"],
        },
        {
          bindingId: createScopedIdentifier("policy-binding", "emergency", "v1"),
          family: "emergency",
          templateId: createScopedIdentifier("policy-template", "emergency", "v1"),
          actionScopes: ["participant-emergency"],
        },
        {
          bindingId: createScopedIdentifier("policy-binding", "archival", "v1"),
          family: "archival",
          templateId: createScopedIdentifier("policy-template", "archival", "v1"),
          actionScopes: ["participant-archival"],
        },
        {
          bindingId: createScopedIdentifier("policy-binding", "auditor", "v1"),
          family: "auditor",
          templateId: createScopedIdentifier("policy-template", "auditor", "v1"),
          actionScopes: ["auditor-authorization"],
        },
      ],
      decisionRules: [
        `member governance starts at ${defaultThreshold.toString()}-of-active-maintainers`,
        "maintainer threshold policy may raise default, emergency, and archival quorum after additional maintainers activate",
      ],
      disputeRules: ["manual operator review"],
      retentionRules: ["retain historical trust evidence for long-term verification"],
      emergencyRules: [
        `emergency governance requires ${emergencyThreshold.toString()} approving maintainers`,
      ],
      lifecycleEventRoot: sha256Hex(this.policyId),
    });
  }

  private async bootstrapActionSignature(
    actionKind: Uint8Array,
    actionPayloadHash: Uint8Array,
    actionSequence: bigint,
  ) {
    return this.signMaintainerActionFromSeed(
      this.bootstrapMaintainer.seed,
      this.registryIdCommitment,
      actionKind,
      actionPayloadHash,
      actionSequence,
    );
  }

  private async signMaintainerActionFromSeed(
    seed: Uint8Array,
    registryId: Uint8Array,
    actionKind: Uint8Array,
    actionPayloadHash: Uint8Array,
    actionSequence: bigint,
  ) {
    const ledger = await this.simulator.getLedger();
    return signDeploymentBoundMaintainerActionFromSeed(
      seed,
      registryId,
      ledger.deploymentNetworkIdCommitment,
      Buffer.from(this.simulator.contractAddress, "hex"),
      ledger.governancePolicyCommitment,
      actionKind,
      actionPayloadHash,
      actionSequence,
    );
  }

  private async maintainerCoAuthorizers(
    maintainers: readonly MaintainerScenarioFixture[],
    actionKind: Uint8Array,
    actionPayloadHash: Uint8Array,
    actionSequence: bigint,
  ): Promise<MaintainerCoAuthorizer[]> {
    return Promise.all(maintainers.map(async (maintainer) => ({
      keyId: maintainer.keyId,
      publicKey: deriveJubjubPublicKeyFromSeed(maintainer.seed),
      signature: await this.signMaintainerActionFromSeed(
        maintainer.seed,
        this.registryIdCommitment,
        actionKind,
        actionPayloadHash,
        actionSequence,
      ),
    })));
  }

  private async activeDefaultQuorumCoMaintainers(): Promise<MaintainerScenarioFixture[]> {
    const ledger = await this.simulator.getLedger();
    const requiredCoMaintainers = Number(
      ledger.maintainerThreshold - 1n,
    );
    if (requiredCoMaintainers <= 0) {
      return [];
    }

    const activeCoMaintainers = (await Promise.all([...this.knownMaintainers.values()].map(
      async (maintainer) => {
        if (
          sameBytes(
            maintainer.maintainerIdCommitment,
            this.maintainerIdCommitment,
          )
        ) {
          return undefined;
        }

        const membership = await this.simulator.getMaintainerMembership(maintainer.maintainerIdCommitment);
        return membership.status === ContractAuthorizationStatus.active ? maintainer : undefined;
      },
    ))).filter((maintainer): maintainer is MaintainerScenarioFixture => maintainer !== undefined);
    activeCoMaintainers.sort((left, right) =>
      bytes32Hex(left.keyId).localeCompare(bytes32Hex(right.keyId)),
    );

    if (activeCoMaintainers.length < requiredCoMaintainers) {
      throw new Error(
        "insufficient active co-maintainers to satisfy the default quorum threshold",
      );
    }

    return activeCoMaintainers.slice(0, requiredCoMaintainers);
  }

  async updateMaintainerThresholdPolicy(
    defaultThreshold: bigint,
    emergencyThreshold: bigint,
    archivalThreshold: bigint,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    await this.ready;
    const prepared = await this.prepareThresholdPolicyRevisionAction(
      defaultThreshold, emergencyThreshold, archivalThreshold,
    );
    const result = await this.executeThresholdPolicyRevisionWithSignatures(
      defaultThreshold, emergencyThreshold, archivalThreshold,
      [{
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      }, ...await this.maintainerCoAuthorizers(
        additionalMaintainers, prepared.actionKind, prepared.actionPayloadHash,
        prepared.actionSequence,
      )],
    );
    await this.authorizeEvidenceVerifierForCurrentPolicy();
    return result;
  }

  async governRecognitionAccreditorAnchor(
    input: RecognitionAccreditorAnchor,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    await this.ready;
    const anchor = RecognitionAccreditorAnchorSchema.parse(input);
    const ledger = await this.simulator.getLedger();
    const nextVersion = `v${(ledger.governancePolicyVersion + 1n).toString()}`;
    if (anchor.targetRegistryId !== this.registryId
      || anchor.policyId !== this.policyId || anchor.policyVersion !== nextVersion) {
      throw new Error("Recognition accreditor anchor must name the next governed policy revision");
    }
    const nextAnchors = this.policyRecordValue.recognitionAccreditorAnchors
      .filter((current) => current.recognizedRegistryId !== anchor.recognizedRegistryId
        || current.scopeResourceType !== anchor.scopeResourceType
        || current.scopeResourceId !== anchor.scopeResourceId)
      .map((current) => ({ ...current, policyVersion: nextVersion }));
    nextAnchors.push(anchor);
    const thresholds = [
      ledger.maintainerThreshold,
      ledger.emergencyMaintainerThreshold,
      ledger.archivalMaintainerThreshold,
    ] as const;
    const prepared = await this.prepareThresholdPolicyRevisionAction(...thresholds, nextAnchors);
    const result = await this.executeThresholdPolicyRevisionWithSignatures(
      ...thresholds,
      [{
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      }, ...await this.maintainerCoAuthorizers(
        additionalMaintainers, prepared.actionKind, prepared.actionPayloadHash,
        prepared.actionSequence,
      )],
      nextAnchors,
    );
    await this.authorizeEvidenceVerifierForCurrentPolicy();
    return result;
  }

  async resolveCurrentRecognitionAccreditorAnchor(input: {
    recognizedRegistryId: string;
    scopeResourceType: string;
    scopeResourceId: string;
    evaluatedAtMs: number;
  }): Promise<ReturnType<typeof resolveGovernedRecognitionAccreditorAnchor>> {
    await this.ready;
    return resolveGovernedRecognitionAccreditorAnchor({
      policy: this.policyRecordValue,
      activePolicyCommitment: bytes32Hex((await this.simulator.getLedger()).governancePolicyCommitment),
      scope: {
        registryId: this.registryId,
        recognizedRegistryId: input.recognizedRegistryId,
        scopeResourceType: input.scopeResourceType,
        scopeResourceId: input.scopeResourceId,
      },
      evaluatedAtMs: input.evaluatedAtMs,
    });
  }

  async prepareThresholdPolicyRevisionAction(
    defaultThreshold: bigint,
    emergencyThreshold: bigint,
    archivalThreshold: bigint,
    recognitionAccreditorAnchors?: readonly RecognitionAccreditorAnchor[],
  ): Promise<PreparedThresholdPolicyRevisionAction> {
    await this.ready;
    const ledger = await this.simulator.getLedger();
    pureCircuits.assertValidMaintainerThresholdPolicy(
      ledger.activeMaintainerCount,
      defaultThreshold,
      emergencyThreshold,
      archivalThreshold,
    );
    const actionSequence = ledger.governanceActionCount;
    const nextPolicyVersion = ledger.governancePolicyVersion + 1n;
    const nextAnchors = recognitionAccreditorAnchors ?? this.policyRecordValue.recognitionAccreditorAnchors.map(
      (anchor) => ({ ...anchor, policyVersion: `v${nextPolicyVersion.toString()}` }),
    );
    const nextPolicyRecord = this.buildPolicyRecord(
      defaultThreshold,
      emergencyThreshold,
      archivalThreshold,
      nextPolicyVersion,
      actionSequence + 1n,
      nextAnchors,
    );
    assertGovernancePolicyRevision(
      deriveGovernancePolicySnapshot(this.policyRecordValue),
      deriveGovernancePolicySnapshot(nextPolicyRecord),
    );
    const nextPolicyCommitment = hashHexToBytes32(
      computeGovernancePolicySnapshotCommitment(
        deriveGovernancePolicySnapshot(nextPolicyRecord),
      ),
    );
    const actionPayloadHash = computeUpdateMaintainerThresholdPolicyPayloadHash(
      this.governancePolicyCommitment,
      nextPolicyCommitment,
      nextPolicyVersion,
      defaultThreshold,
      emergencyThreshold,
      archivalThreshold,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      policyCommitment: Uint8Array.from(this.governancePolicyCommitment),
      actionKind: Uint8Array.from(UPDATE_MAINTAINER_THRESHOLD_POLICY_ACTION_KIND),
      actionPayloadHash,
      actionSequence,
      nextPolicyCommitment,
      nextPolicyVersion,
    };
  }

  /** Compact checks current policy, sequence, distinct active keys, signatures, and quorum. */
  async executeThresholdPolicyRevisionWithSignatures(
    defaultThreshold: bigint,
    emergencyThreshold: bigint,
    archivalThreshold: bigint,
    signers: readonly MaintainerCoAuthorizer[],
    recognitionAccreditorAnchors?: readonly RecognitionAccreditorAnchor[],
  ): Promise<Uint8Array> {
    await this.ready;
    const primary = signers[0];
    if (primary === undefined) throw new Error("Threshold revision requires a maintainer signature");
    const prepared = await this.prepareThresholdPolicyRevisionAction(
      defaultThreshold, emergencyThreshold, archivalThreshold, recognitionAccreditorAnchors,
    );
    const nextAnchors = recognitionAccreditorAnchors ?? this.policyRecordValue.recognitionAccreditorAnchors.map(
      (anchor) => ({ ...anchor, policyVersion: `v${prepared.nextPolicyVersion.toString()}` }),
    );
    const nextPolicyRecord = this.buildPolicyRecord(
      defaultThreshold, emergencyThreshold, archivalThreshold,
      prepared.nextPolicyVersion, prepared.actionSequence + 1n,
      nextAnchors,
    );
    const result = await this.simulator.updateMaintainerThresholdPolicy(
      primary.keyId, primary.publicKey, primary.signature,
      prepared.nextPolicyCommitment, prepared.nextPolicyVersion,
      defaultThreshold, emergencyThreshold, archivalThreshold,
      signers.slice(1),
    );
    this.policyRecordValue = nextPolicyRecord;
    this.governancePolicyCommitment = prepared.nextPolicyCommitment;
    this.registryRecord = RegistryRecordSchema.parse({
      ...this.registryRecord,
      policyUri: nextPolicyRecord.policyUri,
      updatedAt: timestampForSequence(prepared.actionSequence),
      lifecycleEventRoot: bytes32Hex(result),
    });
    this.policyRevisions.push({
      effectiveFromSequence: prepared.actionSequence + 1n,
      commitment: prepared.nextPolicyCommitment,
      record: nextPolicyRecord,
    });
    return result;
  }

  async prepareAtomicMaintainerRecoveryAction(
    fixture: MaintainerScenarioFixture,
    evidenceHash: Uint8Array,
    defaultThreshold: bigint,
    emergencyThreshold: bigint,
    archivalThreshold: bigint,
  ): Promise<PreparedAtomicMaintainerRecoveryAction> {
    await this.ready;
    const ledger = await this.simulator.getLedger();
    if (ledger.activeMaintainerCount <= 1n) {
      throw new AtomicMaintainerRecoveryPrecheckError("Cannot remove the last active maintainer");
    }
    pureCircuits.assertValidMaintainerThresholdPolicy(
      ledger.activeMaintainerCount - 1n,
      defaultThreshold,
      emergencyThreshold,
      archivalThreshold,
    );
    const current = await this.simulator.getMaintainerMembership(fixture.maintainerIdCommitment);
    if (current.status !== ContractAuthorizationStatus.active) {
      throw new AtomicMaintainerRecoveryPrecheckError("Recovery target must be active");
    }
    const policy = await this.prepareThresholdPolicyRevisionAction(
      defaultThreshold, emergencyThreshold, archivalThreshold,
    );
    return {
      ...policy,
      maintainerId: Uint8Array.from(fixture.maintainerIdCommitment),
      previousLifecycleEventHash: Uint8Array.from(current.lifecycleEventHash),
      evidenceHash: Uint8Array.from(evidenceHash),
      actionKind: Uint8Array.from(RECOVER_MAINTAINER_ACTION_KIND),
      actionPayloadHash: computeRecoverMaintainerMembershipPayloadHash(
        policy.policyCommitment,
        policy.nextPolicyCommitment,
        policy.nextPolicyVersion,
        defaultThreshold,
        emergencyThreshold,
        archivalThreshold,
        fixture.maintainerIdCommitment,
        current.lifecycleEventHash,
        evidenceHash,
      ),
    };
  }

  async executeAtomicMaintainerRecoveryWithSignatures(
    fixture: MaintainerScenarioFixture,
    evidenceHash: Uint8Array,
    defaultThreshold: bigint,
    emergencyThreshold: bigint,
    archivalThreshold: bigint,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Atomic recovery requires a maintainer signature");
    const prepared = await this.prepareAtomicMaintainerRecoveryAction(
      fixture, evidenceHash, defaultThreshold, emergencyThreshold, archivalThreshold,
    );
    const nextAnchors = this.policyRecordValue.recognitionAccreditorAnchors.map(
      (anchor) => ({ ...anchor, policyVersion: `v${prepared.nextPolicyVersion.toString()}` }),
    );
    const nextPolicyRecord = this.buildPolicyRecord(
      defaultThreshold, emergencyThreshold, archivalThreshold,
      prepared.nextPolicyVersion, prepared.actionSequence + 1n, nextAnchors,
    );
    const result = await this.simulator.recoverMaintainerMembership(
      primary.keyId, primary.publicKey, primary.signature,
      fixture.maintainerIdCommitment, prepared.evidenceHash,
      prepared.nextPolicyCommitment, prepared.nextPolicyVersion,
      defaultThreshold, emergencyThreshold, archivalThreshold, signers.slice(1),
    );
    this.policyRecordValue = nextPolicyRecord;
    this.governancePolicyCommitment = prepared.nextPolicyCommitment;
    this.registryRecord = RegistryRecordSchema.parse({
      ...this.registryRecord,
      policyUri: nextPolicyRecord.policyUri,
      updatedAt: timestampForSequence(prepared.actionSequence),
      lifecycleEventRoot: bytes32Hex(result),
    });
    this.policyRevisions.push({
      effectiveFromSequence: prepared.actionSequence + 1n,
      commitment: prepared.nextPolicyCommitment,
      record: nextPolicyRecord,
    });
    return result;
  }

  async authorizeMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    await this.proposeMaintainer(fixture);
    await this.approveMaintainer(fixture);
    return this.activateMaintainer(fixture);
  }

  async proposeMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    return this.proposeMaintainerWithApplicationEvidence(
      fixture,
      await this.createApplicationEvidence({
        applicationId: fixture.maintainerId,
        subjectDid: fixture.subjectDid,
        role: "maintainer",
        scope: createMaintainerAuthorizationScopeFixture(this.registryId),
      }),
    );
  }

  async proposeMaintainerWithApplicationEvidence(
    fixture: MaintainerScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createMaintainerAuthorizationScopeFixture(this.registryId),
      challengeHash: sha256Hex(`challenge:${fixture.maintainerId}`),
      governedResource: { type: "registry", id: this.registryId },
    },
  ): Promise<Uint8Array> {
    const prepared = await this.prepareMaintainerProposalAction(fixture, evidence, expectedEvidence);
    return this.executeMaintainerProposalWithSignatures(fixture, evidence, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ], this.signMaintainerProposalEvidence(prepared), expectedEvidence);
  }

  async prepareMaintainerProposalAction(
    fixture: MaintainerScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createMaintainerAuthorizationScopeFixture(this.registryId),
      challengeHash: sha256Hex(`challenge:${fixture.maintainerId}`),
      governedResource: { type: "registry", id: this.registryId },
    },
  ): Promise<PreparedMaintainerProposalAction> {
    await this.ready;
    if (
      expectedEvidence.scope.role !== "maintainer" ||
      expectedEvidence.scope.registryId !== this.registryId ||
      expectedEvidence.governedResource.type !== "registry" ||
      expectedEvidence.governedResource.id !== this.registryId
    ) {
      throw new Error("Maintainer proposal scope does not match governed registry");
    }
    const candidatePublicKey = deriveJubjubPublicKeyFromSeed(fixture.seed);
    const proposedEvidenceHash = await this.assertApplicationEvidence({
      evidence,
      applicationId: fixture.maintainerId,
      subjectDid: fixture.subjectDid,
      role: "maintainer",
      ...expectedEvidence,
    });
    const ledger = await this.simulator.getLedger();
    const baseMaintainerPayloadHash = computeCreateMaintainerMembershipPayloadHash(
      fixture.maintainerIdCommitment,
      fixture.subjectDidCommitment,
      fixture.keyId,
      candidatePublicKey,
      ledger.governancePolicyCommitment,
      bytes32Commitment(fixture.trustLevel),
      proposedEvidenceHash,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      maintainerId: Uint8Array.from(fixture.maintainerIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      policyVersion: ledger.governancePolicyVersion,
      actionKind: Uint8Array.from(PROPOSE_MAINTAINER_ACTION_KIND),
      actionPayloadHash: computeMaintainerEvidenceBoundProposalPayloadHash(
        baseMaintainerPayloadHash,
        this.currentEvidenceVerifierAuthorizationId,
        this.currentEvidenceVerifierKeyIdCommitment,
        ledger.governancePolicyCommitment,
        ledger.governancePolicyVersion,
      ),
      actionSequence: ledger.governanceActionCount,
      evidenceHash: Uint8Array.from(proposedEvidenceHash),
      evidenceVerifierAuthorizationId: Uint8Array.from(this.currentEvidenceVerifierAuthorizationId),
      evidenceVerifierKeyIdCommitment: Uint8Array.from(this.currentEvidenceVerifierKeyIdCommitment),
    };
  }

  signMaintainerProposalEvidence(prepared: PreparedMaintainerProposalAction): TrustRegistryJubjubSignature {
    return signMaintainerProposalEvidenceFromSeed(
      this.evidenceVerifierKey.seed,
      prepared.registryId,
      prepared.networkIdCommitment,
      prepared.contractAddress,
      prepared.evidenceVerifierKeyIdCommitment,
      prepared.actionPayloadHash,
    );
  }

  async executeMaintainerProposalWithSignatures(
    fixture: MaintainerScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    signers: readonly MaintainerCoAuthorizer[],
    verifierSignature: TrustRegistryJubjubSignature,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createMaintainerAuthorizationScopeFixture(this.registryId),
      challengeHash: sha256Hex(`challenge:${fixture.maintainerId}`),
      governedResource: { type: "registry", id: this.registryId },
    },
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Maintainer proposal requires a maintainer signature");
    const prepared = await this.prepareMaintainerProposalAction(fixture, evidence, expectedEvidence);
    const candidatePublicKey = deriveJubjubPublicKeyFromSeed(fixture.seed);
    const accepted = this.snapshotAcceptedApplicationEvidence(evidence, expectedEvidence);

    const eventHash = await this.simulator.proposeMaintainerMembership(
      primary.keyId,
      primary.publicKey,
      primary.signature,
      fixture.maintainerIdCommitment,
      fixture.subjectDidCommitment,
      fixture.keyId,
      candidatePublicKey,
      prepared.policyCommitment,
      bytes32Commitment(fixture.trustLevel),
      prepared.evidenceHash,
      prepared.evidenceVerifierAuthorizationId,
      prepared.evidenceVerifierKeyIdCommitment,
      verifierSignature,
      signers.slice(1),
    );
    this.retainAcceptedApplicationEvidence("maintainer", fixture.maintainerId, accepted);
    return eventHash;
  }

  async prepareMaintainerDecisionAction(
    fixture: MaintainerScenarioFixture,
    action: IssuerDecisionAction,
  ): Promise<PreparedMaintainerAction> {
    await this.ready;
    if (!["approve", "activate", "suspend", "revoke", "archive"].includes(action)) {
      throw new Error("Unsupported maintainer decision action");
    }
    if (action === "approve" || action === "activate") {
      await this.recheckAcceptedApplicationEvidence({
        role: "maintainer",
        applicationId: fixture.maintainerId,
        subjectDid: fixture.subjectDid,
        scope: createMaintainerAuthorizationScopeFixture(this.registryId),
        governedResource: { type: "registry", id: this.registryId },
        proposalCommitment: (await this.simulator.getMaintainerProposalEvidence(fixture.maintainerIdCommitment))
          .evidenceCommitment,
      });
    }
    const current = await this.simulator.getMaintainerMembership(fixture.maintainerIdCommitment);
    const ledger = await this.simulator.getLedger();
    const evidenceHash = action === "approve" || action === "activate"
      ? current.evidenceHash : bytes32Commitment(`${fixture.maintainerId}:${action}`);
    const actionKinds = {
      approve: AUTHORIZE_MAINTAINER_ACTION_KIND,
      activate: ACTIVATE_MAINTAINER_ACTION_KIND,
      suspend: SUSPEND_MAINTAINER_ACTION_KIND,
      revoke: REVOKE_MAINTAINER_ACTION_KIND,
      archive: ARCHIVE_MAINTAINER_ACTION_KIND,
    };
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      maintainerId: Uint8Array.from(fixture.maintainerIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(actionKinds[action]),
      actionPayloadHash: computeUpdateMaintainerMembershipPayloadHash(
        fixture.maintainerIdCommitment, current.lifecycleEventHash, evidenceHash,
      ),
      actionSequence: ledger.governanceActionCount,
      previousLifecycleEventHash: Uint8Array.from(current.lifecycleEventHash),
      evidenceHash: Uint8Array.from(evidenceHash),
    };
  }

  async executeMaintainerDecisionWithSignatures(
    fixture: MaintainerScenarioFixture,
    action: IssuerDecisionAction,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Maintainer decision requires a maintainer signature");
    const prepared = await this.prepareMaintainerDecisionAction(fixture, action);
    if (action === "approve") {
      return this.simulator.authorizeMaintainerMembership(
        primary.keyId, primary.publicKey, primary.signature,
        fixture.maintainerIdCommitment, prepared.evidenceHash, signers.slice(1),
      );
    }
    const circuit = action === "activate" ? this.simulator.activateMaintainerMembership.bind(this.simulator)
      : action === "suspend" ? this.simulator.suspendMaintainerMembership.bind(this.simulator)
        : action === "revoke" ? this.simulator.revokeMaintainerMembership.bind(this.simulator)
          : this.simulator.archiveMaintainerMembership.bind(this.simulator);
    const result = await circuit(primary.keyId, primary.publicKey, primary.signature,
      fixture.maintainerIdCommitment, prepared.evidenceHash, signers.slice(1));
    if (action === "activate") this.knownMaintainers.set(bytes32Hex(fixture.maintainerIdCommitment), fixture);
    return result;
  }

  private async fixtureMaintainerDecision(fixture: MaintainerScenarioFixture, action: IssuerDecisionAction): Promise<Uint8Array> {
    const prepared = await this.prepareMaintainerDecisionAction(fixture, action);
    return this.executeMaintainerDecisionWithSignatures(fixture, action, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ]);
  }

  approveMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    return this.fixtureMaintainerDecision(fixture, "approve");
  }

  activateMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    return this.fixtureMaintainerDecision(fixture, "activate");
  }

  suspendMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    return this.updateMaintainerLifecycle(
      fixture,
      "suspend",
      SUSPEND_MAINTAINER_ACTION_KIND,
    );
  }

  revokeMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    return this.updateMaintainerLifecycle(
      fixture,
      "revoke",
      REVOKE_MAINTAINER_ACTION_KIND,
    );
  }

  archiveMaintainer(fixture: MaintainerScenarioFixture): Promise<Uint8Array> {
    return this.updateMaintainerLifecycle(
      fixture,
      "archive",
      ARCHIVE_MAINTAINER_ACTION_KIND,
    );
  }

  async authorizeIssuer(fixture: IssuerScenarioFixture): Promise<Uint8Array> {
    await this.proposeIssuer(fixture);
    await this.approveIssuer(fixture);
    return this.activateIssuer(fixture);
  }

  async proposeIssuer(
    fixture: IssuerScenarioFixture,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    return this.proposeIssuerWithApplicationEvidence(
      fixture,
      await this.createApplicationEvidence({
        applicationId: fixture.authorizationId,
        subjectDid: fixture.subjectDid,
        role: "issuer",
        scope: createIssuerAuthorizationScopeFixture(fixture),
        governedResource: issuerGovernedResource(fixture),
      }),
      additionalMaintainers,
    );
  }

  async proposeIssuerWithApplicationEvidence(
    fixture: IssuerScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
    expectedEvidence: SimulatorApplicationEvidenceExpectation = defaultIssuerEvidenceExpectation(fixture),
  ): Promise<Uint8Array> {
    const prepared = await this.prepareIssuerProposalAction(fixture, evidence, expectedEvidence);
    return this.executeIssuerProposalWithSignatures(
      fixture,
      evidence,
      [
        {
          keyId: this.bootstrapMaintainer.keyId,
          publicKey: this.bootstrapPublicKey,
          signature: await this.bootstrapActionSignature(
            prepared.actionKind,
            prepared.actionPayloadHash,
            prepared.actionSequence,
          ),
        },
        ...await this.maintainerCoAuthorizers(
          additionalMaintainers,
          prepared.actionKind,
          prepared.actionPayloadHash,
          prepared.actionSequence,
        ),
      ],
      signIssuerProposalEvidenceFromSeed(
        this.evidenceVerifierKey.seed,
        prepared.registryId,
        prepared.networkIdCommitment,
        prepared.contractAddress,
        prepared.evidenceVerifierKeyIdCommitment,
        prepared.actionPayloadHash,
      ),
      expectedEvidence,
    );
  }

  async prepareIssuerProposalAction(
    fixture: IssuerScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = defaultIssuerEvidenceExpectation(fixture),
  ): Promise<PreparedIssuerProposalAction> {
    await this.ready;
    if (
      expectedEvidence.scope.role !== "issuer" ||
      expectedEvidence.governedResource.type !== issuerGovernedResource(fixture).type ||
      expectedEvidence.governedResource.id !== fixture.resourceId ||
      governedResourceInScope(expectedEvidence.scope, expectedEvidence.governedResource.type) !== fixture.resourceId ||
      computeAuthorizationScopeCommitment(expectedEvidence.scope) !==
        computeAuthorizationScopeCommitment(createIssuerAuthorizationScopeFixture(fixture))
    ) {
      throw new Error("Issuer proposal scope does not match governed resource");
    }
    const proposedEvidenceHash = await this.assertApplicationEvidence({
      evidence,
      applicationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      role: "issuer",
      ...expectedEvidence,
    });
    const statusPolicyBindingCommitment = hashHexToBytes32(
      computeIssuerStatusPolicyBindingCommitment(this.issuerStatusPolicyBinding(fixture)),
    );
    const ledger = await this.simulator.getLedger();
    const baseIssuerPayloadHash = computeCreateIssuerAuthorizationPayloadHash(
      fixture.authorizationIdCommitment,
      fixture.subjectDidCommitment,
      fixture.resourceType,
      fixture.resourceIdCommitment,
      ledger.governancePolicyCommitment,
      statusPolicyBindingCommitment,
      bytes32Commitment(fixture.trustLevel),
      proposedEvidenceHash,
    );
    const actionPayloadHash = computeIssuerEvidenceBoundProposalPayloadHash(
      baseIssuerPayloadHash,
      this.currentEvidenceVerifierAuthorizationId,
      this.currentEvidenceVerifierKeyIdCommitment,
      ledger.governancePolicyCommitment,
      ledger.governancePolicyVersion,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      authorizationId: Uint8Array.from(fixture.authorizationIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      policyVersion: ledger.governancePolicyVersion,
      actionKind: Uint8Array.from(PROPOSE_ISSUER_ACTION_KIND),
      actionPayloadHash,
      actionSequence: ledger.governanceActionCount,
      evidenceHash: Uint8Array.from(proposedEvidenceHash),
      statusPolicyBindingCommitment,
      evidenceVerifierAuthorizationId: Uint8Array.from(this.currentEvidenceVerifierAuthorizationId),
      evidenceVerifierKeyIdCommitment: Uint8Array.from(this.currentEvidenceVerifierKeyIdCommitment),
    };
  }

  signIssuerProposalEvidence(prepared: PreparedIssuerProposalAction): TrustRegistryJubjubSignature {
    return signIssuerProposalEvidenceFromSeed(
      this.evidenceVerifierKey.seed,
      prepared.registryId,
      prepared.networkIdCommitment,
      prepared.contractAddress,
      prepared.evidenceVerifierKeyIdCommitment,
      prepared.actionPayloadHash,
    );
  }

  async executeIssuerProposalWithSignatures(
    fixture: IssuerScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    signers: readonly MaintainerCoAuthorizer[],
    verifierSignature: TrustRegistryJubjubSignature,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = defaultIssuerEvidenceExpectation(fixture),
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Issuer proposal requires a maintainer signature");
    const prepared = await this.prepareIssuerProposalAction(fixture, evidence, expectedEvidence);
    const accepted = this.snapshotAcceptedApplicationEvidence(evidence, expectedEvidence);
    const eventHash = await this.simulator.proposeIssuerAuthorization(
      primary.keyId,
      primary.publicKey,
      primary.signature,
      fixture.authorizationIdCommitment,
      fixture.subjectDidCommitment,
      fixture.resourceType,
      fixture.resourceIdCommitment,
      prepared.policyCommitment,
      prepared.statusPolicyBindingCommitment,
      bytes32Commitment(fixture.trustLevel),
      prepared.evidenceHash,
      prepared.evidenceVerifierAuthorizationId,
      prepared.evidenceVerifierKeyIdCommitment,
      verifierSignature,
      signers.slice(1),
    );
    this.retainAcceptedApplicationEvidence("issuer", fixture.authorizationId, accepted);
    return eventHash;
  }

  private async recheckIssuerApplicationEvidence(fixture: IssuerScenarioFixture): Promise<void> {
    await this.recheckAcceptedApplicationEvidence({
      role: "issuer",
      applicationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      scope: createIssuerAuthorizationScopeFixture(fixture),
      governedResource: issuerGovernedResource(fixture),
      proposalCommitment: (await this.simulator.getIssuerProposalEvidence(fixture.authorizationIdCommitment))
        .evidenceCommitment,
    });
  }

  async prepareIssuerDecisionAction(
    fixture: IssuerScenarioFixture,
    action: IssuerDecisionAction,
  ): Promise<PreparedIssuerDecisionAction> {
    await this.ready;
    if (!["approve", "activate", "suspend", "revoke", "archive"].includes(action)) {
      throw new Error("Unsupported issuer decision action");
    }
    if (action === "approve" || action === "activate") await this.recheckIssuerApplicationEvidence(fixture);
    const ledger = await this.simulator.getLedger();
    const current = await this.simulator.getIssuerAuthorization(fixture.authorizationIdCommitment);
    const evidenceHash = action === "approve" || action === "activate"
      ? current.evidenceHash : bytes32Commitment(`${fixture.authorizationId}:${action}`);
    const actionKinds = {
      approve: AUTHORIZE_ISSUER_ACTION_KIND,
      activate: ACTIVATE_ISSUER_ACTION_KIND,
      suspend: SUSPEND_ISSUER_ACTION_KIND,
      revoke: REVOKE_ISSUER_ACTION_KIND,
      archive: ARCHIVE_ISSUER_ACTION_KIND,
    };
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      authorizationId: Uint8Array.from(fixture.authorizationIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(actionKinds[action]),
      actionPayloadHash: computeUpdateIssuerAuthorizationPayloadHash(
        fixture.authorizationIdCommitment,
        current.lifecycleEventHash,
        evidenceHash,
      ),
      actionSequence: ledger.governanceActionCount,
      previousLifecycleEventHash: Uint8Array.from(current.lifecycleEventHash),
      evidenceHash: Uint8Array.from(evidenceHash),
    };
  }

  /** The Compact simulator verifies current context, active signer membership, and quorum. */
  async executeIssuerDecisionWithSignatures(
    fixture: IssuerScenarioFixture,
    action: IssuerDecisionAction,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Issuer decision requires a maintainer signature");
    const prepared = await this.prepareIssuerDecisionAction(fixture, action);
    if (action === "approve") {
      return this.simulator.authorizeIssuerAuthorization(
        primary.keyId,
        primary.publicKey,
        primary.signature,
        fixture.authorizationIdCommitment,
        prepared.evidenceHash,
        signers.slice(1),
      );
    }
    const circuit = action === "activate" ? this.simulator.activateIssuerAuthorization.bind(this.simulator)
      : action === "suspend" ? this.simulator.suspendIssuerAuthorization.bind(this.simulator)
        : action === "revoke" ? this.simulator.revokeIssuerAuthorization.bind(this.simulator)
          : this.simulator.archiveIssuerAuthorization.bind(this.simulator);
    return circuit(primary.keyId, primary.publicKey, primary.signature,
      fixture.authorizationIdCommitment, prepared.evidenceHash, signers.slice(1));
  }

  async approveIssuer(
    fixture: IssuerScenarioFixture,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    await this.recheckIssuerApplicationEvidence(fixture);
    const current = await this.simulator.getIssuerAuthorization(
      fixture.authorizationIdCommitment,
    );
    const authorizedEvidenceHash = current.evidenceHash;
    const authorizeActionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const actionPayloadHash = computeUpdateIssuerAuthorizationPayloadHash(
      fixture.authorizationIdCommitment,
      current.lifecycleEventHash,
      authorizedEvidenceHash,
    );
    return this.simulator.authorizeIssuerAuthorization(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      await this.bootstrapActionSignature(
        AUTHORIZE_ISSUER_ACTION_KIND,
        actionPayloadHash,
        authorizeActionSequence,
      ),
      fixture.authorizationIdCommitment,
      authorizedEvidenceHash,
      await this.maintainerCoAuthorizers(
        additionalMaintainers,
        AUTHORIZE_ISSUER_ACTION_KIND,
        actionPayloadHash,
        authorizeActionSequence,
      ),
    );
  }

  async activateIssuer(
    fixture: IssuerScenarioFixture,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    await this.recheckIssuerApplicationEvidence(fixture);
    const current = await this.simulator.getIssuerAuthorization(
      fixture.authorizationIdCommitment,
    );
    const evidenceHash = current.evidenceHash;
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const actionPayloadHash = computeUpdateIssuerAuthorizationPayloadHash(
      fixture.authorizationIdCommitment,
      current.lifecycleEventHash,
      evidenceHash,
    );

    return this.simulator.activateIssuerAuthorization(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      await this.bootstrapActionSignature(
        ACTIVATE_ISSUER_ACTION_KIND,
        actionPayloadHash,
        actionSequence,
      ),
      fixture.authorizationIdCommitment,
      evidenceHash,
      await this.maintainerCoAuthorizers(
        additionalMaintainers,
        ACTIVATE_ISSUER_ACTION_KIND,
        actionPayloadHash,
        actionSequence,
      ),
    );
  }

  suspendIssuer(
    fixture: IssuerScenarioFixture,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    return this.updateIssuerLifecycle(
      fixture,
      "suspend",
      SUSPEND_ISSUER_ACTION_KIND,
      additionalMaintainers,
    );
  }

  revokeIssuer(
    fixture: IssuerScenarioFixture,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    return this.updateIssuerLifecycle(
      fixture,
      "revoke",
      REVOKE_ISSUER_ACTION_KIND,
      additionalMaintainers,
    );
  }

  archiveIssuer(
    fixture: IssuerScenarioFixture,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    return this.updateIssuerLifecycle(
      fixture,
      "archive",
      ARCHIVE_ISSUER_ACTION_KIND,
      additionalMaintainers,
    );
  }

  async proposeVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    return this.proposeVerifierWithApplicationEvidence(
      fixture,
      await this.createApplicationEvidence({
        applicationId: fixture.authorizationId,
        subjectDid: fixture.subjectDid,
        role: "verifier",
        scope: createVerifierAuthorizationScopeFixture(fixture),
      }),
    );
  }

  async proposeVerifierWithApplicationEvidence(
    fixture: VerifierScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createVerifierAuthorizationScopeFixture(fixture),
      challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
      governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
    },
  ): Promise<Uint8Array> {
    const prepared = await this.prepareVerifierProposalAction(fixture, evidence, expectedEvidence);
    return this.executeVerifierProposalWithSignatures(fixture, evidence, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind,
        prepared.actionPayloadHash,
        prepared.actionSequence,
      ),
    ], this.signVerifierProposalEvidence(prepared), expectedEvidence);
  }

  async prepareVerifierProposalAction(
    fixture: VerifierScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createVerifierAuthorizationScopeFixture(fixture),
      challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
      governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
    },
  ): Promise<PreparedVerifierProposalAction> {
    await this.ready;
    if (
      expectedEvidence.scope.role !== "verifier" ||
      expectedEvidence.governedResource.type !== "requestProfile" ||
      expectedEvidence.governedResource.id !== fixture.scopeResourceId ||
      computeAuthorizationScopeCommitment(expectedEvidence.scope) !==
        computeAuthorizationScopeCommitment(createVerifierAuthorizationScopeFixture(fixture))
    ) {
      throw new Error("Verifier proposal scope does not match governed request profile");
    }
    const proposedEvidenceHash = await this.assertApplicationEvidence({
      evidence,
      applicationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      role: "verifier",
      ...expectedEvidence,
    });
    const ledger = await this.simulator.getLedger();
    const baseVerifierPayloadHash = computeCreateVerifierAuthorizationPayloadHash(
      fixture.authorizationIdCommitment,
      fixture.subjectDidCommitment,
      fixture.requestResourceIdCommitment,
      fixture.allowedAttributeSetCommitment,
      fixture.allowedPredicateSetCommitment,
      fixture.disclosureLevelCommitment,
      ledger.governancePolicyCommitment,
      bytes32Commitment(fixture.trustLevel),
      proposedEvidenceHash,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      authorizationId: Uint8Array.from(fixture.authorizationIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      policyVersion: ledger.governancePolicyVersion,
      actionKind: Uint8Array.from(PROPOSE_VERIFIER_ACTION_KIND),
      actionPayloadHash: computeVerifierEvidenceBoundProposalPayloadHash(
        baseVerifierPayloadHash,
        this.currentEvidenceVerifierAuthorizationId,
        this.currentEvidenceVerifierKeyIdCommitment,
        ledger.governancePolicyCommitment,
        ledger.governancePolicyVersion,
      ),
      actionSequence: ledger.governanceActionCount,
      evidenceHash: Uint8Array.from(proposedEvidenceHash),
      evidenceVerifierAuthorizationId: Uint8Array.from(this.currentEvidenceVerifierAuthorizationId),
      evidenceVerifierKeyIdCommitment: Uint8Array.from(this.currentEvidenceVerifierKeyIdCommitment),
    };
  }

  signVerifierProposalEvidence(prepared: PreparedVerifierProposalAction): TrustRegistryJubjubSignature {
    return signVerifierProposalEvidenceFromSeed(
      this.evidenceVerifierKey.seed,
      prepared.registryId,
      prepared.networkIdCommitment,
      prepared.contractAddress,
      prepared.evidenceVerifierKeyIdCommitment,
      prepared.actionPayloadHash,
    );
  }

  async executeVerifierProposalWithSignatures(
    fixture: VerifierScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    signers: readonly MaintainerCoAuthorizer[],
    verifierSignature: TrustRegistryJubjubSignature,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createVerifierAuthorizationScopeFixture(fixture),
      challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
      governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
    },
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Verifier proposal requires a maintainer signature");
    const prepared = await this.prepareVerifierProposalAction(fixture, evidence, expectedEvidence);
    const accepted = this.snapshotAcceptedApplicationEvidence(evidence, expectedEvidence);
    const eventHash = await this.simulator.proposeVerifierAuthorization(
      primary.keyId,
      primary.publicKey,
      primary.signature,
      fixture.authorizationIdCommitment,
      fixture.subjectDidCommitment,
      fixture.requestResourceIdCommitment,
      fixture.allowedAttributeSetCommitment,
      fixture.allowedPredicateSetCommitment,
      fixture.disclosureLevelCommitment,
      prepared.policyCommitment,
      bytes32Commitment(fixture.trustLevel),
      prepared.evidenceHash,
      prepared.evidenceVerifierAuthorizationId,
      prepared.evidenceVerifierKeyIdCommitment,
      verifierSignature,
      signers.slice(1),
    );
    this.retainAcceptedApplicationEvidence("verifier", fixture.authorizationId, accepted);
    return eventHash;
  }

  async prepareVerifierDecisionAction(
    fixture: VerifierScenarioFixture,
    action: IssuerDecisionAction,
  ): Promise<PreparedIssuerDecisionAction> {
    await this.ready;
    if (!["approve", "activate", "suspend", "revoke", "archive"].includes(action)) {
      throw new Error("Unsupported verifier decision action");
    }
    if (action === "approve" || action === "activate") {
      await this.recheckAcceptedApplicationEvidence({
        role: "verifier",
        applicationId: fixture.authorizationId,
        subjectDid: fixture.subjectDid,
        scope: createVerifierAuthorizationScopeFixture(fixture),
        governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
        proposalCommitment: (await this.simulator.getVerifierProposalEvidence(fixture.authorizationIdCommitment))
          .evidenceCommitment,
      });
    }
    const current = await this.simulator.getVerifierAuthorization(fixture.authorizationIdCommitment);
    const ledger = await this.simulator.getLedger();
    const evidenceHash = action === "approve" || action === "activate"
      ? current.evidenceHash : bytes32Commitment(`${fixture.authorizationId}:${action}`);
    const actionKinds = {
      approve: AUTHORIZE_VERIFIER_ACTION_KIND,
      activate: ACTIVATE_VERIFIER_ACTION_KIND,
      suspend: SUSPEND_VERIFIER_ACTION_KIND,
      revoke: REVOKE_VERIFIER_ACTION_KIND,
      archive: ARCHIVE_VERIFIER_ACTION_KIND,
    };
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      authorizationId: Uint8Array.from(fixture.authorizationIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(actionKinds[action]),
      actionPayloadHash: computeUpdateVerifierAuthorizationPayloadHash(
        fixture.authorizationIdCommitment, current.lifecycleEventHash, evidenceHash,
      ),
      actionSequence: ledger.governanceActionCount,
      previousLifecycleEventHash: Uint8Array.from(current.lifecycleEventHash),
      evidenceHash: Uint8Array.from(evidenceHash),
    };
  }

  async executeVerifierDecisionWithSignatures(
    fixture: VerifierScenarioFixture,
    action: IssuerDecisionAction,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Verifier decision requires a maintainer signature");
    const prepared = await this.prepareVerifierDecisionAction(fixture, action);
    if (action === "approve") {
      return this.simulator.authorizeVerifierAuthorization(
        primary.keyId, primary.publicKey, primary.signature,
        fixture.authorizationIdCommitment, prepared.evidenceHash, signers.slice(1),
      );
    }
    const circuit = action === "activate" ? this.simulator.activateVerifierAuthorization.bind(this.simulator)
      : action === "suspend" ? this.simulator.suspendVerifierAuthorization.bind(this.simulator)
        : action === "revoke" ? this.simulator.revokeVerifierAuthorization.bind(this.simulator)
          : this.simulator.archiveVerifierAuthorization.bind(this.simulator);
    return circuit(primary.keyId, primary.publicKey, primary.signature,
      fixture.authorizationIdCommitment, prepared.evidenceHash, signers.slice(1));
  }

  private async fixtureVerifierDecision(fixture: VerifierScenarioFixture, action: IssuerDecisionAction): Promise<Uint8Array> {
    const prepared = await this.prepareVerifierDecisionAction(fixture, action);
    return this.executeVerifierDecisionWithSignatures(fixture, action, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind,
        prepared.actionPayloadHash,
        prepared.actionSequence,
      ),
    ]);
  }

  approveVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    return this.fixtureVerifierDecision(fixture, "approve");
  }

  activateVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    return this.fixtureVerifierDecision(fixture, "activate");
  }

  async authorizeVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    await this.proposeVerifier(fixture);
    await this.approveVerifier(fixture);
    return this.activateVerifier(fixture);
  }

  suspendVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    return this.updateVerifierLifecycle(
      fixture,
      "suspend",
      SUSPEND_VERIFIER_ACTION_KIND,
    );
  }

  revokeVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    return this.updateVerifierLifecycle(
      fixture,
      "revoke",
      REVOKE_VERIFIER_ACTION_KIND,
    );
  }

  archiveVerifier(fixture: VerifierScenarioFixture): Promise<Uint8Array> {
    return this.updateVerifierLifecycle(
      fixture,
      "archive",
      ARCHIVE_VERIFIER_ACTION_KIND,
    );
  }

  async proposeRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    const prepared = await this.prepareRecognitionProposalAction(fixture);
    return this.executeRecognitionProposalWithSignatures(fixture, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ], this.signRecognitionProposalEvidence(prepared));
  }

  async prepareRecognitionProposalAction(
    fixture: RecognitionScenarioFixture,
    evidenceHash?: Uint8Array,
  ): Promise<PreparedRecognitionProposalAction> {
    await this.ready;
    const proposedEvidenceHash = evidenceHash ?? bytes32Commitment(`${fixture.recognitionId}:propose`);
    if (proposedEvidenceHash.length !== 32) throw new Error("Recognition evidence commitment must be 32 bytes");
    const ledger = await this.simulator.getLedger();
    const baseRecognitionPayloadHash = computeCreateRecognitionPayloadHash(
      fixture.recognitionIdCommitment,
      fixture.recognizedAuthorityDidCommitment,
      fixture.recognizedRegistryIdCommitment,
      fixture.scopeResourceTypeCommitment,
      fixture.scopeResourceIdCommitment,
      ledger.governancePolicyCommitment,
      bytes32Commitment(fixture.trustLevel),
      proposedEvidenceHash,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      recognitionId: Uint8Array.from(fixture.recognitionIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(PROPOSE_RECOGNITION_ACTION_KIND),
      actionPayloadHash: computeRecognitionEvidenceBoundProposalPayloadHash(
        baseRecognitionPayloadHash,
        this.currentEvidenceVerifierAuthorizationId,
        this.currentEvidenceVerifierKeyIdCommitment,
        ledger.governancePolicyCommitment,
        ledger.governancePolicyVersion,
      ),
      actionSequence: ledger.governanceActionCount,
      evidenceHash: Uint8Array.from(proposedEvidenceHash),
      evidenceVerifierAuthorizationId: Uint8Array.from(this.currentEvidenceVerifierAuthorizationId),
      evidenceVerifierKeyIdCommitment: Uint8Array.from(this.currentEvidenceVerifierKeyIdCommitment),
    };
  }

  async prepareRecognitionProposalFromAuthorityAssertion(input: {
    fixture: RecognitionScenarioFixture;
    signed: SignedRecognitionAuthorityAssertion;
    challengeHash: string;
    evaluatedAtMs: number;
    resolver: Pick<MidnightDIDResolverInterface, "resolveResult">;
  }): Promise<PreparedRecognitionProposalAction> {
    const { fixture } = input;
    const verified = await verifyRecognitionAuthorityAssertion({
      expectedNetwork: MidnightNetwork.Undeployed,
      signed: input.signed,
      expected: {
        targetRegistryId: this.registryId,
        recognitionId: fixture.recognitionId,
        authorityDid: fixture.recognizedAuthorityDid,
        recognizedRegistryId: fixture.recognizedRegistryId,
        scopeResourceType: fixture.scopeResourceType,
        scopeResourceId: fixture.scopeResourceId,
        challengeHash: input.challengeHash,
        evaluatedAtMs: input.evaluatedAtMs,
      },
      resolver: input.resolver,
    });
    return this.prepareRecognitionProposalAction(
      fixture, recognitionAuthorityEvidenceBytes(verified),
    );
  }

  signRecognitionProposalEvidence(
    prepared: PreparedRecognitionProposalAction,
  ): TrustRegistryJubjubSignature {
    return signRecognitionProposalEvidenceFromSeed(
      this.evidenceVerifierKey.seed,
      prepared.registryId,
      prepared.networkIdCommitment,
      prepared.contractAddress,
      prepared.evidenceVerifierKeyIdCommitment,
      prepared.actionPayloadHash,
    );
  }

  async executeRecognitionProposalWithSignatures(
    fixture: RecognitionScenarioFixture,
    signers: readonly MaintainerCoAuthorizer[],
    evidenceSignature: TrustRegistryJubjubSignature,
    prepared?: PreparedRecognitionProposalAction,
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Recognition proposal requires a maintainer signature");
    const selected = prepared ?? await this.prepareRecognitionProposalAction(fixture);
    const current = await this.prepareRecognitionProposalAction(fixture, selected.evidenceHash);
    if (selected.actionSequence !== current.actionSequence
      || !sameBytes(selected.registryId, current.registryId)
      || !sameBytes(selected.recognitionId, current.recognitionId)
      || !sameBytes(selected.policyCommitment, current.policyCommitment)
      || !sameBytes(selected.actionKind, current.actionKind)
      || !sameBytes(selected.actionPayloadHash, current.actionPayloadHash)
      || !sameBytes(selected.evidenceVerifierAuthorizationId, current.evidenceVerifierAuthorizationId)
      || !sameBytes(selected.evidenceVerifierKeyIdCommitment, current.evidenceVerifierKeyIdCommitment)) {
      throw new Error("Recognition proposal context is stale or substituted");
    }

    return this.simulator.proposeRecognition(
      primary.keyId,
      primary.publicKey,
      primary.signature,
      fixture.recognitionIdCommitment,
      fixture.recognizedAuthorityDidCommitment,
      fixture.recognizedRegistryIdCommitment,
      fixture.scopeResourceTypeCommitment,
      fixture.scopeResourceIdCommitment,
      selected.policyCommitment,
      bytes32Commitment(fixture.trustLevel),
      selected.evidenceHash,
      selected.evidenceVerifierAuthorizationId,
      selected.evidenceVerifierKeyIdCommitment,
      evidenceSignature,
      signers.slice(1),
    );
  }

  async prepareRecognitionDecisionAction(
    fixture: RecognitionScenarioFixture,
    action: IssuerDecisionAction,
  ): Promise<PreparedRecognitionAction> {
    await this.ready;
    if (!["approve", "activate", "suspend", "revoke", "archive"].includes(action)) {
      throw new Error("Unsupported recognition decision action");
    }
    const current = await this.simulator.getRecognition(fixture.recognitionIdCommitment);
    const ledger = await this.simulator.getLedger();
    const evidenceHash = action === "approve" || action === "activate"
      ? current.evidenceHash : bytes32Commitment(`${fixture.recognitionId}:${action}`);
    const actionKinds = {
      approve: AUTHORIZE_RECOGNITION_ACTION_KIND,
      activate: ACTIVATE_RECOGNITION_ACTION_KIND,
      suspend: SUSPEND_RECOGNITION_ACTION_KIND,
      revoke: REVOKE_RECOGNITION_ACTION_KIND,
      archive: ARCHIVE_RECOGNITION_ACTION_KIND,
    };
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      recognitionId: Uint8Array.from(fixture.recognitionIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(actionKinds[action]),
      actionPayloadHash: computeUpdateRecognitionPayloadHash(
        fixture.recognitionIdCommitment, current.lifecycleEventHash, evidenceHash,
      ),
      actionSequence: ledger.governanceActionCount,
      previousLifecycleEventHash: Uint8Array.from(current.lifecycleEventHash),
      evidenceHash: Uint8Array.from(evidenceHash),
    };
  }

  async executeRecognitionDecisionWithSignatures(
    fixture: RecognitionScenarioFixture,
    action: IssuerDecisionAction,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Recognition decision requires a maintainer signature");
    const prepared = await this.prepareRecognitionDecisionAction(fixture, action);
    if (action === "approve") {
      return this.simulator.authorizeRecognition(
        primary.keyId, primary.publicKey, primary.signature,
        fixture.recognitionIdCommitment, prepared.evidenceHash, signers.slice(1),
      );
    }
    const circuit = action === "activate" ? this.simulator.activateRecognition.bind(this.simulator)
      : action === "suspend" ? this.simulator.suspendRecognition.bind(this.simulator)
        : action === "revoke" ? this.simulator.revokeRecognition.bind(this.simulator)
          : this.simulator.archiveRecognition.bind(this.simulator);
    return circuit(primary.keyId, primary.publicKey, primary.signature,
      fixture.recognitionIdCommitment, prepared.evidenceHash, signers.slice(1));
  }

  private async fixtureRecognitionDecision(fixture: RecognitionScenarioFixture, action: IssuerDecisionAction): Promise<Uint8Array> {
    const prepared = await this.prepareRecognitionDecisionAction(fixture, action);
    return this.executeRecognitionDecisionWithSignatures(fixture, action, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
      ),
    ]);
  }

  approveRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    return this.fixtureRecognitionDecision(fixture, "approve");
  }

  activateRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    return this.fixtureRecognitionDecision(fixture, "activate");
  }

  async authorizeRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    await this.proposeRecognition(fixture);
    await this.approveRecognition(fixture);
    return this.activateRecognition(fixture);
  }

  async proposeAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    return this.proposeAuditorWithApplicationEvidence(
      fixture,
      await this.createApplicationEvidence({
        applicationId: fixture.authorizationId,
        subjectDid: fixture.subjectDid,
        role: "auditor",
        scope: createAuditorAuthorizationScopeFixture(fixture),
      }),
    );
  }

  async proposeAuditorWithApplicationEvidence(
    fixture: AuditorScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createAuditorAuthorizationScopeFixture(fixture),
      challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
      governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
    },
  ): Promise<Uint8Array> {
    const prepared = await this.prepareAuditorProposalAction(fixture, evidence, expectedEvidence);
    return this.executeAuditorProposalWithSignatures(fixture, evidence, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind,
        prepared.actionPayloadHash,
        prepared.actionSequence,
      ),
    ], this.signAuditorProposalEvidence(prepared), expectedEvidence);
  }

  async prepareAuditorProposalAction(
    fixture: AuditorScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createAuditorAuthorizationScopeFixture(fixture),
      challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
      governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
    },
  ): Promise<PreparedAuditorProposalAction> {
    await this.ready;
    if (
      expectedEvidence.scope.role !== "auditor" ||
      expectedEvidence.governedResource.type !== "requestProfile" ||
      expectedEvidence.governedResource.id !== fixture.scopeResourceId ||
      computeAuthorizationScopeCommitment(expectedEvidence.scope) !==
        computeAuthorizationScopeCommitment(createAuditorAuthorizationScopeFixture(fixture))
    ) {
      throw new Error("Auditor proposal scope does not match governed request profile");
    }
    const proposedEvidenceHash = await this.assertApplicationEvidence({
      evidence,
      applicationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      role: "auditor",
      ...expectedEvidence,
    });
    const ledger = await this.simulator.getLedger();
    const baseAuditorPayloadHash = computeCreateAuditorAuthorizationPayloadHash(
      fixture.authorizationIdCommitment,
      fixture.subjectDidCommitment,
      fixture.requestResourceIdCommitment,
      fixture.allowedAttributeSetCommitment,
      fixture.allowedPredicateSetCommitment,
      fixture.disclosureLevelCommitment,
      ledger.governancePolicyCommitment,
      bytes32Commitment(fixture.trustLevel),
      proposedEvidenceHash,
    );
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      authorizationId: Uint8Array.from(fixture.authorizationIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      policyVersion: ledger.governancePolicyVersion,
      actionKind: Uint8Array.from(PROPOSE_AUDITOR_ACTION_KIND),
      actionPayloadHash: computeAuditorEvidenceBoundProposalPayloadHash(
        baseAuditorPayloadHash,
        this.currentEvidenceVerifierAuthorizationId,
        this.currentEvidenceVerifierKeyIdCommitment,
        ledger.governancePolicyCommitment,
        ledger.governancePolicyVersion,
      ),
      actionSequence: ledger.governanceActionCount,
      evidenceHash: Uint8Array.from(proposedEvidenceHash),
      evidenceVerifierAuthorizationId: Uint8Array.from(this.currentEvidenceVerifierAuthorizationId),
      evidenceVerifierKeyIdCommitment: Uint8Array.from(this.currentEvidenceVerifierKeyIdCommitment),
    };
  }

  signAuditorProposalEvidence(prepared: PreparedAuditorProposalAction): TrustRegistryJubjubSignature {
    return signAuditorProposalEvidenceFromSeed(
      this.evidenceVerifierKey.seed,
      prepared.registryId,
      prepared.networkIdCommitment,
      prepared.contractAddress,
      prepared.evidenceVerifierKeyIdCommitment,
      prepared.actionPayloadHash,
    );
  }

  async executeAuditorProposalWithSignatures(
    fixture: AuditorScenarioFixture,
    evidence: ApplicationEvidenceSubmission,
    signers: readonly MaintainerCoAuthorizer[],
    verifierSignature: TrustRegistryJubjubSignature,
    expectedEvidence: SimulatorApplicationEvidenceExpectation = {
      scope: createAuditorAuthorizationScopeFixture(fixture),
      challengeHash: sha256Hex(`challenge:${fixture.authorizationId}`),
      governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
    },
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Auditor proposal requires a maintainer signature");
    const prepared = await this.prepareAuditorProposalAction(fixture, evidence, expectedEvidence);
    const accepted = this.snapshotAcceptedApplicationEvidence(evidence, expectedEvidence);
    const eventHash = await this.simulator.proposeAuditorAuthorization(
      primary.keyId,
      primary.publicKey,
      primary.signature,
      fixture.authorizationIdCommitment,
      fixture.subjectDidCommitment,
      fixture.requestResourceIdCommitment,
      fixture.allowedAttributeSetCommitment,
      fixture.allowedPredicateSetCommitment,
      fixture.disclosureLevelCommitment,
      prepared.policyCommitment,
      bytes32Commitment(fixture.trustLevel),
      prepared.evidenceHash,
      prepared.evidenceVerifierAuthorizationId,
      prepared.evidenceVerifierKeyIdCommitment,
      verifierSignature,
      signers.slice(1),
    );
    this.retainAcceptedApplicationEvidence("auditor", fixture.authorizationId, accepted);
    return eventHash;
  }

  async prepareAuditorDecisionAction(
    fixture: AuditorScenarioFixture,
    action: IssuerDecisionAction,
  ): Promise<PreparedIssuerDecisionAction> {
    await this.ready;
    if (!["approve", "activate", "suspend", "revoke", "archive"].includes(action)) {
      throw new Error("Unsupported auditor decision action");
    }
    if (action === "approve" || action === "activate") {
      await this.recheckAcceptedApplicationEvidence({
        role: "auditor",
        applicationId: fixture.authorizationId,
        subjectDid: fixture.subjectDid,
        scope: createAuditorAuthorizationScopeFixture(fixture),
        governedResource: { type: "requestProfile", id: fixture.scopeResourceId },
        proposalCommitment: (await this.simulator.getAuditorProposalEvidence(fixture.authorizationIdCommitment))
          .evidenceCommitment,
      });
    }
    const current = await this.simulator.getAuditorAuthorization(fixture.authorizationIdCommitment);
    const ledger = await this.simulator.getLedger();
    const evidenceHash = action === "approve" || action === "activate"
      ? current.evidenceHash : bytes32Commitment(`${fixture.authorizationId}:${action}`);
    const actionKinds = {
      approve: AUTHORIZE_AUDITOR_ACTION_KIND,
      activate: ACTIVATE_AUDITOR_ACTION_KIND,
      suspend: SUSPEND_AUDITOR_ACTION_KIND,
      revoke: REVOKE_AUDITOR_ACTION_KIND,
      archive: ARCHIVE_AUDITOR_ACTION_KIND,
    };
    return {
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      authorizationId: Uint8Array.from(fixture.authorizationIdCommitment),
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(actionKinds[action]),
      actionPayloadHash: computeUpdateAuditorAuthorizationPayloadHash(
        fixture.authorizationIdCommitment, current.lifecycleEventHash, evidenceHash,
      ),
      actionSequence: ledger.governanceActionCount,
      previousLifecycleEventHash: Uint8Array.from(current.lifecycleEventHash),
      evidenceHash: Uint8Array.from(evidenceHash),
    };
  }

  async executeAuditorDecisionWithSignatures(
    fixture: AuditorScenarioFixture,
    action: IssuerDecisionAction,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<Uint8Array> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Auditor decision requires a maintainer signature");
    const prepared = await this.prepareAuditorDecisionAction(fixture, action);
    if (action === "approve") {
      return this.simulator.authorizeAuditorAuthorization(
        primary.keyId, primary.publicKey, primary.signature,
        fixture.authorizationIdCommitment, prepared.evidenceHash, signers.slice(1),
      );
    }
    const circuit = action === "activate" ? this.simulator.activateAuditorAuthorization.bind(this.simulator)
      : action === "suspend" ? this.simulator.suspendAuditorAuthorization.bind(this.simulator)
        : action === "revoke" ? this.simulator.revokeAuditorAuthorization.bind(this.simulator)
          : this.simulator.archiveAuditorAuthorization.bind(this.simulator);
    return circuit(primary.keyId, primary.publicKey, primary.signature,
      fixture.authorizationIdCommitment, prepared.evidenceHash, signers.slice(1));
  }

  private async fixtureAuditorDecision(fixture: AuditorScenarioFixture, action: IssuerDecisionAction): Promise<Uint8Array> {
    const prepared = await this.prepareAuditorDecisionAction(fixture, action);
    return this.executeAuditorDecisionWithSignatures(fixture, action, [
      {
        keyId: this.bootstrapMaintainer.keyId,
        publicKey: this.bootstrapPublicKey,
        signature: await this.bootstrapActionSignature(
          prepared.actionKind, prepared.actionPayloadHash, prepared.actionSequence,
        ),
      },
      ...await this.maintainerCoAuthorizers(
        await this.activeDefaultQuorumCoMaintainers(),
        prepared.actionKind,
        prepared.actionPayloadHash,
        prepared.actionSequence,
      ),
    ]);
  }

  approveAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    return this.fixtureAuditorDecision(fixture, "approve");
  }

  activateAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    return this.fixtureAuditorDecision(fixture, "activate");
  }

  async authorizeAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    await this.proposeAuditor(fixture);
    await this.approveAuditor(fixture);
    return this.activateAuditor(fixture);
  }

  suspendAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    return this.updateAuditorLifecycle(
      fixture,
      "suspend",
      SUSPEND_AUDITOR_ACTION_KIND,
    );
  }

  revokeAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    return this.updateAuditorLifecycle(
      fixture,
      "revoke",
      REVOKE_AUDITOR_ACTION_KIND,
    );
  }

  archiveAuditor(fixture: AuditorScenarioFixture): Promise<Uint8Array> {
    return this.updateAuditorLifecycle(
      fixture,
      "archive",
      ARCHIVE_AUDITOR_ACTION_KIND,
    );
  }

  suspendRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    return this.updateRecognitionLifecycle(
      fixture,
      "suspend",
      SUSPEND_RECOGNITION_ACTION_KIND,
    );
  }

  revokeRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    return this.updateRecognitionLifecycle(
      fixture,
      "revoke",
      REVOKE_RECOGNITION_ACTION_KIND,
    );
  }

  archiveRecognition(fixture: RecognitionScenarioFixture): Promise<Uint8Array> {
    return this.updateRecognitionLifecycle(
      fixture,
      "archive",
      ARCHIVE_RECOGNITION_ACTION_KIND,
    );
  }

  async evaluateCurrentIssuerDecision(
    fixture: IssuerScenarioFixture,
    options: { expectedRegistryId?: string } = {},
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    this.assertRegistryId(options.expectedRegistryId);
    await this.simulator.assertIssuerAuthorized(
      fixture.subjectDidCommitment,
      fixture.resourceType,
      fixture.resourceIdCommitment,
    );
    const bundle = await this.buildIssuerHistoricalEvidence(fixture);
    await this.assertPublishedEpochEvidence(bundle);
    return bundle;
  }

  async readIssuerAuthorizationStatus(
    fixture: IssuerScenarioFixture,
  ): Promise<AuthorizationRecord["status"]> {
    await this.assertSupportedContractFormat();
    return contractStatusName(
      (await this.simulator.getIssuerAuthorization(fixture.authorizationIdCommitment)).status,
    );
  }

  async buildIssuerHistoricalEvidence(
    fixture: IssuerScenarioFixture,
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    const record = await this.simulator.getIssuerAuthorization(
      fixture.authorizationIdCommitment,
    );
    const authorization = this.buildIssuerAuthorizationRecord(fixture, record);
    return this.buildEvidenceBundle({
      authorization,
      subjectDid: fixture.subjectDid,
      statusPolicyBinding: this.issuerStatusPolicyBinding(fixture),
      lastStatusSequence: record.lastStatusSequence,
    });
  }

  async evaluateCurrentVerifierDecision(
    fixture: VerifierScenarioFixture,
    options: { expectedRegistryId?: string } = {},
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    this.assertRegistryId(options.expectedRegistryId);
    await this.simulator.assertVerifierAuthorized(
      fixture.subjectDidCommitment,
      fixture.requestResourceIdCommitment,
      fixture.allowedAttributeSetCommitment,
      fixture.allowedPredicateSetCommitment,
      fixture.disclosureLevelCommitment,
    );
    const bundle = await this.buildVerifierHistoricalEvidence(fixture);
    await this.assertPublishedEpochEvidence(bundle);
    return bundle;
  }

  async readVerifierAuthorizationStatus(
    fixture: VerifierScenarioFixture,
  ): Promise<AuthorizationRecord["status"]> {
    await this.assertSupportedContractFormat();
    return contractStatusName(
      (await this.simulator.getVerifierAuthorization(fixture.authorizationIdCommitment)).status,
    );
  }

  async buildVerifierHistoricalEvidence(
    fixture: VerifierScenarioFixture,
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    const record = await this.simulator.getVerifierAuthorization(
      fixture.authorizationIdCommitment,
    );
    const authorization = this.buildVerifierAuthorizationRecord(fixture, record);
    return this.buildEvidenceBundle({
      authorization,
      subjectDid: fixture.subjectDid,
      referencedStatusRegistryId: fixture.referencedStatusRegistryId,
      lastStatusSequence: record.lastStatusSequence,
    });
  }

  async evaluateCurrentAuditorDecision(
    fixture: AuditorScenarioFixture,
    options: { expectedRegistryId?: string } = {},
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    this.assertRegistryId(options.expectedRegistryId);
    await this.simulator.assertAuditorAuthorized(
      fixture.subjectDidCommitment,
      fixture.requestResourceIdCommitment,
      fixture.allowedAttributeSetCommitment,
      fixture.allowedPredicateSetCommitment,
      fixture.disclosureLevelCommitment,
    );
    const bundle = await this.buildAuditorHistoricalEvidence(fixture);
    await this.assertPublishedEpochEvidence(bundle);
    return bundle;
  }

  async evaluateCurrentRecognitionDecision(
    fixture: RecognitionScenarioFixture,
    options: { expectedRegistryId?: string } = {},
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    this.assertRegistryId(options.expectedRegistryId);
    await this.simulator.assertRecognitionActive(
      fixture.recognizedAuthorityDidCommitment,
      fixture.recognizedRegistryIdCommitment,
      fixture.scopeResourceTypeCommitment,
      fixture.scopeResourceIdCommitment,
    );
    const bundle = await this.buildRecognitionHistoricalEvidence(fixture);
    await this.assertPublishedEpochEvidence(bundle);
    return bundle;
  }

  async assertPublishedEpochEvidence(
    bundle: TrustRegistryEvidenceBundle,
    options: { evaluationTime?: string } = {},
  ): Promise<void> {
    const ledger = await this.assertSupportedContractFormat();
    this.assertRegistryId(bundle.registryId);
    const versionMatch = /^v([1-9]\d*)$/.exec(bundle.policy.version);
    if (versionMatch === null) {
      throw new Error("Policy version is invalid");
    }
    const version = BigInt(versionMatch[1]!);
    const epochRecord = await this.simulator.getEpochCommitment(
      bytes32Commitment(bundle.epoch.epochId),
    );
    const expectedStateRoot = bytes32Hex(epochRecord.stateRoot);
    const expectedEventRoot = bytes32Hex(epochRecord.eventRoot);
    const expectedPolicyRoot = bytes32Hex(epochRecord.policyRoot);

    if (bundle.epoch.stateRoot !== expectedStateRoot) {
      throw new Error(
        `Epoch state root mismatch: expected ${expectedStateRoot}, got ${bundle.epoch.stateRoot}`,
      );
    }
    if (bundle.epoch.eventRoot !== expectedEventRoot) {
      throw new Error(
        `Epoch event root mismatch: expected ${expectedEventRoot}, got ${bundle.epoch.eventRoot}`,
      );
    }
    if (bundle.epoch.policyRoot !== expectedPolicyRoot) {
      throw new Error(
        `Epoch policy root mismatch: expected ${expectedPolicyRoot}, got ${bundle.epoch.policyRoot}`,
      );
    }
    const expectedSnapshotRoot = computeGovernancePolicySnapshotCommitment(
      deriveGovernancePolicySnapshot(bundle.policy),
    );
    if (bundle.epoch.policyRoot !== expectedSnapshotRoot) {
      throw new Error("Epoch policy root does not match the policy snapshot");
    }
    if (!ledger.governancePolicyCommitmentsByVersion.member(version)) {
      throw new Error("Policy version is not committed to the ledger");
    }
    if (
      bytes32Hex(ledger.governancePolicyCommitmentsByVersion.lookup(version))
      !== expectedSnapshotRoot
    ) {
      throw new Error("Policy snapshot does not match the committed ledger version");
    }
    if (bundle.epoch.registryId !== this.registryId) {
      throw new Error(
        `Epoch registry mismatch: expected ${this.registryId}, got ${bundle.epoch.registryId}`,
      );
    }

    const evaluationTime = Date.parse(options.evaluationTime ?? bundle.generatedAt);
    if (!Number.isFinite(evaluationTime)) {
      throw new Error("Evaluation time is invalid");
    }
    if (evaluationTime < Date.parse(bundle.policy.effectiveFrom)) {
      throw new Error("Policy snapshot is not yet effective");
    }
    if (
      version < ledger.governancePolicyVersion
      && evaluationTime >= Date.parse(timestampForSequence(
        ledger.governancePolicyEffectiveFromByVersion.lookup(version + 1n),
      ))
    ) {
      throw new Error("Policy snapshot is superseded at the evaluation time");
    }
    if (evaluationTime < Date.parse(bundle.epoch.validFrom)) {
      throw new Error("Epoch is not yet valid for this evidence bundle");
    }
    if (evaluationTime > Date.parse(bundle.epoch.validUntil)) {
      throw new Error("Epoch is stale for this evidence bundle");
    }

    // External callers can bypass the TypeScript tuple type at runtime.
    if (bundle.epoch.maintainerSignatures.length !== 1) {
      throw new Error("Epoch commitment must include exactly one maintainer signature");
    }
    const maintainerSignature = bundle.epoch.maintainerSignatures[0]!;
    if (maintainerSignature.algorithm !== "jubjub-schnorr") {
      throw new Error("Epoch maintainer signature algorithm is unsupported");
    }
    if (!sameBytes(bytes32Commitment(maintainerSignature.keyId), epochRecord.maintainerKeyId)) {
      throw new Error("Epoch maintainer DID method does not match its ledger key commitment");
    }
    let signature: ReturnType<typeof decodeCanonicalJubjubSignatureHex>;
    try {
      signature = decodeCanonicalJubjubSignatureHex(maintainerSignature.signature);
    } catch (error) {
      throw new Error("Epoch maintainer signature encoding is invalid", { cause: error });
    }
    const payloadHash = computeCreateEpochCommitmentPayloadHash(
      bytes32Commitment(bundle.epoch.epochId),
      hashHexToBytes32(bundle.epoch.stateRoot),
      hashHexToBytes32(bundle.epoch.eventRoot),
      hashHexToBytes32(bundle.epoch.policyRoot),
      epochRecord.validFromSequence,
      epochRecord.validUntilSequence,
    );
    const maintainerRecord = ledger.maintainerRecords.lookup(epochRecord.maintainerKeyId);
    if (
      !(epochRecord.publicationPolicyCommitment instanceof Uint8Array)
      || epochRecord.publicationPolicyCommitment.length !== 32
      || epochRecord.publicationPolicyCommitment.every((byte) => byte === 0)
    ) {
      throw new Error("Epoch publication policy commitment is missing or malformed");
    }
    let verified = false;
    let verificationFault: unknown;
    try {
      verified = verifyDeploymentBoundMaintainerAction(
        maintainerRecord.publicKey,
        this.registryIdCommitment,
        ledger.deploymentNetworkIdCommitment,
        Buffer.from(this.simulator.contractAddress, "hex"),
        epochRecord.publicationPolicyCommitment,
        CREATE_EPOCH_ACTION_KIND,
        payloadHash,
        epochRecord.publishedAtSequence,
        signature,
      );
    } catch (error) {
      verificationFault = error;
    }
    if (!verified) {
      throw new Error("Epoch maintainer signature is invalid", { cause: verificationFault });
    }
  }

  async buildRecognitionHistoricalEvidence(
    fixture: RecognitionScenarioFixture,
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    const record = await this.simulator.getRecognition(fixture.recognitionIdCommitment);
    const recognition = this.buildRecognitionRecord(fixture, record);
    return this.buildEvidenceBundle({
      subjectDid: fixture.recognizedAuthorityDid,
      lastStatusSequence: record.lastStatusSequence,
      recognition,
    });
  }

  async readRecognitionStatus(
    fixture: RecognitionScenarioFixture,
  ): Promise<RecognitionRecord["status"]> {
    await this.assertSupportedContractFormat();
    return contractStatusName(
      (await this.simulator.getRecognition(fixture.recognitionIdCommitment)).status,
    );
  }

  async buildAuditorHistoricalEvidence(
    fixture: AuditorScenarioFixture,
  ): Promise<TrustRegistryEvidenceBundle> {
    await this.assertSupportedContractFormat();
    const record = await this.simulator.getAuditorAuthorization(
      fixture.authorizationIdCommitment,
    );
    const authorization = this.buildAuditorAuthorizationRecord(fixture, record);
    return this.buildEvidenceBundle({
      authorization,
      subjectDid: fixture.subjectDid,
      lastStatusSequence: record.lastStatusSequence,
    });
  }

  private async updateMaintainerLifecycle(
    fixture: MaintainerScenarioFixture,
    actionName: "suspend" | "revoke" | "archive",
    actionKind: Uint8Array,
  ): Promise<Uint8Array> {
    await this.ready;
    const evidenceHash = bytes32Commitment(
      `${fixture.maintainerId}:${actionName}`,
    );
    const currentRecord = await this.simulator.getMaintainerMembership(
      fixture.maintainerIdCommitment,
    );
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const signature = await this.signMaintainerActionFromSeed(
      this.bootstrapMaintainer.seed,
      this.registryIdCommitment,
      actionKind,
      computeUpdateMaintainerMembershipPayloadHash(
        fixture.maintainerIdCommitment,
        currentRecord.lifecycleEventHash,
        evidenceHash,
      ),
      actionSequence,
    );

    if (actionName === "suspend") {
      return this.simulator.suspendMaintainerMembership(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.maintainerIdCommitment,
        evidenceHash,
      );
    }

    if (actionName === "revoke") {
      return this.simulator.revokeMaintainerMembership(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.maintainerIdCommitment,
        evidenceHash,
      );
    }

    return this.simulator.archiveMaintainerMembership(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      signature,
      fixture.maintainerIdCommitment,
      evidenceHash,
    );
  }

  private async updateIssuerLifecycle(
    fixture: IssuerScenarioFixture,
    actionName: "suspend" | "revoke" | "archive",
    actionKind: Uint8Array,
    additionalMaintainers: readonly MaintainerScenarioFixture[] = [],
  ): Promise<Uint8Array> {
    await this.ready;
    const evidenceHash = bytes32Commitment(
      `${fixture.authorizationId}:${actionName}`,
    );
    const currentRecord = await this.simulator.getIssuerAuthorization(
      fixture.authorizationIdCommitment,
    );
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const actionPayloadHash = computeUpdateIssuerAuthorizationPayloadHash(
      fixture.authorizationIdCommitment,
      currentRecord.lifecycleEventHash,
      evidenceHash,
    );
    const signature = await this.signMaintainerActionFromSeed(
      this.bootstrapMaintainer.seed,
      this.registryIdCommitment,
      actionKind,
      actionPayloadHash,
      actionSequence,
    );

    if (actionName === "suspend") {
      return this.simulator.suspendIssuerAuthorization(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.authorizationIdCommitment,
        evidenceHash,
        await this.maintainerCoAuthorizers(
          additionalMaintainers,
          actionKind,
          actionPayloadHash,
          actionSequence,
        ),
      );
    }
    if (actionName === "revoke") {
      return this.simulator.revokeIssuerAuthorization(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.authorizationIdCommitment,
        evidenceHash,
        await this.maintainerCoAuthorizers(
          additionalMaintainers,
          actionKind,
          actionPayloadHash,
          actionSequence,
        ),
      );
    }
    return this.simulator.archiveIssuerAuthorization(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      signature,
      fixture.authorizationIdCommitment,
      evidenceHash,
      await this.maintainerCoAuthorizers(
        additionalMaintainers,
        actionKind,
        actionPayloadHash,
        actionSequence,
      ),
    );
  }

  private async updateVerifierLifecycle(
    fixture: VerifierScenarioFixture,
    actionName: "suspend" | "revoke" | "archive",
    actionKind: Uint8Array,
  ): Promise<Uint8Array> {
    await this.ready;
    const evidenceHash = bytes32Commitment(
      `${fixture.authorizationId}:${actionName}`,
    );
    const currentRecord = await this.simulator.getVerifierAuthorization(
      fixture.authorizationIdCommitment,
    );
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const signature = await this.signMaintainerActionFromSeed(
      this.bootstrapMaintainer.seed,
      this.registryIdCommitment,
      actionKind,
      computeUpdateVerifierAuthorizationPayloadHash(
        fixture.authorizationIdCommitment,
        currentRecord.lifecycleEventHash,
        evidenceHash,
      ),
      actionSequence,
    );

    if (actionName === "suspend") {
      return this.simulator.suspendVerifierAuthorization(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.authorizationIdCommitment,
        evidenceHash,
      );
    }
    if (actionName === "revoke") {
      return this.simulator.revokeVerifierAuthorization(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.authorizationIdCommitment,
        evidenceHash,
      );
    }
    return this.simulator.archiveVerifierAuthorization(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      signature,
      fixture.authorizationIdCommitment,
      evidenceHash,
    );
  }

  private async updateAuditorLifecycle(
    fixture: AuditorScenarioFixture,
    actionName: "suspend" | "revoke" | "archive",
    actionKind: Uint8Array,
  ): Promise<Uint8Array> {
    await this.ready;
    const evidenceHash = bytes32Commitment(
      `${fixture.authorizationId}:${actionName}`,
    );
    const currentRecord = await this.simulator.getAuditorAuthorization(
      fixture.authorizationIdCommitment,
    );
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const signature = await this.signMaintainerActionFromSeed(
      this.bootstrapMaintainer.seed,
      this.registryIdCommitment,
      actionKind,
      computeUpdateAuditorAuthorizationPayloadHash(
        fixture.authorizationIdCommitment,
        currentRecord.lifecycleEventHash,
        evidenceHash,
      ),
      actionSequence,
    );

    if (actionName === "suspend") {
      return this.simulator.suspendAuditorAuthorization(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.authorizationIdCommitment,
        evidenceHash,
      );
    }
    if (actionName === "revoke") {
      return this.simulator.revokeAuditorAuthorization(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.authorizationIdCommitment,
        evidenceHash,
      );
    }
    return this.simulator.archiveAuditorAuthorization(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      signature,
      fixture.authorizationIdCommitment,
      evidenceHash,
    );
  }

  private async updateRecognitionLifecycle(
    fixture: RecognitionScenarioFixture,
    actionName: "suspend" | "revoke" | "archive",
    actionKind: Uint8Array,
  ): Promise<Uint8Array> {
    await this.ready;
    const evidenceHash = bytes32Commitment(
      `${fixture.recognitionId}:${actionName}`,
    );
    const currentRecord = await this.simulator.getRecognition(
      fixture.recognitionIdCommitment,
    );
    const actionSequence = (await this.simulator.getLedger()).governanceActionCount;
    const signature = await this.signMaintainerActionFromSeed(
      this.bootstrapMaintainer.seed,
      this.registryIdCommitment,
      actionKind,
      computeUpdateRecognitionPayloadHash(
        fixture.recognitionIdCommitment,
        currentRecord.lifecycleEventHash,
        evidenceHash,
      ),
      actionSequence,
    );

    if (actionName === "suspend") {
      return this.simulator.suspendRecognition(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.recognitionIdCommitment,
        evidenceHash,
      );
    }
    if (actionName === "revoke") {
      return this.simulator.revokeRecognition(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        fixture.recognitionIdCommitment,
        evidenceHash,
      );
    }
    return this.simulator.archiveRecognition(
      this.bootstrapMaintainer.keyId,
      this.bootstrapPublicKey,
      signature,
      fixture.recognitionIdCommitment,
      evidenceHash,
    );
  }

  private assertRegistryId(expectedRegistryId?: string): void {
    if (expectedRegistryId !== undefined && expectedRegistryId !== this.registryId) {
      throw new Error(
        `Trust registry mismatch: expected ${expectedRegistryId}, got ${this.registryId}`,
      );
    }
  }

  private async assertSupportedContractFormat(): Promise<Awaited<ReturnType<TrustRegistrySimulator["getLedger"]>>> {
    const ledger = await this.simulator.getLedger();
    if (ledger.contractVersion !== 1n) {
      throw new Error("Unsupported trust registry format");
    }
    return ledger;
  }

  private buildIssuerAuthorizationRecord(
    fixture: IssuerScenarioFixture,
    record: ContractIssuerAuthorizationRecord,
  ): AuthorizationRecord {
    return this.buildAuthorizationRecord({
      authorizationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      role: "issuer",
      resourceType: issuerResourceTypeName(fixture.resourceType),
      resourceId: fixture.resourceId,
      trustLevel: fixture.trustLevel,
      record,
    });
  }

  private issuerStatusPolicyBinding(
    fixture: IssuerScenarioFixture,
  ): IssuerStatusPolicyBinding {
    return {
      version: "tr-issuer-status-policy-v1",
      trustRegistryId: this.registryId,
      issuerAuthorizationId: fixture.authorizationId,
      statusRegistryId: fixture.statusRegistryId,
      statusAuthorityVerificationMethod: fixture.statusAuthorityVerificationMethod,
      statusPolicyId: fixture.statusPolicyId,
      statusPolicyVersion: fixture.statusPolicyVersion,
      statusPolicyContentCommitment: fixture.statusPolicyContentCommitment,
    };
  }

  private buildVerifierAuthorizationRecord(
    fixture: VerifierScenarioFixture,
    record: ContractVerifierAuthorizationRecord,
  ): AuthorizationRecord {
    return this.buildAuthorizationRecord({
      authorizationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      role: "verifier",
      resourceType: "request-profile",
      resourceId: fixture.scopeResourceId,
      trustLevel: fixture.trustLevel,
      record,
    });
  }

  private buildAuditorAuthorizationRecord(
    fixture: AuditorScenarioFixture,
    record: ContractAuditorAuthorizationRecord,
  ): AuthorizationRecord {
    return this.buildAuthorizationRecord({
      authorizationId: fixture.authorizationId,
      subjectDid: fixture.subjectDid,
      role: "auditor",
      resourceType: "request-profile",
      resourceId: fixture.scopeResourceId,
      trustLevel: fixture.trustLevel,
      record,
    });
  }

  private buildRecognitionRecord(
    fixture: RecognitionScenarioFixture,
    record: ContractRecognitionRecord,
  ): RecognitionRecord {
    const status = contractStatusName(record.status);

    return RecognitionRecordSchema.parse({
      recognitionId: fixture.recognitionId,
      registryId: this.registryId,
      recognizedAuthorityDid: fixture.recognizedAuthorityDid,
      recognizedRegistryId: fixture.recognizedRegistryId,
      scope: {
        resourceType: fixture.scopeResourceType,
        resourceId: fixture.scopeResourceId,
      },
      policyId: this.policyId,
      trustLevel: fixture.trustLevel,
      status,
      proposedAt: timestampForSequence(record.proposedAtSequence),
      ...(record.authorizedAtSequence > 0n
        ? { authorizedAt: timestampForSequence(record.authorizedAtSequence) }
        : {}),
      ...(record.effectiveFromSequence > 0n
        ? { effectiveFrom: timestampForSequence(record.effectiveFromSequence) }
        : {}),
      ...optionalSequenceTimestamp(record.suspendedAtSequence, "suspendedAt"),
      ...optionalSequenceTimestamp(record.revokedAtSequence, "revokedAt"),
      ...optionalSequenceTimestamp(record.archivedAtSequence, "archivedAt"),
      evidenceHash: bytes32Hex(record.evidenceHash),
      lifecycleEventRoot: bytes32Hex(record.lifecycleEventHash),
    });
  }

  private buildAuthorizationRecord(input: {
    authorizationId: string;
    subjectDid: string;
    role: AuthorizationRecord["role"];
    resourceType: AuthorizationRecord["resourceType"];
    resourceId: string;
    trustLevel: string;
    record:
      | ContractIssuerAuthorizationRecord
      | ContractVerifierAuthorizationRecord
      | ContractAuditorAuthorizationRecord;
  }): AuthorizationRecord {
    const { record } = input;
    const status = contractStatusName(record.status);

    return AuthorizationRecordSchema.parse({
      authorizationId: input.authorizationId,
      registryId: this.registryId,
      subjectDid: input.subjectDid,
      role: input.role,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      policyId: this.policyId,
      trustLevel: input.trustLevel,
      ...(input.role === "issuer"
        ? { statusPolicyBindingCommitment: bytes32Hex(
          (record as ContractIssuerAuthorizationRecord).statusPolicyBindingCommitment,
        ) }
        : {}),
      status,
      proposedAt: timestampForSequence(record.proposedAtSequence),
      ...(record.authorizedAtSequence > 0n
        ? { authorizedAt: timestampForSequence(record.authorizedAtSequence) }
        : {}),
      ...(record.activeFromSequence > 0n
        ? { activeFrom: timestampForSequence(record.activeFromSequence) }
        : {}),
      ...optionalSequenceTimestamp(record.suspendedAtSequence, "suspendedAt"),
      ...optionalSequenceTimestamp(record.revokedAtSequence, "revokedAt"),
      ...optionalSequenceTimestamp(record.archivedAtSequence, "archivedAt"),
      evidenceHash: bytes32Hex(record.evidenceHash),
      lifecycleEventRoot: bytes32Hex(record.lifecycleEventHash),
    });
  }

  private policyRevisionAtSequence(sequence: bigint): (typeof this.policyRevisions)[number] {
    const revision = [...this.policyRevisions]
      .reverse()
      .find((candidate) => candidate.effectiveFromSequence <= sequence);
    if (revision === undefined) {
      throw new Error("No governance policy revision applies to this sequence");
    }
    return revision;
  }

  private async prepareEpochPublicationAction(input: {
    statementLeafHash: string;
    lastStatusSequence: bigint;
    lifecycleEventRoot: string;
  }): Promise<PreparedRegistryEpochPublicationAction> {
    await this.ready;
    const ledger = await this.assertSupportedContractFormat();
    const epochId = createScopedIdentifier("epoch", this.registryId,
      `seq-${input.lastStatusSequence.toString()}`);
    const epochIdCommitment = bytes32Commitment(epochId);
    const stateRoot = hashHexToBytes32(computeSingleStatementStateRoot(
      input.statementLeafHash, input.lifecycleEventRoot,
    ));
    const eventRoot = hashHexToBytes32(input.lifecycleEventRoot);
    const policyRoot = Uint8Array.from(this.policyRevisionAtSequence(input.lastStatusSequence).commitment);
    const validFromSequence = input.lastStatusSequence;
    const validUntilSequence = input.lastStatusSequence + 60n;
    return {
      epochId,
      registryId: Uint8Array.from(this.registryIdCommitment),
      networkIdCommitment: Uint8Array.from(ledger.deploymentNetworkIdCommitment),
      contractAddress: Buffer.from(this.simulator.contractAddress, "hex"),
      epochIdCommitment,
      policyCommitment: Uint8Array.from(ledger.governancePolicyCommitment),
      actionKind: Uint8Array.from(CREATE_EPOCH_ACTION_KIND),
      actionPayloadHash: computeCreateEpochCommitmentPayloadHash(
        epochIdCommitment, stateRoot, eventRoot, policyRoot,
        validFromSequence, validUntilSequence,
      ),
      actionSequence: ledger.governanceActionCount,
      stateRoot,
      eventRoot,
      policyRoot,
      validFromSequence,
      validUntilSequence,
    };
  }

  async prepareRegistryEpochPublicationAction(label = "registry-current"): Promise<PreparedRegistryEpochPublicationAction> {
    await this.ready;
    const ledger = await this.assertSupportedContractFormat();
    const statementId = createScopedIdentifier("registry-snapshot", this.registryId, label);
    return this.prepareEpochPublicationAction({
      statementLeafHash: computeRegistryStatementLeafHash({
        registryId: this.registryId,
        statementId,
        statementStatus: this.registryRecord.status,
        lifecycleEventRoot: this.registryRecord.lifecycleEventRoot,
      }),
      lastStatusSequence: ledger.governanceActionCount,
      lifecycleEventRoot: this.registryRecord.lifecycleEventRoot,
    });
  }

  /** Compact verifies the active maintainer keys, signatures, policy, sequence, and quorum. */
  async executeRegistryEpochPublicationWithSignatures(
    label: string,
    signers: readonly MaintainerCoAuthorizer[],
  ): Promise<EpochCommitment> {
    const primary = signers[0];
    if (primary === undefined) throw new Error("Epoch publication requires a maintainer signature");
    const prepared = await this.prepareRegistryEpochPublicationAction(label);
    const signersWithDids = signers.map((signer) => {
      const maintainer = [...this.knownMaintainers.values()].find((candidate) =>
        sameBytes(candidate.keyId, signer.keyId));
      if (maintainer === undefined) throw new Error("Epoch signer is not a known maintainer");
      return { signer, maintainer };
    }).sort((left, right) => compareMaintainerKeyIds(
      left.signer.keyId, right.signer.keyId,
    ));
    const eventHash = await this.simulator.publishEpochCommitment(
      primary.keyId, primary.publicKey, primary.signature,
      prepared.epochIdCommitment, prepared.stateRoot, prepared.eventRoot,
      prepared.policyRoot, prepared.validFromSequence, prepared.validUntilSequence,
      signers.slice(1),
    );
    this.epochPublicationWitnesses.set(prepared.epochId, {
      eventHash: bytes32Hex(eventHash),
      signatures: signersWithDids.map(({ signer, maintainer }) => ({
        keyId: `${maintainer.subjectDid}#key-1`,
        algorithm: "jubjub-schnorr" as const,
        signature: bytes32Hex(encodeJubjubSignature(signer.signature)),
      })),
    });
    return this.buildEpochCommitment(prepared.epochId,
      await this.simulator.getEpochCommitment(prepared.epochIdCommitment));
  }

  private async ensurePublishedEpochCommitment(input: {
    statementId: string;
    statementLeafHash: string;
    lastStatusSequence: bigint;
    lifecycleEventRoot: string;
    statementStatus: string;
  }): Promise<EpochCommitment> {
    const prepared = await this.prepareEpochPublicationAction(input);

    let record: ContractEpochCommitmentRecord;
    try {
      record = await this.simulator.getEpochCommitment(prepared.epochIdCommitment);
    } catch (error) {
      const message = error instanceof Error ? error.message : "";
      if (!/not registered/i.test(message)) {
        throw error;
      }

      const signature = await this.signMaintainerActionFromSeed(
        this.bootstrapMaintainer.seed,
        prepared.registryId,
        prepared.actionKind,
        prepared.actionPayloadHash,
        prepared.actionSequence,
      );
      const coMaintainers = await this.activeDefaultQuorumCoMaintainers();
      const coAuthorizers = await this.maintainerCoAuthorizers(
        coMaintainers,
        prepared.actionKind,
        prepared.actionPayloadHash,
        prepared.actionSequence,
      );
      const eventHash = await this.simulator.publishEpochCommitment(
        this.bootstrapMaintainer.keyId,
        this.bootstrapPublicKey,
        signature,
        prepared.epochIdCommitment,
        prepared.stateRoot,
        prepared.eventRoot,
        prepared.policyRoot,
        prepared.validFromSequence,
        prepared.validUntilSequence,
        coAuthorizers,
      );
      record = await this.simulator.getEpochCommitment(prepared.epochIdCommitment);
      this.epochPublicationWitnesses.set(prepared.epochId, {
        eventHash: bytes32Hex(eventHash),
        signatures: [
          {
            keyId: `${this.maintainerDid}#key-1`,
            algorithm: "jubjub-schnorr" as const,
            signature: bytes32Hex(encodeJubjubSignature(signature)),
          },
          ...coMaintainers.map((maintainer, index) => ({
            keyId: `${maintainer.subjectDid}#key-1`,
            algorithm: "jubjub-schnorr" as const,
            signature: bytes32Hex(encodeJubjubSignature(coAuthorizers[index]!.signature)),
          })),
        ].sort((left, right) => compareMaintainerKeyIds(
          bytes32Commitment(left.keyId), bytes32Commitment(right.keyId),
        )),
      });
    }

    return this.buildEpochCommitment(prepared.epochId, record);
  }

  async publishRegistryEpoch(label = "registry-current"): Promise<EpochCommitment> {
    await this.ready;
    const ledger = await this.assertSupportedContractFormat();
    const statementId = createScopedIdentifier("registry-snapshot", this.registryId, label);
    return this.ensurePublishedEpochCommitment({
      statementId,
      statementLeafHash: computeRegistryStatementLeafHash({
        registryId: this.registryId,
        statementId,
        statementStatus: this.registryRecord.status,
        lifecycleEventRoot: this.registryRecord.lifecycleEventRoot,
      }),
      lastStatusSequence: ledger.governanceActionCount,
      lifecycleEventRoot: this.registryRecord.lifecycleEventRoot,
      statementStatus: this.registryRecord.status,
    });
  }

  async getEpochPublicationWitness(epochId: string): Promise<{
    eventHash: string;
    signatures: Array<{ keyId: string; algorithm: "jubjub-schnorr"; signature: string }>;
  }> {
    const witness = this.epochPublicationWitnesses.get(epochId);
    if (witness === undefined) {
      throw new Error("Epoch publication witness is not available in this simulator session");
    }
    const record = await this.simulator.getEpochCommitment(bytes32Commitment(epochId));
    if (bytes32Hex(record.publicationEventHash) !== witness.eventHash) {
      throw new Error("Epoch publication witness does not match the ledger event");
    }
    return {
      eventHash: witness.eventHash,
      signatures: witness.signatures.map((signer) => ({ ...signer })),
    };
  }

  async getPublishedEpochCommitment(epochId: string): Promise<EpochCommitment> {
    return this.buildEpochCommitment(epochId,
      await this.simulator.getEpochCommitment(bytes32Commitment(epochId)));
  }

  private buildEpochCommitment(
    epochId: string,
    record: ContractEpochCommitmentRecord,
  ): EpochCommitment {
    const primary = [...this.knownMaintainers.values()].find((maintainer) =>
      sameBytes(maintainer.keyId, record.maintainerKeyId));
    if (primary === undefined) throw new Error("Epoch primary signer is not a known maintainer");
    return EpochCommitmentSchema.parse({
      epochId,
      registryId: this.registryId,
      stateRoot: bytes32Hex(record.stateRoot),
      eventRoot: bytes32Hex(record.eventRoot),
      policyRoot: bytes32Hex(record.policyRoot),
      validFrom: timestampForSequence(record.validFromSequence),
      validUntil: timestampForSequence(record.validUntilSequence),
      maintainerSignatures: [
        {
          keyId: `${primary.subjectDid}#key-1`,
          algorithm: "jubjub-schnorr",
          signature: bytes32Hex(
            encodeJubjubSignature({
              announcement: record.signatureAnnouncement,
              response: record.signatureResponse,
            }),
          ),
        },
      ],
    });
  }

  private async buildEvidenceBundle(input: {
    subjectDid: string;
    lastStatusSequence: bigint;
    authorization?: AuthorizationRecord;
    recognition?: RecognitionRecord;
    referencedStatusRegistryId?: string;
    statusPolicyBinding?: IssuerStatusPolicyBinding;
  }): Promise<TrustRegistryEvidenceBundle> {
    const bundleRole = input.authorization?.role ?? "recognition";
    const bundleSubjectId =
      input.authorization?.authorizationId ?? input.recognition?.recognitionId;
    const statementStatus =
      input.authorization?.status ?? input.recognition?.status;
    const lifecycleEventRoot =
      input.authorization?.lifecycleEventRoot
      ?? input.recognition?.lifecycleEventRoot;
    const leafHash =
      input.authorization !== undefined
        ? computeAuthorizationStatementLeafHash(input.authorization)
        : computeRecognitionStatementLeafHash(input.recognition!);
    const epoch = await this.ensurePublishedEpochCommitment({
      statementId: bundleSubjectId ?? "missing",
      statementLeafHash: leafHash,
      lastStatusSequence: input.lastStatusSequence,
      lifecycleEventRoot: lifecycleEventRoot ?? sha256Hex("missing"),
      statementStatus: statementStatus ?? "unknown",
    });
    const policyRevision = this.policyRevisionAtSequence(input.lastStatusSequence);
    if (epoch.policyRoot !== bytes32Hex(policyRevision.commitment)) {
      throw new Error("Published epoch does not match the historical policy revision");
    }

    return TrustRegistryEvidenceBundleSchema.parse({
      bundleId: createScopedIdentifier(
        "bundle",
        bundleRole,
        bundleSubjectId ?? "missing",
      ),
      generatedAt: epoch.validFrom,
      registryId: this.registryId,
      subjectDid: input.subjectDid,
      policy: policyRevision.record,
      epoch,
      inclusionProof: {
        proofType: "merkle-inclusion",
        root: epoch.stateRoot,
        leafHash,
        path: [epoch.eventRoot],
        leafIndex: 0,
      },
      ...(input.authorization !== undefined
        ? {
            authorization: input.authorization,
            ...(input.referencedStatusRegistryId !== undefined
              ? { referencedStatusRegistryId: input.referencedStatusRegistryId }
              : {}),
            statusPolicyBinding: input.statusPolicyBinding,
          }
        : {}),
      ...(input.recognition !== undefined
        ? {
            recognition: input.recognition,
          }
        : {}),
    });
  }
}
