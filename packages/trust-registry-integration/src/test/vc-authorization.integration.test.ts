import { parseMidnightDID } from "@midnightntwrk/midnight-did";
import { Buffer } from "node:buffer";

import {
  AuthorizationState,
  pureCircuits,
  SignerRole,
} from "@midnightntwrk/credential-compact";
import {
  createMidnightDIDSignerDescriptor,
  resolveMidnightDIDMethodBinding,
} from "@midnightntwrk/credential-did-midnight";
import {
  createMidnightDIDString,
  MidnightNetwork,
  parseContractAddress,
} from "@midnightntwrk/midnight-did";
import { TrustRegistrySimulatorClient } from "@midnightntwrk/trust-registry-client/simulator";
import { describe, expect, it } from "vitest";

import {
  createMidnightDidLedgerFixture,
  createMidnightDidResolver,
} from "../did-resolution.js";
import {
  bytes32Commitment,
  createIssuerScenarioFixture,
} from "../fixtures.js";
import { LocalTrustRegistryIntegrationHarness } from "../local-simulator-harness.js";

const subjectDid = createMidnightDIDString(
  parseContractAddress("11".repeat(32)),
  MidnightNetwork.Testnet,
);

describe("published VC and DID trust integration", () => {
  it("constructs a candidate VC signer descriptor from verified issuer and DID evidence", async () => {
    const harness = new LocalTrustRegistryIntegrationHarness();
    const fixture = createIssuerScenarioFixture("degree");
    const issuer = {
      ...fixture,
      subjectDid,
      subjectDidCommitment: bytes32Commitment(subjectDid),
    };
    await harness.authorizeIssuer(issuer);

    const client = new TrustRegistrySimulatorClient(harness.simulator);
    const bundle = await client.verifyIssuerAuthorizationBundle(
      await harness.evaluateCurrentIssuerDecision(issuer),
      {
        expectedRegistryId: harness.registryId,
        expectedSubjectDid: subjectDid,
        expectedResourceId: issuer.resourceId,
      },
    );
    expect(bundle.authorization?.authorizationId).toBe(issuer.authorizationId);

    const resolver = createMidnightDidResolver([
      createMidnightDidLedgerFixture(subjectDid, {
        verificationMethodId: "issuer-key",
      }),
    ]);
    const method = await resolveMidnightDIDMethodBinding({
      expectedNetwork: parseMidnightDID(subjectDid).network,
      resolver,
      did: subjectDid,
      verificationMethodId: "#issuer-key",
      relationship: "assertionMethod",
    });
    const vcScopeCommitment = pureCircuits.issuerScopeCommitment({
      packageId: bytes32Commitment("credential-package:degree"),
      schemaId: issuer.resourceIdCommitment,
      majorVersion: 1n,
      minorVersion: 0n,
    });
    const descriptor = createMidnightDIDSignerDescriptor(method, {
      authorizationId: issuer.authorizationIdCommitment,
      // The TR-to-VC sequence mapping remains a separate trust-anchor task.
      decisionSequence: 1n,
      state: AuthorizationState.active,
      role: SignerRole.issuer,
      scopeCommitment: vcScopeCommitment,
      policyCommitment: Buffer.from(bundle.epoch.policyRoot.slice(2), "hex"),
    });

    expect(pureCircuits.assertValidAuthorizedSignerDescriptor(descriptor)).toEqual([]);
    expect(descriptor.signerVerificationMethodRef).toEqual(method.verificationMethodRef);
    expect(Buffer.from(descriptor.policyCommitment).toString("hex")).toBe(bundle.epoch.policyRoot.slice(2));
    expect(pureCircuits.authorizedSignerDescriptorRoot(descriptor)).not.toEqual(
      pureCircuits.authorizedSignerDescriptorRoot({
        ...descriptor,
        scopeCommitment: bytes32Commitment("different-vc-scope"),
      }),
    );

    expect(() => createMidnightDIDSignerDescriptor(method, {
      authorizationId: issuer.authorizationIdCommitment,
      decisionSequence: 1n,
      state: AuthorizationState.active,
      role: SignerRole.verifier,
      scopeCommitment: vcScopeCommitment,
      policyCommitment: descriptor.policyCommitment,
    })).toThrow("authentication or capabilityInvocation");
    await expect(resolveMidnightDIDMethodBinding({
      expectedNetwork: parseMidnightDID(subjectDid).network,
      resolver,
      did: subjectDid,
      verificationMethodId: "#issuer-key",
      relationship: "capabilityInvocation",
    })).rejects.toThrow("not authorized");
  });
});
