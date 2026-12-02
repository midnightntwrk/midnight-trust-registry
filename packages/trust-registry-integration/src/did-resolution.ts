import { Buffer } from "node:buffer";

import {
  MidnightDIDResolver,
  MidnightNetwork,
  parseMidnightDID,
  parseMidnightDIDString,
  type MidnightLedgerState,
} from "@midnight-ntwrk/midnight-did";
import { deriveJubjubPublicKeyFromSeed } from "@midnight-ntwrk/midnight-did-jubjub-schnorr";

type IterableWithIsEmpty<T> = Iterable<T> & {
  isEmpty(): boolean;
};

const makeIterable = <T>(items: readonly T[]): IterableWithIsEmpty<T> => ({
  [Symbol.iterator]: function* () {
    for (const item of items) {
      yield item;
    }
  },
  isEmpty: () => items.length === 0,
});

const makeIterablePairs = <K, V>(
  entries: ReadonlyArray<readonly [K, V]>,
): IterableWithIsEmpty<[K, V]> => ({
  [Symbol.iterator]: function* () {
    for (const entry of entries) {
      yield [entry[0], entry[1]];
    }
  },
  isEmpty: () => entries.length === 0,
});

const bytesFromHex = (hex: string): Uint8Array => Buffer.from(hex, "hex");
const fixtureJubjubX = "EMyWcM8XCxkJTyn8MDXM4q6wVLMfqCxYCu0MwT0hHPQ";
const fixtureJubjubY = "H0wYFnDb0GGRQPznl3NU9G1sohdsMMrVdZpEQyiZrd0";

export type MidnightDidLedgerFixture = {
  did: string;
  contractAddress: string;
  network: MidnightNetwork;
  serviceEndpoint: string;
  ledgerState: MidnightLedgerState;
};

export type MidnightDidLedgerFixtureOptions = {
  serviceEndpoint?: string;
  serviceType?: string;
  verificationMethodId?: string;
  schnorrJubjubPublicKey?: { x: bigint; y: bigint };
  schnorrJubjubAssertionMethods?: ReadonlyArray<{
    id: string;
    publicKey: { x: bigint; y: bigint };
  }>;
  schnorrJubjubAuthenticationMethods?: ReadonlyArray<{
    id: string;
    publicKey: { x: bigint; y: bigint };
  }>;
  capabilityInvocation?: boolean;
  version?: bigint;
  created?: bigint;
  updated?: bigint;
};

export const createMidnightDidLedgerFixture = (
  did: string,
  options: MidnightDidLedgerFixtureOptions = {},
): MidnightDidLedgerFixture => {
  const parsedDid = parseMidnightDID(parseMidnightDIDString(did));
  if (parsedDid.network === MidnightNetwork.Offchain) {
    throw new Error(
      "Offchain Midnight DIDs are not resolved through the ledger-backed resolver fixture",
    );
  }

  const contractAddress = parsedDid.id;
  const verificationMethodId = options.verificationMethodId ?? "auth-1";
  const nativeKey = options.schnorrJubjubPublicKey;
  const implicitMethods = nativeKey === undefined ? [] : [{ id: verificationMethodId, publicKey: nativeKey }];
  const authenticationMethods = options.schnorrJubjubAuthenticationMethods
    ?? (options.schnorrJubjubAssertionMethods === undefined ? implicitMethods : []);
  const assertionMethods = options.schnorrJubjubAssertionMethods
    ?? (options.schnorrJubjubAuthenticationMethods === undefined ? implicitMethods : []);
  const nativeMethodsById = new Map<string, { x: bigint; y: bigint }>();
  for (const { id, publicKey } of [...authenticationMethods, ...assertionMethods]) {
    const previous = nativeMethodsById.get(id);
    if (previous !== undefined && (previous.x !== publicKey.x || previous.y !== publicKey.y)) {
      throw new Error("DID fixture method id cannot refer to different public keys");
    }
    nativeMethodsById.set(id, publicKey);
  }
  const nativeMethods = [...nativeMethodsById].map(([id, publicKey]) => ({ id, publicKey }));
  const serviceEndpoint =
    options.serviceEndpoint ?? `https://resolver.example/${contractAddress}`;
  const version = options.version ?? 1n;
  const created = options.created ?? 1n;
  const updated = options.updated ?? 2n;

  const ledgerState = {
    id: { bytes: bytesFromHex(contractAddress) },
    controllerPublicKey: deriveJubjubPublicKeyFromSeed(new Uint8Array(32).fill(1)),
    recoveryAuthorityPublicKey: deriveJubjubPublicKeyFromSeed(new Uint8Array(32).fill(2)),
    version,
    active: true,
    created,
    updated,
    deactivated: false,
    operationCount: 1n,
    alsoKnownAs: makeIterable<string>([]),
    verificationMethods: makeIterablePairs<string, unknown>(nativeMethods.length === 0 ? [
      [
        verificationMethodId,
        {
          typ: 1,
          publicKeyJwk: {
            kty: 0,
            crv: 2,
            x: fixtureJubjubX,
            y: fixtureJubjubY,
          },
        },
      ],
    ] : []),
    schnorrJubjubVerificationMethods: makeIterablePairs<string, unknown>(
      nativeMethods.map(({ id, publicKey }) => [id, { id, publicKey }]),
    ),
    authenticationRelation: makeIterable<string>(
      nativeMethods.length === 0 ? [verificationMethodId] : authenticationMethods.map(({ id }) => id),
    ),
    assertionMethodRelation: makeIterable<string>(
      nativeMethods.length === 0 ? [verificationMethodId] : assertionMethods.map(({ id }) => id),
    ),
    keyAgreementRelation: makeIterable<string>([]),
    capabilityInvocationRelation: makeIterable<string>(options.capabilityInvocation ? [verificationMethodId] : []),
    capabilityDelegationRelation: makeIterable<string>([]),
    services: makeIterablePairs<string, unknown>([
      [
        "resolver",
        {
          id: "resolver",
          typ: options.serviceType ?? "LinkedDomains",
          serviceEndpoint: JSON.stringify(serviceEndpoint),
        },
      ],
    ]),
  } as MidnightLedgerState;

  return {
    did,
    contractAddress,
    network: parsedDid.network,
    serviceEndpoint,
    ledgerState,
  };
};

export const createMidnightDidResolver = (
  fixtures: readonly MidnightDidLedgerFixture[],
  expectedNetwork: MidnightNetwork | null = fixtures[0]?.network ?? null,
): MidnightDIDResolver => {
  const ledgerByContractAddress = new Map(
    fixtures.map((fixture) => [fixture.contractAddress, fixture.ledgerState]),
  );

  const ledgerReader = async (contractAddress: string) =>
    ledgerByContractAddress.get(contractAddress) ?? null;

  if (expectedNetwork === null) {
    return new MidnightDIDResolver({ ledgerReader });
  }

  return new MidnightDIDResolver({
    expectedNetwork,
    ledgerReader,
  });
};
