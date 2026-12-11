/** @param {unknown} value @returns {value is Record<string, unknown>} */
const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

/** @param {unknown} contractInfo @returns {string[]} */
export const proofCircuitNames = (contractInfo) => {
  if (!isRecord(contractInfo) || !Array.isArray(contractInfo.circuits)) {
    throw new Error("Compact contract info is missing its circuits array");
  }
  /** @type {unknown[]} */
  const circuits = contractInfo.circuits;
  const names = circuits.filter((circuit) => isRecord(circuit) && circuit.proof === true)
    .map((circuit) => isRecord(circuit) ? circuit.name : undefined);
  if (names.length === 0 || names.some((name) => typeof name !== "string" || !name || name.includes("/")) ||
      new Set(names).size !== names.length) {
    throw new Error("Compact contract info has no valid, unique proof-circuit names");
  }
  return /** @type {string[]} */ (names);
};
