import process from "node:process";
import { reuseKeylessZkirReference, verifyKeylessZkirBundle } from "./keyless-zkir-bundle.mjs";

const REFERENCE_DIGEST = "4adc8c148c6a30755bd54b3369104762d510ff9c7828b91a8fb6412d3fca20ae";
const REFERENCE_REVISION = "921e66e8938398fcdfbabd9f9dae3de9ce8c7738";

try {
  const [reference, light, output, sourceRevision] = process.argv.slice(2);
  if (!reference || !light || !output || !sourceRevision || process.argv.length !== 6) {
    throw new Error("Usage: prepare-keyless-reference.mjs <reference> <light> <output> <revision>");
  }
  const { manifest, names } = await verifyKeylessZkirBundle(reference, REFERENCE_DIGEST);
  if (manifest.sourceRevision !== REFERENCE_REVISION || manifest.platform !== "linux/x64" || names.length !== 66) {
    throw new Error("Unexpected Linux proof reference");
  }
  const manifestSha256 = await reuseKeylessZkirReference(light, reference, REFERENCE_DIGEST, output, sourceRevision);
  console.log(JSON.stringify({ sourceRevision, manifestSha256, circuitCount: names.length }));
} catch (error) {
  console.error(error instanceof Error ? error.message : "Keyless preparation failed");
  process.exitCode = 1;
}
