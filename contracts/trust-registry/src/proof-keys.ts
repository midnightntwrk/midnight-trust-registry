import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, rename, rm } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import { arch, platform } from "node:process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const sha256 = /^[a-f0-9]{64}$/u;
const circuitName = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const manifestFormat = "tr-keyless-zkir-v1";
const resources = fileURLToPath(new URL("./managed/trust-registry/", import.meta.url));
const pending = new Map<string, Promise<RegistryProofKeyPaths>>();

export interface RegistryProofKeyOptions {
  /** Private, writable cache owned by the application user. */
  readonly cacheDirectory: string;
  /** Absolute path to the release's Compact zkir-v3 executable. */
  readonly generatorPath: string;
  /** Digest from trusted release metadata, not computed from unverified local files. */
  readonly manifestSha256: string;
}

export interface RegistryProofKeyPaths {
  readonly proverKeyPath: string;
  readonly verifierKeyPath: string;
  readonly binaryZkirPath: string;
}

interface Manifest {
  readonly format: string;
  readonly platform: string;
  readonly keygenSha256: string;
  readonly assets: Readonly<Record<string, string>>;
  readonly keys: Readonly<Record<string, string>>;
}

function errorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null && "code" in error
    && typeof error.code === "string" ? error.code : undefined;
}

async function verifyFile(file: string, expected: string): Promise<void> {
  if (!(await lstat(file)).isFile()) throw new Error(`Not a regular key resource: ${file}`);
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  if (hash.digest("hex") !== expected) throw new Error(`Proof resource digest mismatch: ${file}`);
}

async function directoryExists(path: string): Promise<boolean> {
  try {
    if (!(await lstat(path)).isDirectory()) throw new Error(`Not a key cache directory: ${path}`);
    return true;
  } catch (error) {
    if (errorCode(error) === "ENOENT") return false;
    throw error;
  }
}

function keyPaths(directory: string, circuit: string): RegistryProofKeyPaths {
  return {
    proverKeyPath: join(directory, `${circuit}.prover`),
    verifierKeyPath: join(directory, `${circuit}.verifier`),
    binaryZkirPath: join(directory, `${circuit}.bzkir`),
  };
}

/** Materialize one verified circuit without modifying the npm install or using the network. */
export async function materializeRegistryProofKeys(
  circuit: string,
  options: RegistryProofKeyOptions,
): Promise<RegistryProofKeyPaths> {
  if (!circuitName.test(circuit)) throw new Error("Invalid Registry circuit name");
  if (!sha256.test(options.manifestSha256)) throw new Error("A trusted keyless manifest digest is required");
  const bytes = await readFile(join(resources, "keyless-manifest.json"));
  if (createHash("sha256").update(bytes).digest("hex") !== options.manifestSha256) {
    throw new Error("Installed keyless manifest does not match the trusted digest");
  }
  const manifest = JSON.parse(bytes.toString("utf8")) as Manifest;
  if (manifest?.format !== manifestFormat || !sha256.test(manifest.keygenSha256)) {
    throw new Error("Invalid Registry keyless manifest");
  }
  const zkir = manifest.assets?.[`zkir/${circuit}.zkir`];
  const binary = manifest.assets?.[`zkir/${circuit}.bzkir`];
  const prover = manifest.keys?.[`${circuit}.prover`];
  const verifier = manifest.keys?.[`${circuit}.verifier`];
  if (!zkir || !binary || !prover || !verifier || ![zkir, binary, prover, verifier].every((v) => sha256.test(v))) {
    throw new Error(`Circuit is not in the trusted Registry key catalog: ${circuit}`);
  }

  const generation = resolve(options.cacheDirectory, options.manifestSha256);
  const destination = join(generation, circuit);
  const verify = async (directory: string) => {
    const paths = keyPaths(directory, circuit);
    await verifyFile(paths.proverKeyPath, prover);
    await verifyFile(paths.verifierKeyPath, verifier);
    await verifyFile(paths.binaryZkirPath, binary);
    return paths;
  };
  const current = pending.get(destination);
  if (current) return current;

  const materialize = async () => {
    await mkdir(generation, { recursive: true, mode: 0o700 });
    await directoryExists(generation);
    if (await directoryExists(destination)) return verify(destination);
    if (`${platform}/${arch}` !== manifest.platform) {
      throw new Error(`Key generation requires the release toolchain for ${manifest.platform}`);
    }
    if (!isAbsolute(options.generatorPath)) throw new Error("An absolute zkir-v3 executable path is required");
    const stage = await mkdtemp(join(generation, ".pending-"));
    try {
      const generator = join(stage, "zkir-v3");
      const input = join(stage, `${circuit}.zkir`);
      await copyFile(options.generatorPath, generator);
      await verifyFile(generator, manifest.keygenSha256);
      await chmod(generator, 0o700);
      await copyFile(join(resources, "zkir", `${circuit}.zkir`), input);
      await verifyFile(input, zkir);
      const paths = keyPaths(stage, circuit);
      await run(generator, ["compile", input, paths.proverKeyPath, paths.verifierKeyPath], {
        cwd: stage, timeout: 60 * 60_000, maxBuffer: 1024 * 1024,
      });
      await verify(stage);
      await rm(generator);
      await rm(input);
      // Another process may have published the same verified pair first.
      try {
        await rename(stage, destination);
      } catch (error) {
        if (errorCode(error) !== "EEXIST" && errorCode(error) !== "ENOTEMPTY") throw error;
        return verify(destination);
      }
      return keyPaths(destination, circuit);
    } finally {
      await rm(stage, { recursive: true, force: true });
    }
  };

  const task = materialize();
  pending.set(destination, task);
  try {
    return await task;
  } finally {
    pending.delete(destination);
  }
}
