import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT_DOCS = new Set(["README.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "SECURITY.md"]);
const LIGHT_DOCS = new Set(["docs/guide/standalone-local-journey.md"]);
const SHA = /^[0-9a-f]{40}$/u;

export function requiresLight(paths) {
  return paths.length === 0 || paths.some((path) =>
    LIGHT_DOCS.has(path) || (!ROOT_DOCS.has(path) && !/^docs\/(?:[\w.-]+\/)*[\w.-]+\.md$/u.test(path)));
}

export function classifyMerge({ base, head, git }) {
  if (!SHA.test(base ?? "") || !SHA.test(head ?? "")) throw new Error("Invalid pull request SHA");
  if (git("rev-list", "--parents", "-n1", "HEAD").trim().split(" ").slice(1).join(" ") !== `${base} ${head}`) {
    throw new Error("Checkout does not match the pull request's exact base and head");
  }
  const paths = git("diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--").split("\0");
  if (paths.pop() !== "") throw new Error("Incomplete changed-path inventory");
  return requiresLight(paths);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const light = classifyMerge({
    base: process.env.BASE_SHA,
    head: process.env.HEAD_SHA,
    git: (...args) => execFileSync("git", args, { encoding: "utf8" }),
  });
  appendFileSync(process.env.GITHUB_OUTPUT, `light=${light}\n`);
}
