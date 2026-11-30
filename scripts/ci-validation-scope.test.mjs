import assert from "node:assert/strict";
import test from "node:test";
import { classifyMerge, requiresLight } from "./ci-validation-scope.mjs";

test("only allowlisted Markdown can skip Light", () => {
  assert.equal(requiresLight(["README.md", "docs/guide/quickstart.md"]), false);
  for (const path of ["pnpm-lock.yaml", ".github/workflows/ci.yaml", "docs/tool.sh",
    "docs-site/guide/registry-manual.md", "docs/guide/standalone-local-journey.md",
    "packages/example/README.md", "unexpected"]) {
    assert.equal(requiresLight(["README.md", path]), true, path);
  }
  assert.equal(requiresLight([]), true);
});

test("requires an exact two-parent PR merge and a complete changed-path inventory", () => {
  const base = "a".repeat(40);
  const head = "b".repeat(40);
  const merge = "c".repeat(40);
  const git = (parents, paths) => (...args) => {
    if (args[0] === "rev-list") return `${merge} ${parents}\n`;
    assert.deepEqual(args, ["diff", "--no-renames", "--name-only", "-z", base, "HEAD", "--"]);
    return paths;
  };
  assert.equal(classifyMerge({ base, head, git: git(`${base} ${head}`, "docs/a.md\0") }), false);
  assert.equal(classifyMerge({ base, head, git: git(`${base} ${head}`, "docs/a.md\0run.sh\0") }), true);
  assert.throws(() => classifyMerge({ base, head, git: git(`${base} ${merge}`, "") }), /exact base and head/u);
  assert.throws(() => classifyMerge({ base, head, git: git(`${base} ${head}`, "docs/a.md") }), /Incomplete/u);
});
