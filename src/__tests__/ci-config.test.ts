// @vitest-environment node
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";

// The repo has no YAML parser of its own, so these read the files as text.
// They pin the parts of the CI and Dependabot setup the README promises.

const ROOT = path.join(__dirname, "..", "..");
const read = (file: string) => readFileSync(path.join(ROOT, file), "utf8");

/** The `- package-ecosystem:` entries of dependabot.yml, each as its own text block. */
function ecosystems(yml: string): Map<string, string> {
  const blocks = yml.split(/\n(?= {2}- package-ecosystem:)/).slice(1);
  return new Map(blocks.map((block) => [block.match(/package-ecosystem: (\S+)/)![1], block]));
}

describe("CI workflow", () => {
  const ci = read(".github/workflows/ci.yml");

  it("audits production dependencies at the high level before the other checks", () => {
    const audit = ci.indexOf("run: npm audit --omit=dev --audit-level=high");
    expect(audit).toBeGreaterThan(ci.indexOf("run: npm ci"));
    expect(audit).toBeLessThan(ci.indexOf("name: Typecheck"));
  });

  it("never runs a forced audit fix", () => {
    expect(ci).not.toMatch(/audit fix/);
  });
});

describe("Dependabot", () => {
  const updates = ecosystems(read(".github/dependabot.yml"));

  it("checks npm weekly and groups minor and patch updates", () => {
    const npm = updates.get("npm")!;
    expect(npm).toMatch(/interval: weekly/);
    expect(npm).toMatch(/minor-and-patch:\n\s+update-types:\n\s+- minor\n\s+- patch/);
  });

  it("keeps Prisma's CLI and client together on a major update", () => {
    expect(updates.get("npm")).toMatch(/prisma-major:\n\s+patterns:\n\s+- prisma\n\s+- "@prisma\/\*"\n\s+update-types:\n\s+- major/);
  });

  it("checks GitHub Actions monthly", () => {
    expect(updates.get("github-actions")).toMatch(/interval: monthly/);
    expect([...updates.keys()].sort()).toEqual(["github-actions", "npm"]);
  });
});
