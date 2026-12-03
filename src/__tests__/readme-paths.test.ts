// @vitest-environment node
import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import path from "node:path";

// The README points readers at files all over the repo. When one is moved or
// renamed, the README should change with it.

const ROOT = path.join(__dirname, "..", "..");
const README = readFileSync(path.join(ROOT, "README.md"), "utf8");

const TOP_LEVEL = /^(src|prisma|scripts|e2e|public|\.github)\/|^[\w.-]+\.(ts|json|md|sh|yml)$|^LICENSE$|^\.env\.example$/;

/** Paths in `code spans` and relative [links](...) that look like repo files. */
function mentionedPaths(markdown: string): string[] {
  const spans = [...markdown.matchAll(/`([^`\s]+)`/g)].map((m) => m[1]);
  const links = [...markdown.matchAll(/\]\(([^)#\s]+)\)/g)].map((m) => m[1]);
  return [...new Set([...spans, ...links])].filter((p) => TOP_LEVEL.test(p));
}

/** Paths in the Project Structure tree, joined with the folders above them. */
function treePaths(markdown: string): string[] {
  const block = markdown.split("## Project Structure")[1]?.split("```")[1] ?? "";
  const stack: { indent: number; name: string }[] = [];
  const paths: string[] = [];
  for (const line of block.split("\n")) {
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    // The name ends at the first run of two spaces; the rest is its description.
    const names = line.trim().split(/ {2,}/)[0].split(", ");
    while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();
    const parent = stack.map((s) => s.name.replace(/\/$/, "")).join("/");
    for (const name of names) paths.push(path.join(parent, name.replace(/\/$/, "")));
    stack.push({ indent, name: names[0] });
  }
  return paths;
}

function exists(relative: string): boolean {
  if (relative.includes("*")) {
    const dir = path.join(ROOT, path.dirname(relative));
    const [prefix, suffix] = path.basename(relative).split("*");
    return existsSync(dir) && readdirSync(dir).some((f) => f.startsWith(prefix) && f.endsWith(suffix));
  }
  return existsSync(path.join(ROOT, relative));
}

describe("README", () => {
  it("only mentions files that exist", () => {
    const paths = mentionedPaths(README);
    expect(paths.length).toBeGreaterThan(20);
    expect(paths.filter((p) => !exists(p))).toEqual([]);
  });

  it("only lists files that exist in the project structure", () => {
    const paths = treePaths(README);
    expect(paths).toContain(path.join("src", "actions", "checkout.ts"));
    expect(paths.filter((p) => !exists(p))).toEqual([]);
  });

  it("links its license badge and section to the MIT LICENSE file", () => {
    const license = readFileSync(path.join(ROOT, "LICENSE"), "utf8");
    expect(license).toMatch(/^MIT License\n\nCopyright \(c\) 2026 \S+/);
    expect(README).toContain("(LICENSE)");
    expect(README).toMatch(/badge\/license-MIT/);
  });
});
