import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, existsSync } from "node:fs";
import path from "node:path";

// Every page needs a title (its own metadata, or one from a layout above it),
// and pages that are private or per-visitor must be kept out of search results.

const APP = path.join(__dirname, "..");

function pages(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "__tests__" ? [] : pages(full);
    return entry.name === "page.tsx" ? [full] : [];
  });
}

/** The page file and each layout above it, nearest first. */
function chain(page: string): string[] {
  const files = [page];
  let dir = path.dirname(page);
  while (dir.startsWith(APP)) {
    const layout = path.join(dir, "layout.tsx");
    if (existsSync(layout)) files.push(layout);
    if (dir === APP) break;
    dir = path.dirname(dir);
  }
  return files;
}

const defines = (file: string, pattern: RegExp) => pattern.test(readFileSync(file, "utf8"));
const HAS_METADATA = /export (const metadata\b|async function generateMetadata\b)/;
const HAS_TITLE = /\btitle:|pageMetadata\(/;
const NO_INDEX = /robots:\s*(NO_INDEX|\{\s*index:\s*false)/;

const ALL = pages(APP).map((p) => path.relative(APP, p));
const rel = (p: string) => path.join(APP, p);
const PRIVATE = ALL.filter((p) => /^(dashboard|checkout|sell|\(auth\)|dev)\//.test(p));

describe("page metadata", () => {
  it("finds the pages", () => {
    expect(ALL.length).toBeGreaterThan(40);
  });

  it.each(ALL.filter((p) => p !== "page.tsx"))("%s sets a title (itself or through a layout)", (page) => {
    const sources = chain(rel(page)).slice(0, -1); // not the root layout: its title is the fallback
    expect(sources.some((f) => defines(f, HAS_METADATA) && defines(f, HAS_TITLE))).toBe(true);
  });

  it.each(PRIVATE)("%s is noindex", (page) => {
    expect(chain(rel(page)).some((f) => defines(f, NO_INDEX))).toBe(true);
  });

  it.each(["product/[slug]/page.tsx", "browse/[category]/page.tsx", "blog/[slug]/page.tsx", "drops/[slug]/page.tsx", "verify/[listingId]/page.tsx"])(
    "%s generates its metadata from the record, with a canonical URL and preview image",
    (page) => {
      const source = readFileSync(rel(page), "utf8");
      expect(source).toMatch(/export async function generateMetadata/);
      expect(source).toMatch(/pageMetadata\(\{[\s\S]*path:[\s\S]*image:/);
    }
  );
});
