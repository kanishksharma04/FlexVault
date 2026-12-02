import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";
import { relativeTime } from "../relative-time";
import { THEME_STORAGE_KEY, toggleTheme } from "../theme";
import { CATEGORY_NAV, PRIMARY_NAV } from "../nav";

const root = path.resolve(__dirname, "../../..");

describe("relativeTime", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-02T12:00:00Z"));
  });
  afterEach(() => vi.useRealTimers());

  it.each([
    ["2026-12-02T11:59:45Z", "just now"],
    ["2026-12-02T11:55:00Z", "5m ago"],
    ["2026-12-02T11:01:00Z", "59m ago"],
    ["2026-12-02T09:00:00Z", "3h ago"],
    ["2026-11-29T12:00:00Z", "3d ago"],
  ])("%s is %s", (iso, expected) => {
    expect(relativeTime(iso)).toBe(expected);
    expect(relativeTime(new Date(iso))).toBe(expected);
  });
});

describe("toggleTheme", () => {
  let store: Map<string, string>;
  beforeEach(() => {
    document.documentElement.className = "dark";
    store = new Map();
    vi.stubGlobal("localStorage", { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v) });
  });
  afterEach(() => vi.unstubAllGlobals());

  it("switches between dark and light and remembers the choice", () => {
    toggleTheme();
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(document.documentElement.style.colorScheme).toBe("light");
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("light");
    toggleTheme();
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe("dark");
  });

  it("uses the same storage key the pre-paint theme script in the root layout reads", () => {
    expect(readFileSync(path.join(root, "src/app/layout.tsx"), "utf8")).toContain(`localStorage.getItem("${THEME_STORAGE_KEY}")`);
  });
});

describe("nav", () => {
  it("links every category the seed creates, and only internal pages", () => {
    const seed = readFileSync(path.join(root, "prisma/seed.ts"), "utf8");
    for (const { slug } of CATEGORY_NAV) expect(seed).toContain(`"${slug}"`);
    for (const { href } of PRIMARY_NAV) expect(href).toMatch(/^\/[a-z-]+$/);
  });
});
