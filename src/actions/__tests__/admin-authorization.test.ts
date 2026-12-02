import { describe, it, expect, vi, beforeEach } from "vitest";
import { assertAdmin } from "@/lib/auth-guards";
import { recomputeTrendScores } from "@/lib/business/trend-job";

// Every model method on this fake database records the call, so a test can
// assert an action never reached the database at all.
const { dbCalls, mockDb } = vi.hoisted(() => {
  const dbCalls: string[] = [];
  const model = (name: string) =>
    new Proxy({}, { get: (_t, method: string) => (...args: unknown[]) => { dbCalls.push(`${name}.${method}`); return Promise.resolve(args); } });
  const mockDb = new Proxy({}, { get: (_t, name: string) => model(name) });
  return { dbCalls, mockDb };
});

vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ assertAdmin: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));
vi.mock("@/lib/business/trend-job", () => ({ recomputeTrendScores: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: vi.fn(),
}));

// Every admin action module, found by name so a new one is covered automatically.
const modules = import.meta.glob<Record<string, unknown>>("../admin-*.ts", { eager: true });

// Arguments shaped like a real call, so a refusal can't come from bad input.
function argsFor(name: string): unknown[] {
  const form = new FormData();
  for (const [k, v] of Object.entries({ name: "X", brand: "B", categoryId: "c1", title: "T", excerpt: "E", content: "C", slug: "s", mentionVelocityWeight: "1", sentimentWeight: "1", engagementWeight: "1" })) form.set(k, v);
  if (name.startsWith("create")) return [{}, form];
  if (name === "updateTrendWeights") return [form];
  if (name === "overrideTrendScore") return ["p1", 70, "reason"];
  if (name === "updateOrderStatus") return ["o1", "SHIPPED"];
  if (name === "resolveDispute") return ["r1", "RESOLVED_BUYER", "note"];
  if (name === "updateProductImages") return ["p1", []];
  if (name === "toggleDropActive") return ["d1", true];
  if (name === "addFeaturedProduct") return ["d1", "p1"];
  if (name.startsWith("update")) return ["id1", { name: "X" }];
  return ["id1"];
}

const actions = Object.entries(modules).flatMap(([file, mod]) =>
  Object.entries(mod)
    .filter(([, fn]) => typeof fn === "function")
    .map(([name, fn]) => [`${file.replace("../", "")} ${name}`, name, fn as (...a: unknown[]) => Promise<unknown>] as const)
);

beforeEach(() => {
  vi.clearAllMocks();
  dbCalls.length = 0;
});

describe("admin actions: authorization", () => {
  it("finds every admin action module", () => {
    expect(Object.keys(modules).length).toBeGreaterThanOrEqual(8);
    expect(actions.length).toBeGreaterThanOrEqual(23);
  });

  it.each(actions)("%s refuses a non-admin without touching the database", async (_label, name, fn) => {
    vi.mocked(assertAdmin).mockResolvedValue(null);
    expect(await fn(...argsFor(name))).toEqual({ error: "Not authorized." });
    expect(dbCalls).toEqual([]);
    expect(recomputeTrendScores).not.toHaveBeenCalled();
  });
});
