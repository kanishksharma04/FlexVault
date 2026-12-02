import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import bcrypt from "bcryptjs";
import { rateLimitAction } from "@/lib/rate-limit";

// The credentials provider's authorize(): the only place a password is checked.
type Provider = { name?: string; clientId?: string; authorize?: (c: unknown) => Promise<unknown> };

const { mockDb, captured } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn(), updateMany: vi.fn() } },
  captured: { providers: [] as Provider[] },
}));

vi.mock("next-auth", () => ({
  default: (config: { providers: Provider[] }) => {
    captured.providers = config.providers;
    return { handlers: {}, auth: vi.fn(), signIn: vi.fn(), signOut: vi.fn() };
  },
}));
vi.mock("next-auth/providers/credentials", () => ({ default: (c: Provider) => c }));
vi.mock("next-auth/providers/google", () => ({ default: (c: Provider) => ({ ...c, name: "Google" }) }));
vi.mock("@auth/prisma-adapter", () => ({ PrismaAdapter: () => ({}) }));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));

async function loadProviders(google: boolean) {
  vi.resetModules();
  vi.stubEnv("AUTH_GOOGLE_ID", google ? "id.apps.googleusercontent.com" : "");
  vi.stubEnv("AUTH_GOOGLE_SECRET", google ? "secret" : "");
  await import("../auth");
  return captured.providers;
}

const PASSWORD = "correct horse battery";
let passwordHash: string;

const dbUser = (extra: Record<string, unknown> = {}) => ({
  id: "u1",
  name: "Asha",
  email: "asha@flexvault.in",
  image: null,
  role: "SELLER",
  sellerTier: "GOLD",
  isProMember: true,
  emailVerified: new Date("2026-11-01T00:00:00Z"),
  sessionVersion: 3,
  passwordHash,
  archivedAt: null,
  ...extra,
});

let authorize: (c: unknown) => Promise<unknown>;

beforeEach(async () => {
  vi.clearAllMocks();
  passwordHash ??= await bcrypt.hash(PASSWORD, 4);
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  mockDb.user.findUnique.mockResolvedValue(dbUser());
  authorize = (await loadProviders(false)).find((p) => p.authorize)!.authorize!;
});
afterEach(() => vi.unstubAllEnvs());

describe("credentials authorize", () => {
  it("returns the session fields for the right password, never the hash", async () => {
    const user = await authorize({ email: " Asha@FlexVault.in ", password: PASSWORD });
    expect(mockDb.user.findUnique).toHaveBeenCalledWith({ where: { email: "asha@flexvault.in" } });
    expect(user).toEqual({
      id: "u1",
      name: "Asha",
      email: "asha@flexvault.in",
      image: null,
      role: "SELLER",
      sellerTier: "GOLD",
      isProMember: true,
      emailVerified: new Date("2026-11-01T00:00:00Z"),
      sessionVersion: 3,
    });
  });

  it("refuses a wrong password", async () => {
    expect(await authorize({ email: "asha@flexvault.in", password: "wrong" })).toBeNull();
  });

  it("refuses an unknown email, an archived account, and a Google-only account (no password)", async () => {
    mockDb.user.findUnique.mockResolvedValueOnce(null);
    expect(await authorize({ email: "nobody@flexvault.in", password: PASSWORD })).toBeNull();
    mockDb.user.findUnique.mockResolvedValueOnce(dbUser({ archivedAt: new Date() }));
    expect(await authorize({ email: "asha@flexvault.in", password: PASSWORD })).toBeNull();
    mockDb.user.findUnique.mockResolvedValueOnce(dbUser({ passwordHash: null }));
    expect(await authorize({ email: "asha@flexvault.in", password: PASSWORD })).toBeNull();
  });

  it("refuses malformed input without querying", async () => {
    expect(await authorize({ email: "not-an-email", password: PASSWORD })).toBeNull();
    expect(await authorize({ email: "asha@flexvault.in", password: "" })).toBeNull();
    expect(await authorize(undefined)).toBeNull();
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });

  it("is rate limited before anything else", async () => {
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");
    await expect(authorize({ email: "asha@flexvault.in", password: PASSWORD })).rejects.toThrow(/too many attempts/i);
    expect(rateLimitAction).toHaveBeenCalledWith("login", 10, "1 m");
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });
});

describe("providers", () => {
  it("offers Google only when both its credentials are set", async () => {
    expect((await loadProviders(false)).map((p) => p.name)).toEqual(["Credentials"]);
    expect((await loadProviders(true)).map((p) => p.name)).toEqual(["Google", "Credentials"]);
  });
});
