import { describe, it, expect, vi, beforeEach } from "vitest";
import { sendEmail } from "@/lib/email";
import { rateLimitAction } from "@/lib/rate-limit";
import { issueEmailVerification } from "@/lib/account-tokens";
import { registerUser } from "../auth";

const { mockDb, afterTasks } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn(), create: vi.fn() } },
  afterTasks: [] as Array<() => unknown>,
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));
vi.mock("@/lib/account-tokens", () => ({ issueEmailVerification: vi.fn() }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => void afterTasks.push(task),
}));

const TOKEN = "s".repeat(43);

function formData(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) fd.set(key, value);
  return fd;
}

const SIGNUP = { name: "Asha Rao", email: "Asha@FlexVault.in", password: "passw0rd!", confirmPassword: "passw0rd!", role: "BUYER" };

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  vi.mocked(issueEmailVerification).mockResolvedValue(TOKEN);
  mockDb.user.findUnique.mockResolvedValue(null);
  mockDb.user.create.mockResolvedValue({ id: "user1", name: "Asha Rao", email: "asha@flexvault.in" });
});

describe("registerUser", () => {
  it("creates an unverified account and emails a verification link", async () => {
    expect(await registerUser({}, formData({ ...SIGNUP, emailVerified: "2026-01-01" }))).toEqual({ success: true });

    const { data } = mockDb.user.create.mock.calls[0][0];
    expect(data).toEqual({ name: "Asha Rao", email: "asha@flexvault.in", passwordHash: expect.any(String), role: "BUYER" });
    expect(data).not.toHaveProperty("emailVerified");
    expect(issueEmailVerification).toHaveBeenCalledWith("user1");

    expect(sendEmail).not.toHaveBeenCalled();
    for (const task of afterTasks.splice(0)) await task();
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({
        to: "asha@flexvault.in",
        subject: "Verify your Flex Vault email",
        html: expect.stringContaining(`/verify-email?token=${TOKEN}`),
      })
    );
  });

  it("doesn't send a link when the email is taken", async () => {
    mockDb.user.findUnique.mockResolvedValue({ id: "other" });
    expect((await registerUser({}, formData(SIGNUP))).formError).toMatch(/already exists/i);
    expect(issueEmailVerification).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("is rate limited before reading the form", async () => {
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");
    expect(await registerUser({}, formData(SIGNUP))).toEqual({ formError: "Too many attempts. Please slow down and try again shortly." });
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });

  it("returns field errors for bad input", async () => {
    const res = await registerUser({}, formData({ ...SIGNUP, email: "nope", confirmPassword: "different1" }));
    expect(res.errors?.email).toBeTruthy();
    expect(res.errors?.confirmPassword).toEqual(["Passwords do not match"]);
    expect(mockDb.user.create).not.toHaveBeenCalled();
  });

  it.each(["ADMIN", "AUTHENTICATOR"])("won't create an %s account from the signup form", async (role) => {
    const res = await registerUser({}, formData({ ...SIGNUP, role }));
    expect(res.errors?.role).toBeTruthy();
    expect(mockDb.user.create).not.toHaveBeenCalled();
  });

  it("stores a bcrypt hash, never the password, and only the whitelisted fields", async () => {
    await registerUser({}, formData({ ...SIGNUP, emailVerified: "2026-01-01", isProMember: "true", sellerTier: "PLATINUM" }));
    const { data } = mockDb.user.create.mock.calls[0][0];
    expect(Object.keys(data).sort()).toEqual(["email", "name", "passwordHash", "role"]);
    expect(data.passwordHash).not.toContain(SIGNUP.password);
    expect(data.passwordHash).toMatch(/^\$2[aby]\$10\$/);
  });

  it("reports a duplicate email that wins a race with this signup", async () => {
    const { Prisma } = await import("@prisma/client");
    mockDb.user.create.mockRejectedValue(new Prisma.PrismaClientKnownRequestError("Unique", { code: "P2002", clientVersion: "6" }));
    expect(await registerUser({}, formData(SIGNUP))).toEqual({ formError: "An account with this email already exists." });
    expect(afterTasks).toHaveLength(0);
  });

  it("rethrows any other database error", async () => {
    mockDb.user.create.mockRejectedValue(new Error("connection lost"));
    await expect(registerUser({}, formData(SIGNUP))).rejects.toThrow("connection lost");
  });
});
