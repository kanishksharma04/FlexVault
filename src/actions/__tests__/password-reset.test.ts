import { describe, it, expect, vi, beforeEach } from "vitest";
import bcrypt from "bcryptjs";
import { sendEmail } from "@/lib/email";
import { rateLimitAction } from "@/lib/rate-limit";
import { consumePasswordReset, issuePasswordReset } from "@/lib/account-tokens";
import { requestPasswordReset, resetPassword } from "../password-reset";

const { mockDb, afterTasks } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn() } },
  afterTasks: [] as Array<() => unknown>,
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));
vi.mock("@/lib/account-tokens", () => ({ issuePasswordReset: vi.fn(), consumePasswordReset: vi.fn() }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => void afterTasks.push(task),
}));

const RAW_TOKEN = "t".repeat(43);

function formData(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) fd.set(key, value);
  return fd;
}

async function runAfterTasks() {
  for (const task of afterTasks.splice(0)) await task();
}

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  vi.mocked(issuePasswordReset).mockResolvedValue(RAW_TOKEN);
  vi.mocked(consumePasswordReset).mockResolvedValue("valid");
});

describe("requestPasswordReset", () => {
  it("emails a reset link to an existing account, after the response", async () => {
    mockDb.user.findUnique.mockResolvedValue({ id: "user1", name: "Asha <b>", email: "asha@flexvault.in", archivedAt: null });

    expect(await requestPasswordReset({}, formData({ email: "  Asha@FlexVault.in " }))).toEqual({ sent: true });

    expect(mockDb.user.findUnique).toHaveBeenCalledWith(expect.objectContaining({ where: { email: "asha@flexvault.in" } }));
    expect(issuePasswordReset).toHaveBeenCalledWith("user1");
    expect(sendEmail).not.toHaveBeenCalled();
    await runAfterTasks();
    const message = vi.mocked(sendEmail).mock.calls[0][0];
    expect(message.to).toBe("asha@flexvault.in");
    expect(message.html).toContain(`/reset-password?token=${RAW_TOKEN}`);
    expect(message.html).toContain("Asha &lt;b&gt;");
  });

  it("gives the same answer for an unknown address, without creating a token or emailing", async () => {
    mockDb.user.findUnique.mockResolvedValue(null);

    expect(await requestPasswordReset({}, formData({ email: "nobody@flexvault.in" }))).toEqual({ sent: true });
    expect(issuePasswordReset).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("gives the same answer for an archived account, without emailing", async () => {
    mockDb.user.findUnique.mockResolvedValue({ id: "user1", name: "A", email: "a@flexvault.in", archivedAt: new Date() });

    expect(await requestPasswordReset({}, formData({ email: "a@flexvault.in" }))).toEqual({ sent: true });
    expect(issuePasswordReset).not.toHaveBeenCalled();
    expect(afterTasks).toHaveLength(0);
  });

  it("is rate limited before looking anything up", async () => {
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");
    expect((await requestPasswordReset({}, formData({ email: "a@flexvault.in" }))).error).toMatch(/too many/i);
    expect(rateLimitAction).toHaveBeenCalledWith("password-reset", 5, "15 m");
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });

  it("asks for a valid email address", async () => {
    const result = await requestPasswordReset({}, formData({ email: "not-an-email" }));
    expect(result.errors?.email?.[0]).toMatch(/valid email/i);
    expect(mockDb.user.findUnique).not.toHaveBeenCalled();
  });
});

describe("resetPassword", () => {
  const valid = { token: RAW_TOKEN, password: "N3w-passw0rd", confirmPassword: "N3w-passw0rd" };

  it("stores a bcrypt hash of the new password through the token", async () => {
    expect(await resetPassword({}, formData(valid))).toEqual({ success: true });

    const [token, passwordHash] = vi.mocked(consumePasswordReset).mock.calls[0];
    expect(token).toBe(RAW_TOKEN);
    expect(passwordHash).not.toBe(valid.password);
    expect(await bcrypt.compare(valid.password, passwordHash)).toBe(true);
  });

  it.each([["invalid"], ["expired"], ["used"]] as const)("refuses a %s token", async (state) => {
    vi.mocked(consumePasswordReset).mockResolvedValue(state);
    expect((await resetPassword({}, formData(valid))).error).toMatch(/invalid or has expired/i);
  });

  it("refuses mismatched or short passwords before touching the token", async () => {
    expect((await resetPassword({}, formData({ ...valid, confirmPassword: "different1" }))).errors?.confirmPassword?.[0]).toMatch(
      /do not match/i
    );
    expect((await resetPassword({}, formData({ ...valid, password: "short", confirmPassword: "short" }))).errors?.password?.[0]).toMatch(
      /at least 8/i
    );
    expect(consumePasswordReset).not.toHaveBeenCalled();
  });

  it("treats a missing token as an invalid link", async () => {
    expect((await resetPassword({}, formData({ ...valid, token: "" }))).error).toMatch(/invalid or has expired/i);
    expect(consumePasswordReset).not.toHaveBeenCalled();
  });
});
