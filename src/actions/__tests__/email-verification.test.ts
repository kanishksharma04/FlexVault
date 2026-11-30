import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { auth } from "@/lib/auth";
import { sendEmail } from "@/lib/email";
import { rateLimitAction } from "@/lib/rate-limit";
import { issueEmailVerification } from "@/lib/account-tokens";
import { resendVerificationEmail } from "../email-verification";

const mockAuth = auth as unknown as Mock;

const { mockDb, afterTasks } = vi.hoisted(() => ({
  mockDb: { user: { findUnique: vi.fn() } },
  afterTasks: [] as Array<() => unknown>,
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn() }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));
vi.mock("@/lib/account-tokens", () => ({ issueEmailVerification: vi.fn() }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => void afterTasks.push(task),
}));

const TOKEN = "v".repeat(43);

function signInAs(user: { emailVerified: Date | null } | null) {
  mockAuth.mockResolvedValue(user ? { user: { id: "user1" } } : null);
  mockDb.user.findUnique.mockResolvedValue(
    user ? { id: "user1", name: "Asha", email: "asha@flexvault.in", role: "BUYER", archivedAt: null, ...user } : null
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  vi.mocked(issueEmailVerification).mockResolvedValue(TOKEN);
});

describe("resendVerificationEmail", () => {
  it("sends the signed-in user a new link, after the response", async () => {
    signInAs({ emailVerified: null });

    expect(await resendVerificationEmail()).toEqual({ success: true });
    expect(issueEmailVerification).toHaveBeenCalledWith("user1");
    expect(sendEmail).not.toHaveBeenCalled();
    for (const task of afterTasks.splice(0)) await task();
    expect(sendEmail).toHaveBeenCalledWith(
      expect.objectContaining({ to: "asha@flexvault.in", html: expect.stringContaining(`/verify-email?token=${TOKEN}`) })
    );
  });

  it("requires login", async () => {
    signInAs(null);
    expect((await resendVerificationEmail()).error).toMatch(/log in/i);
    expect(issueEmailVerification).not.toHaveBeenCalled();
  });

  it("does nothing for a verified user", async () => {
    signInAs({ emailVerified: new Date() });
    expect((await resendVerificationEmail()).error).toMatch(/already verified/i);
    expect(issueEmailVerification).not.toHaveBeenCalled();
  });

  it("is rate limited", async () => {
    signInAs({ emailVerified: null });
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");
    expect((await resendVerificationEmail()).error).toMatch(/too many/i);
    expect(issueEmailVerification).not.toHaveBeenCalled();
  });
});
