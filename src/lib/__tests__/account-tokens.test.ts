import { describe, it, expect, vi, beforeEach } from "vitest";
import { hashToken, generateToken } from "../tokens";
import {
  consumePasswordReset,
  issueEmailVerification,
  issuePasswordReset,
  passwordResetState,
  verifyEmailToken,
} from "../account-tokens";

const { mockDb } = vi.hoisted(() => ({
  mockDb: {
    passwordResetToken: { create: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn(), deleteMany: vi.fn() },
    emailVerificationToken: { create: vi.fn(), findUnique: vi.fn(), deleteMany: vi.fn() },
    user: { update: vi.fn(), updateMany: vi.fn() },
    $transaction: vi.fn(),
  },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));

const NOW = new Date("2026-11-30T06:00:00.000Z");
const HOUR = 60 * 60 * 1000;
const { token: TOKEN, tokenHash: TOKEN_HASH } = generateToken();

function resetRecord(overrides: Partial<{ expiresAt: Date; usedAt: Date | null; archivedAt: Date | null }> = {}) {
  return {
    id: "reset1",
    userId: "user1",
    expiresAt: overrides.expiresAt ?? new Date(NOW.getTime() + HOUR / 2),
    usedAt: overrides.usedAt ?? null,
    user: { archivedAt: overrides.archivedAt ?? null },
  };
}

function expectNoPasswordChange() {
  expect(mockDb.passwordResetToken.updateMany).not.toHaveBeenCalled();
  expect(mockDb.user.update).not.toHaveBeenCalled();
  expect(mockDb.passwordResetToken.deleteMany).not.toHaveBeenCalled();
}

beforeEach(() => {
  vi.clearAllMocks();
  mockDb.$transaction.mockImplementation(async (arg: unknown) =>
    typeof arg === "function" ? (arg as (tx: typeof mockDb) => unknown)(mockDb) : Promise.all(arg as unknown[])
  );
  mockDb.passwordResetToken.updateMany.mockResolvedValue({ count: 1 });
});

describe("issuePasswordReset", () => {
  it("stores the token's hash, never the token, with a 1-hour expiry", async () => {
    const token = await issuePasswordReset("user1", NOW);

    expect(mockDb.passwordResetToken.create).toHaveBeenCalledWith({
      data: { userId: "user1", tokenHash: hashToken(token), expiresAt: new Date(NOW.getTime() + HOUR) },
    });
    expect(JSON.stringify(mockDb.passwordResetToken.create.mock.calls)).not.toContain(token);
  });
});

describe("consumePasswordReset", () => {
  it("sets the new hash, marks the token used and deletes the user's other tokens", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord());

    expect(await consumePasswordReset(TOKEN, "new-bcrypt-hash", NOW)).toBe("valid");

    expect(mockDb.passwordResetToken.findUnique).toHaveBeenCalledWith(expect.objectContaining({ where: { tokenHash: TOKEN_HASH } }));
    expect(mockDb.passwordResetToken.updateMany).toHaveBeenCalledWith({
      where: { id: "reset1", usedAt: null, expiresAt: { gt: NOW } },
      data: { usedAt: NOW },
    });
    expect(mockDb.user.update).toHaveBeenCalledWith({
      where: { id: "user1" },
      data: { passwordHash: "new-bcrypt-hash", sessionVersion: { increment: 1 } },
    });
    // The link came from their inbox, so it proves the address too.
    expect(mockDb.user.updateMany).toHaveBeenCalledWith({ where: { id: "user1", emailVerified: null }, data: { emailVerified: NOW } });
    expect(mockDb.passwordResetToken.deleteMany).toHaveBeenCalledWith({ where: { userId: "user1", id: { not: "reset1" } } });
  });

  it("rejects a wrong token", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(null);
    expect(await consumePasswordReset(generateToken().token, "hash", NOW)).toBe("invalid");
    expectNoPasswordChange();
  });

  it("rejects a malformed token without looking it up", async () => {
    expect(await consumePasswordReset("not-a-token", "hash", NOW)).toBe("invalid");
    expect(await consumePasswordReset(undefined, "hash", NOW)).toBe("invalid");
    expect(mockDb.passwordResetToken.findUnique).not.toHaveBeenCalled();
  });

  it("rejects an expired token", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord({ expiresAt: new Date(NOW.getTime() - 1) }));
    expect(await consumePasswordReset(TOKEN, "hash", NOW)).toBe("expired");
    expectNoPasswordChange();
  });

  it("rejects a token that was already used", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord({ usedAt: new Date(NOW.getTime() - 60_000) }));
    expect(await consumePasswordReset(TOKEN, "hash", NOW)).toBe("used");
    expectNoPasswordChange();
  });

  it("lets only one of two simultaneous submissions change the password", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord());
    mockDb.passwordResetToken.updateMany.mockResolvedValue({ count: 0 }); // the other one claimed it

    expect(await consumePasswordReset(TOKEN, "hash", NOW)).toBe("used");
    expect(mockDb.user.update).not.toHaveBeenCalled();
  });

  it("rejects a token for an archived account", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord({ archivedAt: NOW }));
    expect(await consumePasswordReset(TOKEN, "hash", NOW)).toBe("invalid");
    expectNoPasswordChange();
  });
});

describe("passwordResetState", () => {
  it("reports the state without using the token", async () => {
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord());
    expect(await passwordResetState(TOKEN, NOW)).toBe("valid");
    mockDb.passwordResetToken.findUnique.mockResolvedValue(resetRecord({ expiresAt: NOW }));
    expect(await passwordResetState(TOKEN, NOW)).toBe("expired");
    expect(mockDb.passwordResetToken.updateMany).not.toHaveBeenCalled();
  });
});

describe("issueEmailVerification", () => {
  it("replaces earlier links with one stored as a hash, valid for 24 hours", async () => {
    const token = await issueEmailVerification("user1", NOW);

    expect(mockDb.emailVerificationToken.deleteMany).toHaveBeenCalledWith({ where: { userId: "user1" } });
    expect(mockDb.emailVerificationToken.create).toHaveBeenCalledWith({
      data: { userId: "user1", tokenHash: hashToken(token), expiresAt: new Date(NOW.getTime() + 24 * HOUR) },
    });
  });
});

describe("verifyEmailToken", () => {
  it("verifies the user and deletes their verification tokens", async () => {
    mockDb.emailVerificationToken.findUnique.mockResolvedValue({ userId: "user1", expiresAt: new Date(NOW.getTime() + HOUR) });

    expect(await verifyEmailToken(TOKEN, NOW)).toBe("verified");
    expect(mockDb.user.updateMany).toHaveBeenCalledWith({ where: { id: "user1", emailVerified: null }, data: { emailVerified: NOW } });
    expect(mockDb.emailVerificationToken.deleteMany).toHaveBeenCalledWith({ where: { userId: "user1" } });
  });

  it("rejects an expired link", async () => {
    mockDb.emailVerificationToken.findUnique.mockResolvedValue({ userId: "user1", expiresAt: NOW });
    expect(await verifyEmailToken(TOKEN, NOW)).toBe("expired");
    expect(mockDb.user.updateMany).not.toHaveBeenCalled();
  });

  it("rejects a wrong or already used link", async () => {
    mockDb.emailVerificationToken.findUnique.mockResolvedValue(null); // used links are deleted
    expect(await verifyEmailToken(TOKEN, NOW)).toBe("invalid");
    expect(await verifyEmailToken("garbage", NOW)).toBe("invalid");
    expect(mockDb.user.updateMany).not.toHaveBeenCalled();
  });
});
