import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { generateToken, hashToken, isWellFormedToken, tokenState } from "../tokens";

describe("generateToken", () => {
  it("makes a 32-byte base64url token and stores only its SHA-256", () => {
    const { token, tokenHash } = generateToken();
    expect(Buffer.from(token, "base64url")).toHaveLength(32);
    expect(isWellFormedToken(token)).toBe(true);
    expect(tokenHash).toBe(createHash("sha256").update(token).digest("hex"));
    expect(tokenHash).not.toContain(token);
  });

  it("never repeats", () => {
    const tokens = new Set(Array.from({ length: 50 }, () => generateToken().token));
    expect(tokens.size).toBe(50);
  });
});

describe("hashToken", () => {
  it("is stable and differs for a different token", () => {
    expect(hashToken("abc")).toBe(hashToken("abc"));
    expect(hashToken("abc")).not.toBe(hashToken("abd"));
  });
});

describe("isWellFormedToken", () => {
  it.each([[""], ["short"], ["x".repeat(44)], ["a".repeat(42) + "="], [null], [42], ["a".repeat(42) + "/"]])("rejects %j", (value) => {
    expect(isWellFormedToken(value)).toBe(false);
  });
});

describe("tokenState", () => {
  const now = new Date("2026-11-30T06:00:00.000Z");
  const later = new Date(now.getTime() + 1000);

  it("is invalid when no token matched", () => {
    expect(tokenState(null, now)).toBe("invalid");
  });

  it("is valid before the expiry", () => {
    expect(tokenState({ expiresAt: later, usedAt: null }, now)).toBe("valid");
  });

  it("is expired at and after the expiry", () => {
    expect(tokenState({ expiresAt: now, usedAt: null }, now)).toBe("expired");
    expect(tokenState({ expiresAt: new Date(now.getTime() - 1), usedAt: null }, now)).toBe("expired");
  });

  it("is used once used, even before the expiry", () => {
    expect(tokenState({ expiresAt: later, usedAt: now }, now)).toBe("used");
  });
});
