import { createHash, randomBytes } from "node:crypto";

/** Password reset links work for an hour. */
export const PASSWORD_RESET_TTL_MS = 60 * 60 * 1000;
/** Email verification links work for a day. */
export const EMAIL_VERIFICATION_TTL_MS = 24 * 60 * 60 * 1000;

/** SHA-256 of a token, hex. Only this is stored, so a database leak can't be replayed as links. */
export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/** A fresh random 32-byte token for a link, and the hash to store for it. */
export function generateToken(): { token: string; tokenHash: string } {
  const token = randomBytes(32).toString("base64url");
  return { token, tokenHash: hashToken(token) };
}

/** Tokens in links are base64url of 32 bytes: 43 characters. Anything else is rejected before a lookup. */
export function isWellFormedToken(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
}

export type TokenState = "valid" | "invalid" | "expired" | "used";

/**
 * Whether a stored token (or `null` when no token has the given hash) can
 * still be used at `now`.
 */
export function tokenState(
  record: { expiresAt: Date; usedAt?: Date | null } | null,
  now: Date = new Date()
): TokenState {
  if (!record) return "invalid";
  if (record.usedAt) return "used";
  if (record.expiresAt.getTime() <= now.getTime()) return "expired";
  return "valid";
}
