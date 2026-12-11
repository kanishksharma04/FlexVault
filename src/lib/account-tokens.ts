import { db } from "@/lib/db";
import {
  EMAIL_VERIFICATION_TTL_MS,
  PASSWORD_RESET_TTL_MS,
  generateToken,
  hashToken,
  isWellFormedToken,
  tokenState,
  type TokenState,
} from "@/lib/tokens";

/**
 * Creates a password reset token for the user and returns the raw token for
 * the email link. Earlier unused links keep working until they expire; the
 * first one used deletes the rest.
 */
export async function issuePasswordReset(userId: string, now: Date = new Date()): Promise<string> {
  const { token, tokenHash } = generateToken();
  await db.passwordResetToken.create({
    data: { userId, tokenHash, expiresAt: new Date(now.getTime() + PASSWORD_RESET_TTL_MS) },
  });
  return token;
}

/** Whether a reset link can still be used, without using it (for the reset page). */
export async function passwordResetState(token: unknown, now: Date = new Date()): Promise<TokenState> {
  if (!isWellFormedToken(token)) return "invalid";
  const record = await db.passwordResetToken.findUnique({
    where: { tokenHash: hashToken(token) },
    select: { expiresAt: true, usedAt: true, user: { select: { archivedAt: true } } },
  });
  if (record?.user.archivedAt) return "invalid";
  return tokenState(record, now);
}

/**
 * Uses a reset link: sets the new password hash, marks the token used and
 * deletes the user's other reset tokens, in one transaction. The link came
 * from the user's inbox, so it also counts as verifying their email.
 *
 * Returns "valid" when the password was changed. The token is claimed with a
 * conditional update, so two submissions of the same link can't both win.
 */
export async function consumePasswordReset(token: unknown, passwordHash: string, now: Date = new Date()): Promise<TokenState> {
  if (!isWellFormedToken(token)) return "invalid";
  const tokenHash = hashToken(token);

  return db.$transaction(async (tx) => {
    const record = await tx.passwordResetToken.findUnique({
      where: { tokenHash },
      select: { id: true, userId: true, expiresAt: true, usedAt: true, user: { select: { archivedAt: true } } },
    });
    const state = tokenState(record, now);
    if (state !== "valid" || !record) return state;
    if (record.user.archivedAt) return "invalid";

    const { count } = await tx.passwordResetToken.updateMany({
      where: { id: record.id, usedAt: null, expiresAt: { gt: now } },
      data: { usedAt: now },
    });
    if (count === 0) return "used";

    // Bumping sessionVersion signs the account out everywhere: anyone who
    // was already in (possibly whoever the reset is locking out) has a
    // session token with the old version, which auth.ts then refuses.
    await tx.user.update({ where: { id: record.userId }, data: { passwordHash, sessionVersion: { increment: 1 } } });
    await tx.user.updateMany({ where: { id: record.userId, emailVerified: null }, data: { emailVerified: now } });
    await tx.passwordResetToken.deleteMany({ where: { userId: record.userId, id: { not: record.id } } });
    return "valid";
  });
}

/** Replaces the user's verification link with a new one and returns the raw token. */
export async function issueEmailVerification(userId: string, now: Date = new Date()): Promise<string> {
  const { token, tokenHash } = generateToken();
  await db.$transaction([
    db.emailVerificationToken.deleteMany({ where: { userId } }),
    db.emailVerificationToken.create({
      data: { userId, tokenHash, expiresAt: new Date(now.getTime() + EMAIL_VERIFICATION_TTL_MS) },
    }),
  ]);
  return token;
}

export type VerifyEmailResult = "verified" | "invalid" | "expired";

/** Uses a verification link: marks the user's email verified and deletes their verification tokens. */
export async function verifyEmailToken(token: unknown, now: Date = new Date()): Promise<VerifyEmailResult> {
  if (!isWellFormedToken(token)) return "invalid";
  const record = await db.emailVerificationToken.findUnique({
    where: { tokenHash: hashToken(token) },
    select: { userId: true, expiresAt: true },
  });
  const state = tokenState(record, now);
  if (state === "expired") return "expired";
  if (state !== "valid" || !record) return "invalid";

  await db.$transaction([
    db.user.updateMany({ where: { id: record.userId, emailVerified: null }, data: { emailVerified: now } }),
    db.emailVerificationToken.deleteMany({ where: { userId: record.userId } }),
  ]);
  return "verified";
}
