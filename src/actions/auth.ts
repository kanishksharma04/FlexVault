"use server";

import bcrypt from "bcryptjs";
import { after } from "next/server";
import { Prisma } from "@prisma/client";
import { db } from "@/lib/db";
import { sendEmail } from "@/lib/email";
import { verifyEmailEmail } from "@/lib/email-templates";
import { issueEmailVerification } from "@/lib/account-tokens";
import { signupSchema } from "@/lib/validations/auth";
import { rateLimitAction } from "@/lib/rate-limit";

export type SignupState = {
  errors?: Record<string, string[]>;
  formError?: string;
  success?: boolean;
};

export async function registerUser(_prevState: SignupState, formData: FormData): Promise<SignupState> {
  const limitError = await rateLimitAction("signup", 5, "1 m");
  if (limitError) return { formError: limitError };

  const parsed = signupSchema.safeParse({
    name: formData.get("name"),
    email: formData.get("email"),
    password: formData.get("password"),
    confirmPassword: formData.get("confirmPassword"),
    role: formData.get("role"),
  });

  if (!parsed.success) {
    return { errors: parsed.error.flatten().fieldErrors };
  }

  const existing = await db.user.findUnique({ where: { email: parsed.data.email } });
  if (existing) {
    return { formError: "An account with this email already exists." };
  }

  const passwordHash = await bcrypt.hash(parsed.data.password, 10);
  let user: { id: string; name: string; email: string };
  try {
    // New accounts start unverified (emailVerified null) until the link is used.
    user = await db.user.create({
      data: {
        name: parsed.data.name,
        email: parsed.data.email,
        passwordHash,
        role: parsed.data.role,
      },
      select: { id: true, name: true, email: true },
    });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return { formError: "An account with this email already exists." };
    }
    throw err;
  }

  const token = await issueEmailVerification(user.id);
  const message = { to: user.email, ...verifyEmailEmail({ name: user.name, token }) };
  after(() => sendEmail(message));

  return { success: true };
}
