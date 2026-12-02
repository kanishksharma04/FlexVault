import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { sendEmail } from "@/lib/email";
import { rateLimitAction } from "@/lib/rate-limit";
import { submitContact } from "../contact";

const { afterTasks } = vi.hoisted(() => ({ afterTasks: [] as Array<() => unknown> }));
vi.mock("@/lib/email", () => ({ sendEmail: vi.fn() }));
vi.mock("@/lib/rate-limit", () => ({ rateLimitAction: vi.fn() }));
vi.mock("next/server", async (importOriginal) => ({
  ...(await importOriginal<typeof import("next/server")>()),
  after: (task: () => unknown) => void afterTasks.push(task),
}));

function formData(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) fd.set(key, value);
  return fd;
}

const VALID = { name: "Asha <Rao>", email: "asha@example.com", message: "Line one\nLine two <script>" };

beforeEach(() => {
  vi.clearAllMocks();
  afterTasks.length = 0;
  vi.mocked(rateLimitAction).mockResolvedValue(null);
  vi.stubEnv("CONTACT_INBOX", "support@flexvault.in");
});
afterEach(() => vi.unstubAllEnvs());

describe("submitContact", () => {
  it("emails the inbox after the response, with the sender as Reply-To", async () => {
    expect(await submitContact({}, formData(VALID))).toEqual({ success: true });

    expect(sendEmail).not.toHaveBeenCalled();
    for (const task of afterTasks.splice(0)) await task();
    const message = vi.mocked(sendEmail).mock.calls[0][0];
    expect(message.to).toBe("support@flexvault.in");
    expect(message.replyTo).toBe("asha@example.com");
    expect(message.subject).toBe("Contact form: Asha <Rao>");
    expect(message.html).toContain("Asha &lt;Rao&gt;");
    expect(message.html).toContain("Line one<br>Line two &lt;script&gt;");
    expect(message.html).not.toContain("<script>");
  });

  it("pretends to succeed for a bot that filled the honeypot, and sends nothing", async () => {
    expect(await submitContact({}, formData({ ...VALID, website: "http://spam.example" }))).toEqual({ success: true });
    expect(afterTasks).toHaveLength(0);
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("returns field errors and what was typed", async () => {
    const result = await submitContact({}, formData({ ...VALID, message: "short" }));
    expect(result.errors?.message?.[0]).toMatch(/at least 10/);
    expect(result.values).toEqual({ ...VALID, message: "short" });
    expect(afterTasks).toHaveLength(0);
  });

  it("is rate limited", async () => {
    vi.mocked(rateLimitAction).mockResolvedValue("Too many attempts. Please slow down and try again shortly.");
    const result = await submitContact({}, formData(VALID));
    expect(result.error).toMatch(/too many/i);
    expect(result.values?.message).toBe(VALID.message);
    expect(rateLimitAction).toHaveBeenCalledWith("contact", 3, "10 m");
    expect(afterTasks).toHaveLength(0);
  });

  it("logs a warning, without the sender's details, when CONTACT_INBOX isn't set", async () => {
    vi.stubEnv("CONTACT_INBOX", "");
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});

    expect(await submitContact({}, formData(VALID))).toEqual({ success: true });
    expect(afterTasks).toHaveLength(0);
    const line = warn.mock.calls[0][0] as string;
    expect(JSON.parse(line)).toEqual({
      level: "warn",
      msg: "Contact message not emailed: CONTACT_INBOX is not set",
      context: { messageLength: VALID.message.length },
    });
    for (const personal of ["Asha", "asha@example.com", "Line one"]) expect(line).not.toContain(personal);
    warn.mockRestore();
  });
});
