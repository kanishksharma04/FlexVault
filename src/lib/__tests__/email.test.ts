import { describe, it, expect, vi, afterEach } from "vitest";

const message = { to: "buyer@flexvault.in", subject: "Your order", html: "<p>Hi</p>" };

/** email.ts picks its adapter when it loads, so each case imports it fresh. */
async function loadSendEmail(resendKey?: string) {
  vi.resetModules();
  vi.stubEnv("RESEND_API_KEY", resendKey ?? "");
  return (await import("../email")).sendEmail;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("sendEmail", () => {
  it("returns a promise that settles once the send is done, so after() can wait for it", async () => {
    let finish!: (res: Response) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>((resolve) => (finish = resolve))));
    const sendEmail = await loadSendEmail("re_test");

    let settled = false;
    const sending = sendEmail(message).then(() => (settled = true));
    await Promise.resolve();
    expect(settled).toBe(false);

    finish(new Response("{}", { status: 200 }));
    await sending;
    expect(settled).toBe(true);
    expect(fetch).toHaveBeenCalledWith("https://api.resend.com/emails", expect.objectContaining({ method: "POST" }));
  });

  it("passes Reply-To to Resend", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 200 })));
    const sendEmail = await loadSendEmail("re_test");

    await sendEmail({ ...message, replyTo: "asha@example.com" });
    const body = JSON.parse(vi.mocked(fetch).mock.calls[0][1]!.body as string);
    expect(body).toMatchObject({ to: "buyer@flexvault.in", reply_to: "asha@example.com" });

    await sendEmail(message);
    expect(JSON.parse(vi.mocked(fetch).mock.calls[1][1]!.body as string)).not.toHaveProperty("reply_to");
  });

  it("never rejects when delivery fails", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network down")));
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const sendEmail = await loadSendEmail("re_test");

    await expect(sendEmail(message)).resolves.toBeUndefined();
    const entry = JSON.parse(error.mock.calls[0][0] as string);
    expect(entry).toMatchObject({ level: "error", msg: "Email send failed", context: { subject: "Your order", error: { message: "network down" } } });
  });

  it("logs instead of sending without a Resend key", async () => {
    vi.stubGlobal("fetch", vi.fn());
    const log = vi.spyOn(console, "info").mockImplementation(() => {});
    const sendEmail = await loadSendEmail();

    await sendEmail(message);
    expect(fetch).not.toHaveBeenCalled();
    // A JSON line, with the recipient masked.
    expect(JSON.parse(log.mock.calls[0][0] as string)).toEqual({
      level: "info",
      msg: "Email not sent: no RESEND_API_KEY",
      context: { to: "bu***@flexvault.in", subject: "Your order" },
    });
  });

  it("prints an email's links in local development only, never in production or tests", async () => {
    const info = vi.spyOn(console, "info").mockImplementation(() => {});
    const debug = vi.spyOn(console, "debug").mockImplementation(() => {});
    const withLink = { ...message, html: `<a href="https://x.test/reset-password?token=abc&amp;b=1">Reset</a>` };

    vi.stubEnv("NODE_ENV", "development");
    await (await loadSendEmail())(withLink);
    expect(JSON.parse(debug.mock.calls[0][0] as string)).toEqual({
      level: "debug",
      msg: "Email links (development only)",
      context: { links: ["https://x.test/reset-password?token=abc&b=1"] },
    });

    for (const env of ["production", "test"]) {
      info.mockClear();
      debug.mockClear();
      vi.stubEnv("NODE_ENV", env);
      await (await loadSendEmail())(withLink);
      expect(info).toHaveBeenCalledTimes(1);
      expect(debug).not.toHaveBeenCalled();
      expect(JSON.stringify(info.mock.calls)).not.toContain("token=abc");
    }
  });

  it("logs a failed Resend response without the recipient", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("domain not verified", { status: 403 })));
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    await (await loadSendEmail("re_test"))(message);
    const line = error.mock.calls[0][0] as string;
    expect(JSON.parse(line)).toEqual({
      level: "error",
      msg: "Resend request failed",
      context: { status: 403, body: "domain not verified", subject: "Your order" },
    });
    expect(line).not.toContain("buyer@");
    expect(line).not.toContain("re_test");
  });
});
