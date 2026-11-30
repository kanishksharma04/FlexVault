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
    expect(error).toHaveBeenCalledWith("[email] send failed:", expect.any(Error));
  });

  it("logs instead of sending without a Resend key", async () => {
    vi.stubGlobal("fetch", vi.fn());
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const sendEmail = await loadSendEmail();

    await sendEmail(message);
    expect(fetch).not.toHaveBeenCalled();
    expect(log).toHaveBeenCalledWith("[email:dev] → buyer@flexvault.in — Your order");
  });

  it("prints an email's links in development, but never in production", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const withLink = { ...message, html: `<a href="https://x.test/reset-password?token=abc&amp;b=1">Reset</a>` };

    vi.stubEnv("NODE_ENV", "development");
    await (await loadSendEmail())(withLink);
    expect(log).toHaveBeenCalledWith("[email:dev]   link: https://x.test/reset-password?token=abc&b=1");

    log.mockClear();
    vi.stubEnv("NODE_ENV", "production");
    await (await loadSendEmail())(withLink);
    expect(log).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(log.mock.calls)).not.toContain("token=abc");
  });
});
