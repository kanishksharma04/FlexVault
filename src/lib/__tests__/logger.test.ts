import { describe, it, expect, vi, afterEach } from "vitest";
import { logger, maskEmails, redact } from "../logger";

afterEach(() => vi.restoreAllMocks());

function captured(level: "debug" | "info" | "warn" | "error") {
  return vi.spyOn(console, level).mockImplementation(() => {});
}

describe("logger", () => {
  it("writes one JSON line per call with level, msg and context, to the matching console method", () => {
    const sinks = { debug: captured("debug"), info: captured("info"), warn: captured("warn"), error: captured("error") };
    logger.debug("d");
    logger.info("i", { n: 1 });
    logger.warn("w", {});
    logger.error("e", { ok: false });
    expect(sinks.debug).toHaveBeenCalledWith('{"level":"debug","msg":"d"}');
    expect(sinks.info).toHaveBeenCalledWith('{"level":"info","msg":"i","context":{"n":1}}');
    expect(sinks.warn).toHaveBeenCalledWith('{"level":"warn","msg":"w"}');
    expect(sinks.error).toHaveBeenCalledWith('{"level":"error","msg":"e","context":{"ok":false}}');
  });

  it("never writes secrets, passwords or tokens", () => {
    const info = captured("info");
    logger.info("signup", {
      password: "hunter22",
      passwordHash: "$2a$10$abc",
      token: "tok_123",
      resetToken: "rst_456",
      apiKey: "re_live",
      api_key: "sk",
      secret: "s",
      authorization: "Bearer xyz",
      Cookie: "authjs.session-token=abc",
      sessionVersion: 3,
      nested: { deeper: { accessToken: "a" } },
      userId: "u1",
    });
    const line = info.mock.calls[0][0] as string;
    for (const leak of ["hunter22", "$2a$10", "tok_123", "rst_456", "re_live", "sk\"", "Bearer", "authjs", "accessToken\":\"a"]) {
      expect(line).not.toContain(leak);
    }
    expect(JSON.parse(line).context.userId).toBe("u1");
  });

  it("never writes full postal addresses or phone numbers, and masks emails anywhere", () => {
    const info = captured("info");
    logger.info("order placed for asha.rao@flexvault.in", {
      address: { line1: "12 MG Road", line2: "Flat 4", city: "Pune", state: "MH", pincode: "411001", phone: "9876543210", fullName: "Asha Rao" },
      buyer: { email: "asha.rao@flexvault.in" },
      note: "reply to x@y.co please",
    });
    const entry = JSON.parse(info.mock.calls[0][0] as string);
    expect(entry.msg).toBe("order placed for as***@flexvault.in");
    expect(entry.context).toEqual({
      address: "[redacted]",
      buyer: { email: "as***@flexvault.in" },
      note: "reply to x***@y.co please",
    });
    // Even outside an `address` key, the parts are dropped.
    logger.info("x", { line1: "12 MG Road", pincode: "411001", phone: "98765" });
    expect(JSON.parse(info.mock.calls[1][0] as string).context).toEqual({ line1: "[redacted]", pincode: "[redacted]", phone: "[redacted]" });
  });

  it("serialises errors with name, message, digest and stack", () => {
    const error = captured("error");
    const err = Object.assign(new Error("failed for buyer@flexvault.in"), { digest: "123" });
    logger.error("boom", { error: err });
    const ctx = JSON.parse(error.mock.calls[0][0] as string).context.error;
    expect(ctx).toMatchObject({ name: "Error", message: "failed for bu***@flexvault.in", digest: "123" });
    expect(ctx.stack).toContain("failed for bu***@flexvault.in");
  });

  it("survives circular and very deep context", () => {
    const info = captured("info");
    const loop: Record<string, unknown> = { a: 1 };
    loop.self = loop;
    expect(() => logger.info("loop", { loop })).not.toThrow();
    expect(JSON.parse(info.mock.calls[0][0] as string).msg).toBe("loop");
  });
});

describe("redact and maskEmails", () => {
  it("keeps ordinary values and turns dates into ISO strings", () => {
    expect(redact({ n: 1, ok: true, none: null, list: [1, "a"], at: new Date("2026-12-02T00:00:00Z") })).toEqual({
      n: 1,
      ok: true,
      none: null,
      list: [1, "a"],
      at: "2026-12-02T00:00:00.000Z",
    });
  });

  it("masks every address in a string, keeping the first two characters and the domain", () => {
    expect(maskEmails("a@b.io and someone.else@mail.example.com")).toBe("a***@b.io and so***@mail.example.com");
    expect(maskEmails("no emails here")).toBe("no emails here");
  });
});
