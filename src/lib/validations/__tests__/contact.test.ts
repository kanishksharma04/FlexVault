import { describe, it, expect } from "vitest";
import { parseContactForm } from "../contact";

function formData(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [key, value] of Object.entries(entries)) fd.set(key, value);
  return fd;
}

const VALID = { name: "Asha Rao", email: "Asha@Example.com", message: "Where is my order #123?" };

describe("parseContactForm", () => {
  it("accepts a valid message, trimmed, with the email lowercased", () => {
    expect(parseContactForm(formData({ ...VALID, name: "  Asha Rao ", message: "  Where is my order #123?  " }))).toEqual({
      kind: "valid",
      data: { name: "Asha Rao", email: "asha@example.com", message: "Where is my order #123?" },
    });
  });

  it.each([
    ["a message under 10 characters", { message: "Too short" }, "message", /at least 10/],
    ["a message of only spaces", { message: " ".repeat(20) }, "message", /at least 10/],
    ["a message over 2000 characters", { message: "x".repeat(2001) }, "message", /under 2000/],
    ["a bad email", { email: "asha@" }, "email", /valid email/],
    ["a missing name", { name: " " }, "name", /enter your name/i],
  ] as const)("rejects %s", (_label, change, field, message) => {
    const result = parseContactForm(formData({ ...VALID, ...change }));
    expect(result.kind).toBe("invalid");
    if (result.kind === "invalid") expect(result.errors[field]?.[0]).toMatch(message);
  });

  it("accepts exactly 10 and exactly 2000 characters", () => {
    expect(parseContactForm(formData({ ...VALID, message: "x".repeat(10) })).kind).toBe("valid");
    expect(parseContactForm(formData({ ...VALID, message: "x".repeat(2000) })).kind).toBe("valid");
  });

  it("flags a filled honeypot as spam, even when everything else is valid", () => {
    expect(parseContactForm(formData({ ...VALID, website: "https://spam.example" }))).toEqual({ kind: "spam" });
  });

  it("ignores an empty honeypot", () => {
    expect(parseContactForm(formData({ ...VALID, website: "   " })).kind).toBe("valid");
  });
});
