import { describe, it, expect, vi } from "vitest";
import QRCode from "qrcode";
import { certificateVerifyUrl, checkCertificate, generateCertificateHash, generateCertificateQrDataUrl } from "../certificate";

vi.mock("qrcode", () => ({ default: { toDataURL: vi.fn().mockResolvedValue("data:image/png;base64,QR") } }));

const HASH = "3f9a1c0be47d22a5" + "9".repeat(48);

describe("checkCertificate", () => {
  it("verifies the first 16 characters of the stored hash", () => {
    expect(checkCertificate(HASH, "3f9a1c0be47d22a5")).toBe("verified");
  });

  it("verifies a longer prefix or the whole hash, ignoring case and spaces", () => {
    expect(checkCertificate(HASH, HASH)).toBe("verified");
    expect(checkCertificate(HASH, " 3F9A1C0BE47D22A599 ")).toBe("verified");
  });

  it("rejects a code that differs anywhere", () => {
    expect(checkCertificate(HASH, "3f9a1c0be47d22a6")).toBe("mismatch");
    expect(checkCertificate(HASH, "4f9a1c0be47d22a5")).toBe("mismatch");
  });

  it("rejects a code shorter than 16 characters, even when it's a true prefix", () => {
    expect(checkCertificate(HASH, "3")).toBe("mismatch");
    expect(checkCertificate(HASH, "3f9a1c0be47d22a")).toBe("mismatch");
  });

  it("rejects a code longer than the hash or with non-hex characters", () => {
    expect(checkCertificate(HASH, HASH + "0")).toBe("mismatch");
    expect(checkCertificate(HASH, "3f9a1c0be47d22a5%")).toBe("mismatch");
  });

  it("reports when there's no code to check", () => {
    expect(checkCertificate(HASH, undefined)).toBe("no-code");
    expect(checkCertificate(HASH, "")).toBe("no-code");
    expect(checkCertificate(HASH, ["3f9a1c0be47d22a5"])).toBe("no-code");
  });
});

describe("certificate QR code", () => {
  it("points at this site's verification page with the first 16 characters", () => {
    expect(certificateVerifyUrl("listing123", HASH)).toBe("https://flex-vault.vercel.app/verify/listing123?cert=3f9a1c0be47d22a5");
  });

  it("encodes that URL", async () => {
    expect(await generateCertificateQrDataUrl(HASH, "listing123")).toBe("data:image/png;base64,QR");
    expect(QRCode.toDataURL).toHaveBeenCalledWith("https://flex-vault.vercel.app/verify/listing123?cert=3f9a1c0be47d22a5", expect.any(Object));
  });

  it("round-trips: a freshly generated hash verifies against its own QR code", () => {
    const hash = generateCertificateHash("listing123");
    const code = new URL(certificateVerifyUrl("listing123", hash)).searchParams.get("cert");
    expect(checkCertificate(hash, code)).toBe("verified");
  });
});
