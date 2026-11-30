import { createHash, randomBytes } from "crypto";
import QRCode from "qrcode";
import { SITE_URL } from "@/lib/site";

/** How much of the certificate hash the QR code carries for the verification page to check. */
export const CERTIFICATE_CODE_LENGTH = 16;

/**
 * Mock "blockchain" certificate hash. Not a real chain write — a
 * deterministic-looking hex digest that stands in for one, so the
 * authentication flow and PDP certificate UI have something real to render.
 */
export function generateCertificateHash(listingId: string): string {
  const salt = randomBytes(8).toString("hex");
  return createHash("sha256").update(`${listingId}:${salt}:${Date.now()}`).digest("hex");
}

/** The public page that checks a certificate: SITE_URL/verify/<listingId>?cert=<first 16 chars>. */
export function certificateVerifyUrl(listingId: string, certificateHash: string): string {
  const code = certificateHash.slice(0, CERTIFICATE_CODE_LENGTH);
  return `${SITE_URL}/verify/${encodeURIComponent(listingId)}?cert=${encodeURIComponent(code)}`;
}

export type CertificateCheck = "verified" | "mismatch" | "no-code";

/**
 * Whether the code from a certificate (`?cert=`) is the start of the stored
 * hash. It must be at least CERTIFICATE_CODE_LENGTH hex characters, so a
 * short or empty code can't match by accident.
 */
export function checkCertificate(storedHash: string, code: unknown): CertificateCheck {
  if (typeof code !== "string" || code.trim() === "") return "no-code";
  const normalized = code.trim().toLowerCase();
  if (normalized.length < CERTIFICATE_CODE_LENGTH || !/^[0-9a-f]+$/.test(normalized)) return "mismatch";
  return storedHash.toLowerCase().startsWith(normalized) ? "verified" : "mismatch";
}

export async function generateCertificateQrDataUrl(certificateHash: string, listingId: string): Promise<string> {
  return QRCode.toDataURL(certificateVerifyUrl(listingId, certificateHash), {
    margin: 1,
    width: 240,
    color: { dark: "#0a0a0b", light: "#f2f2ee" },
  });
}
