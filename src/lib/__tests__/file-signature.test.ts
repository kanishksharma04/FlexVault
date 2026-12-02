import { describe, it, expect } from "vitest";
import { sniffImageMimeType } from "../file-signature";

const file = (bytes: number[] | string) => new File([typeof bytes === "string" ? bytes : new Uint8Array(bytes)], "f");

describe("sniffImageMimeType", () => {
  it.each([
    ["image/jpeg", [0xff, 0xd8, 0xff, 0xdb]],
    ["image/png", [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]],
    ["image/webp", [0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4, 0x57, 0x45, 0x42, 0x50]],
  ])("recognises %s from its magic bytes", async (mime, bytes) => {
    expect(await sniffImageMimeType(file(bytes))).toBe(mime);
  });

  it.each([
    ["GIF", "GIF89a......"],
    ["SVG", "<svg xmlns='http://www.w3.org/2000/svg'/>"],
    ["HTML", "<html><script>"],
    ["a RIFF file that isn't WebP (WAV)", [0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x41, 0x56, 0x45]],
    ["a truncated JPEG header", [0xff, 0xd8]],
    ["an empty file", []],
  ])("rejects %s", async (_label, bytes) => {
    expect(await sniffImageMimeType(file(bytes as number[] | string))).toBeNull();
  });
});
