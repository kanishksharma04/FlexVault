import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { isHotlinkedImage, placeholderImagesFor, replaceHotlinkedImages } from "../product-images";
import { mockProductImages } from "../mock-image";
import nextConfig from "../../../next.config";

const BLOB = "https://abc123store.public.blob.vercel-storage.com/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.webp";

describe("isHotlinkedImage", () => {
  it.each([
    "https://images.stockx.com/360/a.jpg",
    "https://cdn2.jomashop.com/media/b.jpg",
    "http://example.com/c.png",
    "http://abc.public.blob.vercel-storage.com/uploads/x.jpg", // Blob is https only
    "https://public.blob.vercel-storage.com.evil.com/uploads/x.jpg",
  ])("flags %s", (url) => expect(isHotlinkedImage(url)).toBe(true));

  it.each([BLOB, "/uploads/3f2b8c1e.jpg", "/images/drop-monsoon-heat.jpg", "data:image/svg+xml;base64,AAA", "blob:http://localhost/x"])(
    "keeps %s",
    (url) => expect(isHotlinkedImage(url)).toBe(false)
  );
});

describe("placeholderImagesFor", () => {
  it("matches what the seed generates (seeded by full name, initials from the model)", () => {
    expect(placeholderImagesFor({ name: "Nike Air Max 97", brand: "Nike" })).toEqual(
      mockProductImages("Nike Air Max 97", "Air Max 97", 4)
    );
    expect(placeholderImagesFor({ name: "Custom Piece", brand: "Other" })).toEqual(
      mockProductImages("Custom Piece", "Custom Piece", 4)
    );
  });
});

describe("replaceHotlinkedImages", () => {
  const base = { name: "Nike Air Max 97", brand: "Nike" };

  it("leaves products without hotlinks untouched", () => {
    const images = [BLOB, "data:image/svg+xml;base64,AAA"];
    expect(replaceHotlinkedImages({ ...base, images })).toEqual({ images, changed: false });
  });

  it("swaps an all-retailer gallery for placeholders", () => {
    const r = replaceHotlinkedImages({ ...base, images: ["https://images.stockx.com/a.jpg", "https://kith.com/b.jpg"] });
    expect(r).toEqual({ images: placeholderImagesFor(base), changed: true });
  });

  it("keeps the uploaded photos when only some are hotlinked", () => {
    const r = replaceHotlinkedImages({ ...base, images: ["https://kith.com/b.jpg", BLOB] });
    expect(r).toEqual({ images: [BLOB], changed: true });
  });

  it("is idempotent", () => {
    const once = replaceHotlinkedImages({ ...base, images: ["https://kith.com/b.jpg"] });
    expect(replaceHotlinkedImages({ ...base, images: once.images }).changed).toBe(false);
  });
});

describe("no hotlinked photos in code", () => {
  const root = path.resolve(__dirname, "../../..");
  const files = ["prisma/seed.ts", ...readdirSync(path.join(root, "scripts")).filter((f) => f.endsWith(".ts")).map((f) => `scripts/${f}`)];

  it.each(files)("%s has no image URLs on outside hosts", (file) => {
    const urls = readFileSync(path.join(root, file), "utf8").match(/https?:\/\/[^\s"'`]+\.(?:jpe?g|png|webp|gif|avif)/gi) ?? [];
    expect(urls).toEqual([]);
  });
});

describe("next.config images", () => {
  it("only optimizes photos from the Vercel Blob store, and never SVGs", () => {
    expect(nextConfig.images?.remotePatterns).toEqual([
      { protocol: "https", hostname: "*.public.blob.vercel-storage.com", pathname: "/uploads/**" },
    ]);
    expect(nextConfig.images?.dangerouslyAllowSVG).toBeFalsy();
  });
});
