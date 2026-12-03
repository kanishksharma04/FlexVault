import { describe, it, expect, vi, afterEach } from "vitest";
import { brandedName, canonicalUrl, describe as describeText, generatedOgImage, NO_INDEX, pageMetadata, shareableImage } from "../seo";
import { SITE_URL } from "../site";

afterEach(() => vi.unstubAllEnvs());

describe("canonicalUrl", () => {
  it("builds absolute URLs on the site origin", () => {
    expect(canonicalUrl("/")).toBe(SITE_URL);
    expect(canonicalUrl("/product/air-max")).toBe(`${SITE_URL}/product/air-max`);
    expect(canonicalUrl("about")).toBe(`${SITE_URL}/about`);
  });
});

describe("describe", () => {
  it("flattens whitespace and keeps short text as it is", () => {
    expect(describeText("Two\n\n  lines ")).toBe("Two lines");
    expect(describeText(null)).toBe("");
  });

  it("cuts long text at a word boundary and marks the cut", () => {
    const text = "word ".repeat(60);
    const out = describeText(text, 50);
    expect(out.length).toBeLessThanOrEqual(50);
    expect(out.endsWith("word…")).toBe(true);
  });
});

describe("brandedName", () => {
  it("adds the brand only when the name doesn't already start with it", () => {
    expect(brandedName("Nike", "Air Max 1")).toBe("Nike Air Max 1");
    expect(brandedName("Jordan", "Jordan Air Jordan 1 Retro High")).toBe("Jordan Air Jordan 1 Retro High");
    expect(brandedName("BAPE", "bape Camo Tee")).toBe("bape Camo Tee");
  });
});

describe("shareableImage", () => {
  const fallback = "/og/product/x";

  it.each([
    ["/images/drop-monsoon-heat.jpg", "/images/drop-monsoon-heat.jpg"],
    ["data:image/svg+xml;base64,PHN2Zy8+", fallback],
    ["//evil.example/a.png", fallback],
    ["https://images.example.com/a.png", fallback],
    ["", fallback],
    [null, fallback],
  ])("%s → %s", (src, expected) => {
    expect(shareableImage(src, fallback)).toBe(expected);
  });

  it("uses our own Blob uploads when Blob is configured", () => {
    vi.stubEnv("BLOB_READ_WRITE_TOKEN", "token");
    const blob = "https://abc123.public.blob.vercel-storage.com/uploads/0f8fad5b-d9cb-469f-a165-70867728950e.jpg";
    expect(shareableImage(blob, fallback)).toBe(blob);
  });

  it("names the generated card by kind and slug", () => {
    expect(generatedOgImage("product", "air max/1")).toBe("/og/product/air%20max%2F1");
  });
});

describe("pageMetadata", () => {
  it("sets the title, description, canonical URL and full Open Graph and Twitter data", () => {
    const meta = pageMetadata({ title: "Shop Sneakers", description: "Authenticated sneakers.", path: "/browse/sneakers", image: "/og/category/sneakers" });
    expect(meta.title).toBe("Shop Sneakers");
    expect(meta.description).toBe("Authenticated sneakers.");
    expect(meta.alternates).toEqual({ canonical: `${SITE_URL}/browse/sneakers` });
    expect(meta.openGraph).toMatchObject({
      title: "Shop Sneakers | Flex Vault",
      url: `${SITE_URL}/browse/sneakers`,
      siteName: "Flex Vault",
      locale: "en_IN",
      type: "website",
      images: [{ url: "/og/category/sneakers", alt: "Shop Sneakers" }],
    });
    expect(meta.twitter).toMatchObject({ card: "summary_large_image", images: ["/og/category/sneakers"] });
    expect(meta.robots).toBeUndefined();
  });

  it("marks articles with their publish time, and passes robots through", () => {
    const published = new Date("2026-11-01T10:00:00Z");
    const meta = pageMetadata({ title: "Post", description: "x", path: "/blog/post", type: "article", publishedTime: published, robots: NO_INDEX });
    expect(meta.openGraph).toMatchObject({ type: "article", publishedTime: published.toISOString() });
    expect(meta.robots).toEqual({ index: false, follow: false });
  });

  it("falls back to the site description and the site-wide card", () => {
    const meta = pageMetadata({ title: "Empty", description: "   ", path: "/x" });
    expect(meta.description).toMatch(/authenticated marketplace/);
    expect(meta.openGraph).toMatchObject({ images: [{ url: "/opengraph-image", width: 1200, height: 630 }] });
    expect(meta.twitter).toMatchObject({ images: ["/opengraph-image"] });
  });
});
