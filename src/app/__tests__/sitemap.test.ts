import { describe, it, expect, vi } from "vitest";

const { tags, getSitemapEntries } = vi.hoisted(() => ({ tags: [] as string[][], getSitemapEntries: vi.fn() }));
vi.mock("next/cache", () => ({ cacheTag: (...t: string[]) => tags.push(t), cacheLife: vi.fn() }));
vi.mock("@/lib/queries/sitemap", () => ({ getSitemapEntries }));

import sitemap from "../sitemap";
import { SITE_URL } from "@/lib/site";

describe("sitemap", () => {
  it("lists the public pages plus every product, category, drop and blog post", async () => {
    const updated = new Date("2026-11-20T00:00:00Z");
    getSitemapEntries.mockResolvedValue({
      products: [{ slug: "air-max-1", updatedAt: updated }],
      categories: [{ slug: "sneakers" }],
      posts: [{ slug: "top-5-drops", updatedAt: updated }],
      drops: [{ slug: "monsoon-heat", createdAt: updated, isActive: true }],
    });

    const entries = await sitemap();
    const urls = entries.map((e) => e.url);

    expect(urls).toEqual(
      expect.arrayContaining([
        SITE_URL,
        `${SITE_URL}/about`,
        `${SITE_URL}/market`,
        `${SITE_URL}/browse/sneakers`,
        `${SITE_URL}/product/air-max-1`,
        `${SITE_URL}/drops/monsoon-heat`,
        `${SITE_URL}/blog/top-5-drops`,
      ])
    );
    // Pages kept out of search results aren't advertised.
    expect(urls.some((u) => /\/(sell|checkout|login|signup|dashboard|search)\b/.test(u))).toBe(false);
    expect(new Set(urls).size).toBe(urls.length);
    expect(entries.find((e) => e.url.endsWith("/product/air-max-1"))?.lastModified).toBe(updated);
    // Rebuilt when the catalog, blog or drops change.
    expect(tags.flat()).toEqual(expect.arrayContaining(["catalog", "blog", "drops"]));
  });
});
