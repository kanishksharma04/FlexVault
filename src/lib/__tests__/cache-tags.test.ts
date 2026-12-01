import { describe, it, expect, vi, beforeEach } from "vitest";
import { revalidateTag, updateTag } from "next/cache";
import { expireTags, productTag, revalidateTags } from "../cache-tags";

vi.mock("next/cache", () => ({ revalidateTag: vi.fn(), updateTag: vi.fn() }));

beforeEach(() => vi.clearAllMocks());

describe("cache tags", () => {
  it("names a product's tag by its slug", () => {
    expect(productTag("air-jordan-1")).toBe("product:air-jordan-1");
  });

  it("expireTags updates each tag once", () => {
    expireTags("catalog", "hype-ticker", "catalog");
    expect(vi.mocked(updateTag).mock.calls).toEqual([["catalog"], ["hype-ticker"]]);
  });

  it("revalidateTags serves stale while refreshing by default, or expires at once", () => {
    revalidateTags(["catalog"]);
    revalidateTags(["product:x"], { expire: 0 });
    expect(vi.mocked(revalidateTag).mock.calls).toEqual([
      ["catalog", "max"],
      ["product:x", { expire: 0 }],
    ]);
  });
});
