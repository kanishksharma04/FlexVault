import { describe, it, expect, vi, beforeEach, type Mock } from "vitest";
import { updateTag } from "next/cache";
import { getCurrentUser } from "@/lib/auth-guards";
import { refreshLowestAsk } from "@/lib/business/lowest-ask";
import { archiveListing, updateListing } from "../listings";

const { mockDb } = vi.hoisted(() => ({
  mockDb: { listing: { findUnique: vi.fn(), update: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ db: mockDb }));
vi.mock("@/lib/auth-guards", () => ({ getCurrentUser: vi.fn() }));
vi.mock("@/lib/business/lowest-ask", () => ({ refreshLowestAsk: vi.fn() }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), updateTag: vi.fn() }));

const mockUser = getCurrentUser as unknown as Mock;

beforeEach(() => {
  vi.clearAllMocks();
  mockUser.mockResolvedValue({ id: "seller1", role: "SELLER" });
  mockDb.listing.findUnique.mockResolvedValue({ id: "l1", sellerId: "seller1", productId: "product1" });
});

describe("updateListing", () => {
  it("writes only price and quantity, then refreshes the product's lowest ask", async () => {
    expect(await updateListing("l1", { price: 1_250_000, quantity: 2, status: "ACTIVE" } as never)).toEqual({ success: true });
    expect(mockDb.listing.update).toHaveBeenCalledWith({ where: { id: "l1" }, data: { price: 1_250_000, quantity: 2 } });
    expect(refreshLowestAsk).toHaveBeenCalledWith("product1");
    // The new price shows on the cached product page and cards.
    expect(updateTag).toHaveBeenCalledWith("catalog");
  });

  it("refuses someone else's listing and changes nothing", async () => {
    mockUser.mockResolvedValue({ id: "other", role: "SELLER" });
    expect(await updateListing("l1", { price: 100 })).toEqual({ error: "Not authorized to edit this listing." });
    expect(mockDb.listing.update).not.toHaveBeenCalled();
    expect(refreshLowestAsk).not.toHaveBeenCalled();
    expect(updateTag).not.toHaveBeenCalled();
  });

  it("refuses an invalid price before writing", async () => {
    expect(await updateListing("l1", { price: -5 })).toEqual({ error: "Enter a valid price." });
    expect(refreshLowestAsk).not.toHaveBeenCalled();
  });
});

describe("archiveListing", () => {
  it("archives the listing, then refreshes the product's lowest ask", async () => {
    expect(await archiveListing("l1")).toEqual({ success: true });
    expect(mockDb.listing.update).toHaveBeenCalledWith({
      where: { id: "l1" },
      data: { archivedAt: expect.any(Date), status: "ARCHIVED" },
    });
    expect(refreshLowestAsk).toHaveBeenCalledWith("product1");
    expect(updateTag).toHaveBeenCalledWith("catalog");
  });

  it("lets an admin archive any listing", async () => {
    mockUser.mockResolvedValue({ id: "admin1", role: "ADMIN" });
    expect(await archiveListing("l1")).toEqual({ success: true });
  });

  it("refuses when signed out", async () => {
    mockUser.mockResolvedValue(null);
    expect(await archiveListing("l1")).toEqual({ error: "Not authorized to archive this listing." });
    expect(refreshLowestAsk).not.toHaveBeenCalled();
  });
});
