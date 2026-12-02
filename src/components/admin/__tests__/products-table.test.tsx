import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, cleanup, waitFor } from "@testing-library/react";
import { toast } from "sonner";
import { updateProduct } from "@/actions/admin-products";
import { ProductsTable, type AdminProductRow } from "../products-table";

vi.mock("@/actions/admin-products", () => ({
  createProduct: vi.fn(async () => ({})),
  updateProduct: vi.fn(async () => ({ success: true })),
  archiveProduct: vi.fn(async () => ({ success: true })),
  updateProductImages: vi.fn(async () => ({ success: true })),
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("next/image", () => ({ default: (props: { alt: string }) => <span>{props.alt}</span> }));

const row: AdminProductRow = {
  id: "p1",
  name: "Air Jordan 1",
  brand: "Jordan",
  baseTrendScore: 71.7, // what the recompute job writes
  sku: "SKU-1",
  images: ["/p1.jpg"],
  description: "Desc",
  category: { name: "Sneakers" },
  _count: { listings: 2 },
};

function openEdit() {
  render(<ProductsTable products={[row]} categories={[{ id: "c1", name: "Sneakers" }]} />);
  fireEvent.click(screen.getByRole("button", { name: "Edit product" }));
  return screen.getByLabelText("Base Trend Score") as HTMLInputElement;
}

beforeEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("ProductsTable edit dialog", () => {
  it("accepts a fractional trend score, so the browser doesn't block the save", async () => {
    const input = openEdit();
    expect(input.value).toBe("71.7");
    expect(input.getAttribute("step")).toBe("any");
    expect(input.checkValidity()).toBe(true);

    fireEvent.submit(input.closest("form")!);

    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Product updated."));
    expect(updateProduct).toHaveBeenCalledWith("p1", expect.objectContaining({ baseTrendScore: 71.7 }));
  });

  it("shows the server's error instead of claiming success", async () => {
    vi.mocked(updateProduct).mockResolvedValueOnce({ error: "Score must be a number between 0 and 100." });
    const input = openEdit();

    fireEvent.submit(input.closest("form")!);

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Score must be a number between 0 and 100."));
    expect(toast.success).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeTruthy(); // stays open to fix the value
  });
});

describe("ProductsTable photos", () => {
  it("shows the product's photos form in the edit dialog", () => {
    openEdit();
    expect(screen.getByRole("heading", { name: "Photos" })).toBeTruthy();
    expect(screen.getByRole("button", { name: /upload product photos/i })).toBeTruthy();
  });
});
