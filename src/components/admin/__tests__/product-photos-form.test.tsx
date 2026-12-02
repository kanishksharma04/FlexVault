import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, cleanup, waitFor } from "@testing-library/react";
import { toast } from "sonner";
import { updateProductImages } from "@/actions/admin-products";
import { ProductPhotosForm } from "../product-photos-form";

vi.mock("@/actions/admin-products", () => ({ updateProductImages: vi.fn(async () => ({ success: true })) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
// A plain img stands in for next/image so the test can find photos by alt text.
// eslint-disable-next-line @next/next/no-img-element
vi.mock("next/image", () => ({ default: (props: { alt: string; src: string }) => <img alt={props.alt} src={props.src} /> }));

const PLACEHOLDER = "data:image/svg+xml;base64,AAA";
const UPLOADED = "/uploads/3f2b8c1e-4d5a-4b6c-8d7e-9f0a1b2c3d4e.jpg";

function chooseFile() {
  const input = document.querySelector('input[type="file"]') as HTMLInputElement;
  const file = new File([new Uint8Array([0xff, 0xd8, 0xff])], "photo.jpg", { type: "image/jpeg" });
  fireEvent.change(input, { target: { files: [file] } });
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify({ urls: [UPLOADED] }), { status: 200 }))
  );
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("ProductPhotosForm", () => {
  it("can't save until something changes", () => {
    render(<ProductPhotosForm productId="p1" images={[PLACEHOLDER]} />);
    expect((screen.getByRole("button", { name: "Save photos" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("uploads through /api/uploads, then saves the new list", async () => {
    render(<ProductPhotosForm productId="p1" images={[PLACEHOLDER]} />);
    chooseFile();
    await screen.findByAltText("Product photo 2");
    expect(fetch).toHaveBeenCalledWith("/api/uploads", expect.objectContaining({ method: "POST" }));

    // Drop the placeholder so the upload becomes the main photo.
    fireEvent.click(screen.getByRole("button", { name: "Remove product photo 1" }));
    fireEvent.click(screen.getByRole("button", { name: "Save photos" }));

    await waitFor(() => expect(updateProductImages).toHaveBeenCalledWith("p1", [UPLOADED]));
    expect(toast.success).toHaveBeenCalledWith("Photos saved.");
  });

  it("shows the server's refusal", async () => {
    vi.mocked(updateProductImages).mockResolvedValueOnce({ error: "Photos must be uploaded here, not linked from another site." });
    render(<ProductPhotosForm productId="p1" images={[PLACEHOLDER, UPLOADED]} />);
    fireEvent.click(screen.getByRole("button", { name: "Remove product photo 2" }));
    fireEvent.click(screen.getByRole("button", { name: "Save photos" }));
    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Photos must be uploaded here, not linked from another site."));
  });
});
