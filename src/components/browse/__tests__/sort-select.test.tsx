import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => "/browse/sneakers",
  useSearchParams: () => new URLSearchParams("sort=newest"),
}));

import { SortSelect } from "../sort-select";

beforeEach(() => cleanup());

describe("SortSelect", () => {
  it("has an accessible name and shows the current sort", () => {
    render(<SortSelect />);
    const trigger = screen.getByRole("combobox", { name: "Sort products" });
    expect(trigger.textContent).toContain("Newest");
  });
});
