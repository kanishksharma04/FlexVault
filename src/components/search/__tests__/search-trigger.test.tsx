import { describe, it, expect, vi, beforeEach } from "vitest";
import { renderToString } from "react-dom/server";
import { render, screen, fireEvent, cleanup } from "@testing-library/react";

const pathname = vi.hoisted(() => ({ current: "/" }));

vi.mock("next/navigation", () => ({
  usePathname: () => pathname.current,
}));

vi.mock("../search-bar", () => ({
  SearchBar: () => <div data-testid="search-bar" />,
}));

import { SearchTrigger } from "../search-trigger";

beforeEach(() => {
  cleanup();
  pathname.current = "/";
});

describe("SearchTrigger", () => {
  it("renders on the server without touching document", () => {
    const html = renderToString(<SearchTrigger />);
    expect(html).toContain('aria-label="Search"');
    expect(html).not.toContain("search-bar");
  });

  it("opens the overlay in a portal on the homepage and closes on Escape", () => {
    render(<SearchTrigger />);
    expect(screen.queryByTestId("search-bar")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(screen.getByTestId("search-bar")).toBeTruthy();

    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByTestId("search-bar")).toBeNull();
  });

  it("links to the search page everywhere else", () => {
    pathname.current = "/market";
    render(<SearchTrigger />);
    expect(screen.getByRole("link", { name: "Search" }).getAttribute("href")).toBe("/search");
  });
});
