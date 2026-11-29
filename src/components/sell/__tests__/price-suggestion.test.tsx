import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { PriceSuggestion } from "../price-suggestion";

function renderWith(response: Response) {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <PriceSuggestion productId="p1" />
    </QueryClientProvider>
  );
}

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

beforeEach(() => cleanup());
afterEach(() => vi.unstubAllGlobals());

describe("PriceSuggestion", () => {
  it("shows the paise suggestion in whole rupees", async () => {
    renderWith(json({ low: 990_045, mid: 1_100_050, high: 1_232_056, basis: "Based on 3 recent sales.", trendScore: 50 }));

    expect(await screen.findByText("₹11,001")).toBeTruthy();
    expect(screen.getByText("Range ₹9,900 – ₹12,321")).toBeTruthy();
    expect(screen.getByText("Based on 3 recent sales.")).toBeTruthy();
    expect(fetch).toHaveBeenCalledWith("/api/pricing-suggestion?productId=p1");
  });

  it("falls back to text when there's no sales data", async () => {
    renderWith(json({ low: 0, mid: 0, high: 0, basis: "No recent sales data available yet.", trendScore: 50 }));
    expect(await screen.findByText(/not enough sales data/i)).toBeTruthy();
  });

  it("falls back to text, not ₹NaN, for an archived product's 404", async () => {
    renderWith(json({ error: "Product not found" }, 404));
    expect(await screen.findByText(/not enough sales data/i)).toBeTruthy();
    expect(document.body.textContent).not.toContain("NaN");
  });
});
