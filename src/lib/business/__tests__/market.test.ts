import { describe, it, expect } from "vitest";
import { priceMovement } from "../market";

const day = (n: number) => new Date(2026, 10, n);

describe("priceMovement", () => {
  it("needs at least two points", () => {
    expect(priceMovement([{ price: 100_000, recordedAt: day(1) }])).toBeNull();
  });

  it("reports the change in whole paise and as a percentage", () => {
    const movement = priceMovement([
      { price: 1_000_000, recordedAt: day(1) },
      { price: 1_050_050, recordedAt: day(8) },
    ]);
    expect(movement).toEqual({ price: 1_050_050, changeAbs: 50_050, changePercent: 5, rising: true });
  });

  it("marks a falling price", () => {
    const movement = priceMovement([
      { price: 1_000_000, recordedAt: day(1) },
      { price: 900_000, recordedAt: day(8) },
    ]);
    expect(movement).toMatchObject({ changeAbs: -100_000, changePercent: -10, rising: false });
  });
});
