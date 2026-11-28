import { describe, it, expect } from "vitest";
import { commissionAmount, commissionRateFor, insuranceFee, isInsurable, netPayout, openingBidFloor } from "../fees";

// All amounts are integer paise (₹1 = 100).

describe("insurance", () => {
  it("is offered from ₹10,000 upwards", () => {
    expect(isInsurable(1_000_000)).toBe(true);
    expect(isInsurable(999_999)).toBe(false);
  });

  it("charges 1.5%, rounded to whole paise", () => {
    expect(insuranceFee(2_000_000)).toBe(30_000); // ₹20,000 → ₹300
    expect(insuranceFee(1_299_900)).toBe(19_499); // 19,498.5 rounds up
    expect(insuranceFee(1_000_033)).toBe(15_000); // 15,000.495 rounds down
    expect(Number.isInteger(insuranceFee(1_234_567))).toBe(true);
  });
});

describe("commission", () => {
  it("uses the seller tier rate, with the Pro discount floored at 2%", () => {
    expect(commissionRateFor("BRONZE", false)).toBe(0.1);
    expect(commissionRateFor("PLATINUM", true)).toBeCloseTo(0.06);
  });

  it("rounds the commission to whole paise and pays the seller exactly the rest", () => {
    const price = 1_299_900;
    const rate = 0.085;
    expect(commissionAmount(price, rate)).toBe(110_492); // 110,491.5 rounds up
    expect(netPayout(price, rate)).toBe(1_189_408);
    expect(commissionAmount(price, rate) + netPayout(price, rate)).toBe(price);
  });
});

describe("openingBidFloor", () => {
  it("is 80% of the listing price in whole paise", () => {
    expect(openingBidFloor(800_000)).toBe(640_000);
    expect(openingBidFloor(999)).toBe(799); // 799.2
  });
});
