import { describe, it, expect } from "vitest";
import { MAX_PAISE, formatINR, fromPaise, isPositivePaise, toPaise } from "../money";

describe("toPaise / fromPaise", () => {
  it("converts rupees to whole paise, rounding the scaled value", () => {
    expect(toPaise(12_999)).toBe(1_299_900);
    expect(toPaise(19.99)).toBe(1999); // 19.99 * 100 is 1998.9999… in floating point
    expect(toPaise(0.1 + 0.2)).toBe(30);
    expect(toPaise(10.005)).toBe(1001);
  });

  it("converts paise back to rupees", () => {
    expect(fromPaise(1_299_900)).toBe(12_999);
    expect(fromPaise(1999)).toBe(19.99);
  });
});

describe("formatINR", () => {
  // What the UI rendered before money moved to paise: `₹${rupees.toLocaleString("en-IN")}`.
  const legacy = (rupees: number) => `₹${rupees.toLocaleString("en-IN")}`;

  it("matches the previous rupee display for the same amount", () => {
    for (const rupees of [0, 1, 999, 6_400, 12_999, 1_00_000, 26_00_000, 90_00_000, 19.99, 0.5]) {
      expect(formatINR(toPaise(rupees))).toBe(legacy(rupees));
    }
  });

  it("uses Indian digit grouping and at most two decimals", () => {
    expect(formatINR(1_00_00_000_00)).toBe("₹1,00,00,000");
    expect(formatINR(1_299_950)).toBe("₹12,999.5");
    expect(formatINR(1)).toBe("₹0.01");
  });

  it("rounds to whole rupees when asked, like the payout totals do", () => {
    expect(formatINR(1_299_950, { wholeRupees: true })).toBe("₹13,000");
    expect(formatINR(1_299_949, { wholeRupees: true })).toBe("₹12,999");
  });
});

describe("isPositivePaise", () => {
  it("accepts whole positive amounts that fit an INTEGER column", () => {
    expect(isPositivePaise(1)).toBe(true);
    expect(isPositivePaise(MAX_PAISE)).toBe(true);
  });

  it("rejects zero, negatives, fractions, NaN and amounts the column can't hold", () => {
    for (const v of [0, -100, 10.5, Number.NaN, Infinity, MAX_PAISE + 1, "100"]) {
      expect(isPositivePaise(v)).toBe(false);
    }
  });
});
