import { describe, it, expect } from "vitest";
import { dailyCloses, istDay, istDayStart, movementOverDays, priceMovement } from "../market";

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

/** An instant given in India time. */
const ist = (local: string) => new Date(`${local}+05:30`);
const point = (local: string, price: number) => ({ price, recordedAt: ist(local) });

describe("istDay", () => {
  it("rolls over at midnight in India, not UTC", () => {
    expect(istDay(new Date("2026-11-28T18:29:59.999Z"))).toBe("2026-11-28");
    expect(istDay(new Date("2026-11-28T18:30:00.000Z"))).toBe("2026-11-29");
    expect(istDay(ist("2026-11-29T23:59:59"))).toBe("2026-11-29");
  });
});

describe("istDayStart", () => {
  it("is midnight IST of today, or of a day before", () => {
    const now = ist("2026-11-29T00:10:00");
    expect(istDayStart(now)).toEqual(ist("2026-11-29T00:00:00"));
    expect(istDayStart(now, 6)).toEqual(ist("2026-11-23T00:00:00"));
  });
});

describe("dailyCloses", () => {
  it("keeps the last price of each IST day, oldest day first, whatever the input order", () => {
    const closes = dailyCloses([
      point("2026-11-29T10:00:00", 120),
      point("2026-11-28T09:00:00", 100),
      point("2026-11-29T23:30:00", 130),
      point("2026-11-28T21:00:00", 110),
      point("2026-11-29T00:15:00", 90),
    ]);

    expect(closes.map(({ day, price }) => ({ day, price }))).toEqual([
      { day: "2026-11-28", price: 110 },
      { day: "2026-11-29", price: 130 },
    ]);
    expect(closes[1].recordedAt).toEqual(ist("2026-11-29T23:30:00"));
  });

  it("puts a late-evening UTC sale on the next India day", () => {
    const closes = dailyCloses([
      { price: 100, recordedAt: new Date("2026-11-28T12:00:00.000Z") },
      { price: 200, recordedAt: new Date("2026-11-28T19:00:00.000Z") }, // 00:30 IST on the 29th
    ]);
    expect(closes.map((c) => c.day)).toEqual(["2026-11-28", "2026-11-29"]);
  });

  it("returns nothing for no points", () => {
    expect(dailyCloses([])).toEqual([]);
  });
});

describe("movementOverDays", () => {
  const NOW = ist("2026-11-29T15:00:00");

  it("compares today's close with the close 7 days ago, ignoring intraday sales", () => {
    const movement = movementOverDays(
      [
        point("2026-11-22T10:00:00", 1_000_000),
        point("2026-11-22T18:00:00", 1_100_000), // the 22nd's close
        point("2026-11-25T12:00:00", 900_000),
        point("2026-11-29T09:00:00", 2_000_000),
        point("2026-11-29T14:00:00", 1_210_000), // today's close
      ],
      7,
      NOW
    );
    expect(movement).toEqual({ price: 1_210_000, changeAbs: 110_000, changePercent: 10, rising: true });
  });

  it("uses the last close on or before the baseline day when that day had no sale", () => {
    const movement = movementOverDays(
      [point("2026-11-10T12:00:00", 500_000), point("2026-11-20T12:00:00", 800_000), point("2026-11-27T12:00:00", 1_000_000)],
      7,
      NOW
    );
    expect(movement).toMatchObject({ price: 1_000_000, changeAbs: 200_000, changePercent: 25 });
  });

  it("doesn't count a sale more than 7 days ago as the baseline's successor", () => {
    // Only the 21st and 22nd: both on or before the baseline day, so no move this week.
    const movement = movementOverDays([point("2026-11-21T12:00:00", 100_000), point("2026-11-22T12:00:00", 150_000)], 7, NOW);
    expect(movement).toEqual({ price: 150_000, changeAbs: 0, changePercent: 0, rising: true });
  });

  it("uses the first close when the history is younger than the window", () => {
    const movement = movementOverDays([point("2026-11-26T12:00:00", 100_000), point("2026-11-28T12:00:00", 90_000)], 7, NOW);
    expect(movement).toMatchObject({ price: 90_000, changeAbs: -10_000, changePercent: -10, rising: false });
  });

  it("needs prices on two different days", () => {
    expect(movementOverDays([], 7, NOW)).toBeNull();
    expect(movementOverDays([point("2026-11-29T09:00:00", 100), point("2026-11-29T10:00:00", 200)], 7, NOW)).toBeNull();
  });
});
