import { describe, it, expect } from "vitest";
import type { OrderStatus } from "@prisma/client";
import {
  ALLOWED_TRANSITIONS,
  ORDER_STATUSES,
  canTransition,
  deliveredAt,
  isDisputable,
  isFinalStatus,
  isOrderStatus,
  isReversedOrder,
  nextStatuses,
  REVERSED_ORDER_STATUSES,
  trackingEvent,
} from "../order-status";

const ALL: OrderStatus[] = ["PLACED", "AUTHENTICATED", "SHIPPED", "DELIVERED", "DISPUTED", "RETURNED", "CANCELLED"];

const EXPECTED: [OrderStatus, OrderStatus[]][] = [
  ["PLACED", ["AUTHENTICATED", "CANCELLED"]],
  ["AUTHENTICATED", ["SHIPPED", "CANCELLED"]],
  ["SHIPPED", ["DELIVERED", "DISPUTED"]],
  ["DELIVERED", ["DISPUTED"]],
  ["DISPUTED", ["RETURNED", "DELIVERED"]],
  ["RETURNED", []],
  ["CANCELLED", []],
];

describe("order status transitions", () => {
  it("covers every order status", () => {
    expect([...ORDER_STATUSES].sort()).toEqual([...ALL].sort());
  });

  it.each(EXPECTED)("%s may move to exactly %j", (from, allowed) => {
    expect([...ALLOWED_TRANSITIONS[from]].sort()).toEqual([...allowed].sort());
    for (const to of ALL) {
      expect(canTransition(from, to)).toBe(allowed.includes(to));
    }
  });

  it("never allows staying in the same status", () => {
    for (const s of ALL) expect(canTransition(s, s)).toBe(false);
  });

  it("treats RETURNED and CANCELLED as final", () => {
    expect(ALL.filter(isFinalStatus).sort()).toEqual(["CANCELLED", "RETURNED"]);
  });

  it("rejects values that aren't order statuses", () => {
    expect(isOrderStatus("SHIPPED")).toBe(true);
    for (const bad of ["shipped", "REFUNDED", "", "toString", "__proto__", 3, null, undefined]) {
      expect(isOrderStatus(bad)).toBe(false);
    }
    expect(canTransition("toString" as OrderStatus, "PLACED")).toBe(false);
    expect(canTransition("PLACED", "toString" as OrderStatus)).toBe(false);
    expect(nextStatuses("nope" as OrderStatus)).toEqual([]);
  });
});

describe("trackingEvent", () => {
  it("builds a timeline entry", () => {
    const at = new Date("2026-11-29T06:00:00.000Z");
    expect(trackingEvent("SHIPPED", "Shipped", at)).toEqual({ status: "SHIPPED", label: "Shipped", at: "2026-11-29T06:00:00.000Z" });
  });
});

describe("deliveredAt", () => {
  it("returns the latest DELIVERED event", () => {
    expect(
      deliveredAt([
        { status: "PLACED", at: "2026-11-01T00:00:00.000Z" },
        { status: "DELIVERED", at: "2026-11-05T00:00:00.000Z" },
        { status: "DISPUTED", at: "2026-11-06T00:00:00.000Z" },
        { status: "DELIVERED", at: "2026-11-09T00:00:00.000Z" },
      ])
    ).toEqual(new Date("2026-11-09T00:00:00.000Z"));
  });

  it("returns null when the order was never delivered or the data is malformed", () => {
    expect(deliveredAt([])).toBeNull();
    expect(deliveredAt([{ status: "SHIPPED", at: "2026-11-05T00:00:00.000Z" }])).toBeNull();
    expect(deliveredAt([null, "x", { status: "DELIVERED" }, { status: "DELIVERED", at: "not a date" }])).toBeNull();
  });
});

describe("isDisputable", () => {
  const now = new Date("2026-11-29T00:00:00.000Z");
  const daysAgo = (days: number) => new Date(now.getTime() - days * 86_400_000);

  it("allows shipped orders", () => {
    expect(isDisputable("SHIPPED", null, now)).toBe(true);
  });

  it("allows delivered orders for 7 days", () => {
    expect(isDisputable("DELIVERED", daysAgo(1), now)).toBe(true);
    expect(isDisputable("DELIVERED", daysAgo(7), now)).toBe(true);
    expect(isDisputable("DELIVERED", daysAgo(7.01), now)).toBe(false);
    expect(isDisputable("DELIVERED", null, now)).toBe(false);
  });

  it.each<[OrderStatus]>([["PLACED"], ["AUTHENTICATED"], ["DISPUTED"], ["RETURNED"], ["CANCELLED"]])(
    "refuses %s orders",
    (status) => {
      expect(isDisputable(status, daysAgo(1), now)).toBe(false);
    }
  );
});

describe("reversed orders", () => {
  it("are the cancelled and returned ones, both final", () => {
    expect([...REVERSED_ORDER_STATUSES].sort()).toEqual(["CANCELLED", "RETURNED"]);
    for (const status of REVERSED_ORDER_STATUSES) expect(isFinalStatus(status)).toBe(true);
  });

  it.each(ALL)("%s", (status) => {
    expect(isReversedOrder(status)).toBe(status === "CANCELLED" || status === "RETURNED");
  });
});
