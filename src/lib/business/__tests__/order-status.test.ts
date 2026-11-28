import { describe, it, expect } from "vitest";
import type { OrderStatus } from "@prisma/client";
import { ALLOWED_TRANSITIONS, ORDER_STATUSES, canTransition, isFinalStatus, isOrderStatus, nextStatuses } from "../order-status";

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
