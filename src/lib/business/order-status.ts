import type { OrderStatus } from "@prisma/client";
import { DISPUTE_WINDOW_DAYS } from "./constants";

/**
 * The order lifecycle. Each status lists the statuses an admin may move it to;
 * RETURNED and CANCELLED are final. Kept free of runtime Prisma imports so the
 * admin table can use it in the browser.
 */
export const ALLOWED_TRANSITIONS: Readonly<Record<OrderStatus, readonly OrderStatus[]>> = {
  PLACED: ["AUTHENTICATED", "CANCELLED"],
  AUTHENTICATED: ["SHIPPED", "CANCELLED"],
  SHIPPED: ["DELIVERED", "DISPUTED"],
  DELIVERED: ["DISPUTED"],
  DISPUTED: ["RETURNED", "DELIVERED"],
  RETURNED: [],
  CANCELLED: [],
};

export const ORDER_STATUSES = Object.keys(ALLOWED_TRANSITIONS) as OrderStatus[];

export function isOrderStatus(value: unknown): value is OrderStatus {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(ALLOWED_TRANSITIONS, value);
}

export function canTransition(from: OrderStatus, to: OrderStatus): boolean {
  return isOrderStatus(from) && ALLOWED_TRANSITIONS[from].includes(to);
}

export function nextStatuses(from: OrderStatus): readonly OrderStatus[] {
  return isOrderStatus(from) ? ALLOWED_TRANSITIONS[from] : [];
}

export function isFinalStatus(status: OrderStatus): boolean {
  return nextStatuses(status).length === 0;
}

/**
 * Orders that didn't end in a sale: cancelled before shipping, or returned and
 * refunded after a dispute. Sales counts, revenue and payout totals leave
 * them out. (A DISPUTED order still counts until it's resolved as RETURNED.)
 */
export const REVERSED_ORDER_STATUSES: readonly OrderStatus[] = ["CANCELLED", "RETURNED"];

export function isReversedOrder(status: OrderStatus): boolean {
  return REVERSED_ORDER_STATUSES.includes(status);
}

export type TrackingEvent = { status: OrderStatus; label: string; at: string };

/** One entry for an order's trackingEvents timeline. */
export function trackingEvent(status: OrderStatus, label: string, at: Date = new Date()): TrackingEvent {
  return { status, label, at: at.toISOString() };
}

/**
 * When the order was last delivered, from its DELIVERED tracking events, or
 * `null` if it never was.
 */
export function deliveredAt(trackingEvents: unknown[]): Date | null {
  let latest: Date | null = null;
  for (const event of trackingEvents) {
    if (!event || typeof event !== "object") continue;
    const { status, at } = event as { status?: unknown; at?: unknown };
    if (status !== "DELIVERED" || typeof at !== "string") continue;
    const when = new Date(at);
    if (!Number.isNaN(when.getTime()) && (!latest || when > latest)) latest = when;
  }
  return latest;
}

/**
 * Whether the buyer may still dispute an order: any time while SHIPPED, and
 * for DISPUTE_WINDOW_DAYS after delivery. A delivered order with no recorded
 * delivery time can't show it's in the window, so it can't be disputed.
 */
export function isDisputable(status: OrderStatus, delivered: Date | null, now: Date = new Date()): boolean {
  if (status === "SHIPPED") return true;
  if (status !== "DELIVERED" || !delivered) return false;
  return now.getTime() - delivered.getTime() <= DISPUTE_WINDOW_DAYS * 86_400_000;
}
