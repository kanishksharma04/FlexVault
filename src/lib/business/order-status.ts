import type { OrderStatus } from "@prisma/client";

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
