/**
 * Money is stored and passed around as integer paise (1 rupee = 100 paise)
 * so sums and comparisons are exact. Convert at the edges only: toPaise for
 * rupee amounts typed by people or written in constants, formatINR for display,
 * fromPaise where a plain rupee number is needed (form defaults, JSON-LD).
 */

/** Rupees (possibly fractional) → whole paise. */
export function toPaise(rupees: number): number {
  // Round the scaled value, not the input: 19.99 * 100 is 1998.9999…
  return Math.round(rupees * 100);
}

/** Paise → rupees, as a plain number (e.g. 1999 → 19.99). */
export function fromPaise(paise: number): number {
  return paise / 100;
}

/**
 * "₹12,999" / "₹19.99", matching how the UI has always shown prices
 * (`₹${rupees.toLocaleString("en-IN")}`). Pass `{ wholeRupees: true }` where
 * the UI rounds to whole rupees (payout and revenue totals).
 */
export function formatINR(paise: number, options: { wholeRupees?: boolean } = {}): string {
  const rupees = options.wholeRupees ? Math.round(paise / 100) : paise / 100;
  return `₹${rupees.toLocaleString("en-IN", { maximumFractionDigits: 2 })}`;
}

/** Largest amount a money column (Postgres INTEGER) can hold: about ₹2.14 crore. */
export const MAX_PAISE = 2_147_483_647;

/** True when `value` is a usable paise amount: a whole number above zero that fits a money column. */
export function isPositivePaise(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= MAX_PAISE;
}
