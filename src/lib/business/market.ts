/** `price` is integer paise. */
export type PricePointInput = { price: number; recordedAt: Date };

export type PriceMovement = {
  price: number;
  changeAbs: number;
  changePercent: number;
  rising: boolean;
};

/**
 * Compares the most recent price point against the oldest one in the given
 * window (e.g. a 7-day or 30-day slice) to produce a headline % move.
 */
export function priceMovement(history: PricePointInput[]): PriceMovement | null {
  if (history.length < 2) return null;
  const first = history[0].price;
  const latest = history[history.length - 1].price;
  const changeAbs = latest - first; // whole paise
  const changePercent = first === 0 ? 0 : Math.round((changeAbs / first) * 1000) / 10;
  return { price: latest, changeAbs, changePercent, rising: changeAbs >= 0 };
}
