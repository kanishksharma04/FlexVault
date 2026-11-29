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

const DAY_MS = 86_400_000;
/** India Standard Time is UTC+05:30 all year (no daylight saving). */
const IST_OFFSET_MS = 330 * 60_000;

/** The calendar day in India that `date` falls on, as YYYY-MM-DD. */
export function istDay(date: Date): string {
  return new Date(date.getTime() + IST_OFFSET_MS).toISOString().slice(0, 10);
}

/** Midnight IST at the start of the day `daysBack` days before `now`'s IST day. */
export function istDayStart(now: Date, daysBack = 0): Date {
  const midnight = Date.parse(`${istDay(now)}T00:00:00.000Z`) - IST_OFFSET_MS;
  return new Date(midnight - daysBack * DAY_MS);
}

export type DailyClose = PricePointInput & { day: string };

/**
 * One point per IST calendar day, oldest first: the last price recorded that
 * day (its closing price). Sales now record a point each, so a busy day can
 * have many.
 */
export function dailyCloses(points: PricePointInput[]): DailyClose[] {
  const sorted = [...points].sort((a, b) => a.recordedAt.getTime() - b.recordedAt.getTime());
  const byDay = new Map<string, DailyClose>();
  for (const point of sorted) {
    const day = istDay(point.recordedAt);
    // Days are first seen in ascending order, so the map stays sorted.
    byDay.set(day, { day, price: point.price, recordedAt: point.recordedAt });
  }
  return [...byDay.values()];
}

/**
 * The move over the last `days` IST calendar days: the latest close against
 * the close as of `days` days before today. A product with no sale since then
 * hasn't moved. When the whole history is younger than the window, the first
 * close is the baseline. Null with fewer than two days of prices.
 */
export function movementOverDays(points: PricePointInput[], days: number, now: Date = new Date()): PriceMovement | null {
  const closes = dailyCloses(points);
  if (closes.length < 2) return null;

  const baselineDay = istDay(new Date(now.getTime() - days * DAY_MS));
  let baseline = closes[0];
  for (const close of closes) {
    if (close.day > baselineDay) break;
    baseline = close;
  }
  return priceMovement([baseline, closes[closes.length - 1]]);
}
