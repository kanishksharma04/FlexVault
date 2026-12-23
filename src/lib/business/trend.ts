import { DEFAULT_TREND_WEIGHTS } from "./constants";

export type TrendWeights = {
  mentionVelocityWeight: number;
  sentimentWeight: number;
  engagementWeight: number;
};

export type TrendInputs = {
  mentionVelocity: number; // 0-100
  sentimentScore: number; // 0-100
  engagementGrowth: number; // 0-100
};

/**
 * TrendScore = (w1 × MentionVelocity) + (w2 × SentimentScore) + (w3 × EngagementGrowth)
 * Weights are admin-configurable and expected to sum to ~1.
 */
export function calcTrendScore(
  inputs: TrendInputs,
  weights: TrendWeights = DEFAULT_TREND_WEIGHTS
): number {
  const raw =
    weights.mentionVelocityWeight * inputs.mentionVelocity +
    weights.sentimentWeight * inputs.sentimentScore +
    weights.engagementWeight * inputs.engagementGrowth;
  return Math.max(0, Math.min(100, Math.round(raw * 10) / 10));
}

/**
 * A trend score is any number from 0 to 100, fractions included (the
 * recompute job writes values like 71.7).
 */
export const TREND_SCORE_ERROR = "Score must be a number between 0 and 100.";

export function isValidTrendScore(score: unknown): score is number {
  return typeof score === "number" && Number.isFinite(score) && score >= 0 && score <= 100;
}

export function trendTemperature(score: number): "cold" | "warm" | "hot" | "blazing" {
  if (score >= 85) return "blazing";
  if (score >= 65) return "hot";
  if (score >= 40) return "warm";
  return "cold";
}

export function trendReasonSummary(inputs: TrendInputs): string {
  const parts: string[] = [];
  if (inputs.mentionVelocity >= 70) parts.push("mention velocity spiking");
  if (inputs.sentimentScore >= 70) parts.push("sentiment strongly positive");
  if (inputs.engagementGrowth >= 70) parts.push("engagement climbing fast");
  if (parts.length === 0) parts.push("steady community interest");
  return parts.join(", ");
}

// ── Deriving the inputs from marketplace activity ─────────────────────────
// recomputeTrendScores (trend-job.ts) counts what happened to each product in
// the last TREND_WINDOW_DAYS and the window before it; these pure functions
// turn those counts into the 0-100 inputs above.

export const TREND_WINDOW_DAYS = 7;
/**
 * Mentions (watchlist adds + bids) in a week that count as full velocity.
 * A busier product raises the bar, so one bid on a quiet day isn't "100".
 */
export const MENTION_VELOCITY_REFERENCE = 20;
/** Sentiment points lost per new dispute (raised since the last score). */
export const DISPUTE_SENTIMENT_PENALTY = 10;
/** Sentiment for a product that has never been scored. */
export const NEUTRAL_SENTIMENT = 50;

/** Counts for one product: `current` is the last window, `previous` the one before. */
export type TrendActivity = {
  watchAdds: { current: number; previous: number };
  bids: { current: number; previous: number };
  orders: { current: number; previous: number };
  /** Disputes raised in the current window since the product was last scored. */
  disputes: number;
};

const clampScore = (value: number) => Math.max(0, Math.min(100, Math.round(value * 10) / 10));

/** Watchlist adds plus bids this window. */
export function mentionsOf(activity: TrendActivity): number {
  return activity.watchAdds.current + activity.bids.current;
}

/**
 * 0 for no mentions, 100 for the busiest product (or the reference count,
 * whichever is higher). Log-scaled, so one viral product doesn't flatten
 * everyone else to zero.
 */
export function scaleMentionVelocity(mentions: number, busiestMentions: number): number {
  if (mentions <= 0) return 0;
  const top = Math.max(busiestMentions, MENTION_VELOCITY_REFERENCE);
  return clampScore((100 * Math.log1p(mentions)) / Math.log1p(top));
}

/**
 * 50 when engagement (bids + orders + watchlist adds) is flat against the
 * previous window, +25 for each doubling and -25 for each halving.
 */
export function scaleEngagementGrowth(current: number, previous: number): number {
  return clampScore(50 + 25 * Math.log2((Math.max(0, current) + 1) / (Math.max(0, previous) + 1)));
}

/** The previous sentiment (neutral if never scored), less a penalty per dispute since then. */
export function adjustSentiment(previousSentiment: number | null | undefined, disputes: number): number {
  return clampScore((previousSentiment ?? NEUTRAL_SENTIMENT) - DISPUTE_SENTIMENT_PENALTY * Math.max(0, disputes));
}

export function deriveTrendInputs(
  activity: TrendActivity,
  previousSentiment: number | null | undefined,
  busiestMentions: number
): TrendInputs {
  const engagement = (window: "current" | "previous") =>
    activity.bids[window] + activity.orders[window] + activity.watchAdds[window];
  return {
    mentionVelocity: scaleMentionVelocity(mentionsOf(activity), busiestMentions),
    sentimentScore: adjustSentiment(previousSentiment, activity.disputes),
    engagementGrowth: scaleEngagementGrowth(engagement("current"), engagement("previous")),
  };
}

/** trendReasonSummary, plus a note when disputes pulled sentiment down. */
export function recomputedReasonSummary(inputs: TrendInputs, disputes: number): string {
  const summary = trendReasonSummary(inputs);
  if (disputes <= 0) return summary;
  return `${summary}, ${disputes} new ${disputes === 1 ? "dispute" : "disputes"}`;
}
