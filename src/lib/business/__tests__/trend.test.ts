import { describe, it, expect } from "vitest";
import {
  adjustSentiment,
  calcTrendScore,
  deriveTrendInputs,
  isValidTrendScore,
  recomputedReasonSummary,
  scaleEngagementGrowth,
  scaleMentionVelocity,
  trendTemperature,
  trendReasonSummary,
  type TrendActivity,
} from "../trend";

describe("calcTrendScore", () => {
  it("applies the weighted formula with default weights", () => {
    const score = calcTrendScore({ mentionVelocity: 100, sentimentScore: 100, engagementGrowth: 100 });
    expect(score).toBe(100);
  });

  it("weights each input independently", () => {
    const score = calcTrendScore(
      { mentionVelocity: 100, sentimentScore: 0, engagementGrowth: 0 },
      { mentionVelocityWeight: 0.5, sentimentWeight: 0.3, engagementWeight: 0.2 }
    );
    expect(score).toBe(50);
  });

  it("clamps to the 0-100 range", () => {
    expect(calcTrendScore({ mentionVelocity: 0, sentimentScore: 0, engagementGrowth: 0 })).toBe(0);
    expect(
      calcTrendScore(
        { mentionVelocity: 1000, sentimentScore: 1000, engagementGrowth: 1000 },
        { mentionVelocityWeight: 1, sentimentWeight: 1, engagementWeight: 1 }
      )
    ).toBe(100);
  });
});

describe("isValidTrendScore", () => {
  it("accepts any number from 0 to 100, fractions included", () => {
    for (const score of [0, 50, 71.7, 99.95, 100]) expect(isValidTrendScore(score)).toBe(true);
  });

  it("rejects out-of-range and non-numbers", () => {
    for (const score of [-0.1, 100.01, NaN, Infinity, "50", null, undefined]) expect(isValidTrendScore(score)).toBe(false);
  });
});

describe("trendTemperature", () => {
  it("buckets scores into cold/warm/hot/blazing", () => {
    expect(trendTemperature(10)).toBe("cold");
    expect(trendTemperature(50)).toBe("warm");
    expect(trendTemperature(70)).toBe("hot");
    expect(trendTemperature(90)).toBe("blazing");
  });

  it("uses inclusive lower bounds", () => {
    expect(trendTemperature(40)).toBe("warm");
    expect(trendTemperature(65)).toBe("hot");
    expect(trendTemperature(85)).toBe("blazing");
  });
});

describe("trendReasonSummary", () => {
  it("calls out mention velocity spikes", () => {
    const summary = trendReasonSummary({ mentionVelocity: 80, sentimentScore: 10, engagementGrowth: 10 });
    expect(summary).toContain("mention velocity spiking");
  });

  it("falls back to a neutral summary when nothing stands out", () => {
    const summary = trendReasonSummary({ mentionVelocity: 20, sentimentScore: 20, engagementGrowth: 20 });
    expect(summary).toBe("steady community interest");
  });
});

const activity = (overrides: Partial<TrendActivity> = {}): TrendActivity => ({
  watchAdds: { current: 0, previous: 0 },
  bids: { current: 0, previous: 0 },
  orders: { current: 0, previous: 0 },
  disputes: 0,
  ...overrides,
});

describe("scaleMentionVelocity", () => {
  it("is 0 with no mentions and 100 for the busiest product", () => {
    expect(scaleMentionVelocity(0, 50)).toBe(0);
    expect(scaleMentionVelocity(50, 50)).toBe(100);
  });

  it("measures quiet weeks against the reference count, not the busiest product", () => {
    // Busiest product had 2 mentions: that alone mustn't read as 100.
    expect(scaleMentionVelocity(2, 2)).toBeLessThan(40);
    expect(scaleMentionVelocity(20, 20)).toBe(100);
  });

  it("is log-scaled so one viral product doesn't flatten the rest", () => {
    expect(scaleMentionVelocity(10, 1000)).toBeGreaterThan(30);
    expect(scaleMentionVelocity(10, 1000)).toBeLessThan(scaleMentionVelocity(100, 1000));
  });

  it("stays within 0-100", () => {
    expect(scaleMentionVelocity(-5, 10)).toBe(0);
    expect(scaleMentionVelocity(5000, 10)).toBe(100);
  });
});

describe("scaleEngagementGrowth", () => {
  it("is 50 when engagement is flat", () => {
    expect(scaleEngagementGrowth(0, 0)).toBe(50);
    expect(scaleEngagementGrowth(9, 9)).toBe(50);
  });

  it("adds 25 per doubling and takes 25 per halving", () => {
    expect(scaleEngagementGrowth(3, 1)).toBe(75); // (3+1)/(1+1) = 2x
    expect(scaleEngagementGrowth(1, 3)).toBe(25);
  });

  it("stays within 0-100", () => {
    expect(scaleEngagementGrowth(1000, 0)).toBe(100);
    expect(scaleEngagementGrowth(0, 1000)).toBe(0);
  });
});

describe("adjustSentiment", () => {
  it("keeps the previous sentiment when there are no disputes", () => {
    expect(adjustSentiment(72.5, 0)).toBe(72.5);
  });

  it("starts from neutral for a product never scored", () => {
    expect(adjustSentiment(undefined, 0)).toBe(50);
    expect(adjustSentiment(null, 1)).toBe(40);
  });

  it("drops 10 points per dispute, never below 0", () => {
    expect(adjustSentiment(70, 2)).toBe(50);
    expect(adjustSentiment(15, 3)).toBe(0);
  });
});

describe("deriveTrendInputs", () => {
  it("combines watchlist adds and bids into velocity, all activity into growth", () => {
    const inputs = deriveTrendInputs(
      activity({ watchAdds: { current: 12, previous: 2 }, bids: { current: 8, previous: 1 }, orders: { current: 1, previous: 0 } }),
      60,
      20
    );
    expect(inputs.mentionVelocity).toBe(100); // 12 + 8 = 20 mentions, the busiest
    expect(inputs.engagementGrowth).toBe(100); // 21 vs 3: (22/4) = 5.5x
    expect(inputs.sentimentScore).toBe(60);
  });

  it("scores an untouched product as quiet, flat and unchanged", () => {
    expect(deriveTrendInputs(activity(), 64.2, 30)).toEqual({ mentionVelocity: 0, sentimentScore: 64.2, engagementGrowth: 50 });
  });

  it("lets disputes pull sentiment down", () => {
    expect(deriveTrendInputs(activity({ disputes: 2 }), 64, 30).sentimentScore).toBe(44);
  });
});

describe("recomputedReasonSummary", () => {
  it("notes disputes after the usual summary", () => {
    const inputs = { mentionVelocity: 80, sentimentScore: 30, engagementGrowth: 50 };
    expect(recomputedReasonSummary(inputs, 0)).toBe("mention velocity spiking");
    expect(recomputedReasonSummary(inputs, 1)).toBe("mention velocity spiking, 1 new dispute");
    expect(recomputedReasonSummary(inputs, 3)).toBe("mention velocity spiking, 3 new disputes");
  });
});
