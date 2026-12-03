import { db } from "@/lib/db";
import { DEFAULT_TREND_WEIGHTS } from "@/lib/business/constants";
import { TREND_WINDOW_DAYS } from "@/lib/business/trend";
import { relativeTime } from "@/lib/relative-time";
import { TrendWeightsForm } from "@/components/admin/trend-weights-form";
import { TrendOverrideForm } from "@/components/admin/trend-override-form";
import { RecomputeTrendsButton } from "@/components/admin/recompute-trends-button";
import { requirePageRole } from "@/lib/auth-guards";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Trend weights" };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AdminTrendsPage() {
  await requirePageRole("ADMIN");
  const [config, latest] = await Promise.all([
    db.trendWeightConfig.findFirst(),
    db.trendScore.findFirst({ orderBy: { calculatedAt: "desc" }, select: { calculatedAt: true } }),
  ]);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 border border-border bg-card p-5">
        <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">Trend Scores</p>
        <p className="text-sm text-muted-foreground">
          Recomputed daily from the last {TREND_WINDOW_DAYS} days of watchlist adds, bids, orders and disputes, compared
          with the {TREND_WINDOW_DAYS} days before. Last score written:{" "}
          <span className="text-foreground">{latest ? relativeTime(latest.calculatedAt) : "never"}</span>.
        </p>
        <RecomputeTrendsButton />
      </div>
      <TrendWeightsForm weights={config ?? DEFAULT_TREND_WEIGHTS} />
      <TrendOverrideForm />
    </div>
  );
}
