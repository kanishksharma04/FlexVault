"use server";

import { revalidatePath } from "next/cache";
import { CATALOG_TAG, HYPE_TICKER_TAG, expireTags } from "@/lib/cache-tags";
import { db } from "@/lib/db";
import { assertAdmin } from "@/lib/auth-guards";
import { recomputeTrendScores } from "@/lib/business/trend-job";
import { TREND_SCORE_ERROR, isValidTrendScore } from "@/lib/business/trend";

export async function updateTrendWeights(formData: FormData) {
  if (!(await assertAdmin())) return { error: "Not authorized." };

  const mentionVelocityWeight = Number(formData.get("mentionVelocityWeight"));
  const sentimentWeight = Number(formData.get("sentimentWeight"));
  const engagementWeight = Number(formData.get("engagementWeight"));

  if (![mentionVelocityWeight, sentimentWeight, engagementWeight].every(Number.isFinite)) {
    return { error: "Enter valid numeric weights." };
  }

  const existing = await db.trendWeightConfig.findFirst();
  if (existing) {
    await db.trendWeightConfig.update({
      where: { id: existing.id },
      data: { mentionVelocityWeight, sentimentWeight, engagementWeight },
    });
  } else {
    await db.trendWeightConfig.create({ data: { mentionVelocityWeight, sentimentWeight, engagementWeight } });
  }

  revalidatePath("/dashboard/admin/trends");
  return { success: true };
}

export async function overrideTrendScore(productId: string, score: number, reasonSummary: string) {
  if (!(await assertAdmin())) return { error: "Not authorized." };

  if (!isValidTrendScore(score)) return { error: TREND_SCORE_ERROR };
  if (typeof productId !== "string" || !productId) return { error: "Pick a product." };
  const product = await db.product.findUnique({ where: { id: productId }, select: { archivedAt: true } });
  if (!product || product.archivedAt) return { error: "That product no longer exists." };

  // Keep baseTrendScore (which browse sorts and filters on) in step with
  // the latest score, as the recompute job does.
  await db.$transaction([
    db.trendScore.create({
      data: {
        productId,
        score,
        mentionVelocity: score,
        sentimentScore: score,
        engagementGrowth: score,
        reasonSummary: reasonSummary || "Manually adjusted by admin",
      },
    }),
    db.product.update({ where: { id: productId }, data: { baseTrendScore: score } }),
  ]);

  revalidatePath("/dashboard/admin/trends");
  expireTags(CATALOG_TAG, HYPE_TICKER_TAG); // trend scores show on cards, /trend and the ticker
  return { success: true };
}

/** Run the daily trend recompute now (see recomputeTrendScores). */
export async function recomputeTrendsNow(): Promise<{ error: string } | { success: true; products: number }> {
  if (!(await assertAdmin())) return { error: "Not authorized." };

  const { products } = await recomputeTrendScores();

  revalidatePath("/dashboard/admin/trends");
  expireTags(CATALOG_TAG, HYPE_TICKER_TAG);
  return { success: true, products };
}
