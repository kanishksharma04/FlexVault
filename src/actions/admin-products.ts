"use server";

import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";
import { assertAdmin } from "@/lib/auth-guards";
import { slugify } from "@/lib/slugify";
import { mockProductImages } from "@/lib/mock-image";
import { TREND_SCORE_ERROR, isValidTrendScore } from "@/lib/business/trend";
import { CATALOG_TAG, HYPE_TICKER_TAG, expireTags } from "@/lib/cache-tags";

export type ProductFormState = { error?: string; success?: boolean };

export async function createProduct(_prev: ProductFormState, formData: FormData): Promise<ProductFormState> {
  if (!(await assertAdmin())) return { error: "Not authorized." };

  const name = String(formData.get("name") ?? "").trim();
  const brand = String(formData.get("brand") ?? "").trim();
  const categoryId = String(formData.get("categoryId") ?? "");
  const description = String(formData.get("description") ?? "").trim();
  // Left empty, a new product starts at the neutral 50.
  const scoreInput = String(formData.get("baseTrendScore") ?? "").trim();
  const baseTrendScore = scoreInput === "" ? 50 : Number(scoreInput);

  if (!name || !brand || !categoryId) return { error: "Name, brand, and category are required." };
  if (!isValidTrendScore(baseTrendScore)) return { error: TREND_SCORE_ERROR };

  await db.product.create({
    data: {
      name,
      brand,
      categoryId,
      description: description || `${name} — authenticated by Flex Vault.`,
      baseTrendScore,
      slug: slugify(`${name}-${Date.now()}`),
      sku: `FV-${slugify(brand)}-${Math.floor(Math.random() * 90000 + 10000)}`.toUpperCase(),
      images: mockProductImages(name, name, 4),
    },
  });

  revalidatePath("/dashboard/admin/products");
  expireTags(CATALOG_TAG); // trending lists and category counts include it
  return { success: true };
}

export async function updateProduct(id: string, data: { name?: string; brand?: string; baseTrendScore?: number; description?: string }) {
  if (!(await assertAdmin())) return { error: "Not authorized." };

  if (data.name !== undefined && !data.name.trim()) return { error: "Name cannot be empty." };
  if (data.brand !== undefined && !data.brand.trim()) return { error: "Brand cannot be empty." };
  if (data.baseTrendScore !== undefined && !isValidTrendScore(data.baseTrendScore)) {
    return { error: TREND_SCORE_ERROR };
  }

  // Whitelist fields explicitly instead of forwarding `data` as-is — Prisma
  // only rejects unknown keys, not extra *valid* Product fields (e.g. slug,
  // sku, categoryId), so a crafted call could otherwise smuggle those in.
  await db.product.update({
    where: { id },
    data: {
      ...(data.name !== undefined ? { name: data.name.trim() } : {}),
      ...(data.brand !== undefined ? { brand: data.brand.trim() } : {}),
      ...(data.baseTrendScore !== undefined ? { baseTrendScore: data.baseTrendScore } : {}),
      ...(data.description !== undefined ? { description: data.description } : {}),
    },
  });
  revalidatePath("/dashboard/admin/products");
  expireTags(CATALOG_TAG, HYPE_TICKER_TAG); // cards, product pages and the ticker show these fields
  return { success: true };
}

export async function archiveProduct(id: string) {
  if (!(await assertAdmin())) return { error: "Not authorized." };
  await db.product.update({ where: { id }, data: { archivedAt: new Date() } });
  revalidatePath("/dashboard/admin/products");
  expireTags(CATALOG_TAG, HYPE_TICKER_TAG); // drop it from every list and the ticker now
  return { success: true };
}
