import type { Prisma } from "@prisma/client";

/**
 * The Product columns text search matches. Each one has a GIN trigram index
 * (see the add_product_search_trgm_indexes migration) because Prisma sends
 * case-insensitive `contains` as ILIKE '%q%', which a b-tree can't serve.
 * Add a column here only together with its index; a test checks both.
 */
export const PRODUCT_SEARCH_FIELDS = ["name", "brand", "subcategory"] as const;

/** Matches products whose name, brand or subcategory contains `query`, ignoring case. */
export function productSearchWhere(query: string): Prisma.ProductWhereInput {
  return {
    OR: PRODUCT_SEARCH_FIELDS.map(
      (field): Prisma.ProductWhereInput => ({ [field]: { contains: query, mode: "insensitive" } })
    ),
  };
}
