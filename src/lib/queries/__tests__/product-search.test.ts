import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { PRODUCT_SEARCH_FIELDS, productSearchWhere } from "../product-search";

const prismaDir = path.join(__dirname, "../../../../prisma");
const migrationsSql = readdirSync(path.join(prismaDir, "migrations"), { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => readFileSync(path.join(prismaDir, "migrations", entry.name, "migration.sql"), "utf8"))
  .join("\n");
const schema = readFileSync(path.join(prismaDir, "schema.prisma"), "utf8");

describe("productSearchWhere", () => {
  it("matches any search column, ignoring case", () => {
    expect(productSearchWhere("jordan")).toEqual({
      OR: [
        { name: { contains: "jordan", mode: "insensitive" } },
        { brand: { contains: "jordan", mode: "insensitive" } },
        { subcategory: { contains: "jordan", mode: "insensitive" } },
      ],
    });
  });
});

describe("search indexes", () => {
  it("installs pg_trgm before any trigram index", () => {
    expect(migrationsSql).toContain("CREATE EXTENSION IF NOT EXISTS pg_trgm;");
  });

  it.each(PRODUCT_SEARCH_FIELDS)("has a GIN trigram index on Product.%s, in a migration and in the schema", (field) => {
    expect(migrationsSql).toContain(
      `CREATE INDEX "Product_${field}_trgm_idx" ON "Product" USING GIN ("${field}" gin_trgm_ops);`
    );
    // Declared in the schema too, so `prisma migrate dev` doesn't see drift and drop it.
    expect(schema).toContain(
      `@@index([${field}(ops: raw("gin_trgm_ops"))], type: Gin, map: "Product_${field}_trgm_idx")`
    );
  });
});
