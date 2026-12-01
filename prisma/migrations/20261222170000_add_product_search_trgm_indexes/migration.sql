-- Product search (search API, search page, browse and admin products) uses
-- Prisma's case-insensitive `contains`, which Prisma sends as
--   "Product"."name" ILIKE '%q%'   (likewise brand and subcategory).
-- A leading wildcard can't use a b-tree index, so every search scanned the
-- whole table. GIN trigram indexes on the same bare columns serve ILIKE
-- '%q%' directly, and the three OR'd conditions combine as a BitmapOr.
--
-- pg_trgm ships with PostgreSQL's contrib modules (the postgres:16 image in
-- CI includes them; Neon allows it) and is a trusted extension, so the
-- database owner can create it without superuser.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- CreateIndex
CREATE INDEX "Product_name_trgm_idx" ON "Product" USING GIN ("name" gin_trgm_ops);

-- CreateIndex
CREATE INDEX "Product_brand_trgm_idx" ON "Product" USING GIN ("brand" gin_trgm_ops);

-- CreateIndex
CREATE INDEX "Product_subcategory_trgm_idx" ON "Product" USING GIN ("subcategory" gin_trgm_ops);
