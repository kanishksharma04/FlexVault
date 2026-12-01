-- AlterTable
ALTER TABLE "Product" ADD COLUMN     "lowestAsk" INTEGER;

-- CreateIndex
CREATE INDEX "Product_lowestAsk_idx" ON "Product"("lowestAsk");

-- Backfill: the cheapest ACTIVE listing of each product (NULL when none),
-- the same value refreshLowestAsk keeps current from then on.
UPDATE "Product" p
SET "lowestAsk" = (
  SELECT MIN(l."price") FROM "Listing" l
  WHERE l."productId" = p."id" AND l."status" = 'ACTIVE'
);
