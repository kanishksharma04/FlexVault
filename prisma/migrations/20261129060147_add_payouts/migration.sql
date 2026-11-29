-- CreateEnum
CREATE TYPE "PayoutStatus" AS ENUM ('PENDING', 'PAID');

-- CreateTable
CREATE TABLE "Payout" (
    "id" TEXT NOT NULL,
    "orderId" TEXT NOT NULL,
    "sellerId" TEXT NOT NULL,
    "amount" INTEGER NOT NULL,
    "status" "PayoutStatus" NOT NULL DEFAULT 'PENDING',
    "dueAt" TIMESTAMP(3) NOT NULL,
    "paidAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Payout_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Payout_orderId_key" ON "Payout"("orderId");

-- CreateIndex
CREATE INDEX "Payout_sellerId_idx" ON "Payout"("sellerId");

-- CreateIndex
CREATE INDEX "Payout_status_idx" ON "Payout"("status");

-- AddForeignKey
ALTER TABLE "Payout" ADD CONSTRAINT "Payout_orderId_fkey" FOREIGN KEY ("orderId") REFERENCES "Order"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Payout" ADD CONSTRAINT "Payout_sellerId_fkey" FOREIGN KEY ("sellerId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- Backfill: one payout per order that was already DELIVERED before payouts
-- were recorded. The old payouts page showed every delivered order as
-- "Paid", so these start PAID to keep what sellers already saw.
--   amount = price - commission, rounded to whole paise like netPayout()
--   delivered at = the latest DELIVERED tracking event, else the order's updatedAt
--   dueAt = delivered at + the seller tier's payout days
--           (SELLER_TIER_PAYOUT_DAYS in src/lib/business/constants.ts)
INSERT INTO "Payout" ("id", "orderId", "sellerId", "amount", "status", "dueAt", "paidAt", "createdAt")
SELECT
    'backfill_' || o."id",
    o."id",
    l."sellerId",
    o."price" - ROUND((o."price" * o."commissionRate")::numeric)::integer,
    'PAID',
    d.delivered_at + make_interval(days => CASE u."sellerTier"
        WHEN 'PLATINUM' THEN 1
        WHEN 'GOLD' THEN 3
        WHEN 'SILVER' THEN 5
        ELSE 7
    END),
    d.delivered_at + make_interval(days => CASE u."sellerTier"
        WHEN 'PLATINUM' THEN 1
        WHEN 'GOLD' THEN 3
        WHEN 'SILVER' THEN 5
        ELSE 7
    END),
    CURRENT_TIMESTAMP
FROM "Order" o
JOIN "Listing" l ON l."id" = o."listingId"
JOIN "User" u ON u."id" = l."sellerId"
CROSS JOIN LATERAL (
    SELECT COALESCE(
        (SELECT MAX(((e ->> 'at')::timestamptz AT TIME ZONE 'UTC'))
           FROM unnest(o."trackingEvents") AS e
          WHERE e ->> 'status' = 'DELIVERED'),
        o."updatedAt"
    ) AS delivered_at
) d
WHERE o."status" = 'DELIVERED';
