-- Store money as integer paise (1 rupee = 100 paise) instead of floating-point
-- rupees. Existing rows are converted in place: rupees * 100, rounded to the
-- nearest paisa. Commission rates stay DOUBLE PRECISION (they're fractions).

-- AlterTable
ALTER TABLE "Listing" ALTER COLUMN "price" SET DATA TYPE INTEGER USING ROUND("price" * 100);

-- AlterTable
ALTER TABLE "Bid" ALTER COLUMN "amount" SET DATA TYPE INTEGER USING ROUND("amount" * 100);

-- AlterTable
ALTER TABLE "Order" ALTER COLUMN "price" SET DATA TYPE INTEGER USING ROUND("price" * 100);
ALTER TABLE "Order" ALTER COLUMN "insuranceFee" DROP DEFAULT;
ALTER TABLE "Order" ALTER COLUMN "insuranceFee" SET DATA TYPE INTEGER USING ROUND("insuranceFee" * 100);
ALTER TABLE "Order" ALTER COLUMN "insuranceFee" SET DEFAULT 0;

-- AlterTable
ALTER TABLE "PricePoint" ALTER COLUMN "price" SET DATA TYPE INTEGER USING ROUND("price" * 100);
