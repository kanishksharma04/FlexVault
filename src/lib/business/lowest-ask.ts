import type { Prisma } from "@prisma/client";
import { db } from "@/lib/db";

type Client = Prisma.TransactionClient | typeof db;

/**
 * Recompute Product.lowestAsk (the cheapest ACTIVE listing's price in paise,
 * or NULL when nothing is on sale) for one product. Browse sorts by this
 * column, so call it after any write that can change which listings are
 * ACTIVE or what they cost: creating, approving or rejecting, editing,
 * archiving, selling out, settling and restocking a listing.
 *
 * Pass the transaction when there is one, so it sees that transaction's own
 * writes and commits with them. One statement, so the value written is the
 * minimum as of a single snapshot rather than a read followed by a write.
 */
export async function refreshLowestAsk(productId: string, client: Client = db): Promise<void> {
  await client.$executeRaw`
    UPDATE "Product"
    SET "lowestAsk" = (
      SELECT MIN("price") FROM "Listing"
      WHERE "productId" = ${productId} AND "status" = 'ACTIVE'
    )
    WHERE "id" = ${productId}`;
}
