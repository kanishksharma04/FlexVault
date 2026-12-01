import { db } from "@/lib/db";

export async function getBuyerOrders(userId: string) {
  return db.order.findMany({
    where: { buyerId: userId },
    orderBy: { createdAt: "desc" },
    include: {
      listing: {
        include: {
          product: true,
          seller: { select: { name: true, sellerTier: true } },
          authenticationRecord: true,
        },
      },
      address: true,
      reviews: true,
    },
  });
}

export async function getBuyerVaultItems(userId: string) {
  return db.order.findMany({
    where: { buyerId: userId, status: "DELIVERED" },
    orderBy: { createdAt: "desc" },
    include: {
      listing: { include: { product: true, authenticationRecord: true } },
    },
  });
}

export async function getBuyerPortfolio(userId: string) {
  const orders = await db.order.findMany({
    where: { buyerId: userId, status: "DELIVERED" },
    orderBy: { createdAt: "desc" },
    include: {
      listing: {
        include: {
          product: {
            include: {
              priceHistory: { orderBy: { recordedAt: "desc" }, take: 1 },
              listings: { where: { status: "ACTIVE" }, orderBy: { price: "asc" }, take: 1 },
            },
          },
        },
      },
    },
  });

  const holdings = orders.map((order) => {
    const product = order.listing.product;
    const costBasis = order.price;
    const currentPrice = product.priceHistory[0]?.price ?? product.listings[0]?.price ?? costBasis;
    // All amounts are integer paise, so sums and differences stay exact.
    const pnlAbs = currentPrice - costBasis;
    const pnlPercent = costBasis === 0 ? 0 : Math.round((pnlAbs / costBasis) * 1000) / 10;
    return { orderId: order.id, product, purchasedAt: order.createdAt, costBasis, currentPrice, pnlAbs, pnlPercent };
  });

  const totalInvested = holdings.reduce((sum, h) => sum + h.costBasis, 0);
  const totalCurrentValue = holdings.reduce((sum, h) => sum + h.currentPrice, 0);
  const totalPnlAbs = totalCurrentValue - totalInvested;
  const totalPnlPercent = totalInvested === 0 ? 0 : Math.round((totalPnlAbs / totalInvested) * 1000) / 10;

  return { holdings, totalInvested, totalCurrentValue, totalPnlAbs, totalPnlPercent };
}

export async function getBuyerWatchlist(userId: string) {
  return db.watchlistItem.findMany({
    where: { userId },
    orderBy: { createdAt: "desc" },
    include: {
      product: {
        include: {
          listings: { where: { status: "ACTIVE" }, orderBy: { price: "asc" }, take: 1 },
          trendHistory: { orderBy: { calculatedAt: "desc" }, take: 1 },
          _count: { select: { listings: { where: { status: "ACTIVE" } } } },
        },
      },
    },
  });
}

export async function getBuyerBids(userId: string) {
  return db.bid.findMany({
    where: { bidderId: userId },
    orderBy: { createdAt: "desc" },
    include: {
      listing: { include: { product: true, bids: { orderBy: { amount: "desc" }, take: 1 } } },
    },
  });
}

export async function getBuyerStats(userId: string) {
  const [orderCount, activeBids, watchlistCount, vaultCount] = await Promise.all([
    db.order.count({ where: { buyerId: userId } }),
    db.bid.count({ where: { bidderId: userId, status: "ACTIVE" } }),
    db.watchlistItem.count({ where: { userId } }),
    db.order.count({ where: { buyerId: userId, status: "DELIVERED" } }),
  ]);
  return { orderCount, activeBids, watchlistCount, vaultCount };
}
