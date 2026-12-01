import type { Prisma } from "@prisma/client";
import { db } from "@/lib/db";
import { pageCountFor, type PageRequest } from "@/lib/paginate";

export async function getAdminProducts(query: string | undefined, { skip, take, pageSize }: PageRequest) {
  const where: Prisma.ProductWhereInput = {
    archivedAt: null,
    ...(query ? { OR: [{ name: { contains: query, mode: "insensitive" } }, { brand: { contains: query, mode: "insensitive" } }] } : {}),
  };

  const [total, products] = await Promise.all([
    db.product.count({ where }),
    db.product.findMany({
      where,
      orderBy: [{ createdAt: "desc" }, { id: "asc" }],
      skip,
      take,
      include: { category: true, _count: { select: { listings: true } } },
    }),
  ]);

  return { products, total, pageCount: pageCountFor(total, pageSize) };
}
