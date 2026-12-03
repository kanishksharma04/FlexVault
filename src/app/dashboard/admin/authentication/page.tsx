import { ShieldCheck } from "lucide-react";
import { getAuthQueue } from "@/lib/queries/admin";
import { EmptyState } from "@/components/vault/empty-state";
import { AuthQueueCard } from "@/components/admin/auth-queue-card";
import { AdminPagination, PageSummary } from "@/components/admin/admin-pagination";
import { requirePageRole } from "@/lib/auth-guards";
import { pageCountFor, parsePagination, type SearchParams } from "@/lib/paginate";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Authentication queue" };

type Props = { searchParams: Promise<SearchParams> };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function AuthQueuePage({ searchParams }: Props) {
  await requirePageRole("ADMIN", "AUTHENTICATOR");
  const sp = await searchParams;
  const { page, pageSize, skip, take } = parsePagination(sp);
  const { total, entries } = await getAuthQueue({ skip, take });

  if (total === 0) {
    return <EmptyState icon={ShieldCheck} title="QUEUE CLEAR" description="No listings waiting on authentication." />;
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="font-mono text-xs text-muted-foreground">{total} item{total === 1 ? "" : "s"} awaiting review</p>
      <PageSummary total={total} page={page} pageSize={pageSize} noun="items" />
      {entries.map((entry) => (
        <AuthQueueCard key={entry.id} entry={entry} />
      ))}
      <AdminPagination
        pathname="/dashboard/admin/authentication"
        searchParams={sp}
        page={page}
        pageCount={pageCountFor(total, pageSize)}
      />
    </div>
  );
}
