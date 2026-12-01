import {
  Pagination,
  PaginationContent,
  PaginationEllipsis,
  PaginationItem,
  PaginationLink,
  PaginationNext,
  PaginationPrevious,
} from "@/components/ui/pagination";
import { pageHref, pageWindow, type SearchParams } from "@/lib/paginate";

type Props = {
  /** The admin page's path, e.g. "/dashboard/admin/users". */
  pathname: string;
  /** The page's search params, so links keep the search (`q`) and page size. */
  searchParams: SearchParams;
  page: number;
  pageCount: number;
};

/** Page links under an admin table. Renders nothing when everything fits on one page. */
export function AdminPagination({ pathname, searchParams, page, pageCount }: Props) {
  if (pageCount <= 1 && page <= 1) return null;
  const href = (p: number) => pageHref(pathname, searchParams, p);

  return (
    <Pagination>
      <PaginationContent>
        {page > 1 && (
          <PaginationItem>
            <PaginationPrevious href={href(Math.min(page - 1, pageCount))} />
          </PaginationItem>
        )}
        {pageWindow(page, pageCount).map((p, i) =>
          p === "ellipsis" ? (
            <PaginationItem key={`gap-${i}`}>
              <PaginationEllipsis />
            </PaginationItem>
          ) : (
            <PaginationItem key={p}>
              <PaginationLink href={href(p)} isActive={p === page}>
                {p}
              </PaginationLink>
            </PaginationItem>
          )
        )}
        {page < pageCount && (
          <PaginationItem>
            <PaginationNext href={href(page + 1)} />
          </PaginationItem>
        )}
      </PaginationContent>
    </Pagination>
  );
}

/** "Showing 51–100 of 734 users", or "No users" for an empty table. */
export function PageSummary({ total, page, pageSize, noun }: { total: number; page: number; pageSize: number; noun: string }) {
  const first = (page - 1) * pageSize + 1;
  const last = Math.min(page * pageSize, total);
  return (
    <p className="font-mono text-xs text-muted-foreground">
      {total === 0
        ? `No ${noun}`
        : first > total
        ? `No ${noun} on this page (${total} in total)`
        : `Showing ${first}–${last} of ${total} ${noun}`}
    </p>
  );
}
