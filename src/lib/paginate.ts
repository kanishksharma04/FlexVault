/** Rows per page when the URL doesn't say. */
export const DEFAULT_PAGE_SIZE = 50;
/** The most rows a URL can ask for, so ?pageSize=1000000 can't load a whole table. */
export const MAX_PAGE_SIZE = 200;
/** The furthest page a URL can ask for, so ?page=1e15 can't ask the database for a huge OFFSET. */
export const MAX_PAGE = 10_000;

type SearchParamValue = string | string[] | undefined;
export type SearchParams = Record<string, SearchParamValue>;

export type PageRequest = {
  page: number;
  pageSize: number;
  /** For Prisma's findMany. */
  skip: number;
  take: number;
};

/**
 * Read `page` and `pageSize` from a page's search params. Anything that isn't
 * a plain positive whole number ("2.5", "-1", "abc", "1e3", repeated keys)
 * falls back to the default, and both are capped.
 */
export function parsePagination(
  searchParams: SearchParams,
  { defaultPageSize = DEFAULT_PAGE_SIZE, maxPageSize = MAX_PAGE_SIZE }: { defaultPageSize?: number; maxPageSize?: number } = {}
): PageRequest {
  const page = Math.min(positiveInt(searchParams.page) ?? 1, MAX_PAGE);
  const pageSize = Math.min(positiveInt(searchParams.pageSize) ?? defaultPageSize, maxPageSize);
  return { page, pageSize, skip: (page - 1) * pageSize, take: pageSize };
}

function positiveInt(value: SearchParamValue): number | null {
  if (typeof value !== "string" || !/^\d{1,9}$/.test(value)) return null;
  const n = Number(value);
  return n >= 1 ? n : null;
}

/** At least one page, so "page 1 of 1" holds for an empty table. */
export function pageCountFor(total: number, pageSize: number): number {
  return Math.max(1, Math.ceil(total / pageSize));
}

/**
 * The link to `page` of `pathname`, keeping every other param (the admin
 * search `q`, a custom pageSize). Page 1 drops the `page` param.
 */
export function pageHref(pathname: string, searchParams: SearchParams, page: number): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(searchParams)) {
    if (key === "page" || value === undefined) continue;
    for (const v of Array.isArray(value) ? value : [value]) params.append(key, v);
  }
  if (page > 1) params.set("page", String(page));
  const query = params.toString();
  return query ? `${pathname}?${query}` : pathname;
}

/**
 * Which page numbers to show: the first, the last, and those within `radius`
 * of the current one, with "ellipsis" for each gap. 1 … 4 5 [6] 7 8 … 20.
 */
export function pageWindow(page: number, pageCount: number, radius = 2): Array<number | "ellipsis"> {
  const shown = new Set([1, pageCount]);
  const centre = Math.min(Math.max(page, 1), pageCount); // a page past the end centres on the last
  for (let p = centre - radius; p <= centre + radius; p++) {
    if (p >= 1 && p <= pageCount) shown.add(p);
  }
  const pages = [...shown].sort((a, b) => a - b);
  const out: Array<number | "ellipsis"> = [];
  pages.forEach((p, i) => {
    if (i > 0 && p - pages[i - 1] > 1) out.push("ellipsis");
    out.push(p);
  });
  return out;
}
