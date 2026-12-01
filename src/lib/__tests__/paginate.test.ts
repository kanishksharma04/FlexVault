import { describe, it, expect } from "vitest";
import { DEFAULT_PAGE_SIZE, MAX_PAGE, MAX_PAGE_SIZE, pageCountFor, pageHref, pageWindow, parsePagination } from "../paginate";

describe("parsePagination", () => {
  it("defaults to page 1 of 50", () => {
    expect(DEFAULT_PAGE_SIZE).toBe(50);
    expect(parsePagination({})).toEqual({ page: 1, pageSize: 50, skip: 0, take: 50 });
  });

  it("reads page and pageSize, and turns them into skip and take", () => {
    expect(parsePagination({ page: "3", pageSize: "20" })).toEqual({ page: 3, pageSize: 20, skip: 40, take: 20 });
  });

  it.each([["0"], ["-2"], ["2.5"], ["abc"], ["1e3"], [" 2"], ["0x10"], [""], ["9999999999"]])(
    "falls back to the default for page=%j",
    (page) => {
      expect(parsePagination({ page }).page).toBe(1);
    }
  );

  it("ignores repeated params instead of guessing", () => {
    expect(parsePagination({ page: ["2", "3"], pageSize: ["10", "20"] })).toMatchObject({ page: 1, pageSize: 50 });
  });

  it("caps the page size and the page", () => {
    expect(parsePagination({ pageSize: "100000" }).pageSize).toBe(MAX_PAGE_SIZE);
    expect(parsePagination({ page: "999999" }).page).toBe(MAX_PAGE);
  });

  it("takes a different default and cap per page", () => {
    expect(parsePagination({}, { defaultPageSize: 20 }).pageSize).toBe(20);
    expect(parsePagination({ pageSize: "80" }, { maxPageSize: 60 }).pageSize).toBe(60);
  });
});

describe("pageCountFor", () => {
  it("rounds up, with at least one page", () => {
    expect(pageCountFor(0, 50)).toBe(1);
    expect(pageCountFor(50, 50)).toBe(1);
    expect(pageCountFor(51, 50)).toBe(2);
  });
});

describe("pageHref", () => {
  const path = "/dashboard/admin/users";

  it("keeps the admin search and other params", () => {
    expect(pageHref(path, { q: "rohan kumar", pageSize: "20", page: "1" }, 3)).toBe(`${path}?q=rohan+kumar&pageSize=20&page=3`);
  });

  it("drops page=1 so the first page has one URL", () => {
    expect(pageHref(path, { q: "x", page: "4" }, 1)).toBe(`${path}?q=x`);
    expect(pageHref(path, { page: "4" }, 1)).toBe(path);
  });

  it("escapes values and skips undefined ones", () => {
    expect(pageHref(path, { q: "a&b=c", sort: undefined }, 2)).toBe(`${path}?q=a%26b%3Dc&page=2`);
  });
});

describe("pageWindow", () => {
  it("lists every page when there are few", () => {
    expect(pageWindow(1, 1)).toEqual([1]);
    expect(pageWindow(2, 5)).toEqual([1, 2, 3, 4, 5]);
  });

  it("shows the ends and the pages around the current one, with gaps", () => {
    expect(pageWindow(10, 20)).toEqual([1, "ellipsis", 8, 9, 10, 11, 12, "ellipsis", 20]);
    expect(pageWindow(1, 20)).toEqual([1, 2, 3, "ellipsis", 20]);
    expect(pageWindow(20, 20)).toEqual([1, "ellipsis", 18, 19, 20]);
  });

  it("doesn't put a gap between neighbours", () => {
    expect(pageWindow(4, 20)).toEqual([1, 2, 3, 4, 5, 6, "ellipsis", 20]);
  });

  it("copes with a page past the end", () => {
    expect(pageWindow(30, 3)).toEqual([1, 2, 3]);
  });
});
