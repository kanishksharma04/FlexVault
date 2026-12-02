import { describe, it, expect, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { reportClientError } from "@/lib/report-client-error";
import GlobalError from "../global-error";
import RouteError from "../error";

vi.mock("@/lib/report-client-error", () => ({ reportClientError: vi.fn() }));
vi.mock("../globals.css", () => ({}));

describe("error boundaries", () => {
  it("global-error reports the error and offers a retry", () => {
    const reset = vi.fn();
    const err = Object.assign(new Error("layout failed"), { digest: "d1" });
    // global-error renders its own <html>; render it into the document.
    render(<GlobalError error={err} reset={reset} />, { container: document });
    expect(reportClientError).toHaveBeenCalledWith(err, "app/global-error");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(reset).toHaveBeenCalled();
  });

  it("the route error boundary reports through the same path", () => {
    const err = new Error("page failed");
    render(<RouteError error={err} reset={vi.fn()} />);
    expect(reportClientError).toHaveBeenCalledWith(err, "app/error");
  });
});
