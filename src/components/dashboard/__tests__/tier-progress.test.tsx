import { describe, it, expect, beforeEach } from "vitest";
import { render, screen, cleanup } from "@testing-library/react";
import { TierProgress } from "../tier-progress";

beforeEach(() => cleanup());

describe("TierProgress", () => {
  it("names the progress bar after the next tier and reports its value", () => {
    render(<TierProgress tier="BRONZE" salesCount={0} />);
    const bar = screen.getByRole("progressbar", { name: "Progress to SILVER tier" });
    expect(bar.getAttribute("aria-valuenow")).toBe("0");
    expect(bar.getAttribute("aria-valuemax")).toBe("100");
  });

  it("says when the top tier is reached", () => {
    render(<TierProgress tier="PLATINUM" salesCount={500} />);
    const bar = screen.getByRole("progressbar", { name: "Top tier reached" });
    expect(bar.getAttribute("aria-valuenow")).toBe("100");
  });
});
