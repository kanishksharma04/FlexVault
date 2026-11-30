import { describe, it, expect } from "vitest";
import { escapeHtml, orderConfirmationEmail, outbidEmail, authenticationDecisionEmail, auctionWonEmail, passwordResetEmail, verifyEmailEmail } from "../email-templates";

// Signup names are free text, and outbid emails go to *other* users, so a
// name like this must never reach someone's inbox as live markup.
const MALICIOUS_NAME = `<a href="https://evil.example/phish">Claim your refund</a>`;
const ESCAPED_NAME = "&lt;a href=&quot;https://evil.example/phish&quot;&gt;Claim your refund&lt;/a&gt;";

const MALICIOUS_NOTE = `<img src=x onerror="alert('x')"> & <script>steal()</script>`;
const ESCAPED_NOTE = "&lt;img src=x onerror=&quot;alert(&#39;x&#39;)&quot;&gt; &amp; &lt;script&gt;steal()&lt;/script&gt;";

describe("escapeHtml", () => {
  it("escapes & < > \" and '", () => {
    expect(escapeHtml(`& < > " '`)).toBe("&amp; &lt; &gt; &quot; &#39;");
  });

  it("escapes & first so entities aren't double-decoded", () => {
    expect(escapeHtml("&lt;")).toBe("&amp;lt;");
  });
});

describe("email templates", () => {
  it("escapes a malicious bidder name and product name in outbid emails", () => {
    const { html } = outbidEmail({
      bidderName: MALICIOUS_NAME,
      productName: "<b>Dunk</b>",
      newTopBid: 12000,
      productSlug: "nike-dunk",
    });

    expect(html).toContain(`Hey ${ESCAPED_NAME},`);
    expect(html).toContain("&lt;b&gt;Dunk&lt;/b&gt;");
    expect(html).not.toContain("evil.example/phish\"");
    expect(html).not.toContain("<b>Dunk</b>");
  });

  it("URL-encodes the product slug in links", () => {
    const { html } = outbidEmail({
      bidderName: "Asha",
      productName: "Dunk",
      newTopBid: 12000,
      productSlug: `x" onmouseover="alert(1)`,
    });

    expect(html).toContain('href="https://flex-vault.vercel.app/product/x%22%20onmouseover%3D%22alert(1)"');
    expect(html).not.toContain('onmouseover="');
  });

  it("escapes a malicious reviewer note and seller name in authentication decisions", () => {
    const { html } = authenticationDecisionEmail({
      sellerName: MALICIOUS_NAME,
      productName: "Dunk",
      decision: "REJECTED",
      notes: MALICIOUS_NOTE,
    });

    expect(html).toContain(ESCAPED_NAME);
    expect(html).toContain(ESCAPED_NOTE);
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
  });

  it("escapes the buyer name and product names in order confirmations", () => {
    const { html } = orderConfirmationEmail({
      buyerName: MALICIOUS_NAME,
      items: [{ productName: "<script>x()</script>", price: 5000 }],
      total: 5000,
    });

    expect(html).toContain(ESCAPED_NAME);
    expect(html).toContain("&lt;script&gt;x()&lt;/script&gt;");
    expect(html).not.toContain("<script>");
  });

  it("strips line breaks from subjects", () => {
    const productName = "Dunk\r\nBcc: victim@example.com\nX-Injected: 1";

    for (const { subject } of [
      outbidEmail({ bidderName: "Asha", productName, newTopBid: 1, productSlug: "dunk" }),
      authenticationDecisionEmail({ sellerName: "Asha", productName, decision: "APPROVED", notes: "" }),
      authenticationDecisionEmail({ sellerName: "Asha", productName, decision: "REJECTED", notes: "fake" }),
    ]) {
      expect(subject).not.toMatch(/[\r\n]/);
    }
    expect(outbidEmail({ bidderName: "Asha", productName, newTopBid: 1, productSlug: "dunk" }).subject).toBe(
      "You've been outbid on Dunk Bcc: victim@example.com X-Injected: 1"
    );
  });

  it("leaves ordinary text readable", () => {
    const { html, subject } = authenticationDecisionEmail({
      sellerName: "Asha",
      productName: "Air Jordan 1 Retro",
      decision: "APPROVED",
      notes: "Stitching checks out",
    });

    expect(subject).toBe("Air Jordan 1 Retro passed authentication");
    expect(html).toContain("Hey Asha,");
    expect(html).toContain("Air Jordan 1 Retro");
    expect(html).toContain("Stitching checks out");
  });

  it("formats amounts given in paise", () => {
    const { html } = orderConfirmationEmail({
      buyerName: "Asha",
      items: [{ productName: "Dunk", price: 1_299_900 }],
      total: 1_319_399,
    });
    const outbid = outbidEmail({ bidderName: "Asha", productName: "Dunk", newTopBid: 640_050, productSlug: "dunk" });

    expect(html).toContain("₹12,999<");
    expect(html).toContain("₹13,193.99<");
    expect(outbid.html).toContain("₹6,400.5");
  });
});

describe("auctionWonEmail", () => {
  it("escapes the winner and product names and formats the bid", () => {
    const { subject, html } = auctionWonEmail({
      winnerName: MALICIOUS_NAME,
      productName: `Racer <b>GT</b>\nBcc: x@evil.example`,
      amount: 1_500_000,
      needsAddress: false,
    });
    expect(html).toContain(ESCAPED_NAME);
    expect(html).not.toContain("<b>GT</b>");
    expect(html).toContain("Racer &lt;b&gt;GT&lt;/b&gt;");
    expect(html).toContain("₹15,000");
    expect(subject).not.toMatch(/[\r\n]/);
    expect(html).not.toContain("Add a shipping address");
    expect(html).toContain("View your order");
  });

  it("asks for an address when the winner has none", () => {
    const { html } = auctionWonEmail({ winnerName: "Asha", productName: "Racer", amount: 100, needsAddress: true });
    expect(html).toContain("Add a shipping address");
    expect(html).toContain("/dashboard/buyer/orders");
  });
});

describe.each([
  ["passwordResetEmail", passwordResetEmail, "/reset-password"],
  ["verifyEmailEmail", verifyEmailEmail, "/verify-email"],
] as const)("%s", (_name, template, path) => {
  it("links to the page with the token and escapes the name", () => {
    const { html } = template({ name: `<img src=x onerror="alert(1)">`, token: "abc_DEF-123" });
    expect(html).toContain(`https://flex-vault.vercel.app${path}?token=abc_DEF-123`);
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
    expect(html).not.toContain("<img");
  });

  it("can't break out of the link with a crafted token", () => {
    const { html } = template({ name: "A", token: `"><script>x</script>` });
    expect(html).not.toContain("<script>");
    expect(html).toContain(`?token=%22%3E%3Cscript%3Ex%3C%2Fscript%3E`);
  });
});
