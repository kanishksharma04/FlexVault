import { formatINR } from "@/lib/money";

const ACCENT = "#c6f135";
const INK = "#0a0a0b";
const MUTED = "#8a8a85";

const SITE_URL = "https://flex-vault.vercel.app";

function layout(preheader: string, body: string): string {
  return `<div style="background:#f2f2ee;padding:32px 16px;font-family:ui-monospace,Menlo,monospace;color:${INK}">
  <div style="max-width:480px;margin:0 auto;background:#fff;border:1px solid #e5e5e0">
    <div style="background:${INK};color:${ACCENT};padding:20px 24px;font-size:14px;letter-spacing:0.1em;font-weight:700">
      FLEX VAULT
    </div>
    <div style="padding:24px">${body}</div>
    <div style="padding:16px 24px;border-top:1px solid #e5e5e0;color:${MUTED};font-size:11px">
      ${preheader}
    </div>
  </div>
</div>`;
}

/**
 * Escape text for HTML element content and quoted attribute values. Names,
 * product names and reviewer notes are user-supplied, and some of these
 * emails go to *other* users (e.g. outbid notices), so nothing dynamic may
 * reach the markup unescaped.
 */
export function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Subjects are plain text: collapse line breaks so nothing can spill into extra header lines. */
function subjectLine(value: string): string {
  return value.replace(/[\r\n]+/g, " ").replace(/\s{2,}/g, " ").trim();
}

/** `paise` is an integer amount in paise. */
function money(paise: number): string {
  return escapeHtml(formatINR(paise));
}

export function orderConfirmationEmail(params: {
  buyerName: string;
  items: { productName: string; price: number }[];
  total: number;
}): { subject: string; html: string } {
  const rows = params.items
    .map(
      (item) =>
        `<tr><td style="padding:6px 0;font-size:13px">${escapeHtml(item.productName)}</td><td style="padding:6px 0;text-align:right;font-size:13px">${money(item.price)}</td></tr>`
    )
    .join("");

  return {
    subject: subjectLine(
      `Order locked in — ${params.items.length} item${params.items.length === 1 ? "" : "s"} sent to the vault`
    ),
    html: layout(
      "This is a simulated order confirmation from the Flex Vault demo — no real payment was processed.",
      `<p style="font-size:15px;margin:0 0 16px">Hey ${escapeHtml(params.buyerName)},</p>
       <p style="font-size:13px;color:${MUTED};margin:0 0 16px">Your order is placed and every item is headed to authentication before it ships.</p>
       <table style="width:100%;border-collapse:collapse;margin-bottom:12px">${rows}</table>
       <table style="width:100%;border-top:1px solid #e5e5e0;padding-top:8px">
         <tr><td style="font-size:13px;font-weight:700">Total</td><td style="text-align:right;font-size:13px;font-weight:700;color:#6b8f00">${money(params.total)}</td></tr>
       </table>
       <p style="margin-top:20px"><a href="${SITE_URL}/dashboard/buyer/orders" style="color:${INK};font-size:12px;text-decoration:underline">Track your order →</a></p>`
    ),
  };
}

export function outbidEmail(params: { bidderName: string; productName: string; newTopBid: number; productSlug: string }): {
  subject: string;
  html: string;
} {
  return {
    subject: subjectLine(`You've been outbid on ${params.productName}`),
    html: layout(
      "This is a simulated bidding notification from the Flex Vault demo.",
      `<p style="font-size:15px;margin:0 0 16px">Hey ${escapeHtml(params.bidderName)},</p>
       <p style="font-size:13px;color:${MUTED};margin:0 0 16px">
         Someone just placed a higher bid on <strong style="color:${INK}">${escapeHtml(params.productName)}</strong>.
         The new top bid is ${money(params.newTopBid)}.
       </p>
       <p><a href="${SITE_URL}/product/${escapeHtml(encodeURIComponent(params.productSlug))}" style="color:${INK};font-size:12px;text-decoration:underline">Place a new bid →</a></p>`
    ),
  };
}

export function auctionWonEmail(params: {
  winnerName: string;
  productName: string;
  /** Winning bid in paise. */
  amount: number;
  /** True when the winner has no saved address yet, so the order can't ship. */
  needsAddress: boolean;
}): { subject: string; html: string } {
  return {
    subject: subjectLine(`You won the auction for ${params.productName}`),
    html: layout(
      "This is a simulated auction notification from the Flex Vault demo.",
      `<p style="font-size:15px;margin:0 0 16px">Hey ${escapeHtml(params.winnerName)},</p>
       <p style="font-size:13px;color:${MUTED};margin:0 0 16px">
         Your bid of ${money(params.amount)} won <strong style="color:${INK}">${escapeHtml(params.productName)}</strong>.
         We've created your order and the payment is held in escrow until it's delivered.
       </p>
       ${
         params.needsAddress
           ? `<p style="font-size:13px;color:${INK};border-left:2px solid ${ACCENT};padding-left:10px;margin:0 0 16px">
         Add a shipping address to your order so the seller can send it.
       </p>`
           : ""
       }
       <p><a href="${SITE_URL}/dashboard/buyer/orders" style="color:${INK};font-size:12px;text-decoration:underline">${params.needsAddress ? "Add your address →" : "View your order →"}</a></p>`
    ),
  };
}

export function authenticationDecisionEmail(params: {
  sellerName: string;
  productName: string;
  decision: "APPROVED" | "REJECTED";
  notes: string;
}): { subject: string; html: string } {
  const approved = params.decision === "APPROVED";
  return {
    subject: subjectLine(
      approved
        ? `${params.productName} passed authentication`
        : `${params.productName} was rejected during authentication`
    ),
    html: layout(
      "This is a simulated authentication decision from the Flex Vault demo.",
      `<p style="font-size:15px;margin:0 0 16px">Hey ${escapeHtml(params.sellerName)},</p>
       <p style="font-size:13px;color:${MUTED};margin:0 0 12px">
         Your listing for <strong style="color:${INK}">${escapeHtml(params.productName)}</strong> was
         <strong style="color:${approved ? "#6b8f00" : "#c0392b"}">${approved ? "approved" : "rejected"}</strong>
         by our authentication team${approved ? " and is now live." : "."}
       </p>
       ${params.notes ? `<p style="font-size:13px;color:${MUTED};border-left:2px solid ${approved ? ACCENT : "#c0392b"};padding-left:10px">${escapeHtml(params.notes)}</p>` : ""}
       <p style="margin-top:16px"><a href="${SITE_URL}/dashboard/seller/listings" style="color:${INK};font-size:12px;text-decoration:underline">View your listings →</a></p>`
    ),
  };
}

/** Link to a page that takes a one-time `token` query parameter. */
function tokenLink(path: string, token: string): string {
  return `${SITE_URL}${path}?token=${encodeURIComponent(token)}`;
}

export function passwordResetEmail(params: { name: string; token: string }): { subject: string; html: string } {
  const url = escapeHtml(tokenLink("/reset-password", params.token));
  return {
    subject: "Reset your Flex Vault password",
    html: layout(
      "If you didn't ask to reset your password, you can ignore this email; your password stays the same.",
      `<p style="font-size:15px;margin:0 0 16px">Hey ${escapeHtml(params.name)},</p>
       <p style="font-size:13px;color:${MUTED};margin:0 0 16px">
         Someone asked to reset the password for your Flex Vault account. The link works once, for the next hour.
       </p>
       <p><a href="${url}" style="display:inline-block;background:${INK};color:${ACCENT};padding:10px 16px;font-size:12px;text-decoration:none;letter-spacing:0.08em">RESET PASSWORD →</a></p>
       <p style="font-size:11px;color:${MUTED};word-break:break-all;margin:16px 0 0">${url}</p>`
    ),
  };
}

export function verifyEmailEmail(params: { name: string; token: string }): { subject: string; html: string } {
  const url = escapeHtml(tokenLink("/verify-email", params.token));
  return {
    subject: "Verify your Flex Vault email",
    html: layout(
      "You're getting this because this address was used to sign up for Flex Vault.",
      `<p style="font-size:15px;margin:0 0 16px">Hey ${escapeHtml(params.name)},</p>
       <p style="font-size:13px;color:${MUTED};margin:0 0 16px">
         Confirm this is your email to start buying, bidding and selling. The link works for 24 hours.
       </p>
       <p><a href="${url}" style="display:inline-block;background:${INK};color:${ACCENT};padding:10px 16px;font-size:12px;text-decoration:none;letter-spacing:0.08em">VERIFY EMAIL →</a></p>
       <p style="font-size:11px;color:${MUTED};word-break:break-all;margin:16px 0 0">${url}</p>`
    ),
  };
}

/** A message from the public contact form, for the support inbox. */
export function contactMessageEmail(params: { name: string; email: string; message: string }): { subject: string; html: string } {
  const message = escapeHtml(params.message).replace(/\r?\n/g, "<br>");
  return {
    subject: subjectLine(`Contact form: ${params.name}`),
    html: layout(
      "Sent from the contact form on Flex Vault. Reply to this email to answer the sender.",
      `<p style="font-size:13px;margin:0 0 4px"><strong>${escapeHtml(params.name)}</strong></p>
       <p style="font-size:12px;color:${MUTED};margin:0 0 16px">${escapeHtml(params.email)}</p>
       <p style="font-size:13px;line-height:1.6;margin:0">${message}</p>`
    ),
  };
}
