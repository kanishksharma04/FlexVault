# Roadmap: the next major feature

Written 3 December 2026. Rules, prices and API terms change; recheck the sources at the end before
starting.

Flex Vault works end to end as a demo. Listings are authenticated, auctions settle, orders move
through a full lifecycle and payouts are recorded. But no money moves, nothing ships, and trend
scores only see activity on the site. This compares three candidates for the next major feature
and recommends one, with a plan in daily commits like this week's.

| | Real payments and shipping | A real trend engine | A per-size bid/ask order book |
|---|---|---|---|
| Unlocks | Real orders and real revenue | Scores that move before sales do | Instant buy and sell at a price per size |
| Depends on | A Razorpay account with Route approved, and a Shiprocket account | Access to outside data (approvals and contracts) | Real payments, so bids are backed by money |
| Biggest risk | Route eligibility, and the tax and consumer rules that come with real sales | Data access and terms of use | A thin book and unbacked bids |
| Rough size | 9 days of code, plus 1–2 weeks of account and legal lead time | 8–10 days, plus weeks to months waiting on data access | 10–12 days, after payments |

**Recommendation: real payments and shipping.** The reasons are in [Recommendation](#recommendation).

---

## 1. Real payments and shipping

Razorpay in test mode for payments, Route to split each payment between Flex Vault and its
sellers, and Shiprocket for labels, pickups and tracking.

### What it unlocks

- Orders that are paid for. Today `submitOrder` in `src/actions/checkout.ts` records an order and
  takes one off the listing's quantity (marking it `SOLD` at zero); nothing is charged.
- Payouts that pay out. Today `Payout` rows are marked paid by hand. With Route, each seller's
  share (price minus commission) is moved to their own linked account, held, and released when
  the payout falls due. Flex Vault never holds sellers' money in its own bank account.
- A multi-seller cart in one payment. Route splits one payment across several linked accounts.
- Refunds that refund. Cancelling or returning an order (`cancelPendingPayout` in
  `src/lib/business/delivery.ts`) refunds the buyer and reverses the seller's transfer.
- Delivery confirmed by the courier, not the buyer. Shiprocket tracking updates can move an order
  from `SHIPPED` to `DELIVERED`, which starts the payout clock (`onOrderDelivered`).
- Shipping labels and pickups, so sellers don't arrange couriers themselves.
- It is the base for the order book (section 3), whose bids need money behind them.

### The work

**Models (Prisma migrations)**
- `Payment`: provider, provider order and payment ids, amount in paise, status
  (created / captured / failed / refunded), and the orders it pays for.
- `OrderStatus.PENDING_PAYMENT` before `PLACED`, added to the move table in
  `src/lib/business/order-status.ts`. A listing is reserved while its order waits for payment and
  released after 15 minutes if payment doesn't arrive.
- `SellerPayoutAccount`: the seller's Razorpay linked account id, its status, and the last four
  digits of the bank account. Bank details and PAN go to Razorpay and are not stored here.
- `Payout` gains the Route transfer id and its settlement status.
- `Shipment`: Shiprocket order and shipment ids, AWB, courier, label URL, pickup status. The
  existing `Order.trackingEvents` holds the scans.
- `SellerPickupLocation`: the seller's pickup address, registered with Shiprocket.
- Tax fields per order: TCS and TDS amounts and the rates used, and the seller's GSTIN and PAN
  status.

**Server code**
- `src/lib/payments/`: a payment adapter with a `simulated` provider (today's behaviour, the
  default) and a `razorpay` provider, chosen by whether the Razorpay variables are set, like the
  email, upload and rate-limit adapters.
- `src/lib/shipping/`: a `manual` provider (today's tracking-number field) and a `shiprocket`
  provider. The Shiprocket token lasts about 10 days and has no refresh call, so it is cached and
  fetched again on a 401.
- Checkout: create the Razorpay order with one held transfer per seller, open Razorpay Checkout
  in the browser, then verify the returned signature on the server before the order becomes
  `PLACED`.
- `POST /api/webhooks/razorpay`: checks `X-Razorpay-Signature` (HMAC-SHA256 of the raw body) and
  handles captured, failed and refunded payments idempotently, for buyers who close the tab.
- `POST /api/webhooks/shiprocket`: Shiprocket signs nothing; it sends a fixed token in a header,
  compared in constant time. Deliveries time out after 5 seconds, are never retried, and can
  arrive twice or out of order. So the handler is idempotent, orders scans by their timestamp, and
  a daily poll (`GET /courier/track/awb/{awb}`) catches anything missed.
- Seller actions: register a payout account, add a pickup address, "ready to ship" (creates the
  Shiprocket order, assigns an AWB, requests a pickup). Like every action, these validate input,
  re-check the seller against the database and whitelist the fields they write.
- Admin: payments, failed webhooks, payout accounts awaiting activation, and a daily
  reconciliation of `Payment` and `Payout` rows against Razorpay.
- Auction wins: the winner pays from the order page within a deadline; if they don't, the order
  is cancelled and the listing goes back up.

**Pages**
- Checkout's payment step loads Razorpay Checkout. `src/lib/security-headers.ts` has to allow its
  script and frame origins, and nothing else.
- Seller hub: a payout account page and pickup addresses. Listings can't go live until the
  seller's payout account is active, but only when the Razorpay provider is on.
- Order pages: a tracking timeline for buyers, labels and pickup status for sellers.
- Checkout and product pages: the seller's name and location, the return and refund policy, and
  the grievance officer's contact details (see Risks).

**Environment variables**
- `RAZORPAY_KEY_ID`, `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET` (test keys first; the key id
  also reaches the browser).
- `SHIPROCKET_EMAIL`, `SHIPROCKET_PASSWORD` (a dedicated API user, not the panel login), and
  `SHIPROCKET_WEBHOOK_TOKEN`.
- Unset, the app keeps today's simulated payments and manual shipping, so local development, CI
  and the e2e suite need no accounts.

### Risks

- **Route eligibility could block going live.** Razorpay's Route page says that, under the RBI's
  September 2025 payment aggregator directions, Route needs domestic turnover above ₹40 lakh
  (from GSTR-3B) or export turnover above ₹5 lakh in FY25 or FY26. It also needs a written
  description of the use case, which Razorpay reviews in 5 to 7 business days, and no business
  category is exempt. A new marketplace may not qualify. Everything can be built and tested in
  test mode first, but going live depends on approval. If Route is refused, the fallback is not to
  collect payments into Flex Vault's own account and pay sellers from it: holding money for other
  people is what the RBI regulates as payment aggregation. Find another licensed provider's
  marketplace product instead.
- **The RBI payment aggregator directions (September 2025).** Using a licensed aggregator's
  marketplace product keeps Flex Vault out of aggregator licensing (which starts at ₹15 crore of
  net worth). Card data never touches the app: Razorpay Checkout collects it.
- **Consumer Protection (E-Commerce) Rules, 2020.** A marketplace has to show each seller's
  identity, contact details and location, get an undertaking from each seller that their details
  are true, show return, refund, exchange, warranty and delivery terms, and appoint a grievance
  officer whose name and contact details are on the site. Complaints have to be acknowledged within
  48 hours and resolved within a month.
- **GST tax collected at source (Section 52, CGST Act).** An e-commerce operator that collects
  payment for sellers' taxable supplies has to collect TCS on their net value: 0.5% in total since
  10 July 2024 (0.25% CGST plus 0.25% SGST, or 0.5% IGST). That means registering as an operator,
  filing GSTR-8 monthly, and knowing which sellers are GST-registered. Individuals reselling their
  own pairs may not be, which changes what applies.
- **Income tax TDS (Section 194-O).** The operator deducts 0.1% of the gross amount of each
  seller's sales (down from 1% on 1 October 2024), and more if the seller hasn't given a PAN. So
  collect PAN at payout-account setup.
- **The DPDP Act, 2023 and its Rules.** The Rules were notified in November 2025, and most
  obligations apply from May 2027. Bank details, PAN, addresses and order history are personal
  data. Store as little as possible (leave KYC with Razorpay), add a consent notice at sign-up, and
  support account export and deletion. That fits in the plan below.
- **Authenticity becomes a promise with money on it.** Counterfeit claims become refund and
  liability claims. Get the "verified" and certificate wording reviewed.
- **"Insurance" at checkout.** It is a 1.5% fee with no insurer behind it. With real money that
  either needs a partner insurer or a different name (for example "shipping protection" backed by
  the courier's own cover). Get legal advice before charging it.
- **Shiprocket has no sandbox.** Every API call acts on the live account and can charge its
  wallet. Tests mock the client; one real end-to-end shipment is the only live test.
- **Getting it wrong costs money.** Double charges, missed refunds and stuck transfers are real
  losses. The answers are idempotency keys, a reconciliation job, and alerts through the logger
  and Sentry.
- **Professional advice.** This section summarises public sources and is not legal or tax advice.
  Confirm it with a chartered accountant and a lawyer before going live.

### Size

About 9 days of code (36 commits, below). On top of that, 1–2 weeks of lead time that can run
alongside: Razorpay activation and Route review, a Shiprocket account with an API user, GST
registration as an operator, and legal review.

---

## 2. A real trend engine fed by outside signals

Today the daily recompute (`src/lib/business/trend-job.ts`) scores each product from its own
watchlist adds, bids, orders and disputes. This feature adds signals from outside the site, such
as search interest and social mentions.

### What it unlocks

- Scores that move before sales do. A product nobody has watchlisted yet can still be "hot", which
  fixes the cold start: with few users, today's scores are mostly noise.
- Better price suggestions (`/api/pricing-suggestion` blends in the trend score) and a more
  convincing Hype Feed and market page.
- Explanations ("search interest up 3× this week"), shown in `reasonSummary`.

### The work

- **Models:** `TrendSignal` (product, source, metric, value, observed at), `ProductAlias` (the
  search terms and hashtags that mean this product), and per-source weights alongside
  `TrendWeightConfig`.
- **Source adapters**, each optional and rate limited: the Google Trends API, Reddit, and (later)
  YouTube or Instagram, plus the release calendar from `Drop` data.
- **Jobs:** a fetch job per source, writing signals, and the existing recompute reading them.
  The Hobby plan runs each cron once a day, which is enough for daily signals.
- **Normalisation:** each source's scale mapped to 0–100, outliers capped, and a check that one
  viral post can't push a score to 100 (the same idea as the log scaling in
  `scaleMentionVelocity`).
- **Pages:** an admin view of each source's contribution per product, alias management, and a
  backtest page comparing past scores with later `PricePoint` moves.
- **Environment variables:** keys per source, for example `GOOGLE_TRENDS_API_KEY`,
  `REDDIT_CLIENT_ID` and `REDDIT_CLIENT_SECRET`.

### Risks

- **Access.** The Google Trends API has been an alpha open only to approved testers since July
  2025, with no general availability date. Reddit's Data API is free only for approved
  non-commercial use, and commercial use needs a contract with Reddit. A business marketplace is
  commercial. Scraping either breaks their terms. The engine could be built and have nothing to
  read.
- **Cost:** commercial data contracts are negotiated, with no public price list.
- **Quality and manipulation:** mentions can be bought. Signals need caps and a human override,
  which already exists.
- **Indian rules:** aggregate public data is low risk under the DPDP Act, but storing usernames
  or posts is not. Keep only counts. Presenting scores as investment advice for collectibles
  ("portfolio", "market") would invite scrutiny, so keep the wording about popularity, not
  returns.

### Size

8–10 days of code, after data access is granted, which could take weeks or months.

---

## 3. A per-size bid/ask order book

Buyers place standing bids for a product in a size, sellers place asks (listings), and a bid at
or above the lowest ask matches instantly. That is the model of the big sneaker exchanges.

### What it unlocks

- "Buy now" at the lowest ask and "sell now" at the highest bid, per size.
- Price discovery per size: a UK 9 and a UK 12 of the same shoe trade at different prices, and
  today `Product.lowestAsk` and `PricePoint` don't know sizes.
- Sellers see demand before they list.

### The work

- **Models:** a `BuyOffer` (product, size, amount, expiry, status), sizes normalised per category
  (UK/US/EU for sneakers, S–XXL for apparel) instead of today's free-text `Listing.size`, and
  `lowestAsk` and `PricePoint` per size.
- **Matching:** in one Serializable transaction, the same pattern as `placeBid` and
  `settleAuction`. A new ask matches the highest bid, and a new bid matches the lowest ask. Ties
  go to the earliest.
- **Actions:** place, edit and cancel a bid; sell now; buy now; an expiry job.
- **Pages:** a size picker with bid and ask ladders on the product page, "my bids" and "my asks"
  in the dashboards, and per-size market charts.
- **Authentication order:** today a listing is authenticated before it goes live. "Sell now" at
  a bid would need the reverse: sell first, then ship to Flex Vault to authenticate, then ship to
  the buyer. That is a new order flow.
- **Environment variables:** none new; it reuses payments.

### Risks

- **Bids with no money behind them** are a free option: anyone can post high bids and walk away.
  A real book needs a payment authorisation or a deposit per bid, so it needs section 1 first.
- **A thin book looks dead.** With few users, most sizes have no bids or asks.
- **Indian rules:** the E-Commerce Rules forbid a marketplace from manipulating prices, so the
  platform must not place its own bids or asks. Holding buyers' money against open bids is an
  aggregator question again, and goes through the payment provider. Language that sounds like a
  trading venue ("exchange", "invest") is best avoided.

### Size

10–12 days of code, after payments.

---

## Recommendation

**Build real payments and shipping first.**

- It is the only one of the three that turns the demo into something people can transact on, and
  the order book depends on it.
- Everything else in the app already assumes it: orders, payouts, refunds, disputes and the
  delivery clock are all built and tested, waiting for real money and real couriers.
- Its unknowns are paperwork with known timelines (Route review in 5–7 business days, GST
  registration), not data access that may never come. The trend engine's main input could stay
  out of reach indefinitely.
- It can be built completely in test mode, behind adapters that fall back to today's simulated
  behaviour, so nothing changes for users until the switch is flipped.

**Before day 1 (not code):**
1. Open a Razorpay account, use test keys, and apply for Route with the marketplace use case.
   Check the turnover rule early, because it may decide when this can go live.
2. Confirm in test mode that Route transfers can be held and later released, and note the exact
   call for releasing a held transfer.
3. Open a Shiprocket account and create an API user. Add a wallet balance for one real test
   shipment.
4. Talk to a CA about GST operator registration, TCS and 194-O, and to a lawyer about the seller
   terms, the authenticity guarantee and the "insurance" fee.

**The plan (4 commits a day, each with its tests, checks and e2e as this week):**

**Day 1: payment foundations**
1. Add a payment adapter with a simulated provider that keeps today's checkout
2. Add the Razorpay provider in test mode: orders, signature checks and startup checks
3. Add payments and a pending-payment order status
4. Reserve listings while payment is pending and release them after 15 minutes

**Day 2: paying at checkout**
1. Open Razorpay Checkout from the payment step, and allow it in the CSP
2. Confirm orders only after the payment signature checks out on the server
3. Add a signed Razorpay webhook for captured, failed and refunded payments
4. Keep the simulated provider for CI and e2e, and test the Razorpay path with a mocked API

**Day 3: seller payout accounts**
1. Add payout accounts and a seller form that sends bank and PAN details to Razorpay
2. Create Razorpay linked accounts and track their activation
3. Hold listings back from going live until the seller's payout account is active
4. Show payout accounts awaiting activation to admins

**Day 4: split payouts**
1. Transfer each seller's share on capture, held until the payout is due
2. Release held transfers when a payout falls due, replacing "mark paid"
3. Refund the buyer and reverse the transfer when an order is cancelled or returned
4. Reconcile payments and payouts with Razorpay daily and alert on mismatches

**Day 5: auctions, disclosures and receipts**
1. Let auction winners pay from the order page, and relist when they don't pay in time
2. Show the seller, return policy and grievance officer at checkout and on product pages
3. Send receipts with the seller's details and the price, commission and fee breakdown
4. Add an admin payments page with failed webhooks and refunds

**Day 6: shipping foundations**
1. Add a shipping adapter with a manual provider that keeps today's tracking number field
2. Add the Shiprocket client with a cached token that re-logs in on 401
3. Register seller pickup addresses with Shiprocket
4. Create the Shiprocket order, assign an AWB and request a pickup when the seller is ready to ship

**Day 7: tracking**
1. Add the Shiprocket webhook with a constant-time token check, idempotent and order-safe
2. Move orders to shipped and delivered from courier scans, and handle returns to origin
3. Poll tracking daily for shipments whose webhooks were missed
4. Show buyers a tracking timeline and sellers their labels and pickup status

**Day 8: tax and data rules**
1. Record TCS and TDS per order, with rates and effective dates in one place
2. Export monthly TCS and TDS reports for GSTR-8 and 194-O filing
3. Add the seller undertaking, the grievance officer page and complaint acknowledgement times
4. Add a consent notice at sign-up and account data export and deletion

**Day 9: going live**
1. Add a Razorpay test-mode smoke script for a full order, payout and refund
2. Write a payments and shipping runbook: keys, webhooks, refunds, reconciliation
3. Switch production to Razorpay only once Route is approved and the keys are live
4. Update the README: payments are real, and remove the simulated-payments limitation

After this, the order book (section 3) is the natural next step, and the trend engine can follow
whenever data access comes through.

---

## Sources

Read in December 2026.

- Razorpay Route: [overview and eligibility](https://razorpay.com/docs/payments/route/),
  [linked accounts](https://razorpay.com/docs/payments/route/linked-account.md),
  [transfers](https://razorpay.com/docs/api/payments/route/create-transfers-payments.md),
  [FAQs](https://razorpay.com/docs/payments/route/faqs.md),
  [test mode](https://razorpay.com/docs/payments/dashboard/test-mode/)
- Shiprocket API: [quickstart (no sandbox)](https://apidocs.shiprocket.in/guides/quickstart/),
  [authentication](https://apidocs.shiprocket.in/guides/authentication/),
  [webhooks](https://apidocs.shiprocket.in/guides/webhooks/)
- RBI: [Regulation of Payment Aggregators Directions, 2025](https://rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=12896)
- GST TCS rate cut (Notification 15/2024-Central Tax):
  [Mondaq](https://www.mondaq.com/india/sales-taxes-vat-gst/1516974/reduction-in-rate-of-gst-collected-by-the-e-commerce-operators),
  [Taxmann](https://www.taxmann.com/post/blog/ecos-to-collect-0-5-tcs-on-net-value-of-taxable-supplies-made-through-it-by-other-suppliers-notification/)
- Section 194-O: [Income Tax Department](https://www.incometaxindia.gov.in/w/section-194-o-5),
  [Inc42 on the Budget 2024 cut](https://inc42.com/buzz/budget-2024-tds-rate-for-ecommerce-operators-cut-to-0-1-from-1)
- Consumer Protection (E-Commerce) Rules, 2020:
  [text](https://taxguru.in/wp-content/uploads/2020/07/Consumer-Protection-E-Commerce-Rules-2020.pdf),
  [Khaitan & Co summary](https://khaitanco.com/sites/default/files/2020-08/Stricter%20Regulations%20on%20E-Commerce%20%E2%80%93%20The%20Consumer%20Protection%20(E-Commerce)%20Rules,%202020.pdf)
- DPDP Rules, 2025: [PIB backgrounder](https://pib.gov.in/PressReleasePage.aspx?PRID=2190655)
- Google Trends API alpha: [announcement](https://developers.google.com/search/blog/2025/07/trends-api),
  [early access](https://developers.google.com/search/apis/trends)
- Reddit Data API: [TechCrunch on the 2024 content policy](https://techcrunch.com/2024/05/09/reddit-locks-down-its-public-data-in-new-content-policy-says-use-now-requires-a-contract)
