<div align="center">

# Flex Vault

**Drip. Verified. Delivered.**

### 🔗 [flex-vault.vercel.app](https://flex-vault.vercel.app)

[![CI](https://github.com/kanishksharma04/FlexVault/actions/workflows/ci.yml/badge.svg)](https://github.com/kanishksharma04/FlexVault/actions/workflows/ci.yml)
[![Next.js](https://img.shields.io/badge/Next.js-16-black?logo=next.js)](https://nextjs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-blue?logo=typescript)](https://www.typescriptlang.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

</div>

Flex Vault is India's authenticated marketplace for hype culture — sneakers, streetwear, diecast
collectibles, watches, and accessories. It's a full-stack web app where every item is checked by a
human before it's allowed to sell, sellers earn better rates the more they sell, and prices are
guided by how "trending" an item currently is.

---

## Table of Contents

- [Overview](#overview)
- [Core Features](#core-features)
- [How It's Built (Architecture)](#how-its-built-architecture)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Environment Variables](#environment-variables)
- [Database](#database)
- [Available Scripts](#available-scripts)
- [Authentication Flow](#authentication-flow)
- [API Routes](#api-routes)
- [Business Logic](#business-logic)
- [SEO](#seo)
- [Testing](#testing)
- [Security](#security)
- [Deployment](#deployment)
- [Upgrades to Watch](#upgrades-to-watch)
- [Design Decisions & Philosophy](#design-decisions--philosophy)
- [Known Limitations](#known-limitations)
- [Future Improvements](#future-improvements)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Contributing](#contributing)
- [License](#license)
- [Acknowledgements](#acknowledgements)

---

## Overview

Think of platforms like StockX, Grailed, or Chrono24 — marketplaces where every item is inspected
and verified before it's sold, so buyers can trust what they're getting. Flex Vault simulates that
same model, but for the Indian market: every listing goes through a human "authentication queue"
before it goes live, sellers move up commission tiers the more they sell, and prices are guided by
a live "trend score" that tracks how much buzz an item is currently getting.

It's built as a single Next.js application — there's no separate backend server or API to keep in
sync. All the logic for reading and writing data lives in the same codebase as the pages themselves.
Four types of users share this one app: **buyers**, **sellers**, **admins**, and
**authenticators** (the people who inspect and approve listings). Each role sees a different
dashboard, and the server checks every request to make sure a user is only allowed to see or change
what their role permits.

## Core Features

| Area | What it does |
|---|---|
| **Browse & search** | Filter and sort products by category, brand, size, condition, price, or trend score |
| **Product page** | Photo gallery, every active listing for that product, a live "trend" gauge, a preview of the authentication certificate, and similar items |
| **Cart & checkout** | Add multiple listings to a cart (saved in your browser), then check out in a 3-step flow (shipping → payment → review). Prices, commission, and insurance are all recalculated on the server so nothing can be tampered with from the browser |
| **Selling** | A 6-step guided flow for listing an item, with an automatic price suggestion (based on recent sales and current trend) and photo upload with server-side checks that the files are really images |
| **Bidding** | Live auctions. The database guarantees two people can't both "win" the same bid at the same instant |
| **Auctions settle themselves** | When an auction ends, the highest bid wins (the earlier bid wins a tie), every other bid is marked lost, and the winner gets an order to add a shipping address to. An auction with no bids is archived. Settling runs from a daily cron and whenever someone opens the product page, so an ended auction never waits for the cron |
| **Order lifecycle** | Orders move `PLACED` → `AUTHENTICATED` → `SHIPPED` → `DELIVERED`. Admins authenticate or cancel, the seller marks the order shipped (with an optional tracking number), and the buyer confirms delivery. The buyer can open a dispute on a shipped order, or on a delivered one within 7 days; an admin resolves it as delivered or returned |
| **Payouts** | Confirming delivery records the seller's payout (price minus their commission), due after their tier's payout period (7 days for Bronze down to 1 for Platinum). Admins mark payouts paid from `/dashboard/admin/payouts`; a dispute holds the payout and a return cancels it. Delivered sales also move the seller up a tier once they pass the next threshold |
| **Authentication queue** | Every new listing starts as "pending" until an admin or authenticator reviews it — approving it (which issues a certificate + QR code) or rejecting it with a reason |
| **Certificate check** | The QR code on a certificate opens `/verify/<listingId>?cert=<code>`, a public page that says whether the code matches the certificate on record for that listing |
| **Accounts** | Sign-up sends an email verification link (valid for a day; a banner offers to resend it). "Forgot password" emails a reset link valid for an hour; using it changes the password and signs the account out everywhere |
| **Notifications** | Placing an order, getting outbid, and an authentication decision each send an email — to your console in local dev, or for real once Resend is connected |
| **Seller tiers & Pro membership** | Sellers move from Bronze to Platinum as they sell more, unlocking lower fees and faster payouts. "Pro" membership takes another 2 percentage points off the commission rate (a demo: joining is free, see [Known Limitations](#known-limitations)) |
| **Live market** | `/market` shows each product's price move over the last 7 days, from the prices real sales and settled auctions recorded, bucketed by calendar day in India time |
| **Trend intelligence** | Each product's trend score is recomputed daily from the last week's marketplace activity (watchlist adds, bids, orders and disputes, compared with the week before) and shown across the site and in a public "Hype Feed". Admins can tune the weights, override a score, or recompute on demand |
| **Dashboards** | A different dashboard for each role — buyers see orders/wishlist/bids, sellers see their listings/orders/payouts, admins see everything plus the authentication queue, orders, disputes and payouts |
| **Editorial** | A simple blog that admins can write and publish articles to |
| **Light & dark mode** | A theme toggle in the header (and mobile menu) switches the whole site between a light and a dark color scheme. Your choice is remembered on your next visit |

## How It's Built (Architecture)

```
┌─────────────────────────────────────────────────────────────────┐
│                      Next.js App Router                          │
│                                                                    │
│  Server Components  ──►  Prisma (database toolkit)  ──►  PostgreSQL │
│         │                                                          │
│         ├──  Server Actions  ──►  Prisma  ──►  PostgreSQL          │
│         │        (every write: checkout, bids, admin edits, etc.)  │
│         │                                                          │
│         └──  API routes (/api/*)  ──►  Prisma / Upstash            │
│                  (search, price suggestions, uploads, crons)        │
│                                                                     │
│  src/proxy.ts  ──►  quick "are you allowed here?" redirect (UX only)│
│  Auth.js (login sessions)  ──►  Prisma                             │
└─────────────────────────────────────────────────────────────────┘
```

A quick explanation of the unusual terms above:

- **Server Component** — a React component that runs on the server and never sends its code to the
  browser. It's how most pages fetch and display data.
- **Server Action** — a regular-looking function that actually runs on the server, not in the
  browser. Forms call these directly to save data, instead of the app talking to a separate API.

There's no separate system for saving data on the client side (no Redux, no calls to a REST API for
writes). Forms call Server Actions directly. The only place the app fetches data from the client
side is for things that need to feel instant while typing — live search, price suggestions while
listing an item, and a product picker.

**Caching:** the app runs with Cache Components (`cacheComponents` in `next.config.ts`). Public
pages (home, browse, product, trend, market, blog, drops and the marketing pages) are prerendered
from cached reads in [src/lib/queries/cached.ts](src/lib/queries/cached.ts) and served from the
cache. Only the parts that depend on the visitor stream in per request behind `<Suspense>`: the
header's account menu, the verify-email banner, a product's watchlist button, and anything driven by
the query string (browse filters, the trend/market category). Each cached read has a tag (see
[src/lib/cache-tags.ts](src/lib/cache-tags.ts)), and every Server Action or cron that changes the
data behind it expires that tag, so edits show at once. Without an edit, catalog data refreshes
within an hour, blog posts and drops within a day, and the hype ticker within a minute. Dashboards,
checkout, sell and the auth pages render per request. `next build` prerenders against the database
in `DATABASE_URL`, so the build needs a reachable database with the schema applied.

**Why the security check happens twice:** the app blocks access to `/dashboard/*`, `/sell`, and
`/checkout` for the wrong role right at the door (in `src/proxy.ts`), which makes the UI feel
correct immediately. But that check alone isn't trusted for security — every Server Action that
changes data independently re-checks, against the database, that the person making the request is
actually allowed to.

## Technology Stack

| Layer | Choice | In plain terms |
|---|---|---|
| Framework | Next.js 16 (App Router, TypeScript, Turbopack) | The framework that runs both the pages and the server logic |
| UI | Tailwind CSS v4 + hand-built Radix UI components ("Vault Streetwear" design system) | Styling utility classes + accessible, unstyled building blocks (dropdowns, dialogs, etc.) that we skin ourselves |
| Animation | Framer Motion | Powers the site's motion — automatically turns off for people who've asked their OS to reduce motion |
| Database | PostgreSQL via Prisma ORM | Prisma is a toolkit that lets us write database queries as typed JavaScript instead of raw SQL |
| Login/accounts | Auth.js (NextAuth v5) | Email+password login (with Google sign-in as an option), sessions stored as signed tokens |
| Client-side data fetching | TanStack Query, used sparingly | For the handful of things that need live updates without a full page reload |
| File uploads | A small "storage adapter" — uses Vercel Blob if configured, otherwise saves to local disk in development | So uploads work out of the box locally, without needing a cloud account |
| Rate limiting | Upstash Redis | Slows down repeated requests (login attempts, searches, etc.) from the same IP address, and bids, checkouts, listings and uploads from the same user. Does nothing if not configured |
| Email | A small "email adapter" — uses Resend if configured, otherwise logs the email to the console | So order/bid/authentication emails work the same way locally as uploads and rate limiting do — real once connected, harmless when not |
| Validation | Zod, plus manual checks in every Server Action | Zod checks that form data is shaped correctly before it's used |
| Testing | Vitest + Testing Library | Unit/component tests for business logic and Server Actions, run against a mocked database |
| E2E testing | Playwright + axe | Drives a real browser against a real local database for checkout, bidding, sign-in, admin access and SEO tags, and scans the main pages for accessibility problems |
| CI | GitHub Actions + Dependabot | Two jobs on every push/PR to `main`: a production dependency audit, type-check, lint, unit test with coverage thresholds, and build; and a separate job that runs the Playwright suite against a throwaway Postgres service container |

## Project Structure

```
src/
  actions/            Server Actions — every write to the database goes through here
    admin-*.ts         Admin tools (users, products, categories, orders and disputes, payouts, drops, trends, blog)
    auth.ts            Sign-up
    authentication.ts  Reviewing a listing in the authentication queue (approve/reject)
    bids.ts            Placing auction bids
    buyer-orders.ts    Adding a shipping address to a won auction, confirming delivery, opening a dispute
    checkout.ts        Placing an order
    contact.ts         The contact form
    create-listing.ts  Creating a new listing as a seller
    email-verification.ts  Resending the email verification link
    listings.ts        Editing or archiving a seller's existing listing
    membership.ts      Joining or leaving Pro membership (a free demo)
    password-reset.ts  Requesting a reset link and setting a new password
    seller-orders.ts   Marking an order shipped
    watchlist.ts       Adding/removing an item from your watchlist
  app/                 Every page and route, following Next.js's folder-based routing
    (auth)/             Login, sign-up, forgot and reset password, email verification
    browse/[category]/  The filterable, sortable product catalog
    product/[slug]/     A single product's page — photos, listings, trend gauge, certificate, related items
    checkout/           The cart checkout flow
    sell/               The step-by-step "list an item" flow
    dashboard/
      buyer/            Orders, saved items ("Digital Vault"), portfolio, watchlist, active bids
      seller/           Listings, orders to ship, payouts, tier progress, Pro
      admin/            Authentication queue, orders and disputes, payouts, catalog tools, trend settings, blog editing
    market/             Price moves over the last 7 days
    trend/              The public "Hype Feed" of trending items
    verify/[listingId]/  The public certificate check the QR code opens
    blog/, drops/       Editorial pages
    og/[kind]/[slug]/   Generated social preview images (see SEO below)
    api/                A few routes for things that need a plain HTTP endpoint (search, uploads, crons)
  components/           Every reusable UI piece — buttons, cards, dashboard widgets, and so on
  lib/
    business/           The actual formulas and jobs — trend score and its daily recompute, price suggestions, fees, tiers, auction settlement, delivery and payouts, the order status rules, certificates, market moves
    queries/            Reusable database queries, grouped by which dashboard/page uses them
    validations/        Zod schemas (the rules that check form input is valid)
    auth.ts, auth.config.ts  Login setup (split into two files — explained in Authentication Flow below)
    auth-guards.ts      Shared "is this user allowed to do this?" helper functions
    account-tokens.ts, tokens.ts  Password reset and email verification links
    cron-auth.ts        Checks the `CRON_SECRET` on cron requests
    db.ts               The single shared database connection
    money.ts            Prices are stored as whole paise (₹1 = 100); converts rupees ↔ paise and formats ₹ amounts
    rate-limit.ts       The Upstash-based rate limiter
    email.ts, email-templates.ts  The Resend-based email adapter and its message templates
    uploads.ts          Picks where uploaded files get saved (cloud storage or local disk)
    file-signature.ts   Checks that an uploaded file really is an image, not just labeled as one
    safe-redirect.ts    Only lets sign-in send you back to a page on this site
    security-headers.ts  The Content Security Policy and other response headers
    seo.ts              Titles, descriptions, canonical URLs and preview images for every page
    logger.ts, sentry.ts  Structured logging and optional error tracking
    theme.ts            Small helper that flips the site between light and dark mode
  hooks/
    use-theme.ts           Reads the current light/dark theme so components can react to it
  proxy.ts              The "are you allowed on this page?" redirect mentioned above
prisma/
  schema.prisma          The full database design (21 tables, 11 enums)
  seed.ts                Fills the database with realistic demo data (and wipes what was there first)
  migrations/            The history of database schema changes
scripts/                 One-off maintenance scripts (fixing data, backfills, etc.) and the Vercel build script
e2e/                     Playwright end-to-end tests: checkout, bidding, sign-in, admin access, SEO and accessibility (see Testing below)
playwright.config.ts     Playwright configuration — starts the app and seeds e2e/ fixtures for you
vercel.json              The daily cron schedule
LICENSE                  MIT
```

## Getting Started

### What you need first

- Node.js 22 or newer (`@vercel/blob` 3 requires it; CI and Vercel both run Node 22)
- A PostgreSQL database you can connect to (local or hosted — a free one from
  [Neon](https://neon.tech) or [Supabase](https://supabase.com) works fine)

### 1. Install dependencies

```bash
npm install
```

### 2. Set up your environment variables

```bash
cp .env.example .env
```

Then open `.env` and fill in the values. See [Environment Variables](#environment-variables) below
for what each one is for.

### 3. Set up the database

```bash
npx prisma migrate dev   # creates all the tables
npm run db:seed          # fills them with demo data — 84 products, ~250 listings, users, orders, and more
```

### 4. Start the app

```bash
npm run dev
```

Then open [http://localhost:3000](http://localhost:3000) in your browser.

## Environment Variables

| Variable | Do you need it? | What it's for |
|---|---|---|
| `DATABASE_URL` | Yes | The connection string for your PostgreSQL database |
| `AUTH_SECRET` | Yes | A random secret used to sign login sessions — generate one with `npx auth secret` |
| `NEXTAUTH_URL` | Yes | The URL your app runs at, e.g. `http://localhost:3000` |
| `AUTH_GOOGLE_ID` / `AUTH_GOOGLE_SECRET` | No | Leave blank and the "Sign in with Google" button just won't show up |
| `BLOB_READ_WRITE_TOKEN` | No | Leave blank and file uploads save to your local disk instead. Vercel sets this automatically if you connect a Blob store |
| `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` | No | Leave blank and rate limiting is simply skipped. Set these (via Vercel's Storage tab or the Upstash console) to throttle repeated login/search/bid/upload requests |
| `RESEND_API_KEY` / `EMAIL_FROM` | No | Leave blank and order confirmations, outbid notices, and authentication decisions are logged to the console instead of emailed. Get a key at [resend.com](https://resend.com) |
| `NEXT_PUBLIC_SITE_URL` | When deploying to another domain | The site's public origin, used for password reset and verification links in emails, certificate QR codes (which open `/verify/<listingId>`), canonical URLs, Open Graph tags, the sitemap and structured data. Defaults to `https://flex-vault.vercel.app`. It's built into the app, so redeploy after changing it |
| `CONTACT_INBOX` | No | The address contact form messages are emailed to, with the sender as Reply-To. Leave blank and messages are logged to the console instead. Needs Resend to actually deliver |
| `SENTRY_DSN` | No | Turns on Sentry error tracking for the server, the proxy and the browser. Leave blank and the Sentry SDK is never loaded. Set it before building: the browser's copy is baked in at build time |
| `CRON_SECRET` | In production | Protects the daily Vercel Cron jobs in `vercel.json`: `/api/cron/settle-auctions` closes ended auctions, and `/api/cron/recompute-trends` rescores every product from the last week's watchlist adds, bids, orders and disputes. Use 16 or more random characters; Vercel sends it as a bearer token. Without it both endpoints refuse every request, so trends only change when an admin recomputes them from `/dashboard/admin/trends`. Ended auctions are still settled whenever their product page is viewed |

Every variable is documented in [`.env.example`](.env.example). You only strictly need
`DATABASE_URL`, `AUTH_SECRET`, and `NEXTAUTH_URL` to run the app — every optional feature above
quietly turns itself off if it's not configured, instead of crashing.

## Database

The app uses PostgreSQL, accessed through Prisma (a toolkit that lets us describe the database in
one file, `prisma/schema.prisma`, and get type-safe JavaScript queries automatically).

| Group | Tables |
|---|---|
| Accounts & people | `User`, `Account`, `Session`, `Address`, `PasswordResetToken`, `EmailVerificationToken` |
| Catalog | `Category`, `Product` |
| Marketplace | `Listing`, `AuthenticationRecord`, `WatchlistItem`, `Bid`, `Order`, `Review`, `Payout` |
| Market & trends | `PricePoint`, `TrendScore`, `TrendWeightConfig` |
| Editorial | `BlogPost`, `Drop`, `DropProduct` |

The app also defines a set of fixed categories (called "enums") for things like a listing's status,
an order's status, or a dispute's status — instead of using free-form text, each of these fields can
only ever be one of a known set of values. This makes the state of any listing or order predictable
and easy to check.

The database configuration itself lives in `prisma.config.ts` — the current recommended way to
configure Prisma, replacing the older `package.json`-based setup.

## Available Scripts

| Script | What it does |
|---|---|
| `npm run dev` | Starts the app locally (with Turbopack, for fast rebuilds) |
| `npm run build` | Builds the app for production |
| `npm run vercel-build` | What Vercel runs: applies database migrations on production builds, then builds |
| `npm run start` | Runs a production build you've already built |
| `npm run lint` | Checks the code style with ESLint |
| `npm test` | Runs the automated test suite once (`npm test -- --coverage` adds the coverage report and thresholds) |
| `npm run test:e2e` | Runs the Playwright end-to-end tests against a real local database |
| `npm run db:seed` | Fills the database with demo data |
| `npm run db:migrate` | Applies database schema changes |
| `npm run db:studio` | Opens Prisma Studio — a visual browser for your database |

There's also `npx tsc --noEmit`, which checks that all the TypeScript types are correct without
building anything. CI runs this separately from the build step.

## Authentication Flow

- **Signing up** (`registerUser` in `src/actions/auth.ts`): the form is validated with Zod, rate
  limited, and the password is hashed with bcrypt before it's stored (so the real password is never
  saved anywhere). The public sign-up form can only create `BUYER` or `SELLER` accounts — you can't
  create an admin or authenticator account this way.
- **Signing in**: either email + password, or Google, if it's configured. Sessions are stored as
  signed JWTs (a token that proves who you are) and last 7 days. The token also carries a copy of
  your role, seller tier, and Pro membership status, which `src/proxy.ts` uses for its quick
  redirects. On the server side, that copy is refreshed from the database on every request, and the
  session ends as soon as an account is archived, so a demoted admin or archived user doesn't keep
  access until their token expires. After signing in, the login page sends you back to the page you
  came from (`callbackUrl`) with a full page load, so no logged-out redirect the browser cached
  earlier gets replayed. Only paths on this site are accepted there (`src/lib/safe-redirect.ts`),
  so the login page can't be used to bounce people to another site.
- **Why the login config is split in two**: `src/lib/auth.config.ts` holds only the lightweight
  parts of the login setup, so `src/proxy.ts` — which runs on Next.js's fast "Edge" runtime — can
  check who's logged in without pulling in the database library or the password-hashing library
  (neither of which work in that lightweight runtime). The full setup, including the database
  connection, lives in `src/lib/auth.ts` and is only ever used from the server side.
- **Where the real security check happens**: the redirect in `src/proxy.ts` is just for a smooth
  user experience. The actual permission check happens inside every Server Action (and the upload
  API route), using the shared helpers in `src/lib/auth-guards.ts`: `getCurrentUser()` loads the
  logged-in user from the database and treats archived accounts as logged out, `requireRole(...)`
  checks their role as the database has it right now, and `assertAdmin()` is
  `requireRole("ADMIN")`. Actions that edit something a user owns then also check that ownership
  against the database.

## API Routes

Almost everything that changes data goes through a Server Action, not a traditional API route. The
few plain HTTP routes that do exist are for things a browser needs to call directly, like live
search or file uploads:

| Route | Method | What it's for |
|---|---|---|
| `/api/auth/[...nextauth]` | — | Handles login sessions (managed by Auth.js) |
| `/api/search` | `GET` | Live product search by name, brand, or subcategory |
| `/api/pricing-suggestion` | `GET` | Suggests a price range for a product, based on recent sales and its current trend score |
| `/api/uploads` | `POST` | Uploads an image — checks the file is really an image, checks its size, and requires the uploader to be logged in |
| `/api/cron/settle-auctions` | `GET` | Settles every auction that has ended. Called daily by Vercel Cron with `CRON_SECRET` |
| `/api/cron/recompute-trends` | `GET` | Rescores every product from the last week's activity. Called daily by Vercel Cron with `CRON_SECRET` |
| `/og/<kind>/<slug>` | `GET` | A 1200×630 PNG preview card for a product, category, drop or blog post, used as its `og:image`. Returns 404 for anything that isn't published |

## Business Logic

- **Trend score** — a formula: `score = w1·mentionVelocity + w2·sentimentScore + w3·engagementGrowth`,
  from 0 to 100. The inputs come from the site's own activity (`src/lib/business/trend-job.ts`):
  mention velocity is the last 7 days' watchlist adds plus bids, log-scaled against the busiest
  product; engagement growth compares bids, orders and watchlist adds with the 7 days before (50 is
  flat, +25 per doubling); sentiment starts at 50 and drops 10 for each new dispute. The cron
  recomputes every product daily. Admins can adjust the weights (`w1`, `w2`, `w3`) at
  `/dashboard/admin/trends`, recompute on demand, or override a score manually.
- **Seller tiers** — sellers move from Bronze up to Platinum as their delivered sales pass 10, 50
  and 150. Higher tiers pay a lower commission (10% down to 8%) and get paid out faster (7 days down
  to 1). Tiers only go up. Pro membership takes 2 percentage points off whatever tier a seller is at.
- **Auction settlement** (`src/lib/business/auctions.ts`) — runs in one Serializable transaction, so
  the cron and a page view settling the same auction can't both create an order. The winning bid
  becomes `WON`, the rest `LOST`, the listing `SOLD`, and the winner gets a `PLACED` order; with no
  bids the listing is archived.
- **Order status rules** (`src/lib/business/order-status.ts`) — one table lists which moves are
  allowed (`PLACED` → `AUTHENTICATED` or `CANCELLED`, `AUTHENTICATED` → `SHIPPED` or `CANCELLED`,
  `SHIPPED` → `DELIVERED` or `DISPUTED`, `DELIVERED` → `DISPUTED` within the dispute window,
  `DISPUTED` → `RETURNED` or `DELIVERED`), and every action that changes an order checks it.
  Each change is a conditional update on the status the action read, so two people acting on the
  same order at once can't both succeed.
- **Payouts** (`src/lib/business/delivery.ts`) — delivery records a `PENDING` payout in the same
  transaction, due after the seller's payout period, and checks the seller for a tier promotion. A
  return cancels the pending payout.
- **Market moves** (`src/lib/business/market.ts`) — every order, from checkout or a won auction,
  records a price point. The market page compares each product's latest daily close with its close
  as of 7 days earlier, using calendar days in India time. A product that hasn't sold since then
  hasn't moved.
- **Price suggestions** — a blend of what similar items recently sold for, and the item's current
  trend score, shown live while someone is listing an item for sale.
- **Authentication workflow** — every new listing starts in a `PENDING_AUTH` state. An admin or
  authenticator reviews the inspection photos and either approves it (which generates a fake
  certificate hash + QR code, since this is a demo) or rejects it with a required reason.
- **Insurance** — optional at checkout, turned on by default for items worth ₹10,000 or more, and
  added into the checkout total.
- **Notifications** — placing an order, getting outbid, and an authentication decision each send an
  email (via `src/lib/email.ts`) to the buyer, the outbid bidder, or the seller respectively. Real
  delivery only kicks in once a Resend API key is connected — see
  [Environment Variables](#environment-variables).
- **Why two buyers can't both "win" the same item** — placing an order runs inside a single database
  transaction (a set of changes that either all happen or none do), and a listing can only flip from
  `ACTIVE` to `SOLD` once. If two people try to buy the same listing at the same instant, the
  database itself guarantees only one of them succeeds.
- **Why two bids can't both "win" an auction** — checking the current top bid and placing a new one
  happen inside one transaction at the database's strictest isolation level (called "Serializable"),
  which is a technical way of saying: even under a race between two bidders, only one bid can
  actually land as the new top bid.

## SEO

Product pages include structured data — a hidden block of JSON, following the
[schema.org](https://schema.org) format, that tells search engines exactly what's on the page: the
product's name, description, brand, category, and its current price or price range. This is the
same format used by real e-commerce sites so that results can show up as rich search results (with
price and availability visible directly in Google), rather than as a plain blue link.

Every page also has its own title (`<page> | Flex Vault`), description and canonical URL, built by
`pageMetadata()` in `src/lib/seo.ts`, plus Open Graph and Twitter card tags for link previews.
Products, categories, drops and blog posts use their own photo as the preview when it's one this
site serves, and otherwise a card drawn on the fly at `/og/<kind>/<slug>`; every other page uses
the site card from `src/app/opengraph-image.tsx`. Browse pages with filters in the query string
share the category's canonical URL. Login, sign-up, checkout, sell, the dashboards and certificate
pages are marked `noindex`, and search results are `noindex, follow`.
`src/app/sitemap.ts` lists the public pages plus every live product, category, drop and published
blog post, and `src/app/robots.ts` points crawlers at it.

## Testing

```bash
npm test
npm test -- --coverage   # also measures coverage of src/actions and src/lib
```

Coverage of `src/actions` and `src/lib` has minimum thresholds in `vitest.config.ts`: 96% of
statements and lines, 91% of branches and 97% of functions, just under what the suite reaches
today. CI runs the tests with `--coverage`, so a change that lands without tests fails the build.
The report is written to `coverage/`.

The suite (Vitest, about 90 files and 1,000 tests) runs against a mocked database. It covers the
business logic described above (trend scores and the daily recompute, price suggestions, fees,
tiers, auction settlement, the order status rules, payouts, market moves), every Server Action
(validation, permission and ownership checks, the fields each one writes, and what happens when two
requests conflict), the API and cron routes, the email templates, page metadata, and the theme's
contrast. CI runs the full suite —
type-checking, linting, tests, and a production build — on every push and pull request to `main`
(see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

### End-to-end tests (Playwright)

```bash
npm run test:e2e
```

While the tests above mock the database, these drive a real browser against a real Postgres
database to check the checkout and bidding flows the way a user actually experiences them: adding
a listing to the cart, filling out shipping, and placing an order; and placing bids, including two
browser sessions bidding on the same auction listing at the same instant, to confirm the database
really does let only one of them win. The other specs check that signing in returns you to the page
you came from and refuses outside callback URLs (`e2e/sign-in.spec.ts`), that authenticators only
see their part of the admin area (`e2e/admin-access.spec.ts`), and that titles, canonical URLs,
preview images, the sitemap and `noindex` tags come out right (`e2e/seo.spec.ts`).

`e2e/accessibility.spec.ts` runs [axe](https://github.com/dequelabs/axe-core) on the home,
browse, product, login, sign-up and checkout pages and on each dashboard home, in both the light
and the dark theme, and fails on any serious or critical WCAG 2.1 A/AA violation (missing labels
or alt text, low contrast, unnamed buttons, and so on). Because axe can't see focus styles, it also
tabs through the home and login pages and fails if any stop has no visible focus ring. Run it alone
with `npx playwright test e2e/accessibility.spec.ts`; add `A11Y_REPORT=1` to print the moderate and
minor findings too. `src/app/__tests__/theme-contrast.test.ts` separately checks that the theme's
text colours keep 4.5:1 contrast against its backgrounds.

`e2e/global-setup.ts` seeds two fixed, dedicated listings before every run so the tests don't
depend on whatever the randomized demo seed happened to produce. It (and the app under test, which
`playwright.config.ts` starts for you) always connect to the disposable local Postgres in `.env` —
never the shared database in `.env.local` — because these tests create real Orders and Bids. Run
`npm run db:migrate && npm run db:seed` against a local Postgres first if you haven't already (see
[Getting Started](#getting-started)). CI runs this suite in its own job against a throwaway
Postgres service container (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

Locally the suite runs against `next dev`, which compiles each page the first time it's opened. So
before the tests start, `e2e/warm-up.ts` signs in as the demo admin and opens every page the specs
visit once (a few seconds), so no test waits on a compile. If a spec starts visiting a new page,
add it to `WARM_UP_ROUTES` there. CI runs against a production build, so it skips this step.

## Security

- **Rate limiting** — repeated requests from the same IP address to login, sign-up, bidding, search,
  price suggestions, or uploads get slowed down (via Upstash), to make brute-force and spam attempts
  harder. Bidding, checkout, creating a listing and uploads are also counted per logged-in user, so
  switching IP addresses doesn't get around the limit. A production server logs one warning at
  startup when the Upstash variables are missing, because then nothing is limited.
- **Upload safety** — uploaded files are checked by reading their actual bytes (not just trusting the
  file type the browser claims), and saved under a random name rather than the name the uploader
  gave the file. This closes off a few common ways file uploads get abused.
- **Permission checks** — as covered above, every Server Action that changes data re-checks the
  user's role and ownership against the database itself — the role-based redirect on
  `/dashboard/*`, `/sell`, and `/checkout` is only there for a smooth user experience, not as the
  actual security boundary. When an admin edits something, the server builds the exact set of fields
  allowed to change, rather than blindly saving whatever the browser sent.
- **Response headers** — every page sets HTTP headers that reduce common attack surface (built in
  `src/lib/security-headers.ts`, applied in `next.config.ts`): a Content Security Policy that only
  loads scripts, styles, fonts and data from this site, `frame-ancestors 'none'` and
  `X-Frame-Options: DENY` so other sites can't embed it, `Strict-Transport-Security`,
  `X-Content-Type-Options: nosniff`, a restrictive `Permissions-Policy`, and
  `Referrer-Policy: strict-origin-when-cross-origin`. The CSP has no per-request nonce, because a
  nonce would force every page to render on each request and lose the cached static shells, so
  inline scripts are allowed (Next.js and the theme script need them) while `eval` is not.
- **Account links** — password reset and email verification links carry a random 32-byte token, and
  only its SHA-256 hash is stored, so a database leak can't be turned into working links. Reset
  links expire after an hour and work once; using one deletes the account's other reset links and
  signs it out everywhere (each session token carries a `sessionVersion` that a reset bumps). The
  "forgot password" form answers the same way whether or not the address has an account, and both
  forms are rate limited.
- **Sign-in redirects** — `callbackUrl` is only followed when it is a path on this site
  (`src/lib/safe-redirect.ts`), so a crafted login link can't bounce someone to another site.
- **Crons** — the `/api/cron/*` routes compare the `Authorization` header with `CRON_SECRET` in
  constant time and refuse everything when the secret isn't set.
- **Orders under concurrency** — every order status change is a conditional update on the status
  the action read, inside a transaction, and only the moves in `src/lib/business/order-status.ts`
  are allowed, so a double click or two admins acting at once can't ship a cancelled order or pay
  out twice.
- **Images** — the image optimizer only fetches from this site and the Vercel Blob store, and never
  serves SVGs. Product photos are never hotlinked from other sites (see below).
- **Only sending what's needed** — pages that show tables of data (like admin lists) explicitly
  choose which database fields to send to the browser, instead of sending the whole database record.
  This means things like a user's hashed password never leave the server, even by accident.

## Deployment

This project is set up for [Vercel](https://vercel.com) (see the `.vercel/` folder), which pairs
naturally with Next.js and with the optional integrations (Vercel Blob, Upstash, and Resend).
Nothing else about the app is tied to Vercel specifically:

1. Set up a PostgreSQL database and set `DATABASE_URL`.
2. Set `AUTH_SECRET` and `NEXTAUTH_URL` (your live site's URL).
   Also set `CRON_SECRET` (16+ random characters) so the daily crons in `vercel.json` (auction
   settlement and trend recompute) are accepted. On the Hobby plan Vercel runs each once a day,
   some time within the hour after its scheduled time (00:00 and 00:15 IST).
3. Optionally connect Vercel Blob (`BLOB_READ_WRITE_TOKEN`), Upstash Redis
   (`UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN`), and Resend (`RESEND_API_KEY` /
   `EMAIL_FROM`) for uploads that survive redeploys, rate limiting, and real order/bid/authentication
   emails — without them, the app still works, just with local-disk uploads, no rate limiting, and
   emails logged to the console instead of sent. Set `SENTRY_DSN` too if you want error tracking.
4. Run `npx prisma migrate deploy` against your production database before the new code goes
   live. On Vercel this happens automatically: Vercel runs `npm run vercel-build`
   ([scripts/vercel-build.sh](scripts/vercel-build.sh)), which applies pending migrations on
   production builds only, using `DATABASE_URL_UNPOOLED` when it is set, and then builds. A failed
   migration fails the build, so the previous deployment stays live. Preview builds don't migrate,
   because they share the production database.
5. Run `npm run build && npm start`, or just deploy through Vercel's Next.js integration.

### Logs and error tracking

Server and browser code log through `src/lib/logger.ts`, which writes one JSON object per line
(`{"level":"…","msg":"…","context":{…}}`), so Vercel's log search can filter on fields. Context is
redacted before it is written: passwords, tokens, secrets, cookies and similar keys become
`[redacted]`, postal addresses and phone numbers are dropped, and email addresses are masked
(`as***@example.com`). Nothing in `src/` calls `console` directly.

With `SENTRY_DSN` set, server errors (pages, route handlers, Server Actions and the proxy, via
`onRequestError` in `src/instrumentation.ts`) and errors caught by the error boundaries are sent to
Sentry. Events are scrubbed first (`src/lib/sentry.ts`): no cookies, auth headers, IP addresses,
form bodies or query strings, and the user is reduced to their id. Only errors are sent: no
performance tracing, session replay or log shipping, and no source-map upload, so production stack
traces point at minified code.

## Upgrades to Watch

Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml)) opens one grouped pull request a
week with every minor and patch update, and a separate one for each major (Prisma's CLI and client
move together, and so do Next.js and `eslint-config-next`). GitHub Actions versions are checked
monthly. CI runs `npm audit --omit=dev --audit-level=high` before anything else, so a high or
critical advisory in a production dependency fails the build until it's patched. Advisories in
dev-only tools don't fail it; check them with a plain `npm audit` now and then, and never run
`npm audit fix --force`, which can install breaking majors.

Most updates only need CI to pass. These need more than merging the pull request:

- **next-auth (Auth.js) 5, from beta to stable.** The app runs on `5.0.0-beta.x`; npm's `latest`
  tag is still 4.x, and the Auth.js project is now part of Better Auth, which recommends Better Auth
  for new projects, so a stable 5.0 may be slow to come. Beta releases can change behaviour
  between versions, so read each one's notes. When moving to stable, or to another library, recheck `src/lib/auth.ts` and
  `src/lib/auth.config.ts` (the `jwt`/`session` callbacks carry the role and the `sessionVersion`
  that a password reset bumps), the `@auth/prisma-adapter` version, the `AUTH_*` variable names,
  and run `e2e/sign-in.spec.ts` and `e2e/admin-access.spec.ts`.
- **The next Prisma major.** The app is on Prisma 6 with the `prisma-client-js` generator and the
  database URL in `prisma/schema.prisma`; npm already has 7 and 8. Prisma 7 changes how the client
  is built and connects: `prisma-client-js` is on its way out in favour of the `prisma-client`
  generator (which needs an `output` path and no longer writes into `node_modules`), every client
  needs a driver adapter (`@prisma/adapter-pg` for Postgres), the URL moves into `prisma.config.ts`
  (which already loads `.env` itself), it ships as an ES module, and it needs Node 20.19 or newer.
  Follow the upgrade guide one major at a time on a branch, then check with
  `npx prisma migrate diff` against a scratch database that the schema hasn't changed, and run the
  unit tests, `npm run build` (it prerenders from the database) and the e2e suite.
  `scripts/vercel-build.sh` runs `prisma migrate deploy` with the new version on the next
  production build (previews don't migrate, since they share the production database), so run it
  against a scratch database first.
- **Next.js majors.** The app depends on Cache Components (`"use cache"`, `cacheTag`, `cacheLife`),
  `src/proxy.ts`, the metadata API and `next/og`. Before upgrading, read the guide shipped in
  `node_modules/next/dist/docs/` for the new version and any upgrade reminders `next dev` or
  `next build` print (see `AGENTS.md`). After upgrading, check that `next build` still prerenders
  the public pages, and run the e2e suite in CI mode (`CI=1 npm run test:e2e`), which uses a
  production build.

## Design Decisions & Philosophy

- **Server Actions instead of a separate API.** There's only one codebase to keep in sync, and every
  write to the database is a typed function that lives right next to its own validation and
  permission checks — no separate REST or GraphQL layer to maintain alongside it.
- **Never trust the browser for numbers that matter.** Every price, commission rate, and quantity
  used in an order is re-read from the database inside the Server Action itself. The client-side
  form might already have validated the same number, but the server checks it again anyway, in case
  the request was tampered with.
- **Splitting the login config in two.** As explained above, this keeps the fast "Edge" redirect
  lightweight by not pulling database or password-hashing code into a runtime that can't use them.
- **Optional infrastructure degrades gracefully.** Rate limiting, cloud file storage, and email
  delivery are all treated as enhancements, not requirements — each one quietly no-ops (or logs to
  the console) instead of crashing when it isn't configured. The app runs completely locally with
  nothing more than a database and a login secret configured.

## Known Limitations

Because this is a demo/portfolio project, a few things are intentionally simulated rather than real:

- **Payments are simulated.** Checkout lets you pick a payment method, but it collects no card or
  UPI details and charges nothing; the order is simply recorded. Payouts are records an admin marks paid; no money reaches a seller. Shipping is a
  status change plus an optional tracking number, with no courier behind it.
- **Pro is a demo.** The Pro page shows a monthly price, but joining is free and nothing is billed.
  Its commission discount is real within the app's fee math.
- **Certificates are mock.** The certificate hash is a deterministic digest standing in for a
  "blockchain" record; nothing is written to a chain. The `/verify` page checks a code against the
  hash stored in this app's own database.
- **Images are placeholders.** Product photos are generated as gradient placeholders (`src/lib/mock-image.ts`) rather than real
  product photography, except for a handful of blog/drop cover images in `public/images/`. An admin
  can replace a product's placeholders with photos they own or are licensed to use, from the edit
  dialog in Admin → Products (uploaded through the same adapter as listing photos, so production
  needs Vercel Blob connected). Photos are never hotlinked from retailer sites; to clean up a
  database that still has such links, run `scripts/replace-hotlinked-images.ts` (a dry run unless
  given `--apply`; add `USE_LOCAL_DB=1` to target `.env` instead of `.env.local`).
- Uploads saved to local disk (used automatically in development, in `src/lib/uploads.ts`) don't
  survive a redeploy or a serverless cold start — this fallback is meant for local development only,
  not production, unless Vercel Blob is connected.
- Order confirmations, outbid notices, and authentication decisions are logged to the console
  instead of emailed (`src/lib/email.ts`) unless a Resend API key is connected — see
  [Environment Variables](#environment-variables).

## Future Improvements

[docs/ROADMAP.md](docs/ROADMAP.md) compares the candidates for the next major feature and plans the
recommended one, real payments and shipping, in daily commits.

- Real payment processing and shipping (orders are currently recorded without any money moving).
- Trend scores fed by signals from outside the site, not only its own activity.
- An image optimization pass on the images already committed to `public/images/`.

## Troubleshooting

| What you're seeing | Likely cause | How to fix it |
|---|---|---|
| `Environment variable not found: DATABASE_URL` | You haven't created a `.env` file yet, or it's not being loaded | Run `cp .env.example .env` and fill in a real connection string |
| The "Sign in with Google" button doesn't show up | `AUTH_GOOGLE_ID` / `AUTH_GOOGLE_SECRET` aren't set | This is expected — Google sign-in is optional and hides itself when not configured |
| Uploaded images disappear after a redeploy | No cloud storage (Vercel Blob) is connected | Connect Vercel Blob, or accept that local-disk uploads are for development only |
| Rate limiting doesn't seem to do anything locally | Upstash environment variables aren't set | This is expected in development — rate limiting quietly does nothing without `UPSTASH_REDIS_REST_URL`/`TOKEN` |
| Order/bid/authentication emails never arrive | `RESEND_API_KEY` isn't set | This is expected in development — check your terminal instead, `src/lib/email.ts` logs each email there until a Resend key is connected |
| `prisma migrate dev` can't reach the database | `DATABASE_URL` points somewhere unreachable | Make sure Postgres is actually running and the connection string/credentials are correct |
| `npm run db:seed` doesn't pick up `.env.local` when run directly | `tsx prisma/seed.ts` doesn't automatically load env files the way Next.js does | Export `DATABASE_URL` in your shell first, or run it through a tool that loads `.env.local` for you |

## FAQ

**Why Server Actions instead of a REST API?**
The whole app is one Next.js deployment with no outside apps calling into it, so a separate API
layer would just add extra steps without adding any real benefit. Server Actions give typed,
co-located logic — the validation and permission checks live right next to the code that saves the
data.

**Is this connected to real payments or real shipping?**
No — see [Known Limitations](#known-limitations) above. Checkout, escrow, and delivery tracking are
all simulated for demo purposes.

**Can I run it without Vercel Blob or Upstash?**
Yes, both are entirely optional. The app falls back to saving uploads locally and skips rate
limiting if they're not configured. See [Environment Variables](#environment-variables).

**Are the order/bid/authentication emails real?**
Only if you connect a Resend API key. Without one, `src/lib/email.ts` logs each email to the
console instead of sending it — the same pattern uploads and rate limiting use when their
integrations aren't configured.

## Contributing

This started as a personal/portfolio project, so there's no formal contribution process yet. If
you'd still like to contribute:

1. Fork the repository and create a new branch for your change.
2. Before opening a pull request, run `npm run lint`, `npx tsc --noEmit`, and `npm test` — CI runs
   all three, plus a production build, on every pull request. If you touched checkout, bidding,
   sign-in, listings or a page the e2e suite visits, also run `npm run test:e2e` locally — CI runs it too, in its own job against a throwaway Postgres.
3. Follow the existing pattern in Server Actions: validate the input, re-check the user's
   permission/ownership against the database (start from `getCurrentUser()` or `requireRole()` in
   `src/lib/auth-guards.ts`, never the role in the session token), and explicitly list which fields
   are allowed to change (rather than saving whatever the browser sent as-is).
4. Open a pull request explaining what changed and why.

## License

Flex Vault is released under the [MIT License](LICENSE). You can use, copy, modify and distribute
it, including commercially, as long as you keep the copyright and license notice. It comes with no
warranty.

Brand and product names in the demo data are trademarks of their owners and are only used to
describe the items.

## Acknowledgements

Built with [Next.js](https://nextjs.org), [Prisma](https://www.prisma.io),
[Auth.js](https://authjs.dev), [Radix UI](https://www.radix-ui.com),
[shadcn/ui](https://ui.shadcn.com) conventions, [Tailwind CSS](https://tailwindcss.com),
[Framer Motion](https://www.framer.com/motion/), [Playwright](https://playwright.dev), and
[Resend](https://resend.com).
