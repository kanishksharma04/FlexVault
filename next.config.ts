import path from "node:path";
import type { NextConfig } from "next";
import { securityHeaders } from "./src/lib/security-headers";

const nextConfig: NextConfig = {
  // Public pages prerender into a static shell from "use cache" data; the
  // per-visitor parts (session, watchlist) stream into <Suspense> holes.
  // Actions expire the tags in src/lib/cache-tags.ts when data changes.
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    root: path.join(__dirname),
  },
  async headers() {
    return [
      {
        source: "/:path*",
        // CSP, frame and HSTS headers; see src/lib/security-headers.ts.
        headers: securityHeaders({
          isDev: process.env.NODE_ENV === "development",
          upgradeInsecureRequests: Boolean(process.env.VERCEL),
        }),
      },
    ];
  },
  images: {
    dangerouslyAllowSVG: true,
    contentDispositionType: "inline",
    contentSecurityPolicy: "default-src 'self'; script-src 'none'; sandbox;",
    remotePatterns: [
      { protocol: "https", hostname: "images.stockx.com" },
      { protocol: "https", hostname: "images.europeanwatch.com" },
      { protocol: "https", hostname: "upload.wikimedia.org" },
      { protocol: "https", hostname: "www.bobswatches.com" },
      { protocol: "https", hostname: "cdn2.jomashop.com" },
      { protocol: "https", hostname: "hobbycars.co.uk" },
      { protocol: "https", hostname: "www.toycarsusa.com" },
      { protocol: "https", hostname: "creations.mattel.com" },
      { protocol: "https", hostname: "shop.mattel.com" },
      { protocol: "https", hostname: "www.hwmodels.com" },
      { protocol: "https", hostname: "topcollectibles.com" },
      { protocol: "https", hostname: "cdn10.bigcommerce.com" },
      { protocol: "https", hostname: "www.jcardiecast.com" },
      { protocol: "https", hostname: "krazycaterpillar.com" },
      { protocol: "https", hostname: "www.tarmacworks.com" },
      { protocol: "https", hostname: "www.hlj.com" },
      { protocol: "https", hostname: "japan-figure.com" },
      { protocol: "https", hostname: "us.bape.com" },
      { protocol: "https", hostname: "image-cdn.hypb.st" },
      { protocol: "https", hostname: "cultizm.com" },
      { protocol: "https", hostname: "kith.com" },
      { protocol: "https", hostname: "feature.com" },
      { protocol: "https", hostname: "www.stadiumgoods.com" },
      { protocol: "https", hostname: "www.fashionphile.com" },
      { protocol: "https", hostname: "horizondiecast.com" },
      { protocol: "https", hostname: "www.modelcarshouston.com" },
    ],
  },
};

export default nextConfig;
