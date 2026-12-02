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
    // Photos are either placeholders (data: URLs, never optimized), local
    // uploads (/uploads, same origin) or Vercel Blob uploads. No retailer
    // hosts: see src/lib/product-images.ts. SVGs are never optimized, and the
    // CSP below stays as a second guard on anything the optimizer serves.
    contentSecurityPolicy: "default-src 'self'; script-src 'none'; sandbox;",
    remotePatterns: [{ protocol: "https", hostname: "*.public.blob.vercel-storage.com", pathname: "/uploads/**" }],
  },
};

export default nextConfig;
