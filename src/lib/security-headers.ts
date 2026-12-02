// Response headers applied to every route from next.config.ts.
//
// The CSP has no nonce on purpose. The Next docs (guides/content-security-policy)
// say a nonce needs every page rendered per request, which would undo the
// cached static shells this app relies on (cacheComponents). So it follows the
// docs' "without nonces" policy: scripts only from this origin, plus inline
// scripts, which Next itself emits for the RSC payload and which the theme
// script in the root layout needs to run before paint.
//
// What each source is for:
// - img-src https://lh3.googleusercontent.com: Google profile photos, which
//   the header avatar loads directly. Product photos go through /_next/image,
//   so they count as 'self'; data: is the generated placeholder art and blob:
//   is the local preview of a photo being uploaded.
// - form-action https://accounts.google.com: Google sign-in posts to
//   /api/auth/signin/google, which redirects to Google, and browsers check
//   form redirects against form-action.
// - JSON-LD (<script type="application/ld+json">) is data, never executed,
//   so script-src doesn't apply to it.

export type CspOptions = {
  /** next dev: React needs eval for its debugging stacks. */
  isDev: boolean;
  /** Only behind HTTPS (Vercel); on http://localhost it would break every request. */
  upgradeInsecureRequests: boolean;
};

export function buildContentSecurityPolicy({ isDev, upgradeInsecureRequests }: CspOptions) {
  const directives = [
    "default-src 'self'",
    `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data: https://lh3.googleusercontent.com",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self' https://accounts.google.com",
    "frame-ancestors 'none'",
    ...(upgradeInsecureRequests ? ["upgrade-insecure-requests"] : []),
  ];
  return directives.join("; ");
}

export function securityHeaders(options: CspOptions) {
  return [
    { key: "Content-Security-Policy", value: buildContentSecurityPolicy(options) },
    // For browsers that predate frame-ancestors.
    { key: "X-Frame-Options", value: "DENY" },
    // Two years. Browsers ignore it over plain HTTP, so local dev is unaffected.
    { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains" },
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
    { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  ];
}
