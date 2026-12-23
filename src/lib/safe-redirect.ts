/**
 * Where to send someone after they sign in, taken from the `callbackUrl`
 * query parameter. Only a path on this site is allowed: anything else
 * (another origin, a protocol-relative `//host` URL, a `javascript:` URL,
 * a backslash trick) falls back to the home page, so the login page can't
 * be used to bounce people to an outside site.
 */
export function safeCallbackPath(value: string | null | undefined, fallback = "/"): string {
  if (!value || !value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) return fallback;
  // Control characters (tabs, newlines) are stripped by URL parsers and can
  // turn "/\t/evil.com" into "//evil.com".
  if (/[\u0000-\u001f\u007f]/.test(value)) return fallback;
  try {
    const url = new URL(value, "https://flexvault.invalid");
    if (url.origin !== "https://flexvault.invalid") return fallback;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return fallback;
  }
}

/**
 * Sends the browser to `path` with a full page load. Used straight after
 * sign-in: the client router may still hold prefetched, logged-out answers
 * (such as a dashboard's redirect back to /login), and a full load makes the
 * server see the new session cookie.
 */
export function navigateAfterSignIn(path: string): void {
  window.location.assign(path);
}
