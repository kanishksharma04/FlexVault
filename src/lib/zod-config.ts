import { z } from "zod";

// Zod compiles object schemas with `new Function` when eval is allowed, and
// probes for that on first use. The CSP (src/lib/security-headers.ts) forbids
// eval, so the probe would log a CSP violation on every page with a form.
// jitless skips the probe and uses the interpreter Zod falls back to anyway.
z.config({ jitless: true });
