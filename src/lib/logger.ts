// Structured logging: one JSON object per line, {"level","msg","context"}, so
// Vercel's log search and drains can filter on fields instead of parsing text.
// Works on the server, the edge and in the browser.
//
// Context is redacted before it's written. Never log secrets, passwords,
// tokens or full addresses:
// - keys that name a secret (password, token, secret, cookie, authorization,
//   api key, hash, signature, session, dsn) are replaced with "[redacted]";
// - postal address and phone fields are replaced with "[redacted]";
// - email addresses are masked to their first two characters and domain.

export type LogLevel = "debug" | "info" | "warn" | "error";
export type LogContext = Record<string, unknown>;

const SECRET_KEY = /pass(word)?|secret|token|authori[sz]ation|cookie|api[-_]?key|hash|signature|session|dsn|otp/i;
const ADDRESS_KEY = /^(address|addressLine\d?|line[12]|street|city|state|pincode|postalCode|zip|phone|fullName)$/i;
const EMAIL = /([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
const MAX_DEPTH = 5;

/** "asha.rao@flexvault.in" -> "as***@flexvault.in"; works on any string containing addresses. */
export function maskEmails(text: string): string {
  return text.replace(EMAIL, (_m, start: string, domain: string) => `${start}***@${domain}`);
}

export function serializeError(err: Error): Record<string, unknown> {
  const digest = (err as Error & { digest?: unknown }).digest;
  return {
    name: err.name,
    message: maskEmails(err.message),
    ...(typeof digest === "string" ? { digest } : {}),
    ...(err.stack ? { stack: maskEmails(err.stack) } : {}),
  };
}

/** A copy of `value` that is safe to log (see the rules at the top of this file). */
export function redact(value: unknown, depth = 0): unknown {
  if (value instanceof Error) return serializeError(value);
  if (typeof value === "string") return maskEmails(value);
  if (value instanceof Date) return value.toISOString();
  if (value === null || typeof value !== "object") return value;
  if (depth >= MAX_DEPTH) return "[truncated]";
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));

  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value)) {
    out[key] = SECRET_KEY.test(key) || ADDRESS_KEY.test(key) ? "[redacted]" : redact(v, depth + 1);
  }
  return out;
}

const SINKS: Record<LogLevel, (line: string) => void> = {
  // The logger is the one place allowed to write to the console.
  debug: (line) => console.debug(line),
  info: (line) => console.info(line),
  warn: (line) => console.warn(line),
  error: (line) => console.error(line),
};

function write(level: LogLevel, msg: string, context?: LogContext) {
  const entry: Record<string, unknown> = { level, msg: maskEmails(msg) };
  if (context && Object.keys(context).length > 0) entry.context = redact(context);
  let line: string;
  try {
    line = JSON.stringify(entry);
  } catch {
    // e.g. a circular object: keep the message rather than throw from a log call.
    line = JSON.stringify({ level, msg: entry.msg, context: "[unserializable]" });
  }
  SINKS[level](line);
}

export const logger = {
  debug: (msg: string, context?: LogContext) => write("debug", msg, context),
  info: (msg: string, context?: LogContext) => write("info", msg, context),
  warn: (msg: string, context?: LogContext) => write("warn", msg, context),
  error: (msg: string, context?: LogContext) => write("error", msg, context),
};
