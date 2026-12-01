import { connection } from "next/server";
import { auth } from "@/lib/auth";

/**
 * auth() for the per-visitor parts streamed into a cached page (header
 * account menu, watch button...). It waits for the real request first:
 * Auth.js draws random values while it sets up, which Next.js refuses
 * while prerendering, including the background refresh of a cached page.
 */
export async function getRequestSession() {
  await connection();
  return auth();
}
