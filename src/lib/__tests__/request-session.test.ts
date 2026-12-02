import { describe, it, expect, vi } from "vitest";
import { connection } from "next/server";
import { auth } from "@/lib/auth";
import { getRequestSession } from "../request-session";

const order: string[] = [];
vi.mock("next/server", () => ({ connection: vi.fn(async () => void order.push("connection")) }));
vi.mock("@/lib/auth", () => ({ auth: vi.fn(async () => (order.push("auth"), { user: { id: "u1" } })) }));

describe("getRequestSession", () => {
  it("waits for the real request before Auth.js runs", async () => {
    expect(await getRequestSession()).toEqual({ user: { id: "u1" } });
    expect(order).toEqual(["connection", "auth"]);
    expect(connection).toHaveBeenCalledOnce();
    expect(auth).toHaveBeenCalledOnce();
  });
});
