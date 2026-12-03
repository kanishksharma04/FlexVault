import Image from "next/image";
import Link from "next/link";
import { Wallet, TrendingUp, TrendingDown, IndianRupee } from "lucide-react";
import { auth } from "@/lib/auth";
import { getBuyerPortfolio } from "@/lib/queries/buyer";
import { Card, CardContent } from "@/components/ui/card";
import { EmptyState } from "@/components/vault/empty-state";
import { cn } from "@/lib/utils";
import { formatINR } from "@/lib/money";
import type { Metadata } from "next";

export const metadata: Metadata = { title: "Portfolio" };

// Per user, rendered on every request, so allowed to block navigation (no instant shell).
export const instant = false;

export default async function PortfolioPage() {
  const session = await auth();
  if (!session?.user) return null;

  const { holdings, totalInvested, totalCurrentValue, totalPnlAbs, totalPnlPercent } = await getBuyerPortfolio(session.user.id);

  if (holdings.length === 0) {
    return (
      <EmptyState
        icon={Wallet}
        title="NO HOLDINGS YET"
        description="Delivered orders show up here with live cost-basis vs. current market value tracking."
      />
    );
  }

  const rising = totalPnlAbs >= 0;

  const statCards = [
    { label: "Invested", value: formatINR(totalInvested), icon: IndianRupee, tone: "neutral" as const },
    { label: "Current Value", value: formatINR(totalCurrentValue), icon: Wallet, tone: "neutral" as const },
    {
      label: "Unrealized P&L",
      value: `${rising ? "+" : ""}${formatINR(Math.abs(totalPnlAbs))}`,
      icon: rising ? TrendingUp : TrendingDown,
      tone: rising ? ("up" as const) : ("down" as const),
    },
    {
      label: "P&L %",
      value: `${rising ? "+" : ""}${totalPnlPercent}%`,
      icon: rising ? TrendingUp : TrendingDown,
      tone: rising ? ("up" as const) : ("down" as const),
    },
  ];

  return (
    <div className="flex flex-col gap-8">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {statCards.map((s) => (
          <Card key={s.label} className="gap-2 py-4">
            <CardContent className="flex flex-col gap-1 px-4">
              <s.icon className={cn("size-4", s.tone === "up" ? "text-acid" : s.tone === "down" ? "text-hype" : "text-acid")} />
              <p className={cn("font-mono text-2xl font-bold", s.tone === "up" ? "text-acid" : s.tone === "down" ? "text-hype" : "text-foreground")}>
                {s.value}
              </p>
              <p className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">{s.label}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      <div>
        <h2 className="mb-3 font-display text-xl tracking-wide">HOLDINGS</h2>
        <div className="flex flex-col gap-3">
          {holdings.map((h) => {
            const itemRising = h.pnlAbs >= 0;
            return (
              <Link key={h.orderId} href={`/product/${h.product.slug}`}>
                <Card className="gap-3 py-4 transition hover:border-acid">
                  <CardContent className="flex flex-col gap-3 px-4 sm:flex-row sm:items-center">
                    <div className="flex flex-1 items-center gap-3">
                      <div className="relative size-14 shrink-0 overflow-hidden rounded-sm bg-vault-3">
                        <Image src={h.product.images[0]} alt={h.product.name} fill className="object-cover" />
                      </div>
                      <div>
                        <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{h.product.brand}</p>
                        <p className="line-clamp-1 text-sm font-semibold">{h.product.name}</p>
                        <p className="font-mono text-xs text-muted-foreground">
                          Bought {formatINR(h.costBasis)} · Now {formatINR(h.currentPrice, { wholeRupees: true })}
                        </p>
                      </div>
                    </div>
                    <div
                      className={cn(
                        "flex w-fit items-center gap-1 rounded-full border px-2.5 py-1 font-mono text-xs font-bold sm:w-auto",
                        itemRising ? "border-acid/40 bg-acid/10 text-acid" : "border-hype/40 bg-hype/10 text-hype"
                      )}
                    >
                      {itemRising ? "▲" : "▼"} {itemRising ? "+" : ""}
                      {h.pnlPercent}% ({itemRising ? "+" : ""}{formatINR(Math.abs(h.pnlAbs), { wholeRupees: true })})
                    </div>
                  </CardContent>
                </Card>
              </Link>
            );
          })}
        </div>
      </div>
    </div>
  );
}
