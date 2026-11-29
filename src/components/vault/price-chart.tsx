"use client";

import { useRef, useState } from "react";
import { cn } from "@/lib/utils";
import { formatINR } from "@/lib/money";

type PricePoint = { price: number; recordedAt: Date | string };

export function PriceChart({
  history,
  height = 220,
  className,
}: {
  history: PricePoint[];
  height?: number;
  className?: string;
}) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  if (history.length < 2) {
    return <p className="text-sm text-muted-foreground">Not enough price data yet.</p>;
  }

  const width = 800;
  const points = history.map((h) => (typeof h.price === "number" ? h.price : Number(h.price)));
  const max = Math.max(...points);
  const min = Math.min(...points);
  const range = max - min || 1;

  const coords = points.map((p, i) => {
    const x = (i / (points.length - 1)) * width;
    const y = height - ((p - min) / range) * (height - 16) - 8;
    return { x, y };
  });

  const first = points[0];
  const latest = points[points.length - 1];
  const changeAbs = latest - first; // whole paise
  const changePercent = first === 0 ? 0 : Math.round((changeAbs / first) * 1000) / 10;
  const rising = changeAbs >= 0;
  const color = rising ? "#c6f135" : "#ff4d1c";

  const linePath = `M${coords.map((c) => `${c.x},${c.y}`).join(" L")}`;
  const areaPath = `M${coords[0].x},${height} L${coords.map((c) => `${c.x},${c.y}`).join(" L")} L${coords[coords.length - 1].x},${height} Z`;

  const active = hoverIndex !== null ? { point: history[hoverIndex], coord: coords[hoverIndex] } : null;

  function onMove(e: React.MouseEvent<SVGSVGElement>) {
    if (!svgRef.current) return;
    const rect = svgRef.current.getBoundingClientRect();
    const fraction = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
    const index = Math.round(fraction * (points.length - 1));
    setHoverIndex(index);
  }

  const shown = active?.point ?? history[history.length - 1];
  const shownPrice = typeof shown.price === "number" ? shown.price : Number(shown.price);

  return (
    <div className={cn("flex flex-col gap-3", className)}>
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <p className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">
            {active ? new Date(shown.recordedAt).toLocaleDateString("en-IN", { day: "numeric", month: "short", timeZone: "Asia/Kolkata" }) : "Current price"}
          </p>
          <p className="font-mono text-2xl font-bold">{formatINR(shownPrice, { wholeRupees: true })}</p>
        </div>
        <div
          className={cn(
            "flex items-center gap-1 rounded-full border px-2.5 py-1 font-mono text-xs font-bold",
            rising ? "border-acid/40 bg-acid/10 text-acid" : "border-hype/40 bg-hype/10 text-hype"
          )}
        >
          {rising ? "▲" : "▼"} {rising ? "+" : ""}
          {changePercent}% ({rising ? "+" : ""}{formatINR(Math.abs(changeAbs))})
        </div>
      </div>

      <div className="relative">
        <svg
          ref={svgRef}
          width="100%"
          height={height}
          viewBox={`0 0 ${width} ${height}`}
          preserveAspectRatio="none"
          onMouseMove={onMove}
          onMouseLeave={() => setHoverIndex(null)}
          className="w-full cursor-crosshair"
        >
          <defs>
            <linearGradient id="price-chart-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity="0.35" />
              <stop offset="100%" stopColor={color} stopOpacity="0" />
            </linearGradient>
          </defs>
          <path d={areaPath} fill="url(#price-chart-fill)" />
          <path d={linePath} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          {active && (
            <>
              <line x1={active.coord.x} x2={active.coord.x} y1={0} y2={height} stroke={color} strokeOpacity={0.3} strokeDasharray="4 4" />
              <circle cx={active.coord.x} cy={active.coord.y} r={4} fill={color} stroke="#0a0a0b" strokeWidth={2} />
            </>
          )}
        </svg>
      </div>

      <div className="flex justify-between font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
        <span>Low {formatINR(min, { wholeRupees: true })}</span>
        <span>{history.length}-day range</span>
        <span>High {formatINR(max, { wholeRupees: true })}</span>
      </div>
    </div>
  );
}
