import { ImageResponse } from "next/og";
import { getOgCard } from "@/lib/queries/og";
import { OG_KINDS, type OgKind } from "@/lib/seo";

const SIZE = { width: 1200, height: 630 };

type Context = { params: Promise<{ kind: string; slug: string }> };

/**
 * The generated link-preview card for a product, category, drop or blog
 * post that has no shareable photo (seeded items use inline placeholders).
 * Unknown kinds and slugs are a 404.
 */
export async function GET(_request: Request, { params }: Context) {
  const { kind, slug } = await params;
  if (!(OG_KINDS as readonly string[]).includes(kind)) return new Response("Not found", { status: 404 });

  const card = await getOgCard(kind as OgKind, decodeURIComponent(slug));
  if (!card) return new Response("Not found", { status: 404 });

  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: 72,
          background: "#0a0a0b",
          color: "#f2f2ee",
          fontFamily: "sans-serif",
        }}
      >
        <div style={{ display: "flex", fontSize: 30, fontWeight: 700, letterSpacing: 2 }}>
          FLEX <span style={{ color: "#c6f135", marginLeft: 10 }}>VAULT</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column" }}>
          <div style={{ display: "flex", fontSize: 28, color: "#c6f135", textTransform: "uppercase", letterSpacing: 4 }}>
            {card.eyebrow}
          </div>
          <div style={{ display: "flex", marginTop: 16, fontSize: card.title.length > 40 ? 64 : 84, fontWeight: 700, lineHeight: 1.05 }}>
            {card.title}
          </div>
          <div style={{ display: "flex", marginTop: 24, fontSize: 30, color: "#9a9a94" }}>{card.subtitle}</div>
        </div>
      </div>
    ),
    {
      ...SIZE,
      // The card follows the record's name, so don't let it be cached for a year.
      headers: { "Cache-Control": "public, max-age=3600, s-maxage=86400, stale-while-revalidate=604800" },
    }
  );
}
