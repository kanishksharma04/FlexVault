import type { Metadata } from "next";
import Image from "next/image";
import Link from "next/link";
import { ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { getCertificateForVerification } from "@/lib/queries/certificate";
import { checkCertificate, CERTIFICATE_CODE_LENGTH } from "@/lib/business/certificate";
import { TierBadge } from "@/components/vault/tier-badge";
import { brandedName, generatedOgImage, NO_INDEX, pageMetadata, shareableImage } from "@/lib/seo";

type Props = {
  params: Promise<{ listingId: string }>;
  searchParams: Promise<{ cert?: string | string[] }>;
};

/**
 * Titled after the item so a shared certificate link previews well, but
 * kept out of search results: these pages are for checking one item's
 * certificate, not for browsing. The ?cert= code is left out of the
 * canonical URL.
 */
export async function generateMetadata({ params }: Pick<Props, "params">): Promise<Metadata> {
  const { listingId } = await params;
  const certificate = await getCertificateForVerification(listingId);
  if (!certificate) {
    return { title: "Certificate not found", description: "Flex Vault has no approved authentication for this item.", robots: NO_INDEX };
  }
  const { product } = certificate;
  return pageMetadata({
    title: `Certificate for ${product.name}`,
    description: `Check the Flex Vault certificate of authenticity for this ${brandedName(product.brand, product.name)}.`,
    path: `/verify/${certificate.listingId}`,
    image: shareableImage(product.images[0], generatedOgImage("product", product.slug)),
    imageAlt: product.name,
    robots: NO_INDEX,
  });
}

const RESULT = {
  verified: {
    icon: ShieldCheck,
    title: "VERIFIED",
    body: "This certificate code matches Flex Vault's record for this item.",
    className: "border-acid/40 bg-acid/10 text-acid",
  },
  mismatch: {
    icon: ShieldAlert,
    title: "DOES NOT MATCH",
    body: "This certificate code doesn't match our record for this item. The certificate may not belong to it.",
    className: "border-hype/40 bg-hype/10 text-hype",
  },
  "no-code": {
    icon: ShieldQuestion,
    title: "NO CODE TO CHECK",
    body: `This item is authenticated. Scan the QR code on its certificate, or add the first ${CERTIFICATE_CODE_LENGTH} characters of the certificate hash as ?cert=, to check the certificate itself.`,
    className: "border-border bg-card text-foreground",
  },
} as const;

function formatDate(date: Date) {
  return date.toLocaleDateString("en-IN", { day: "numeric", month: "long", year: "numeric", timeZone: "Asia/Kolkata" });
}

// Checks the certificate (and the ?cert= code) against the database on every request.
export const instant = false;

export default async function VerifyCertificatePage({ params, searchParams }: Props) {
  const [{ listingId }, { cert }] = await Promise.all([params, searchParams]);
  const certificate = await getCertificateForVerification(listingId);

  if (!certificate) {
    return (
      <div className="mx-auto max-w-lg px-4 py-16 text-center sm:px-6">
        <ShieldAlert className="mx-auto size-10 text-hype" />
        <h1 className="mt-4 font-display text-3xl tracking-wide">NOT VERIFIED</h1>
        <p className="mt-3 text-sm text-muted-foreground">
          Flex Vault has no approved authentication for this item. Don&apos;t treat it as authenticated by Flex Vault.
        </p>
        <Link href="/authentication" className="mt-6 inline-block text-sm text-acid hover:underline">
          How authentication works
        </Link>
      </div>
    );
  }

  const result = RESULT[checkCertificate(certificate.certificateHash, typeof cert === "string" ? cert : undefined)];
  const Icon = result.icon;
  const image = certificate.product.images[0];

  return (
    <div className="mx-auto max-w-lg px-4 py-16 sm:px-6">
      <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">Certificate of authenticity</p>

      <div role="status" className={`mt-4 flex items-start gap-3 border p-4 ${result.className}`}>
        <Icon className="mt-0.5 size-5 shrink-0" />
        <div>
          <h1 className="font-display text-2xl tracking-wide">{result.title}</h1>
          <p className="mt-1 text-sm text-muted-foreground">{result.body}</p>
        </div>
      </div>

      <div className="mt-6 flex gap-4 border border-border bg-card p-4">
        {image && (
          <div className="relative size-24 shrink-0 overflow-hidden rounded-sm bg-vault-3">
            <Image src={image} alt={certificate.product.name} fill className="object-cover" />
          </div>
        )}
        <dl className="flex flex-col gap-2 text-sm">
          <div>
            <dt className="font-mono text-[11px] uppercase tracking-widest text-muted-foreground">Item</dt>
            <dd className="font-semibold">
              <Link href={`/product/${certificate.product.slug}`} className="hover:text-acid">
                {certificate.product.name}
              </Link>
            </dd>
            <dd className="text-xs text-muted-foreground">
              {certificate.product.brand} · {certificate.condition.replace(/_/g, " ")}
            </dd>
          </div>
          <div>
            <dt className="font-mono text-[11px] uppercase tracking-widest text-muted-foreground">Seller</dt>
            <dd className="flex items-center gap-2">
              {certificate.seller.name} <TierBadge tier={certificate.seller.sellerTier} />
            </dd>
          </div>
          {certificate.approvedAt && (
            <div>
              <dt className="font-mono text-[11px] uppercase tracking-widest text-muted-foreground">Authenticated on</dt>
              <dd>{formatDate(certificate.approvedAt)}</dd>
            </div>
          )}
        </dl>
      </div>
    </div>
  );
}
