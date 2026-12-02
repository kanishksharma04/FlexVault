// Rewrites product photos that point at outside hosts (retailer CDNs) to the
// generated placeholders, and drops such photos from authentication records
// (the queue card then shows the product's photos instead). Uploaded photos
// (local /uploads or Vercel Blob) and placeholders are left alone.
//
// Dry run by default; pass --apply to write.
//   Local DB:   USE_LOCAL_DB=1 npx tsx scripts/replace-hotlinked-images.ts [--apply]
//   Production: npx tsx scripts/replace-hotlinked-images.ts [--apply]   (uses .env.local)
//
// Safe to re-run: a second run finds nothing to change.
import { db } from "./lib/db";
import { isHotlinkedImage, replaceHotlinkedImages } from "../src/lib/product-images";

const apply = process.argv.includes("--apply");

function describeTarget() {
  try {
    const url = new URL(process.env.DATABASE_URL ?? "");
    return `${url.hostname}${url.pathname}`;
  } catch {
    return "(unparseable DATABASE_URL)";
  }
}

async function main() {
  console.log(`Target database: ${describeTarget()} — ${apply ? "APPLYING changes" : "dry run (pass --apply to write)"}`);

  const products = await db.product.findMany({ select: { id: true, name: true, brand: true, images: true } });
  const productUpdates = products
    .map((p) => ({ id: p.id, name: p.name, ...replaceHotlinkedImages(p) }))
    .filter((p) => p.changed);

  const records = await db.authenticationRecord.findMany({
    where: { inspectionPhotos: { isEmpty: false } },
    select: { id: true, inspectionPhotos: true },
  });
  const recordUpdates = records
    .map((r) => ({ id: r.id, photos: r.inspectionPhotos.filter((url) => !isHotlinkedImage(url)) }))
    .filter((r, i) => r.photos.length !== records[i].inspectionPhotos.length);

  const hosts = new Set(
    [...products.flatMap((p) => p.images), ...records.flatMap((r) => r.inspectionPhotos)]
      .filter(isHotlinkedImage)
      .map((url) => new URL(url).hostname)
  );

  console.log(`Products with outside photos: ${productUpdates.length} of ${products.length}`);
  console.log(`Authentication records with outside photos: ${recordUpdates.length} of ${records.length}`);
  console.log(`Outside hosts: ${hosts.size}${hosts.size ? ` (${[...hosts].sort().join(", ")})` : ""}`);

  if (!apply || (productUpdates.length === 0 && recordUpdates.length === 0)) return;

  await db.$transaction([
    ...productUpdates.map((p) => db.product.update({ where: { id: p.id }, data: { images: p.images } })),
    ...recordUpdates.map((r) =>
      db.authenticationRecord.update({ where: { id: r.id }, data: { inspectionPhotos: r.photos } })
    ),
  ]);
  console.log(`Updated ${productUpdates.length} products and ${recordUpdates.length} authentication records.`);
  console.log("Cached pages refresh within an hour, or redeploy to refresh them now.");
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await db.$disconnect();
  });
