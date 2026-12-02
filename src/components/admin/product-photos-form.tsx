"use client";

import { useState, useTransition } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { PhotoUploader } from "@/components/sell/photo-uploader";
import { updateProductImages } from "@/actions/admin-products";
import { MAX_PRODUCT_PHOTOS } from "@/lib/product-images";

/**
 * Lets an admin replace a product's placeholder art with real photos, uploaded
 * through the same adapter as listing photos (/api/uploads). Saved separately
 * from the product's text fields.
 */
export function ProductPhotosForm({ productId, images }: { productId: string; images: string[] }) {
  const [urls, setUrls] = useState(images);
  const [pending, startTransition] = useTransition();
  const dirty = urls.length !== images.length || urls.some((url, i) => url !== images[i]);

  return (
    <section aria-labelledby="product-photos-heading" className="flex flex-col gap-3 border-t border-border pt-4">
      <div>
        <h3 id="product-photos-heading" className="text-sm font-medium">Photos</h3>
        <p className="text-xs text-muted-foreground">
          Only upload photos you took or are licensed to use. The first photo is the main one. Remove them all to go
          back to the placeholder art.
        </p>
      </div>
      <PhotoUploader
        urls={urls}
        onChange={setUrls}
        max={MAX_PRODUCT_PHOTOS}
        label="Upload product photos"
        photoAlt="Product photo"
      />
      <div className="flex justify-end">
        <Button
          type="button"
          variant="secondary"
          disabled={!dirty || pending}
          onClick={() =>
            startTransition(async () => {
              const res = await updateProductImages(productId, urls);
              if ("error" in res) {
                toast.error(res.error);
                return;
              }
              toast.success("Photos saved.");
            })
          }
        >
          {pending ? "Saving photos..." : "Save photos"}
        </Button>
      </div>
    </section>
  );
}
