import { Skeleton } from "@/components/ui/skeleton";

/** Placeholder for the feed + card grid on /trend and /market while the filtered part streams in. */
export function FeedGridSkeleton() {
  return (
    <div className="mt-8 grid gap-8 lg:grid-cols-[1fr_1.4fr]" aria-hidden>
      <div className="flex flex-col gap-2">
        {Array.from({ length: 5 }, (_, i) => (
          <Skeleton key={i} className="h-16 w-full" />
        ))}
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="aspect-[3/4] w-full" />
        ))}
      </div>
    </div>
  );
}
