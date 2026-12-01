import { Skeleton } from "@/components/ui/skeleton";

export default function BlogPostLoading() {
  return (
    <div className="mx-auto max-w-2xl px-4 py-12 sm:px-6">
      <Skeleton className="h-3 w-20" />
      <Skeleton className="mt-3 h-10 w-3/4" />
      <Skeleton className="mt-2 h-3 w-40" />
      <Skeleton className="mt-6 aspect-[16/9] w-full" />
      <div className="mt-8 flex flex-col gap-2">
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="h-4 w-full" />
        ))}
      </div>
    </div>
  );
}
