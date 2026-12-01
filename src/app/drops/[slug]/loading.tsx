import { Skeleton } from "@/components/ui/skeleton";

export default function DropLoading() {
  return (
    <div>
      <Skeleton className="h-72 w-full rounded-none sm:h-96" />
      <div className="mx-auto grid max-w-6xl grid-cols-2 gap-4 px-4 py-10 sm:grid-cols-3 sm:px-6 lg:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => (
          <Skeleton key={i} className="aspect-[3/4] w-full" />
        ))}
      </div>
    </div>
  );
}
