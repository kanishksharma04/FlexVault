"use client";

import { useEffect, useState, useSyncExternalStore } from "react";
import { createPortal } from "react-dom";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { SearchBar } from "./search-bar";

// Nothing to subscribe to: the value only differs between the server render
// (no document, so no portal) and the client.
const noopSubscribe = () => () => {};

function useIsClient() {
  return useSyncExternalStore(
    noopSubscribe,
    () => true,
    () => false,
  );
}

/** The plain link to /search: off the home page, and the server-rendered placeholder. */
export function SearchLink() {
  return (
    <Button asChild variant="ghost" size="icon" aria-label="Search">
      <Link href="/search">
        <Search className="size-5" />
      </Link>
    </Button>
  );
}

export function SearchTrigger() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const isClient = useIsClient();

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open]);

  if (pathname !== "/") return <SearchLink />;

  return (
    <>
      <Button variant="ghost" size="icon" aria-label="Search" onClick={() => setOpen(true)}>
        <Search className="size-5" />
      </Button>

      {isClient && open &&
        createPortal(
          <div
            className="fixed inset-0 z-50 flex justify-center overflow-y-auto bg-vault/70 px-4 pt-[16vh] backdrop-blur-sm"
            onClick={() => setOpen(false)}
          >
            <div className="h-fit w-full max-w-xl" onClick={(e) => e.stopPropagation()}>
              <SearchBar autoFocus onNavigate={() => setOpen(false)} />
            </div>
          </div>,
          document.body,
        )}
    </>
  );
}
