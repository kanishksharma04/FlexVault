"use client";

import { createContext, useContext, useEffect, useMemo, useState, useCallback } from "react";
import { toPaise } from "@/lib/money";

export type CartItem = {
  listingId: string;
  productName: string;
  brand: string;
  image: string;
  price: number; // paise
  size?: string | null;
  condition: string;
  sellerName: string;
};

type CartContextValue = {
  items: CartItem[];
  isOpen: boolean;
  open: () => void;
  close: () => void;
  toggle: () => void;
  addItem: (item: CartItem) => void;
  removeItem: (listingId: string) => void;
  clear: () => void;
  subtotal: number;
  lastAdded: string | null;
};

const CartContext = createContext<CartContextValue | null>(null);
// v2: prices are integer paise. Carts saved under the old key held rupees and
// are converted once on load.
const STORAGE_KEY = "flexvault:cart:v2";
const LEGACY_RUPEE_STORAGE_KEY = "flexvault:cart";

function readStoredCart(): CartItem[] | null {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (raw) return JSON.parse(raw);

  const legacy = localStorage.getItem(LEGACY_RUPEE_STORAGE_KEY);
  if (!legacy) return null;
  localStorage.removeItem(LEGACY_RUPEE_STORAGE_KEY);
  return (JSON.parse(legacy) as CartItem[]).map((item) => ({ ...item, price: toPaise(item.price) }));
}

export function CartProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<CartItem[]>([]);
  const [isOpen, setIsOpen] = useState(false);
  const [lastAdded, setLastAdded] = useState<string | null>(null);
  const [hydrated, setHydrated] = useState(false);

  useEffect(() => {
    try {
      const stored = readStoredCart();
      // Syncing from localStorage (an external system) can only happen after mount.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      if (stored) setItems(stored);
    } catch {
      // ignore corrupt cart storage
    } finally {
      setHydrated(true);
    }
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(items));
  }, [items, hydrated]);

  const addItem = useCallback((item: CartItem) => {
    setItems((prev) => (prev.some((i) => i.listingId === item.listingId) ? prev : [...prev, item]));
    setLastAdded(item.listingId);
    setIsOpen(true);
  }, []);

  const removeItem = useCallback((listingId: string) => {
    setItems((prev) => prev.filter((i) => i.listingId !== listingId));
  }, []);

  const clear = useCallback(() => setItems([]), []);

  const subtotal = useMemo(() => items.reduce((sum, i) => sum + i.price, 0), [items]);

  const value: CartContextValue = {
    items,
    isOpen,
    open: () => setIsOpen(true),
    close: () => setIsOpen(false),
    toggle: () => setIsOpen((v) => !v),
    addItem,
    removeItem,
    clear,
    subtotal,
    lastAdded,
  };

  return <CartContext.Provider value={value}>{children}</CartContext.Provider>;
}

export function useCart() {
  const ctx = useContext(CartContext);
  if (!ctx) throw new Error("useCart must be used within CartProvider");
  return ctx;
}
