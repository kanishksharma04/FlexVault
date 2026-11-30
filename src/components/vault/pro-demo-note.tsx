/** Said wherever the Pro price appears: this is a demo and no money is charged. */
export function ProDemoNote({ className }: { className?: string }) {
  return (
    <p className={`font-mono text-xs text-acid ${className ?? ""}`}>
      Demo: upgrading is free. No money is charged and no payment details are asked for.
    </p>
  );
}
