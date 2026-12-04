import { useMock } from "../api";
import { useFirewall } from "../context/FirewallContext";
import { LogoImage } from "./logo/LogoImage";

export function Footer() {
  const { darkMode } = useFirewall();

  return (
    <footer className="py-2.5 px-4 text-center border-t border-border bg-surface">
      <div className="inline-flex items-center gap-2 rounded-full border border-border bg-surface-2 px-3 py-1 text-xs text-text-muted">
        <LogoImage
          variant="emblem"
          tone={darkMode ? "dark" : "light"}
          height={16}
          className="shrink-0"
        />
        <span>
          {useMock
            ? "Round 0/1 Interactive Prototype — Deterministic Policy & Taint Simulation"
            : "ATHENA Bastion — Connected to Django Live Security Guard"}
        </span>
      </div>
    </footer>
  );
}
