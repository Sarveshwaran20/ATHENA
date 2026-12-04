import {
  Moon,
  PanelRightClose,
  PanelRightOpen,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { useFirewall } from "../context/FirewallContext";
import { LogoImage } from "./logo/LogoImage";

export function Header() {
  const {
    activeTab,
    setActiveTab,
    darkMode,
    toggleDarkMode,
    panelOpen,
    setPanelOpen,
    shieldEnabled,
    setShield,
  } = useFirewall();

  return (
    <header className="sticky top-0 z-30 bg-surface border-b border-border shadow-soft">
      {!shieldEnabled && (
        <div
          className="h-[3px] w-full bg-deny-accent"
          role="status"
          aria-label="Unprotected mode active"
        />
      )}

      <div className="mx-auto flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 lg:px-6">
        {/* Left: Logo lockup + product title + Bastion status pill + latency chip */}
        <div className="flex flex-wrap items-center gap-3 min-w-0">
          <div className="flex items-center gap-2.5">
            <LogoImage
              variant="lockup"
              tone={darkMode ? "dark" : "light"}
              height={32}
              priority
              className="shrink-0 select-none"
            />
            <span className="hidden sm:inline-block h-5 w-px bg-border" aria-hidden="true" />
            <span className="text-sm font-semibold tracking-tight text-text">
              ATHENA Assistant
            </span>
          </div>

          {shieldEnabled ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-brand-200 bg-brand-50 px-2.5 py-1 text-xs font-medium text-brand-700 dark:border-brand-800 dark:bg-brand-950 dark:text-brand-300 shadow-shield-glow">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Protected by ATHENA Bastion</span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-deny-border bg-deny-soft px-2.5 py-1 text-xs font-semibold text-deny-fg">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Unprotected</span>
            </span>
          )}

          <span className="hidden xl:inline-flex items-center rounded-full border border-border bg-surface-2 px-2.5 py-0.5 text-[11px] font-medium text-text-muted">
            Gate overhead &lt; 100 ms (simulated)
          </span>
        </div>

        {/* Center/Right: Tabs + Master Shield Toggle + Dark Mode + Panel Toggle */}
        <div className="flex flex-wrap items-center gap-2.5">
          <nav
            role="tablist"
            aria-label="Primary workspace views"
            className="inline-flex items-center rounded-control border border-border bg-surface-2 p-0.5"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "assistant"}
              onClick={() => setActiveTab("assistant")}
              className={`rounded-[8px] px-3 py-1.5 text-xs font-medium transition-colors ${
                activeTab === "assistant"
                  ? "bg-surface text-text shadow-soft"
                  : "text-text-muted hover:text-text"
              }`}
            >
              Assistant
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "policy"}
              onClick={() => setActiveTab("policy")}
              className={`rounded-[8px] px-3 py-1.5 text-xs font-medium transition-colors ${
                activeTab === "policy"
                  ? "bg-surface text-text shadow-soft"
                  : "text-text-muted hover:text-text"
              }`}
            >
              Policy &amp; Canary Rules
            </button>
          </nav>

          {/* Master Shield ON/OFF Switch */}
          <div className="flex items-center gap-2 rounded-control border border-border bg-surface-2 px-2.5 py-1">
            <span
              className={`text-xs font-semibold ${
                shieldEnabled ? "text-brand-700 dark:text-brand-300" : "text-deny-fg"
              }`}
            >
              {shieldEnabled ? "Shield ON" : "Shield OFF"}
            </span>
            <button
              type="button"
              role="switch"
              aria-checked={shieldEnabled}
              aria-label="Toggle master firewall shield"
              onClick={() => void setShield(!shieldEnabled)}
              className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full transition-colors ${
                shieldEnabled ? "bg-brand-600" : "bg-deny-accent"
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow-soft transition-transform ${
                  shieldEnabled ? "translate-x-[18px]" : "translate-x-[3px]"
                }`}
              />
            </button>
          </div>

          {/* Dark mode toggle */}
          <button
            type="button"
            onClick={toggleDarkMode}
            aria-label={darkMode ? "Switch to light mode" : "Switch to dark mode"}
            title={darkMode ? "Light mode" : "Dark mode"}
            className="inline-flex h-8 w-8 items-center justify-center rounded-control border border-border bg-surface text-text-muted hover:bg-surface-2 hover:text-text transition-colors"
          >
            {darkMode ? (
              <Sun className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Moon className="h-4 w-4" aria-hidden="true" />
            )}
          </button>

          {/* Firewall panel toggle */}
          {activeTab === "assistant" && (
            <button
              type="button"
              onClick={() => setPanelOpen(!panelOpen)}
              aria-expanded={panelOpen}
              aria-label={panelOpen ? "Close ATHENA Bastion panel" : "Open ATHENA Bastion panel"}
              className="inline-flex items-center gap-1.5 rounded-control border border-border bg-surface px-2.5 py-1.5 text-xs font-medium text-text hover:bg-surface-2 transition-colors"
            >
              {panelOpen ? (
                <PanelRightClose className="h-4 w-4 text-text-muted" aria-hidden="true" />
              ) : (
                <PanelRightOpen className="h-4 w-4 text-text-muted" aria-hidden="true" />
              )}
              <span className="hidden sm:inline">Firewall Panel</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
