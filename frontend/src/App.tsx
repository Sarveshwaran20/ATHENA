import { X } from "lucide-react";
import { BastionPanel } from "./components/BastionPanel";
import { ChatThread } from "./components/ChatThread";
import { Footer } from "./components/Footer";
import { Header } from "./components/Header";
import { PolicyRulesView } from "./components/PolicyRulesView";
import { FirewallProvider, useFirewall } from "./context/FirewallContext";

function AppShell() {
  const { activeTab, errorMessage, clearError, liveAnnouncement } = useFirewall();

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-bg text-text">
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      <Header />

      {errorMessage && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 border-b border-deny-border bg-deny-soft px-4 py-2 text-xs font-medium text-deny-fg"
        >
          <span>{errorMessage}</span>
          <button
            type="button"
            onClick={clearError}
            aria-label="Dismiss error"
            className="rounded-control p-1 hover:bg-surface/40 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      <main className="flex min-h-0 flex-1 overflow-hidden">
        {activeTab === "assistant" ? (
          <>
            <ChatThread />
            <BastionPanel />
          </>
        ) : (
          <PolicyRulesView />
        )}
      </main>

      <Footer />
    </div>
  );
}

export default function App() {
  return (
    <FirewallProvider>
      <AppShell />
    </FirewallProvider>
  );
}
