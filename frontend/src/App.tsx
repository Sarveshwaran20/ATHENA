import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { X } from "lucide-react";
import { getAuthSession, isAuthVerified } from "./api/gmailClient";
import { BastionPanel } from "./components/BastionPanel";
import { ChatThread } from "./components/ChatThread";
import { CustomLoadingScreen } from "./components/CustomLoadingScreen";
import { Footer } from "./components/Footer";
import { Header } from "./components/Header";
import { InboxScannerView } from "./components/InboxScannerView";
import { LoginPage } from "./components/LoginPage";
import { OAuthCallbackPage } from "./components/OAuthCallbackPage";
import { PolicyRulesView } from "./components/PolicyRulesView";
import { FirewallProvider, useFirewall } from "./context/FirewallContext";
import type { AppTab, GoogleConnectionStatus } from "./types";

function normalizeRoute(pathname: string): string {
  const cleaned = pathname.replace(/\/+$/, "") || "/";
  if (cleaned === "/dashboard") return "/";
  return cleaned;
}

function tabForRoute(pathname: string): AppTab {
  if (pathname === "/inbox") return "inbox";
  if (pathname === "/policy") return "policy";
  return "assistant";
}

function resolveLandingUrl(): string {
  return (
    import.meta.env.VITE_LANDING_URL ||
    `${window.location.protocol}//${window.location.hostname}:3000`
  );
}

function AppShell() {
  const {
    activeTab,
    setActiveTab,
    hydratedOk,
    hydrate,
    errorMessage,
    clearError,
    liveAnnouncement,
  } = useFirewall();

  const [routePath, setRoutePath] = useState<string>(() =>
    normalizeRoute(window.location.pathname),
  );
  const [authed, setAuthed] = useState<boolean>(() => isAuthVerified());
  const [gmailConnection, setGmailConnection] = useState<GoogleConnectionStatus | null>(
    null,
  );
  const [minBootDone, setMinBootDone] = useState(false);

  useEffect(() => {
    const timer = window.setTimeout(() => setMinBootDone(true), 860);
    return () => window.clearTimeout(timer);
  }, []);

  const navigateTo = useCallback(
    (nextPath: string, tab?: AppTab) => {
      const normalized = normalizeRoute(nextPath);
      if (window.location.pathname !== normalized) {
        window.history.pushState({}, "", normalized);
      }
      setRoutePath(normalized);
      if (tab) {
        setActiveTab(tab);
      } else if (normalized === "/" || normalized === "/inbox" || normalized === "/policy") {
        setActiveTab(tabForRoute(normalized));
      }
    },
    [setActiveTab],
  );

  // Unauthenticated root visits route back to the public Homepage (:3000), or /login if :3000 is offline
  useEffect(() => {
    if (
      routePath === "/login" ||
      routePath === "/auth/google/callback" ||
      authed
    ) {
      return;
    }

    let cancelled = false;
    const landingUrl = resolveLandingUrl();
    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), 900);

    fetch(landingUrl, { mode: "no-cors", signal: controller.signal })
      .then(() => {
        if (!cancelled) {
          window.location.replace(landingUrl);
        }
      })
      .catch(() => {
        if (!cancelled) {
          navigateTo("/login");
        }
      })
      .finally(() => window.clearTimeout(timeoutId));

    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timeoutId);
    };
  }, [routePath, authed, navigateTo]);

  useEffect(() => {
    const handlePop = () => {
      const next = normalizeRoute(window.location.pathname);
      setRoutePath(next);
      setAuthed(isAuthVerified());
      if (next === "/" || next === "/inbox" || next === "/policy") {
        setActiveTab(tabForRoute(next));
      }
    };
    window.addEventListener("popstate", handlePop);
    return () => window.removeEventListener("popstate", handlePop);
  }, [setActiveTab]);

  useEffect(() => {
    if (routePath === "/inbox" || routePath === "/policy" || routePath === "/") {
      setActiveTab(tabForRoute(routePath));
    }
  }, [routePath, setActiveTab]);

  useEffect(() => {
    if (routePath === "/login" || routePath === "/auth/google/callback" || !authed) {
      return;
    }
    let active = true;
    getAuthSession()
      .then((res) => {
        if (active) setGmailConnection(res.connection);
      })
      .catch(() => {
        // Ignore until session authenticated
      });
    return () => {
      active = false;
    };
  }, [routePath, authed, hydratedOk]);

  const handleLoginSuccess = useCallback(
    (targetPath: "/" | "/inbox", targetTab: "assistant" | "inbox") => {
      setAuthed(true);
      void hydrate(true);
      navigateTo(targetPath, targetTab);
    },
    [hydrate, navigateTo],
  );

  const handleRetryLogin = useCallback(() => {
    navigateTo("/login");
  }, [navigateTo]);

  if (routePath === "/login") {
    return (
      <LoginPage
        onSuccess={() => handleLoginSuccess("/", "assistant")}
        onBackToApp={() => {
          if (isAuthVerified()) {
            setAuthed(true);
            navigateTo("/", "assistant");
          } else {
            window.location.assign(resolveLandingUrl());
          }
        }}
      />
    );
  }

  if (routePath === "/auth/google/callback") {
    return (
      <OAuthCallbackPage
        onSuccess={() => handleLoginSuccess("/inbox", "inbox")}
        onRetryLogin={handleRetryLogin}
      />
    );
  }

  if (!authed) {
    return <CustomLoadingScreen statusLabel="Routing to ATHENA Bastion Homepage" />;
  }

  const showBootLoader = !minBootDone;

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-bg text-text">
      <AnimatePresence>
        {showBootLoader && <CustomLoadingScreen />}
      </AnimatePresence>

      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      <Header
        connectedEmail={gmailConnection?.connected ? gmailConnection.email : null}
        onNavigateLogin={() => navigateTo("/login")}
        onSelectTab={(tab) => {
          const nextPath = tab === "inbox" ? "/inbox" : tab === "policy" ? "/policy" : "/";
          navigateTo(nextPath, tab);
        }}
      />

      {errorMessage && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 border-b border-deny-border bg-deny-soft px-4 py-2 text-xs font-medium text-deny-fg"
        >
          <span>{errorMessage}</span>
          <div className="flex items-center gap-1.5">
            {!hydratedOk && (
              <button
                type="button"
                onClick={() => void hydrate(true)}
                className="rounded-control border border-deny-border bg-surface px-2.5 py-0.5 text-[11px] font-semibold text-deny-fg hover:bg-surface-2 cursor-pointer"
              >
                Retry Connection
              </button>
            )}
            <button
              type="button"
              onClick={clearError}
              aria-label="Dismiss error"
              className="rounded-control p-1 hover:bg-surface/40 cursor-pointer"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      <main className="relative flex min-h-0 flex-1 overflow-hidden">
        <AnimatePresence mode="wait">
          {activeTab === "assistant" ? (
            <motion.div
              key="tab-assistant"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: "easeOut" }}
              className="flex min-h-0 flex-1 overflow-hidden"
            >
              <ChatThread />
              <BastionPanel />
            </motion.div>
          ) : activeTab === "inbox" ? (
            <motion.div
              key="tab-inbox"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: "easeOut" }}
              className="flex min-h-0 flex-1 overflow-hidden"
            >
              <InboxScannerView
                onNavigateLogin={() => navigateTo("/login")}
                onConnectionChange={setGmailConnection}
              />
            </motion.div>
          ) : (
            <motion.div
              key="tab-policy"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: "easeOut" }}
              className="flex min-h-0 flex-1 overflow-hidden"
            >
              <PolicyRulesView />
            </motion.div>
          )}
        </AnimatePresence>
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
