import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  ArrowLeft,
  CheckCircle2,
  FlaskConical,
  Home,
  Loader2,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
  UserPlus,
} from "lucide-react";
import {
  demoLogin,
  getGoogleOAuthConfig,
  isAuthVerified,
  loginOperator,
  registerOperator,
  startGoogleOAuth,
} from "../api/gmailClient";
import type { GoogleOAuthConfig } from "../types";
import { LogoImage } from "./logo/LogoImage";

interface LoginPageProps {
  onSuccess: () => void;
  onBackToApp: () => void;
}

type AuthTabMode = "signin" | "signup" | "oauth";

const MINIMAL_SCOPE_LABELS: Array<{ scope: string; desc: string }> = [
  { scope: "openid / email / profile", desc: "Verify Google identity only" },
  { scope: "gmail.readonly", desc: "Extract & CNN-scan emails/attachments before AI" },
  { scope: "gmail.compose", desc: "Save verified clean reply drafts only" },
];

const sleep = (ms: number) => new Promise((resolve) => window.setTimeout(resolve, ms));

export function LoginPage({ onSuccess, onBackToApp }: LoginPageProps) {
  const [config, setConfig] = useState<GoogleOAuthConfig | null>(null);
  const [loadingConfig, setLoadingConfig] = useState(true);
  const [authTab, setAuthTab] = useState<AuthTabMode>(() => {
    if (typeof window !== "undefined") {
      const mode = new URLSearchParams(window.location.search).get("mode");
      if (mode === "signup") return "signup";
    }
    return "signin";
  });

  // Local Operator Auth fields
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [email, setEmail] = useState("");
  const [demoEmail, setDemoEmail] = useState("operator@northstar.example");

  // Deliberate staged authentication delay feedback
  const [authPhase, setAuthPhase] = useState<string | null>(null);
  const [authProgress, setAuthProgress] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const landingUrl =
    import.meta.env.VITE_LANDING_URL ||
    (typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:3000`
      : "http://localhost:3000");

  const isBusy = authPhase !== null;

  useEffect(() => {
    let active = true;
    getGoogleOAuthConfig()
      .then((cfg) => {
        if (active) setConfig(cfg);
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Unable to load OAuth config");
        }
      })
      .finally(() => {
        if (active) setLoadingConfig(false);
      });
    return () => {
      active = false;
    };
  }, []);

  async function runStagedDelay(stageOneLabel: string, actionFn: () => Promise<void>) {
    setError(null);
    setAuthProgress(28);
    setAuthPhase(stageOneLabel);
    try {
      await sleep(480);
      setAuthProgress(68);
      setAuthPhase("Provisioning encrypted session & Bastion policy snapshot...");
      await actionFn();
      setAuthProgress(100);
      setAuthPhase("Perimeter cleared — entering ATHENA Bastion...");
      await sleep(450);
      onSuccess();
    } catch (err) {
      setAuthPhase(null);
      setAuthProgress(0);
      setError(err instanceof Error ? err.message : "Authentication failed");
    }
  }

  async function handleOperatorSignIn(e: React.FormEvent) {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError("Enter both operator username and password.");
      return;
    }
    await runStagedDelay("Verifying operator credentials...", async () => {
      await loginOperator(username.trim(), password);
    });
  }

  async function handleOperatorSignUp(e: React.FormEvent) {
    e.preventDefault();
    if (!username.trim() || password.length < 8) {
      setError("Username required and password must be at least 8 characters.");
      return;
    }
    await runStagedDelay("Creating operator identity & hashing secrets...", async () => {
      await registerOperator(username.trim(), password, email.trim() || undefined);
    });
  }

  async function handleGoogleSignIn() {
    setError(null);
    setAuthProgress(40);
    setAuthPhase("Preparing Google OAuth 2.0 CSRF state...");
    try {
      await sleep(420);
      const redirectUri =
        config?.redirectUri || `${window.location.origin}/auth/google/callback`;
      const res = await startGoogleOAuth(redirectUri);
      if (res.configured && res.authUrl) {
        setAuthProgress(100);
        setAuthPhase("Redirecting to Google consent...");
        window.location.assign(res.authUrl);
        return;
      }
      setAuthPhase(null);
      setAuthProgress(0);
      setError(
        res.detail ||
          "Google OAuth credentials are not configured in .env yet. Use Operator Sign In/Up or Demo Mode.",
      );
    } catch (err) {
      setAuthPhase(null);
      setAuthProgress(0);
      setError(err instanceof Error ? err.message : "Failed to start Google OAuth");
    }
  }

  async function handleDemoSignIn() {
    await runStagedDelay("Initializing Demo / Test Mode mailbox...", async () => {
      await demoLogin(demoEmail.trim() || "operator@northstar.example");
    });
  }

  return (
    <div className="dark flex min-h-screen flex-col items-center justify-center bg-[#070A0D] px-4 py-10 text-[#EDF2F7]">
      <motion.div
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
        className="w-full max-w-md space-y-5"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <a
              href={landingUrl}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#1F2933] bg-[#0F1419] px-3 py-1.5 text-xs font-medium text-[#8B9BB0] hover:text-[#EDF2F7] transition-colors"
            >
              <Home className="h-3.5 w-3.5 text-[#34D399]" aria-hidden="true" />
              <span>Homepage</span>
            </a>
            {isAuthVerified() && (
              <button
                type="button"
                onClick={onBackToApp}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#1F2933] bg-[#0F1419] px-3 py-1.5 text-xs font-medium text-[#8B9BB0] hover:text-[#EDF2F7] transition-colors cursor-pointer"
              >
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Dashboard</span>
              </button>
            )}
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-md border border-[#1D4D32] bg-[#0F2A1B] px-2.5 py-1 font-mono text-[10px] font-semibold text-[#4ADE80]">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>ZERO-TRUST AUTH</span>
          </span>
        </div>

        <div className="rounded-xl border border-[#1F2933] bg-[#0F1419] p-6 shadow-2xl">
          <div className="flex flex-col items-center text-center">
            <LogoImage variant="lockup" tone="dark" height={34} priority />
            <h1 className="mt-4 text-lg font-semibold tracking-tight text-[#EDF2F7]">
              Operator Authentication Portal
            </h1>
            <p className="mt-1 text-xs text-[#8B9BB0]">
              Sign in or create an operator account before accessing Pre-LLM scanners and RBAC gates.
            </p>
          </div>

          <div className="mt-4">
            <button
              type="button"
              onClick={() => void handleGoogleSignIn()}
              disabled={loadingConfig || isBusy}
              className="flex w-full items-center justify-center gap-2.5 rounded-lg border border-[#1F2933] bg-white px-4 py-2.5 text-xs font-semibold text-[#070A0D] hover:bg-[#EDF2F7] disabled:opacity-60 transition-colors cursor-pointer"
            >
              <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                <path
                  fill="#4285F4"
                  d="M23.745 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-8.97z"
                />
                <path
                  fill="#34A853"
                  d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24z"
                />
                <path
                  fill="#FBBC05"
                  d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14z"
                />
                <path
                  fill="#EA4335"
                  d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96z"
                />
              </svg>
              <span>
                {config?.configured
                  ? "Continue with Google"
                  : "Continue with Google (OAuth 2.0)"}
              </span>
            </button>
            <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-[#8B9BB0]">
              <span>Scopes: openid, email, profile, gmail.readonly, gmail.compose</span>
              <span className={config?.configured ? "text-[#4ADE80]" : "text-[#FBBF24]"}>
                {loadingConfig
                  ? "Checking .env..."
                  : config?.configured
                    ? "Configured"
                    : "Unconfigured"}
              </span>
            </div>
          </div>

          {/* Segmented Mode Tabs with Framer Motion layoutId */}
          <div className="mt-4 grid grid-cols-3 gap-1 rounded-lg border border-[#1F2933] bg-[#070A0D] p-1">
            {(
              [
                { id: "signin", label: "Sign In" },
                { id: "signup", label: "Sign Up" },
                { id: "oauth", label: "Google / Demo" },
              ] as const
            ).map((tab) => {
              const active = authTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  disabled={isBusy}
                  onClick={() => {
                    setError(null);
                    setAuthTab(tab.id);
                  }}
                  className={`relative rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    active ? "text-[#070A0D]" : "text-[#8B9BB0] hover:text-[#EDF2F7]"
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="login-mode-pill"
                      transition={{ type: "spring", stiffness: 420, damping: 30 }}
                      className="absolute inset-0 rounded-md bg-[#34D399]"
                    />
                  )}
                  <span className="relative z-10">{tab.label}</span>
                </button>
              );
            })}
          </div>

          {/* Auth Verification Delay Progress State */}
          <AnimatePresence>
            {authPhase && (
              <motion.div
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                className="mt-4 overflow-hidden rounded-lg border border-[#1D4D32] bg-[#0F2A1B] p-3"
              >
                <div className="flex items-center gap-2 font-mono text-[11px] text-[#4ADE80]">
                  <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" aria-hidden="true" />
                  <span>{authPhase}</span>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-[#070A0D]">
                  <motion.div
                    initial={{ width: "0%" }}
                    animate={{ width: `${authProgress}%` }}
                    transition={{ duration: 0.35, ease: "easeOut" }}
                    className="h-full bg-[#34D399]"
                  />
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {error && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2 rounded-lg border border-[#5C2326] bg-[#2B1214] px-3 py-2.5 text-xs text-[#F87171]"
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <AnimatePresence mode="wait">
            {authTab === "signin" && (
              <motion.form
                key="signin-form"
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                transition={{ duration: 0.2 }}
                onSubmit={(e) => void handleOperatorSignIn(e)}
                className="mt-5 space-y-3"
              >
                <div>
                  <label
                    htmlFor="signin-username"
                    className="mb-1 block text-xs font-medium text-[#8B9BB0]"
                  >
                    Operator Username
                  </label>
                  <input
                    id="signin-username"
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="e.g. secops_admin"
                    className="w-full rounded-lg border border-[#1F2933] bg-[#070A0D] px-3 py-2 text-xs text-[#EDF2F7] placeholder-[#5B6B62] focus:border-[#34D399] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="signin-password"
                    className="mb-1 block text-xs font-medium text-[#8B9BB0]"
                  >
                    Password
                  </label>
                  <input
                    id="signin-password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full rounded-lg border border-[#1F2933] bg-[#070A0D] px-3 py-2 text-xs text-[#EDF2F7] placeholder-[#5B6B62] focus:border-[#34D399] focus:outline-none"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isBusy}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#34D399] px-4 py-2.5 text-xs font-semibold text-[#070A0D] hover:bg-[#6EE7B7] disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{isBusy ? "Verifying Session..." : "Sign In to Bastion"}</span>
                </button>
              </motion.form>
            )}

            {authTab === "signup" && (
              <motion.form
                key="signup-form"
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                transition={{ duration: 0.2 }}
                onSubmit={(e) => void handleOperatorSignUp(e)}
                className="mt-5 space-y-3"
              >
                <div>
                  <label
                    htmlFor="signup-username"
                    className="mb-1 block text-xs font-medium text-[#8B9BB0]"
                  >
                    New Operator Username
                  </label>
                  <input
                    id="signup-username"
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="operator_name"
                    className="w-full rounded-lg border border-[#1F2933] bg-[#070A0D] px-3 py-2 text-xs text-[#EDF2F7] placeholder-[#5B6B62] focus:border-[#34D399] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="signup-email"
                    className="mb-1 block text-xs font-medium text-[#8B9BB0]"
                  >
                    Work Email (optional)
                  </label>
                  <input
                    id="signup-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@northstar.example"
                    className="w-full rounded-lg border border-[#1F2933] bg-[#070A0D] px-3 py-2 text-xs text-[#EDF2F7] placeholder-[#5B6B62] focus:border-[#34D399] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="signup-password"
                    className="mb-1 block text-xs font-medium text-[#8B9BB0]"
                  >
                    Password (min 8 characters)
                  </label>
                  <input
                    id="signup-password"
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full rounded-lg border border-[#1F2933] bg-[#070A0D] px-3 py-2 text-xs text-[#EDF2F7] placeholder-[#5B6B62] focus:border-[#34D399] focus:outline-none"
                  />
                </div>

                <button
                  type="submit"
                  disabled={isBusy}
                  className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#34D399] px-4 py-2.5 text-xs font-semibold text-[#070A0D] hover:bg-[#6EE7B7] disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{isBusy ? "Provisioning Account..." : "Create Operator Account"}</span>
                </button>
              </motion.form>
            )}

            {authTab === "oauth" && (
              <motion.div
                key="oauth-panel"
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
                transition={{ duration: 0.2 }}
                className="mt-5 space-y-4"
              >
                <button
                  type="button"
                  onClick={() => void handleGoogleSignIn()}
                  disabled={loadingConfig || isBusy}
                  className="flex w-full items-center justify-center gap-2.5 rounded-lg border border-[#1F2933] bg-white px-4 py-2.5 text-xs font-semibold text-[#070A0D] hover:bg-[#EDF2F7] disabled:opacity-60 transition-colors cursor-pointer"
                >
                  <svg className="h-4 w-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
                    <path
                      fill="#4285F4"
                      d="M23.745 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-8.97z"
                    />
                    <path
                      fill="#34A853"
                      d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24z"
                    />
                    <path
                      fill="#FBBC05"
                      d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14z"
                    />
                    <path
                      fill="#EA4335"
                      d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96z"
                    />
                  </svg>
                  <span>
                    {config?.configured
                      ? "Sign in with Google"
                      : "Sign in with Google (OAuth 2.0)"}
                  </span>
                </button>

                <div className="rounded-lg border border-[#1F2933] bg-[#070A0D] p-3">
                  <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#8B9BB0]">
                    Minimal Requested Scopes
                  </p>
                  <ul className="mt-2 space-y-1.5">
                    {MINIMAL_SCOPE_LABELS.map((item) => (
                      <li key={item.scope} className="flex items-start gap-2 text-[11px]">
                        <CheckCircle2
                          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#4ADE80]"
                          aria-hidden="true"
                        />
                        <span className="font-mono text-[#EDF2F7]">{item.scope}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="border-t border-[#1F2933] pt-3 space-y-2.5">
                  <label
                    htmlFor="demo-email"
                    className="flex items-center gap-1.5 text-xs font-medium text-[#8B9BB0]"
                  >
                    <Mail className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Demo Sandbox Mailbox</span>
                  </label>
                  <input
                    id="demo-email"
                    type="email"
                    value={demoEmail}
                    onChange={(e) => setDemoEmail(e.target.value)}
                    placeholder="operator@northstar.example"
                    className="w-full rounded-lg border border-[#1F2933] bg-[#070A0D] px-3 py-2 text-xs text-[#EDF2F7] focus:border-[#34D399] focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => void handleDemoSignIn()}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-[#1D4D32] bg-[#0F2A1B] px-4 py-2 text-xs font-semibold text-[#4ADE80] hover:bg-[#165337] disabled:opacity-60 transition-colors cursor-pointer"
                  >
                    <FlaskConical className="h-4 w-4" aria-hidden="true" />
                    <span>Continue in Demo / Test Mode</span>
                  </button>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </motion.div>
    </div>
  );
}
