import { useEffect, useRef, useState } from "react";
import { CheckCircle2, Loader2, ShieldAlert } from "lucide-react";
import { completeGoogleCallback } from "../api/gmailClient";
import { LogoImage } from "./logo/LogoImage";

interface OAuthCallbackPageProps {
  onSuccess: () => void;
  onRetryLogin: () => void;
}

export function OAuthCallbackPage({ onSuccess, onRetryLogin }: OAuthCallbackPageProps) {
  const [status, setStatus] = useState<"exchanging" | "success" | "error">("exchanging");
  const [message, setMessage] = useState("Verifying Google OAuth 2.0 state and exchanging code...");

  const onSuccessRef = useRef(onSuccess);
  onSuccessRef.current = onSuccess;

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const oauthError = params.get("error");
    const code = params.get("code") || "";
    const state = params.get("state") || "";

    if (oauthError) {
      setStatus("error");
      setMessage(`Google OAuth was cancelled or denied: ${oauthError}`);
      return;
    }

    if (!code || !state) {
      setStatus("error");
      setMessage("Missing authorization code or CSRF state parameter in callback URL.");
      return;
    }

    let cancelled = false;
    const redirectUri = `${window.location.origin}/auth/google/callback`;
    completeGoogleCallback(code, state, redirectUri)
      .then((res) => {
        if (cancelled) return;
        setStatus("success");
        setMessage(`Connected ${res.connection.email}. Redirecting to Gmail Pre-Scanner...`);
        window.setTimeout(() => {
          onSuccessRef.current();
        }, 650);
      })
      .catch((err) => {
        if (cancelled) return;
        setStatus("error");
        setMessage(err instanceof Error ? err.message : "Google OAuth callback verification failed.");
      });

    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="dark flex min-h-screen items-center justify-center bg-[#070A0D] px-4 text-[#EDF2F7]">
      <div className="w-full max-w-md rounded-xl border border-[#1F2933] bg-[#0F1419] p-7 text-center shadow-2xl">
        <div className="flex justify-center">
          <LogoImage variant="lockup" tone="dark" height={36} />
        </div>

        <div className="mt-6 flex flex-col items-center gap-3">
          {status === "exchanging" && (
            <Loader2 className="h-8 w-8 animate-spin text-[#4ADE80]" aria-hidden="true" />
          )}
          {status === "success" && (
            <CheckCircle2 className="h-8 w-8 text-[#4ADE80]" aria-hidden="true" />
          )}
          {status === "error" && (
            <ShieldAlert className="h-8 w-8 text-[#F87171]" aria-hidden="true" />
          )}

          <h1 className="text-base font-semibold text-[#EDF2F7]">
            {status === "exchanging"
              ? "Completing Google Sign-In"
              : status === "success"
                ? "Gmail Connected Securely"
                : "OAuth Verification Error"}
          </h1>
          <p className="text-xs text-[#8B9BB0]">{message}</p>
        </div>

        {status === "error" && (
          <button
            type="button"
            onClick={onRetryLogin}
            className="mt-6 inline-flex items-center justify-center rounded-lg border border-[#1F2933] bg-[#151C23] px-4 py-2 text-xs font-semibold text-[#EDF2F7] hover:bg-[#1F2933] transition-colors cursor-pointer"
          >
            Return to Sign In (/login)
          </button>
        )}
      </div>
    </div>
  );
}
