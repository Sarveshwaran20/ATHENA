import type {
  GmailMessageItem,
  GoogleConnectionStatus,
  GoogleOAuthConfig,
  ScanEventItem,
} from "../types";

const API_ROOT = "/api";
const TOKEN_STORAGE_KEY = "athena_bastion_token";
const AUTH_VERIFIED_KEY = "athena_auth_verified";

const inflightOAuthCallbacks = new Map<string, Promise<AuthSuccessPayload>>();

export interface AuthSuccessPayload {
  token: string;
  username: string;
  connection: GoogleConnectionStatus;
}

export interface AuthSessionPayload {
  authenticated: boolean;
  username: string;
  oauthConfigured: boolean;
  connection: GoogleConnectionStatus | null;
}

export interface InboxPayload {
  connection: GoogleConnectionStatus;
  messages: GmailMessageItem[];
  scanEvents: ScanEventItem[];
  scannedCount?: number;
  blockedCount?: number;
}

export interface LlmActionPayload {
  blocked: boolean;
  llmHalted: boolean;
  action?: "summarize" | "draft_reply";
  model?: string;
  output?: string;
  reason?: string;
  badge?: string;
  detail?: string;
  latencyMs?: Record<string, number>;
  message: GmailMessageItem;
  scanEvents?: ScanEventItem[];
  gmailDraft?: { savedToGmail?: boolean; draftId?: string };
}

export function isAuthVerified(): boolean {
  if (import.meta.env.VITE_USE_MOCK === "true" || import.meta.env.VITE_API_TOKEN?.trim()) {
    return true;
  }
  try {
    return (
      window.localStorage.getItem(AUTH_VERIFIED_KEY) === "true" &&
      Boolean(window.localStorage.getItem(TOKEN_STORAGE_KEY))
    );
  } catch {
    return false;
  }
}

export function setAuthVerified(verified: boolean): void {
  try {
    if (verified) {
      window.localStorage.setItem(AUTH_VERIFIED_KEY, "true");
    } else {
      window.localStorage.removeItem(AUTH_VERIFIED_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

export function getStoredApiToken(): string | null {
  const envToken = import.meta.env.VITE_API_TOKEN?.trim();
  if (envToken) return envToken;
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredApiToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
      window.localStorage.removeItem(AUTH_VERIFIED_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

async function ensureToken(): Promise<string> {
  const existing = getStoredApiToken();
  if (existing) return existing;
  const resp = await fetch(`${API_ROOT}/bastion/bootstrap`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  if (!resp.ok) {
    throw new Error(`Authentication required (${resp.status})`);
  }
  const data = (await resp.json()) as { token?: string };
  if (!data.token) {
    throw new Error("Bootstrap did not return a session token");
  }
  setStoredApiToken(data.token);
  return data.token;
}

function extractApiErrorMessage(parsed: unknown, status: number): string {
  if (typeof parsed === "object" && parsed !== null) {
    const obj = parsed as Record<string, unknown>;
    if (obj.detail) return String(obj.detail);
    if (Array.isArray(obj.non_field_errors) && obj.non_field_errors.length > 0) {
      return String(obj.non_field_errors[0]);
    }
    for (const [field, val] of Object.entries(obj)) {
      if (Array.isArray(val) && val.length > 0) {
        return `${field}: ${String(val[0])}`;
      }
      if (typeof val === "string" && val.trim()) {
        return `${field}: ${val}`;
      }
    }
  }
  if (status >= 500) {
    return `Backend service error (HTTP ${status}). Verify backend on 127.0.0.1:8001 is running.`;
  }
  return `HTTP ${status}`;
}

async function apiJson<T>(
  path: string,
  init?: RequestInit & { skipAuth?: boolean; allowStatusCodes?: number[] },
): Promise<{ status: number; data: T }> {
  const headers = new Headers(init?.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (!init?.skipAuth) {
    const token = await ensureToken();
    headers.set("Authorization", `Token ${token}`);
  }
  const resp = await fetch(`${API_ROOT}${path}`, {
    ...init,
    headers,
  });

  let parsed: unknown = {};
  try {
    parsed = await resp.json();
  } catch {
    parsed = {};
  }

  const allowed = init?.allowStatusCodes ?? [];
  if (!resp.ok && !allowed.includes(resp.status)) {
    throw new Error(extractApiErrorMessage(parsed, resp.status));
  }
  return { status: resp.status, data: parsed as T };
}

export async function getGoogleOAuthConfig(): Promise<GoogleOAuthConfig> {
  const { data } = await apiJson<GoogleOAuthConfig>("/auth/google/config", {
    skipAuth: true,
  });
  return data;
}

export async function startGoogleOAuth(redirectUri: string): Promise<{
  configured: boolean;
  mode: "google_oauth" | "demo_mode";
  authUrl: string | null;
  detail?: string;
}> {
  const { data } = await apiJson<{
    configured: boolean;
    mode: "google_oauth" | "demo_mode";
    authUrl: string | null;
    detail?: string;
  }>("/auth/google/start", {
    method: "POST",
    skipAuth: true,
    body: JSON.stringify({ redirectUri }),
  });
  return data;
}

/**
 * Single-flight OAuth callback exchange: deduplicates concurrent StrictMode mounts
 * so Google's one-time authorization code is never redeemed twice.
 */
export async function completeGoogleCallback(
  code: string,
  state: string,
  redirectUri?: string,
): Promise<AuthSuccessPayload> {
  const cacheKey = `${state}:${code}`;
  const existing = inflightOAuthCallbacks.get(cacheKey);
  if (existing) {
    return existing;
  }

  const promise = (async () => {
    const { data } = await apiJson<AuthSuccessPayload>("/auth/google/callback", {
      method: "POST",
      skipAuth: true,
      body: JSON.stringify({ code, state, redirectUri }),
    });
    if (data.token) {
      setStoredApiToken(data.token);
      setAuthVerified(true);
    }
    return data;
  })().catch((err) => {
    inflightOAuthCallbacks.delete(cacheKey);
    throw err;
  });

  inflightOAuthCallbacks.set(cacheKey, promise);
  return promise;
}

export async function demoLogin(
  email = "operator@northstar.example",
  displayName = "ATHENA Demo Operator",
): Promise<AuthSuccessPayload> {
  const { data } = await apiJson<AuthSuccessPayload>("/auth/demo-login", {
    method: "POST",
    skipAuth: true,
    body: JSON.stringify({ email, displayName }),
  });
  if (data.token) {
    setStoredApiToken(data.token);
    setAuthVerified(true);
  }
  return data;
}

export async function registerOperator(
  username: string,
  password: string,
  email?: string,
): Promise<{ username: string; token: string }> {
  const { data } = await apiJson<{ username: string; token: string }>(
    "/auth/register/",
    {
      method: "POST",
      skipAuth: true,
      body: JSON.stringify({ username, password, email: email || "" }),
    },
  );
  if (data.token) {
    setStoredApiToken(data.token);
    setAuthVerified(true);
  }
  return data;
}

export async function loginOperator(
  username: string,
  password: string,
): Promise<{ token: string }> {
  const { data } = await apiJson<{ token: string }>("/auth/token/", {
    method: "POST",
    skipAuth: true,
    body: JSON.stringify({ username, password }),
  });
  if (data.token) {
    setStoredApiToken(data.token);
    setAuthVerified(true);
  }
  return data;
}

export async function getAuthSession(): Promise<AuthSessionPayload> {
  const { data } = await apiJson<AuthSessionPayload>("/auth/session");
  return data;
}

export async function logoutGmailSession(): Promise<void> {
  try {
    await apiJson("/auth/logout", {
      method: "POST",
      body: JSON.stringify({}),
    });
  } finally {
    setStoredApiToken(null);
    setAuthVerified(false);
  }
}

export async function getGmailInbox(): Promise<InboxPayload> {
  const { data } = await apiJson<InboxPayload>("/gmail/inbox");
  return data;
}

export async function scanGmailInbox(
  messageId?: string,
  fetchUrls = false,
): Promise<InboxPayload> {
  const { data } = await apiJson<InboxPayload>("/gmail/scan", {
    method: "POST",
    body: JSON.stringify({ messageId, fetchUrls }),
  });
  return data;
}

export async function scanCustomEmailPayload(payload: {
  sender: string;
  subject: string;
  bodyText: string;
  attachments?: Array<{ filename: string; mimeType: string; contentText: string }>;
  extractedUrls?: Array<{ url: string; contextText: string }>;
}): Promise<{ status: number; data: { blocked: boolean; message: GmailMessageItem; scanEvents: ScanEventItem[] } }> {
  return apiJson("/gmail/scan-custom", {
    method: "POST",
    allowStatusCodes: [403],
    body: JSON.stringify(payload),
  });
}

export async function summarizeVerifiedEmail(
  messageId: string,
  prompt?: string,
): Promise<{ status: number; data: LlmActionPayload }> {
  return apiJson(`/gmail/messages/${encodeURIComponent(messageId)}/summarize`, {
    method: "POST",
    allowStatusCodes: [403],
    body: JSON.stringify({ prompt }),
  });
}

export async function draftCleanReplyForEmail(
  messageId: string,
  prompt?: string,
  saveToGmail = false,
): Promise<{ status: number; data: LlmActionPayload }> {
  return apiJson(`/gmail/messages/${encodeURIComponent(messageId)}/draft-reply`, {
    method: "POST",
    allowStatusCodes: [403],
    body: JSON.stringify({ prompt, saveToGmail }),
  });
}
