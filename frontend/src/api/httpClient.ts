import type {
  AuditLogEntry,
  PinnedToolHash,
  SubsystemState,
} from "../types";
import type {
  ApprovalResolution,
  FirewallClient,
  FirewallSnapshot,
  GateEvent,
  PolicyState,
  SendMessageOpts,
} from "./types";

const BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? "/api/bastion").replace(/\/+$/, "");
const TOKEN_STORAGE_KEY = "athena_bastion_token";

let tokenPromise: Promise<string> | null = null;

function readStoredToken(): string | null {
  const envToken = import.meta.env.VITE_API_TOKEN?.trim();
  if (envToken) return envToken;
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

function writeStoredToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted contexts
  }
}

async function ensureAuthToken(forceRefresh = false): Promise<string> {
  if (!forceRefresh) {
    const existing = readStoredToken();
    if (existing) return existing;
  } else {
    writeStoredToken(null);
  }

  if (!tokenPromise) {
    tokenPromise = (async () => {
      const response = await fetch(`${BASE_URL}/bootstrap`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (!response.ok) {
        throw new Error(`ATHENA auth bootstrap failed (${response.status})`);
      }
      const data = (await response.json()) as { token?: string };
      if (!data.token) {
        throw new Error("ATHENA auth bootstrap returned no token");
      }
      writeStoredToken(data.token);
      return data.token;
    })().finally(() => {
      tokenPromise = null;
    });
  }

  return tokenPromise;
}

async function authorizedFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = await ensureAuthToken(false);
  const makeRequest = (authToken: string) =>
    fetch(`${BASE_URL}${path}`, {
      ...init,
      headers: {
        ...init?.headers,
        Authorization: `Token ${authToken}`,
      },
    });

  let response = await makeRequest(token);
  if (response.status === 401 && !import.meta.env.VITE_API_TOKEN) {
    const refreshedToken = await ensureAuthToken(true);
    response = await makeRequest(refreshedToken);
  }
  return response;
}

async function jsonRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await authorizedFetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  if (!response.ok) {
    let detail = "";
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (errBody.detail) detail = `: ${errBody.detail}`;
    } catch {
      // Ignore JSON parse failure on error body
    }
    throw new Error(`ATHENA API error ${response.status} on ${path}${detail}`);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

async function* streamSseEvents(
  path: string,
  body: unknown,
  formData?: FormData,
): AsyncIterable<GateEvent> {
  const response = await authorizedFetch(path, {
    method: "POST",
    headers: formData
      ? { Accept: "text/event-stream" }
      : {
          "Content-Type": "application/json",
          Accept: "text/event-stream",
        },
    body: formData ?? JSON.stringify(body),
  });

  if (!response.ok || !response.body) {
    throw new Error(`Streaming POST ${path} failed (${response.status})`);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  const parseFrames = (rawFrames: string[]): GateEvent[] => {
    const events: GateEvent[] = [];
    for (const frame of rawFrames) {
      const dataLines = frame
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim());
      if (dataLines.length === 0) continue;
      const payload = dataLines.join("\n");
      if (payload) {
        events.push(JSON.parse(payload) as GateEvent);
      }
    }
    return events;
  };

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split(/\r?\n\r?\n/);
    buffer = frames.pop() ?? "";
    for (const evt of parseFrames(frames)) {
      yield evt;
    }
  }

  buffer += decoder.decode();
  if (buffer.trim()) {
    for (const evt of parseFrames(buffer.split(/\r?\n\r?\n/))) {
      yield evt;
    }
  }
}

/**
 * Production HTTP + SSE client connected to the Django ATHENA Bastion backend.
 */
class HttpFirewallClient implements FirewallClient {
  async getSnapshot(): Promise<FirewallSnapshot> {
    return jsonRequest<FirewallSnapshot>("/snapshot");
  }

  async *sendMessage(
    prompt: string,
    attachment?: string | null,
    opts?: SendMessageOpts,
  ): AsyncIterable<GateEvent> {
    if (opts?.file) {
      const formData = new FormData();
      formData.append("prompt", prompt);
      formData.append("file", opts.file);
      if (attachment) formData.append("attachment", attachment);
      if (opts.sourceUrl) formData.append("sourceUrl", opts.sourceUrl);
      if (opts.scenarioHint) {
        formData.append("opts", JSON.stringify({ scenarioHint: opts.scenarioHint }));
      }
      yield* streamSseEvents("/chat", null, formData);
      return;
    }

    yield* streamSseEvents("/chat", {
      prompt,
      attachment,
      sourceUrl: opts?.sourceUrl ?? null,
      attachmentText: opts?.attachmentText ?? null,
      opts: opts ? { scenarioHint: opts.scenarioHint } : undefined,
    });
  }

  async resolveApproval(
    eventId: string,
    decision: "approve" | "reject",
  ): Promise<ApprovalResolution> {
    return jsonRequest<ApprovalResolution>(`/approvals/${encodeURIComponent(eventId)}`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    });
  }

  async executeRemediation(entryId: string): Promise<AuditLogEntry> {
    return jsonRequest<AuditLogEntry>(`/remediate/${encodeURIComponent(entryId)}`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  }

  async getPolicy(): Promise<PolicyState> {
    return jsonRequest<PolicyState>("/policy");
  }

  async updatePolicy(patch: Partial<PolicyState>): Promise<PolicyState> {
    return jsonRequest<PolicyState>("/policy", {
      method: "PATCH",
      body: JSON.stringify(patch),
    });
  }

  async getPinnedHashes(): Promise<PinnedToolHash[]> {
    return jsonRequest<PinnedToolHash[]>("/mcp/hashes");
  }

  async *simulateTamper(): AsyncIterable<GateEvent> {
    yield* streamSseEvents("/mcp/tamper-demo", {});
  }

  async listAuditLog(): Promise<AuditLogEntry[]> {
    return jsonRequest<AuditLogEntry[]>("/audit");
  }

  async clearAuditLog(): Promise<void> {
    await jsonRequest<void>("/audit", { method: "DELETE" });
  }

  async exportJsonl(): Promise<string> {
    const response = await authorizedFetch("/audit/export");
    if (!response.ok) {
      throw new Error(`ATHENA API error ${response.status} on /audit/export`);
    }
    return response.text();
  }

  async setSubsystems(subsystems: SubsystemState): Promise<SubsystemState> {
    return jsonRequest<SubsystemState>("/subsystems", {
      method: "PUT",
      body: JSON.stringify(subsystems),
    });
  }

  async setShield(enabled: boolean): Promise<boolean> {
    const res = await jsonRequest<{ enabled: boolean }>("/shield", {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    });
    return res.enabled;
  }

  async resetSession(): Promise<FirewallSnapshot> {
    return jsonRequest<FirewallSnapshot>("/session/reset", { method: "POST" });
  }
}

export const httpClient: FirewallClient = new HttpFirewallClient();
