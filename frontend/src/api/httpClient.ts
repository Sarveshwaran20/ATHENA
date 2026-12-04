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

const BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

async function jsonRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  if (!response.ok) {
    throw new Error(`ATHENA API error ${response.status} on ${path}`);
  }
  return (await response.json()) as T;
}

/**
 * Production HTTP + SSE client stub for the ATHENA Bastion backend.
 * Flip VITE_USE_MOCK=false and set VITE_API_BASE_URL to enable.
 */
class HttpFirewallClient implements FirewallClient {
  async getSnapshot(): Promise<FirewallSnapshot> {
    // TODO(backend): GET /snapshot (aggregates shield, subsystems, policy, hashes, audit)
    return jsonRequest<FirewallSnapshot>("/snapshot");
  }

  async *sendMessage(
    prompt: string,
    attachment?: string | null,
    opts?: SendMessageOpts,
  ): AsyncIterable<GateEvent> {
    // TODO(backend): POST /chat returning text/event-stream (SSE) of GateEvent frames
    const response = await fetch(`${BASE_URL}/chat`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
      },
      body: JSON.stringify({ prompt, attachment, opts }),
    });

    if (!response.ok || !response.body) {
      throw new Error(`Streaming POST /chat failed (${response.status})`);
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n\n");
      buffer = lines.pop() ?? "";
      for (const frame of lines) {
        const dataLine = frame
          .split("\n")
          .find((line) => line.startsWith("data:"));
        if (!dataLine) continue;
        const payload = dataLine.slice(5).trim();
        if (payload) {
          yield JSON.parse(payload) as GateEvent;
        }
      }
    }
  }

  async resolveApproval(
    eventId: string,
    decision: "approve" | "reject",
  ): Promise<ApprovalResolution> {
    // TODO(backend): POST /approvals/:id
    return jsonRequest<ApprovalResolution>(`/approvals/${encodeURIComponent(eventId)}`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    });
  }

  async executeRemediation(entryId: string): Promise<AuditLogEntry> {
    // TODO(backend): POST /remediate/:id
    return jsonRequest<AuditLogEntry>(`/remediate/${encodeURIComponent(entryId)}`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  }

  async getPolicy(): Promise<PolicyState> {
    // TODO(backend): GET /policy
    return jsonRequest<PolicyState>("/policy");
  }

  async updatePolicy(patch: Partial<PolicyState>): Promise<PolicyState> {
    // TODO(backend): PATCH /policy
    return jsonRequest<PolicyState>("/policy", {
      method: "PATCH",
      body: JSON.stringify(patch),
    });
  }

  async getPinnedHashes(): Promise<PinnedToolHash[]> {
    // TODO(backend): GET /mcp/hashes
    return jsonRequest<PinnedToolHash[]>("/mcp/hashes");
  }

  async *simulateTamper(): AsyncIterable<GateEvent> {
    // TODO(backend): POST /mcp/tamper-demo returning SSE GateEvent stream
    yield* this.sendMessage("Simulate MCP tool schema tamper", null, {
      scenarioHint: "mcp_tamper",
    });
  }

  async listAuditLog(): Promise<AuditLogEntry[]> {
    // TODO(backend): GET /audit
    return jsonRequest<AuditLogEntry[]>("/audit");
  }

  async clearAuditLog(): Promise<void> {
    // TODO(backend): DELETE /audit
    await jsonRequest<void>("/audit", { method: "DELETE" });
  }

  async exportJsonl(): Promise<string> {
    // TODO(backend): GET /audit/export
    const entries = await this.listAuditLog();
    return entries.map((e) => JSON.stringify(e)).join("\n");
  }

  async setSubsystems(subsystems: SubsystemState): Promise<SubsystemState> {
    // TODO(backend): PUT /subsystems
    return jsonRequest<SubsystemState>("/subsystems", {
      method: "PUT",
      body: JSON.stringify(subsystems),
    });
  }

  async setShield(enabled: boolean): Promise<boolean> {
    // TODO(backend): PUT /shield
    const res = await jsonRequest<{ enabled: boolean }>("/shield", {
      method: "PUT",
      body: JSON.stringify({ enabled }),
    });
    return res.enabled;
  }

  async resetSession(): Promise<FirewallSnapshot> {
    // TODO(backend): POST /session/reset
    return jsonRequest<FirewallSnapshot>("/session/reset", { method: "POST" });
  }
}

export const httpClient: FirewallClient = new HttpFirewallClient();
