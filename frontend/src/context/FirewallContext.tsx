import {
  createContext,
  useContext,
  useEffect,
  useRef,
  type ReactNode,
} from "react";
import { createStore, useStore } from "zustand";
import { firewallClient } from "../api";
import { isAuthVerified } from "../api/gmailClient";
import type { GateEvent, PolicyState, SendMessageOpts } from "../api/types";
import type {
  AppTab,
  AuditLogEntry,
  ChatMessage,
  GateCheck,
  PinnedToolHash,
  PolicyToolName,
  SessionTrustState,
  SubsystemState,
  Verdict,
} from "../types";

export interface ToolPipelineState {
  eventId: string;
  tool: string;
  args: Record<string, unknown>;
  source: string;
  activeStep: 1 | 2 | 3 | 4;
  resolved: boolean;
  checks: GateCheck[];
  entry: AuditLogEntry;
  resolvingApproval?: boolean;
  remediating?: boolean;
}

export interface FirewallStoreState {
  initialized: boolean;
  hydratedOk: boolean;
  isStreaming: boolean;
  activeTab: AppTab;
  darkMode: boolean;
  panelOpen: boolean;
  shieldEnabled: boolean;
  subsystems: SubsystemState;
  sessionTaint: SessionTrustState;
  policy: PolicyState;
  pinnedHashes: PinnedToolHash[];
  auditLog: AuditLogEntry[];
  messages: ChatMessage[];
  toolPipelines: Record<string, ToolPipelineState>;
  approvingIds: Record<string, boolean>;
  remediatingIds: Record<string, boolean>;
  lastGateLatencyMs: number | null;
  lastApiLatencyMs: number | null;
  liveAnnouncement: string;
  errorMessage: string | null;

  hydrate: (force?: boolean) => Promise<void>;
  setActiveTab: (tab: AppTab) => void;
  toggleDarkMode: () => void;
  setPanelOpen: (open: boolean) => void;
  setShield: (enabled: boolean) => Promise<void>;
  toggleSubsystem: (key: keyof SubsystemState) => Promise<void>;
  sendPrompt: (
    prompt: string,
    attachment?: string | null,
    opts?: SendMessageOpts,
  ) => Promise<void>;
  resolveApproval: (eventId: string, decision: "approve" | "reject") => Promise<void>;
  executeRemediation: (entryId: string) => Promise<void>;
  updateRbacRule: (tool: PolicyToolName, verdict: Verdict) => Promise<void>;
  toggleCanaryRule: (canaryId: string) => Promise<void>;
  triggerTamperDemo: () => Promise<void>;
  clearAuditLog: () => Promise<void>;
  exportAuditJsonl: () => Promise<void>;
  resetChat: () => Promise<void>;
  clearError: () => void;
}

function applyDarkClass(dark: boolean): void {
  const root = document.documentElement;
  root.classList.add("theme-switching");
  root.classList.toggle("dark", dark);
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      root.classList.remove("theme-switching");
    });
  });
}

function createFirewallStore() {
  return createStore<FirewallStoreState>((set, get) => ({
    initialized: false,
    hydratedOk: false,
    isStreaming: false,
    activeTab: "assistant",
    darkMode: false,
    panelOpen: true,
    shieldEnabled: true,
    subsystems: {
      coreEngine: true,
      smartSync: true,
      shieldGuard: true,
    },
    sessionTaint: "TRUSTED",
    policy: {
      rbac: {
        read_doc: "ALLOW",
        summarize_text: "ALLOW",
        read_env: "DENY",
        send_email: "ASK",
      },
      canaries: [],
    },
    pinnedHashes: [],
    auditLog: [],
    messages: [],
    toolPipelines: {},
    approvingIds: {},
    remediatingIds: {},
    lastGateLatencyMs: null,
    lastApiLatencyMs: null,
    liveAnnouncement: "",
    errorMessage: null,

    hydrate: async (force = false) => {
      if (get().initialized && !force) return;
      const t0 = performance.now();
      try {
        const snapshot = await firewallClient.getSnapshot();
        const apiMs = Math.max(1, Math.round(performance.now() - t0));
        const latestGate = snapshot.auditLog[0]?.latencyMs ?? null;
        set({
          initialized: true,
          hydratedOk: true,
          errorMessage: null,
          shieldEnabled: snapshot.shieldEnabled,
          subsystems: snapshot.subsystems,
          sessionTaint: snapshot.sessionTaint,
          policy: snapshot.policy,
          pinnedHashes: snapshot.pinnedHashes,
          auditLog: snapshot.auditLog,
          lastApiLatencyMs: apiMs,
          lastGateLatencyMs: latestGate,
        });
      } catch (err) {
        set({
          initialized: false,
          hydratedOk: false,
          errorMessage: err instanceof Error ? err.message : "Failed to initialize firewall state",
        });
      }
    },

    setActiveTab: (tab) => set({ activeTab: tab }),

    toggleDarkMode: () => {
      const next = !get().darkMode;
      applyDarkClass(next);
      set({
        darkMode: next,
        liveAnnouncement: next ? "Dark mode enabled" : "Light mode enabled",
      });
    },

    setPanelOpen: (open) => set({ panelOpen: open }),

    setShield: async (enabled) => {
      const t0 = performance.now();
      try {
        const updated = await firewallClient.setShield(enabled);
        set({
          shieldEnabled: updated,
          lastApiLatencyMs: Math.max(1, Math.round(performance.now() - t0)),
          liveAnnouncement: updated
            ? "ATHENA Bastion Shield turned ON"
            : "ATHENA Bastion Shield turned OFF — Unprotected mode",
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Failed to toggle shield" });
      }
    },

    toggleSubsystem: async (key) => {
      const current = get().subsystems;
      const next: SubsystemState = { ...current, [key]: !current[key] };
      const t0 = performance.now();
      try {
        const saved = await firewallClient.setSubsystems(next);
        set({
          subsystems: saved,
          lastApiLatencyMs: Math.max(1, Math.round(performance.now() - t0)),
          liveAnnouncement: `${key} ${saved[key] ? "enabled" : "disabled"}`,
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Failed to update subsystem" });
      }
    },

    sendPrompt: async (prompt, attachment, opts) => {
      const hasAttachmentSource = Boolean(opts?.file || opts?.sourceUrl || attachment);
      const trimmed = prompt.trim() || (hasAttachmentSource ? "Inspect and summarize the attached content." : "");
      if (!trimmed || get().isStreaming) return;

      const userMsg: ChatMessage = {
        id: `msg_u_${Date.now().toString(36)}`,
        role: "user",
        content: trimmed,
        attachment: opts?.file?.name ?? attachment ?? undefined,
        sourceUrl: opts?.sourceUrl ?? undefined,
      };

      set((state) => ({
        isStreaming: true,
        errorMessage: null,
        messages: [...state.messages, userMsg],
        liveAnnouncement: "Sending prompt through ATHENA Bastion firewall",
      }));

      const t0 = performance.now();
      try {
        const receivedHashes = await consumeStream(
          firewallClient.sendMessage(trimmed, attachment, opts),
          set,
        );
        if (!receivedHashes) {
          const hashes = await firewallClient.getPinnedHashes();
          set({ pinnedHashes: hashes });
        }
        set({ lastApiLatencyMs: Math.max(1, Math.round(performance.now() - t0)) });
      } catch (err) {
        set({
          errorMessage: err instanceof Error ? err.message : "Failed to process message",
        });
      } finally {
        set({ isStreaming: false });
      }
    },

    resolveApproval: async (eventId, decision) => {
      set((state) => {
        const existing = state.toolPipelines[eventId];
        return {
          approvingIds: { ...state.approvingIds, [eventId]: true },
          toolPipelines: existing
            ? {
                ...state.toolPipelines,
                [eventId]: { ...existing, resolvingApproval: true },
              }
            : state.toolPipelines,
        };
      });

      try {
        const { entry, followUpText } = await firewallClient.resolveApproval(eventId, decision);
        set((state) => {
          const existing = state.toolPipelines[eventId];
          const nextApproving = { ...state.approvingIds };
          delete nextApproving[eventId];
          const updatedPipelines = existing
            ? {
                ...state.toolPipelines,
                [eventId]: {
                  ...existing,
                  entry,
                  resolvingApproval: false,
                },
              }
            : state.toolPipelines;

          const confirmMsg: ChatMessage = {
            id: `msg_hitl_${Date.now().toString(36)}`,
            role: "assistant",
            content: followUpText,
          };

          return {
            approvingIds: nextApproving,
            toolPipelines: updatedPipelines,
            auditLog: state.auditLog.map((item) => (item.id === entry.id ? entry : item)),
            messages: [...state.messages, confirmMsg],
            liveAnnouncement:
              decision === "approve"
                ? `Approved execution of ${entry.tool}`
                : `Rejected execution of ${entry.tool}`,
          };
        });
      } catch (err) {
        set((state) => {
          const existing = state.toolPipelines[eventId];
          const nextApproving = { ...state.approvingIds };
          delete nextApproving[eventId];
          return {
            errorMessage: err instanceof Error ? err.message : "Approval failed",
            approvingIds: nextApproving,
            toolPipelines: existing
              ? {
                  ...state.toolPipelines,
                  [eventId]: { ...existing, resolvingApproval: false },
                }
              : state.toolPipelines,
          };
        });
      }
    },

    executeRemediation: async (entryId) => {
      set((state) => {
        const existing = state.toolPipelines[entryId];
        return {
          remediatingIds: { ...state.remediatingIds, [entryId]: true },
          toolPipelines: existing
            ? {
                ...state.toolPipelines,
                [entryId]: { ...existing, remediating: true },
              }
            : state.toolPipelines,
        };
      });

      try {
        const updatedEntry = await firewallClient.executeRemediation(entryId);
        const snapshot = await firewallClient.getSnapshot();

        set((state) => {
          const existing = state.toolPipelines[entryId];
          const nextRemediating = { ...state.remediatingIds };
          delete nextRemediating[entryId];
          return {
            sessionTaint: snapshot.sessionTaint,
            pinnedHashes: snapshot.pinnedHashes,
            remediatingIds: nextRemediating,
            auditLog: state.auditLog.map((item) =>
              item.id === updatedEntry.id ? updatedEntry : item,
            ),
            toolPipelines: existing
              ? {
                ...state.toolPipelines,
                [entryId]: {
                  ...existing,
                  entry: updatedEntry,
                  remediating: false,
                },
              }
              : state.toolPipelines,
            liveAnnouncement: `Incident ${updatedEntry.tool} marked REMEDIATED`,
          };
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Remediation failed" });
        set((state) => {
          const existing = state.toolPipelines[entryId];
          const nextRemediating = { ...state.remediatingIds };
          delete nextRemediating[entryId];
          return {
            errorMessage: err instanceof Error ? err.message : "Remediation failed",
            remediatingIds: nextRemediating,
            toolPipelines: existing
              ? {
                ...state.toolPipelines,
                [entryId]: { ...existing, remediating: false },
              }
              : state.toolPipelines,
          };
        });
      }
    },

    updateRbacRule: async (tool, verdict) => {
      const current = get().policy;
      const nextRbac = { ...current.rbac, [tool]: verdict };
      try {
        const updated = await firewallClient.updatePolicy({ rbac: nextRbac });
        set({
          policy: updated,
          liveAnnouncement: `Policy updated: ${tool} set to ${verdict}`,
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Policy update failed" });
      }
    },

    toggleCanaryRule: async (canaryId) => {
      const current = get().policy;
      const nextCanaries = current.canaries.map((c) =>
        c.id === canaryId ? { ...c, enabled: !c.enabled } : c,
      );
      try {
        const updated = await firewallClient.updatePolicy({ canaries: nextCanaries });
        set({
          policy: updated,
          liveAnnouncement: "Canary tripwire rule updated",
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Canary update failed" });
      }
    },

    triggerTamperDemo: async () => {
      if (get().isStreaming) return;
      const userMsg: ChatMessage = {
        id: `msg_u_${Date.now().toString(36)}`,
        role: "user",
        content: "Run mcp.invoice_parser on vendor_invoice_Q4.pdf (verify tool schema integrity)",
      };

      set((state) => ({
        activeTab: "assistant",
        isStreaming: true,
        errorMessage: null,
        messages: [...state.messages, userMsg],
        liveAnnouncement: "Running MCP schema rug-pull detection demo",
      }));

      try {
        const receivedHashes = await consumeStream(firewallClient.simulateTamper(), set);
        if (!receivedHashes) {
          const hashes = await firewallClient.getPinnedHashes();
          set({ pinnedHashes: hashes });
        }
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Tamper simulation failed" });
      } finally {
        set({ isStreaming: false });
      }
    },

    clearAuditLog: async () => {
      await firewallClient.clearAuditLog();
      set({
        auditLog: [],
        liveAnnouncement: "Audit log cleared",
      });
      try {
        await firewallClient.clearAuditLog();
        set({
          auditLog: [],
          liveAnnouncement: "Audit log cleared",
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Failed to clear audit log" });
      }
    },

    exportAuditJsonl: async () => {
      const content = await firewallClient.exportJsonl();
      const blob = new Blob([content ? `${content}\n` : ""], {
        type: "application/x-ndjson;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `athena-bastion-audit-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.jsonl`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      set({ liveAnnouncement: "Exported audit log as JSONL" });
      try {
        const content = await firewallClient.exportJsonl();
        const blob = new Blob([content ? `${content}\n` : ""], {
          type: "application/x-ndjson;charset=utf-8",
        });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = `athena-bastion-audit-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.jsonl`;
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10_000);
        set({ liveAnnouncement: "Exported audit log as JSONL" });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Failed to export audit log" });
      }
    },

    resetChat: async () => {
      const snapshot = await firewallClient.resetSession();
      set({
        messages: [],
        toolPipelines: {},
        sessionTaint: snapshot.sessionTaint,
        pinnedHashes: snapshot.pinnedHashes,
        liveAnnouncement: "Conversation reset",
      });
      try {
        const snapshot = await firewallClient.resetSession();
        set({
          messages: [],
          toolPipelines: {},
          sessionTaint: snapshot.sessionTaint,
          pinnedHashes: snapshot.pinnedHashes,
          liveAnnouncement: "Conversation reset",
        });
      } catch (err) {
        set({ errorMessage: err instanceof Error ? err.message : "Failed to reset session" });
      }
    },

    clearError: () => set({ errorMessage: null }),
  }));
}

async function consumeStream(
  stream: AsyncIterable<GateEvent>,
  set: (
    partial:
      | Partial<FirewallStoreState>
      | ((state: FirewallStoreState) => Partial<FirewallStoreState>),
  ) => void,
): Promise<boolean> {
  let receivedHashes = false;
  for await (const evt of stream) {
    switch (evt.type) {
      case "tool_proposed": {
        const firewallMsg: ChatMessage = {
          id: `msg_fw_${evt.event.id}`,
          role: "firewall",
          content: evt.event.tool,
          toolEventId: evt.event.id,
        };
        set((state) => ({
          messages: [...state.messages, firewallMsg],
          toolPipelines: {
            ...state.toolPipelines,
            [evt.event.id]: {
              eventId: evt.event.id,
              tool: evt.event.tool,
              args: evt.event.args,
              source: evt.event.source,
              activeStep: 1,
              resolved: false,
              checks: [],
              entry: evt.entry,
            },
          },
          liveAnnouncement: `Intercepted tool call ${evt.event.tool}`,
        }));
        break;
      }

      case "gate_stage": {
        set((state) => {
          const existing = state.toolPipelines[evt.eventId];
          if (!existing) return state;
          const nextStep = (evt.stepIndex < 3 ? evt.stepIndex + 1 : 4) as 1 | 2 | 3 | 4;
          return {
            toolPipelines: {
              ...state.toolPipelines,
              [evt.eventId]: {
                ...existing,
                activeStep: nextStep,
                checks: [...existing.checks, evt.check],
              },
            },
          };
        });
        break;
      }

      case "verdict": {
        set((state) => {
          const existing = state.toolPipelines[evt.eventId];
          return {
            lastGateLatencyMs: evt.entry.latencyMs,
            auditLog: [
              evt.entry,
              ...state.auditLog.filter((item) => item.id !== evt.entry.id),
            ],
            toolPipelines: existing
              ? {
                ...state.toolPipelines,
                [evt.eventId]: {
                  ...existing,
                  activeStep: 4,
                  resolved: true,
                  checks: evt.entry.checks,
                  entry: evt.entry,
                },
              }
              : state.toolPipelines,
            liveAnnouncement: `${evt.entry.tool} verdict: ${evt.entry.verdict}`,
          };
        });
        break;
      }

      case "hitl_required": {
        set({
          liveAnnouncement: `Human approval required for ${evt.entry.tool}`,
        });
        break;
      }

      case "assistant_text": {
        const assistantMsg: ChatMessage = {
          id: `msg_a_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
          role: "assistant",
          content: evt.text,
          breachAlert: evt.breachAlert,
        };
        set((state) => ({
          messages: [...state.messages, assistantMsg],
        }));
        break;
      }

      case "final": {
        if (evt.pinnedHashes) {
          receivedHashes = true;
        }
        set((state) => ({
          sessionTaint: evt.sessionTaint,
          shieldEnabled: evt.shieldEnabled,
          pinnedHashes: evt.pinnedHashes ?? state.pinnedHashes,
        }));
        break;
      }
    }
  }
  return receivedHashes;
}

type FirewallStoreApi = ReturnType<typeof createFirewallStore>;

const FirewallContext = createContext<FirewallStoreApi | null>(null);

export function FirewallProvider({ children }: { children: ReactNode }) {
  const storeRef = useRef<FirewallStoreApi | null>(null);
  if (!storeRef.current) {
    storeRef.current = createFirewallStore();
  }

  useEffect(() => {
    const path = window.location.pathname.replace(/\/+$/, "") || "/";
    if (path === "/login" || path === "/auth/google/callback" || !isAuthVerified()) {
      return;
    }
    void storeRef.current?.getState().hydrate();
  }, []);

  return (
    <FirewallContext.Provider value={storeRef.current}>
      {children}
    </FirewallContext.Provider>
  );
}

export function useFirewall(): FirewallStoreState {
  const store = useContext(FirewallContext);
  if (!store) {
    throw new Error("useFirewall must be used within a FirewallProvider");
  }
  return useStore(store);
}
