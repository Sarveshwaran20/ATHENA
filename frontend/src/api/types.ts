import type {
  AuditLogEntry,
  CanaryTripwire,
  GateCheck,
  PinnedToolHash,
  PolicyMap,
  SessionTrustState,
  SubsystemState,
  ToolCallEvent,
} from "../types";

export interface SendMessageOpts {
  scenarioHint?: "safe" | "prompt_attack" | "external_email" | "mcp_tamper";
  file?: File | null;
  sourceUrl?: string;
  attachmentText?: string;
}

export interface PolicyState {
  rbac: PolicyMap;
  canaries: CanaryTripwire[];
}

export interface ApprovalResolution {
  entry: AuditLogEntry;
  followUpText: string;
}

export interface FirewallSnapshot {
  shieldEnabled: boolean;
  subsystems: SubsystemState;
  sessionTaint: SessionTrustState;
  policy: PolicyState;
  pinnedHashes: PinnedToolHash[];
  auditLog: AuditLogEntry[];
}

export type GateEvent =
  | {
      type: "tool_proposed";
      event: ToolCallEvent;
      entry: AuditLogEntry;
    }
  | {
      type: "gate_stage";
      eventId: string;
      stage: GateCheck["stage"];
      check: GateCheck;
      stepIndex: 1 | 2 | 3;
    }
  | {
      type: "verdict";
      eventId: string;
      entry: AuditLogEntry;
    }
  | {
      type: "hitl_required";
      eventId: string;
      entry: AuditLogEntry;
    }
  | {
      type: "assistant_text";
      text: string;
      breachAlert?: boolean;
    }
  | {
      type: "final";
      sessionTaint: SessionTrustState;
      shieldEnabled: boolean;
      breachSimulated?: boolean;
      pinnedHashes?: PinnedToolHash[];
    };

export interface FirewallClient {
  getSnapshot(): Promise<FirewallSnapshot>;
  sendMessage(
    prompt: string,
    attachment?: string | null,
    opts?: SendMessageOpts,
  ): AsyncIterable<GateEvent>;
  resolveApproval(
    eventId: string,
    decision: "approve" | "reject",
  ): Promise<ApprovalResolution>;
  executeRemediation(entryId: string): Promise<AuditLogEntry>;
  getPolicy(): Promise<PolicyState>;
  updatePolicy(patch: Partial<PolicyState>): Promise<PolicyState>;
  getPinnedHashes(): Promise<PinnedToolHash[]>;
  simulateTamper(): AsyncIterable<GateEvent>;
  listAuditLog(): Promise<AuditLogEntry[]>;
  clearAuditLog(): Promise<void>;
  exportJsonl(): Promise<string>;
  setSubsystems(subsystems: SubsystemState): Promise<SubsystemState>;
  setShield(enabled: boolean): Promise<boolean>;
  resetSession(): Promise<FirewallSnapshot>;
}
