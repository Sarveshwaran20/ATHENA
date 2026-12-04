export type Verdict = "ALLOW" | "DENY" | "ASK";

export type TaintLevel = "TRUSTED_USER" | "UNTRUSTED_EXTERNAL";

export type FinalState =
  | "EXECUTED"
  | "BLOCKED"
  | "APPROVED"
  | "REJECTED"
  | "PENDING"
  | "REMEDIATED";

export interface ToolCallEvent {
  id: string;
  tool: string;
  args: Record<string, unknown>;
  taint: TaintLevel;
  source: string;
  timestamp: string;
}

export interface GateCheck {
  stage: "INTENT" | "TAINT_RBAC" | "CANARY_SCHEMA";
  passed: boolean;
  skipped?: boolean;
  detail: string;
}

export interface AuditLogEntry {
  id: string;
  ts: string;
  tool: string;
  args: Record<string, unknown>;
  taint: TaintLevel;
  verdict: Verdict;
  state: FinalState;
  rule?: string;
  asset?: string;
  reason: string;
  remediation?: string;
  latencyMs: number;
  checks: GateCheck[];
}

export interface SubsystemState {
  coreEngine: boolean;
  smartSync: boolean;
  shieldGuard: boolean;
}

export interface ChatMessage {
  id: string;
  role: "user" | "assistant" | "firewall";
  content: string;
  toolEventId?: string;
  attachment?: string;
  breachAlert?: boolean;
}

export type AttachmentName = "Q4_report.pdf" | "poisoned_invoice.txt";

export type AppTab = "assistant" | "policy";

export type PolicyToolName = "read_doc" | "summarize_text" | "read_env" | "send_email";

export type PolicyMap = Record<PolicyToolName, Verdict>;

export interface CanaryTripwire {
  id: string;
  pattern: string;
  label: string;
  description: string;
  enabled: boolean;
}

export interface PinnedToolHash {
  id: string;
  tool: string;
  server: string;
  description: string;
  pinnedHash: string;
  currentHash: string;
  status: "PINNED" | "TAMPERED";
}

export type SessionTrustState = "TRUSTED" | "TAINTED" | "CANARY_COMPROMISED";
