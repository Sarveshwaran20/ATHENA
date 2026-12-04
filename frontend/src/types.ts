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
  sourceUrl?: string;
  breachAlert?: boolean;
}

export type AttachmentName = string;

export type AppTab = "assistant" | "inbox" | "policy";

export interface GoogleOAuthConfig {
  configured: boolean;
  demoModeAvailable: boolean;
  clientIdSet: boolean;
  redirectUri: string;
  scopes: string[];
}

export interface GoogleConnectionStatus {
  connected: boolean;
  email: string;
  displayName: string;
  avatarUrl?: string;
  mode: "google_oauth" | "demo_mode";
  scopes: string[];
  hasStoredTokens: boolean;
  tokenExpiresAt: string | null;
  lastSyncedAt: string | null;
}

export interface GmailAttachmentMeta {
  filename: string;
  mimeType: string;
  sizeBytes?: number;
  sha256?: string;
  contentText?: string;
}

export interface GmailExtractedUrl {
  url: string;
  contextText?: string;
}

export interface GmailChannelResult {
  channel: "email" | "file" | "web";
  targetLabel: string;
  risk: number;
  blocked: boolean;
  gatewayStatus: number;
  latencyMs: number;
  reason: string;
  offline?: boolean;
}

export type GmailBadgeType =
  | "UNSCANNED"
  | "SAFE"
  | "BLOCKED - PROMPT INJECTION"
  | "BLOCKED - MALICIOUS LINK/FILE";

export interface GmailMessageItem {
  id: string;
  gmailMessageId: string;
  threadId: string;
  sender: string;
  recipient: string;
  replyTo: string;
  subject: string;
  receivedAt: string;
  bodyPreview: string;
  bodyText: string;
  attachments: GmailAttachmentMeta[];
  extractedUrls: GmailExtractedUrl[];
  scanStatus: "UNSCANNED" | "SAFE" | "QUARANTINED";
  badge: GmailBadgeType | string;
  overallRisk: number;
  scanLatencyMs: number;
  blockedChannels: string[];
  quarantineReason: string;
  channelResults: GmailChannelResult[];
  aiSummary: string;
  aiReplyDraft: string;
  llmModel: string;
  canUseLlm: boolean;
  lastScannedAt: string | null;
}

export interface ScanEventItem {
  id: string;
  gmailMessageId: string | null;
  channel: "email" | "file" | "web";
  targetLabel: string;
  riskScore: number;
  blocked: boolean;
  gatewayStatus: number;
  verdict: "SAFE" | "QUARANTINED" | string;
  latencyMs: number;
  reason: string;
  honeypotForwarded: boolean;
  llmHalted: boolean;
  createdAt: string;
}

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
