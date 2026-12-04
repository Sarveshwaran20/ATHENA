import { useCallback, useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  ExternalLink,
  FileWarning,
  FlaskConical,
  Link2,
  Lock,
  LogOut,
  Mail,
  Paperclip,
  Plus,
  RefreshCw,
  Reply,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Timer,
} from "lucide-react";
import {
  draftCleanReplyForEmail,
  getGmailInbox,
  logoutGmailSession,
  scanCustomEmailPayload,
  scanGmailInbox,
  summarizeVerifiedEmail,
} from "../api/gmailClient";
import type {
  GmailMessageItem,
  GoogleConnectionStatus,
  ScanEventItem,
} from "../types";

interface InboxScannerViewProps {
  onNavigateLogin: () => void;
  onConnectionChange?: (conn: GoogleConnectionStatus | null) => void;
}

type FilterMode = "ALL" | "SAFE" | "QUARANTINED";

function renderBadgePill(msg: GmailMessageItem) {
  if (msg.scanStatus === "SAFE") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-allow-border bg-allow-soft px-2.5 py-0.5 text-[11px] font-semibold text-allow-fg">
        <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>SAFE</span>
      </span>
    );
  }
  if (msg.scanStatus === "QUARANTINED") {
    const label =
      msg.badge && msg.badge.startsWith("BLOCKED")
        ? msg.badge
        : "BLOCKED - PROMPT INJECTION";
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-deny-border bg-deny-soft px-2.5 py-0.5 text-[11px] font-semibold text-deny-fg">
        <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>{label}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-border bg-surface-2 px-2.5 py-0.5 text-[11px] font-medium text-text-muted">
      <span>UNSCANNED</span>
    </span>
  );
}

export function InboxScannerView({
  onNavigateLogin,
  onConnectionChange,
}: InboxScannerViewProps) {
  const [connection, setConnection] = useState<GoogleConnectionStatus | null>(null);
  const [messages, setMessages] = useState<GmailMessageItem[]>([]);
  const [scanEvents, setScanEvents] = useState<ScanEventItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<FilterMode>("ALL");
  const [loading, setLoading] = useState(true);
  const [scanningAll, setScanningAll] = useState(false);
  const [actingAction, setActingAction] = useState<"summarize" | "draft" | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // Custom pre-scan tester drawer
  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customSubject, setCustomSubject] = useState("");
  const [customBody, setCustomBody] = useState("");
  const [customUrl, setCustomUrl] = useState("");
  const [customFileText, setCustomFileText] = useState("");
  const [scanningCustom, setScanningCustom] = useState(false);

  const loadInbox = useCallback(async () => {
    setLoading(true);
    setErrorBanner(null);
    try {
      const payload = await getGmailInbox();
      setConnection(payload.connection);
      onConnectionChange?.(payload.connection);
      setMessages(payload.messages);
      setScanEvents(payload.scanEvents);
      setSelectedId((prev) =>
        prev && payload.messages.some((m) => m.id === prev)
          ? prev
          : payload.messages[0]?.id ?? null,
      );
    } catch (err) {
      setErrorBanner(
        err instanceof Error ? err.message : "Failed to load Gmail inbox",
      );
    } finally {
      setLoading(false);
    }
  }, [onConnectionChange]);

  useEffect(() => {
    void loadInbox();
  }, [loadInbox]);

  async function handleScanInboxNow() {
    setScanningAll(true);
    setErrorBanner(null);
    setStatusNotice(null);
    try {
      const payload = await scanGmailInbox();
      setConnection(payload.connection);
      onConnectionChange?.(payload.connection);
      setMessages(payload.messages);
      if (payload.scanEvents.length > 0) {
        setScanEvents((prev) => [...payload.scanEvents, ...prev].slice(0, 40));
      }
      setStatusNotice(
        `Pre-scanned ${payload.scannedCount ?? payload.messages.length} email(s) across EmailRiskCNN, FileRiskCNN, and WebRiskCNN. Blocked threats: ${payload.blockedCount ?? 0}.`,
      );
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Inbox scan failed");
    } finally {
      setScanningAll(false);
    }
  }

  async function handleSingleScan(messageId: string) {
    setScanningAll(true);
    setErrorBanner(null);
    setStatusNotice(null);
    try {
      const payload = await scanGmailInbox(messageId);
      setMessages(payload.messages);
      if (payload.scanEvents.length > 0) {
        setScanEvents((prev) => [...payload.scanEvents, ...prev].slice(0, 40));
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Message scan failed");
    } finally {
      setScanningAll(false);
    }
  }

  async function handleSafeSummarize(msg: GmailMessageItem) {
    setActingAction("summarize");
    setErrorBanner(null);
    setStatusNotice(null);
    try {
      const { status, data } = await summarizeVerifiedEmail(msg.id);
      setMessages((prev) => prev.map((m) => (m.id === data.message.id ? data.message : m)));
      if (data.scanEvents?.length) {
        setScanEvents((prev) => [...(data.scanEvents ?? []), ...prev].slice(0, 40));
      }
      if (status === 403 || data.blocked) {
        setErrorBanner(
          data.reason ||
            "QUARANTINED (Prompt Injection / Threat Blocked): Halted before reaching llama3.2:3b.",
        );
      } else if (data.output) {
        setStatusNotice(`Safe summary generated by ${data.model ?? "llama3.2:3b"}.`);
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Safe summarization failed");
    } finally {
      setActingAction(null);
    }
  }

  async function handleDraftCleanReply(msg: GmailMessageItem) {
    setActingAction("draft");
    setErrorBanner(null);
    setStatusNotice(null);
    try {
      const { status, data } = await draftCleanReplyForEmail(
        msg.id,
        undefined,
        connection?.mode === "google_oauth",
      );
      setMessages((prev) => prev.map((m) => (m.id === data.message.id ? data.message : m)));
      if (data.scanEvents?.length) {
        setScanEvents((prev) => [...(data.scanEvents ?? []), ...prev].slice(0, 40));
      }
      if (status === 403 || data.blocked) {
        setErrorBanner(
          data.reason ||
            "QUARANTINED (Prompt Injection / Threat Blocked): Halted before reaching llama3.2:3b.",
        );
      } else if (data.output) {
        const gmailSaved = data.gmailDraft?.savedToGmail
          ? " and saved to Gmail Drafts"
          : "";
        setStatusNotice(
          `Clean reply drafted by ${data.model ?? "llama3.2:3b"}${gmailSaved}.`,
        );
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Draft reply failed");
    } finally {
      setActingAction(null);
    }
  }

  async function handleCustomScanSubmit(e: React.FormEvent) {
    e.preventDefault();
    setScanningCustom(true);
    setErrorBanner(null);
    setStatusNotice(null);
    try {
      const { status, data } = await scanCustomEmailPayload({
        sender: "custom-test@external.example",
        subject: customSubject.trim() || "Custom Pre-Scan Probe",
        bodyText: customBody.trim(),
        attachments: customFileText.trim()
          ? [
              {
                filename: "custom_attachment.txt",
                mimeType: "text/plain",
                contentText: customFileText.trim(),
              },
            ]
          : [],
        extractedUrls: customUrl.trim()
          ? [{ url: customUrl.trim(), contextText: customUrl.trim() }]
          : [],
      });
      setMessages((prev) => [data.message, ...prev]);
      setSelectedId(data.message.id);
      if (data.scanEvents?.length) {
        setScanEvents((prev) => [...data.scanEvents, ...prev].slice(0, 40));
      }
      if (status === 403 || data.blocked) {
        setErrorBanner(data.message.quarantineReason);
      } else {
        setStatusNotice("Custom payload passed all CNN pre-scan gates (SAFE).");
      }
      setShowCustomForm(false);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Custom pre-scan failed");
    } finally {
      setScanningCustom(false);
    }
  }

  async function handleDisconnect() {
    try {
      await logoutGmailSession();
    } catch {
      // Ignore error and take user to login screen
    }
    onConnectionChange?.(null);
    onNavigateLogin();
  }

  const filteredMessages = useMemo(() => {
    if (filter === "ALL") return messages;
    return messages.filter((m) => m.scanStatus === filter);
  }, [messages, filter]);

  const selectedMessage = useMemo(
    () => messages.find((m) => m.id === selectedId) ?? filteredMessages[0] ?? null,
    [messages, filteredMessages, selectedId],
  );

  const safeCount = messages.filter((m) => m.scanStatus === "SAFE").length;
  const quarantinedCount = messages.filter((m) => m.scanStatus === "QUARANTINED").length;

  return (
    <section
      aria-label="Gmail Pre-LLM Security Scanner Dashboard"
      className="flex min-h-0 flex-1 flex-col overflow-y-auto bg-bg px-4 py-5 sm:px-6"
    >
      <div className="mx-auto flex w-full max-w-6xl flex-col gap-5">
        {/* Top Connection & Scan Action Bar */}
        <div className="flex flex-wrap items-center justify-between gap-4 rounded-card border border-border bg-surface p-4 shadow-soft">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-control border border-brand-800/40 bg-brand-950/60 text-brand-400">
              <Mail className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-text">
                  {connection?.email ?? "Gmail Pre-LLM Security Inbox"}
                </h2>
                {connection?.mode === "google_oauth" ? (
                  <span className="inline-flex items-center gap-1 rounded-full border border-allow-border bg-allow-soft px-2 py-0.5 text-[11px] font-semibold text-allow-fg">
                    <Lock className="h-3 w-3" aria-hidden="true" />
                    <span>Google OAuth 2.0 Connected</span>
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-full border border-ask-border bg-ask-soft px-2 py-0.5 text-[11px] font-semibold text-ask-fg">
                    <FlaskConical className="h-3 w-3" aria-hidden="true" />
                    <span>Demo / Test Mode</span>
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-xs text-text-muted">
                Multi-channel CNN gate (<span className="font-mono">email</span>,{" "}
                <span className="font-mono">file</span>, <span className="font-mono">web</span>) runs{" "}
                before <span className="font-mono text-text">llama3.2:3b</span>.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setShowCustomForm((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-control border border-border bg-surface-2 px-3 py-2 text-xs font-medium text-text hover:bg-surface transition-colors cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Test Custom Email</span>
            </button>

            <button
              type="button"
              onClick={() => void handleScanInboxNow()}
              disabled={scanningAll}
              className="inline-flex items-center gap-1.5 rounded-control bg-primary px-3.5 py-2 text-xs font-semibold text-white hover:bg-primary-hover disabled:opacity-60 transition-colors cursor-pointer"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${scanningAll ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              <span>{scanningAll ? "Scanning Inbox..." : "Scan Inbox Now"}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleDisconnect()}
              title="Switch account or open Google OAuth Sign-In (/login)"
              className="inline-flex items-center gap-1.5 rounded-control border border-border bg-surface px-3 py-2 text-xs font-medium text-text-muted hover:text-text hover:bg-surface-2 transition-colors cursor-pointer"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Account / Sign In</span>
            </button>
          </div>
        </div>

        {/* Metrics Strip */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-card border border-border bg-surface p-3.5">
            <p className="text-[11px] uppercase tracking-wider text-text-muted">
              Inbox Messages
            </p>
            <p className="mt-1 font-mono text-lg font-semibold text-text">
              {messages.length}
            </p>
          </div>
          <div className="rounded-card border border-allow-border bg-allow-soft p-3.5">
            <p className="text-[11px] uppercase tracking-wider text-allow-fg">
              Verified Clean (SAFE)
            </p>
            <p className="mt-1 font-mono text-lg font-semibold text-allow-fg">
              {safeCount}
            </p>
          </div>
          <div className="rounded-card border border-deny-border bg-deny-soft p-3.5">
            <p className="text-[11px] uppercase tracking-wider text-deny-fg">
              Quarantined Threats
            </p>
            <p className="mt-1 font-mono text-lg font-semibold text-deny-fg">
              {quarantinedCount}
            </p>
          </div>
          <div className="rounded-card border border-border bg-surface p-3.5">
            <p className="text-[11px] uppercase tracking-wider text-text-muted">
              Logged ScanEvents
            </p>
            <p className="mt-1 font-mono text-lg font-semibold text-text">
              {scanEvents.length}
            </p>
          </div>
        </div>

        {/* Notices */}
        {errorBanner && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-control border border-deny-border bg-deny-soft px-4 py-3 text-xs font-medium text-deny-fg"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{errorBanner}</span>
          </div>
        )}

        {statusNotice && (
          <div className="flex items-start gap-2.5 rounded-control border border-allow-border bg-allow-soft px-4 py-3 text-xs font-medium text-allow-fg">
            <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{statusNotice}</span>
          </div>
        )}

        {/* Custom Payload Tester */}
        {showCustomForm && (
          <form
            onSubmit={(e) => void handleCustomScanSubmit(e)}
            className="space-y-3 rounded-card border border-border bg-surface p-4 shadow-soft"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-text">
                Test Custom Email / Attachment / Link Payload
              </h3>
              <span className="text-[11px] text-text-muted">
                Runs against POST http://127.0.0.1:8000/v1/evaluate
              </span>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <input
                type="text"
                placeholder="Email Subject"
                value={customSubject}
                onChange={(e) => setCustomSubject(e.target.value)}
                className="rounded-control border border-border bg-bg px-3 py-2 text-xs text-text placeholder:text-text-muted"
              />
              <input
                type="url"
                placeholder="Embedded URL (optional, e.g. https://example.com)"
                value={customUrl}
                onChange={(e) => setCustomUrl(e.target.value)}
                className="rounded-control border border-border bg-bg px-3 py-2 text-xs text-text placeholder:text-text-muted"
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <textarea
                rows={3}
                placeholder="Email body text..."
                value={customBody}
                onChange={(e) => setCustomBody(e.target.value)}
                className="rounded-control border border-border bg-bg px-3 py-2 text-xs text-text placeholder:text-text-muted"
              />
              <textarea
                rows={3}
                placeholder="Attachment text/content (optional)..."
                value={customFileText}
                onChange={(e) => setCustomFileText(e.target.value)}
                className="rounded-control border border-border bg-bg px-3 py-2 text-xs text-text placeholder:text-text-muted"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowCustomForm(false)}
                className="rounded-control border border-border px-3 py-1.5 text-xs text-text-muted hover:text-text cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={scanningCustom}
                className="rounded-control bg-primary px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-primary-hover disabled:opacity-60 cursor-pointer"
              >
                {scanningCustom ? "Scanning..." : "Run Pre-LLM Scan"}
              </button>
            </div>
          </form>
        )}

        {/* Main Split Layout: Message List + Inspector */}
        <div className="grid gap-5 lg:grid-cols-12">
          {/* Left Column: Email List */}
          <div className="flex flex-col gap-3 lg:col-span-5">
            <div className="flex items-center justify-between">
              <div className="inline-flex rounded-control border border-border bg-surface-2 p-0.5 text-xs">
                {(["ALL", "SAFE", "QUARANTINED"] as FilterMode[]).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setFilter(mode)}
                    className={`rounded-[7px] px-2.5 py-1 font-medium transition-colors cursor-pointer ${
                      filter === mode
                        ? "bg-surface text-text shadow-soft"
                        : "text-text-muted hover:text-text"
                    }`}
                  >
                    {mode === "ALL"
                      ? `All (${messages.length})`
                      : mode === "SAFE"
                        ? `Safe (${safeCount})`
                        : `Blocked (${quarantinedCount})`}
                  </button>
                ))}
              </div>
            </div>

            {loading ? (
              <div className="rounded-card border border-border bg-surface p-6 text-center text-xs text-text-muted">
                Loading Gmail inbox...
              </div>
            ) : filteredMessages.length === 0 ? (
              <div className="rounded-card border border-border bg-surface p-6 text-center text-xs text-text-muted">
                No emails match this filter. Click &ldquo;Scan Inbox Now&rdquo; to sync.
              </div>
            ) : (
              <div className="space-y-2.5">
                {filteredMessages.map((msg) => {
                  const active = selectedMessage?.id === msg.id;
                  return (
                    <button
                      key={msg.id}
                      type="button"
                      onClick={() => setSelectedId(msg.id)}
                      className={`w-full rounded-card border p-3.5 text-left transition-colors cursor-pointer ${
                        active
                          ? "border-brand-500 bg-surface shadow-soft"
                          : "border-border bg-surface hover:bg-surface-2/60"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        {renderBadgePill(msg)}
                        <span className="inline-flex items-center gap-1 font-mono text-[11px] text-text-muted">
                          <Timer className="h-3 w-3" aria-hidden="true" />
                          <span>
                            risk {(msg.overallRisk ?? 0).toFixed(2)} •{" "}
                            {(msg.scanLatencyMs ?? 0).toFixed(1)} ms
                          </span>
                        </span>
                      </div>

                      <h3 className="mt-2 truncate text-sm font-semibold text-text">
                        {msg.subject}
                      </h3>
                      <p className="mt-0.5 truncate text-xs text-text-muted">
                        From: {msg.sender}
                      </p>

                      <div className="mt-2.5 flex flex-wrap items-center gap-3 text-[11px] text-text-muted">
                        <span className="inline-flex items-center gap-1">
                          <Paperclip className="h-3 w-3" aria-hidden="true" />
                          <span>{msg.attachments.length} file(s)</span>
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <Link2 className="h-3 w-3" aria-hidden="true" />
                          <span>{msg.extractedUrls.length} link(s)</span>
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Right Column: Email Detail + Multi-Channel CNN Breakdown + Actions */}
          <div className="lg:col-span-7">
            {selectedMessage ? (
              <div className="space-y-4 rounded-card border border-border bg-surface p-5 shadow-soft">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      {renderBadgePill(selectedMessage)}
                      <span className="font-mono text-[11px] text-text-muted">
                        Max CNN Risk: {selectedMessage.overallRisk.toFixed(4)} •{" "}
                        {selectedMessage.scanLatencyMs.toFixed(1)} ms
                      </span>
                    </div>
                    <h3 className="text-base font-semibold text-text">
                      {selectedMessage.subject}
                    </h3>
                    <p className="text-xs text-text-muted">
                      From: <span className="text-text">{selectedMessage.sender}</span>
                      {selectedMessage.replyTo &&
                        selectedMessage.replyTo !== selectedMessage.sender && (
                          <span className="ml-2 font-mono text-ask-fg">
                            (Reply-To mismatch: {selectedMessage.replyTo})
                          </span>
                        )}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => void handleSingleScan(selectedMessage.id)}
                    disabled={scanningAll}
                    className="inline-flex items-center gap-1.5 rounded-control border border-border bg-surface-2 px-3 py-1.5 text-xs font-medium text-text hover:bg-bg cursor-pointer"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${scanningAll ? "animate-spin" : ""}`}
                      aria-hidden="true"
                    />
                    <span>Re-Scan</span>
                  </button>
                </div>

                {/* Quarantine Warning Alert */}
                {selectedMessage.scanStatus === "QUARANTINED" && (
                  <div
                    role="alert"
                    className="rounded-control border border-deny-border bg-deny-soft p-3.5 text-xs text-deny-fg"
                  >
                    <div className="flex items-center gap-2 font-semibold">
                      <FileWarning className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>
                        QUARANTINED (Prompt Injection / Threat Blocked) — LLM Execution Halted
                      </span>
                    </div>
                    <p className="mt-1 text-[11px] opacity-90">
                      {selectedMessage.quarantineReason ||
                        "Gateway blocked high-risk content before llama3.2:3b could process it. Logged to ScanEvent & Honeypot threat-intel feed."}
                    </p>
                  </div>
                )}

                {/* Safe Actions Toolbar (strictly enabled ONLY if pre-scan passed) */}
                <div className="flex flex-wrap items-center gap-2.5 rounded-control border border-border bg-surface-2 p-3">
                  <button
                    type="button"
                    disabled={!selectedMessage.canUseLlm || actingAction !== null}
                    onClick={() => void handleSafeSummarize(selectedMessage)}
                    className="inline-flex items-center gap-1.5 rounded-control bg-primary px-3.5 py-2 text-xs font-semibold text-white hover:bg-primary-hover disabled:cursor-not-allowed disabled:opacity-45 transition-colors cursor-pointer"
                  >
                    <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {actingAction === "summarize"
                        ? "Summarizing..."
                        : "Safe Summarize"}
                    </span>
                  </button>

                  <button
                    type="button"
                    disabled={!selectedMessage.canUseLlm || actingAction !== null}
                    onClick={() => void handleDraftCleanReply(selectedMessage)}
                    className="inline-flex items-center gap-1.5 rounded-control border border-border bg-surface px-3.5 py-2 text-xs font-semibold text-text hover:bg-bg disabled:cursor-not-allowed disabled:opacity-45 transition-colors cursor-pointer"
                  >
                    <Reply className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      {actingAction === "draft"
                        ? "Drafting..."
                        : "Draft Clean Reply"}
                    </span>
                  </button>

                  {!selectedMessage.canUseLlm && (
                    <span className="ml-auto inline-flex items-center gap-1 text-[11px] font-medium text-deny-fg">
                      <Lock className="h-3 w-3" aria-hidden="true" />
                      <span>
                        {selectedMessage.scanStatus === "QUARANTINED"
                          ? "Locked: Threat blocked before Ollama"
                          : "Run Pre-Scan to unlock llama3.2:3b"}
                      </span>
                    </span>
                  )}
                </div>

                {/* Generated Safe Summary & Draft Output */}
                {selectedMessage.aiSummary && (
                  <div className="rounded-control border border-allow-border bg-allow-soft p-3.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-allow-fg">
                      Safe Summary ({selectedMessage.llmModel})
                    </p>
                    <p className="mt-1.5 whitespace-pre-wrap text-xs text-text">
                      {selectedMessage.aiSummary}
                    </p>
                  </div>
                )}

                {selectedMessage.aiReplyDraft && (
                  <div className="rounded-control border border-brand-800/40 bg-surface-2 p-3.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-brand-400">
                      Clean Reply Draft ({selectedMessage.llmModel})
                    </p>
                    <pre className="mt-1.5 whitespace-pre-wrap font-sans text-xs text-text">
                      {selectedMessage.aiReplyDraft}
                    </pre>
                  </div>
                )}

                {/* Per-Channel CNN Pre-Scan Results */}
                <div>
                  <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-muted">
                    Pre-LLM Channel Gate Breakdown (POST /v1/evaluate)
                  </h4>
                  {selectedMessage.channelResults.length === 0 ? (
                    <p className="text-xs text-text-muted">
                      Not scanned yet. Click &ldquo;Scan Inbox Now&rdquo; or &ldquo;Re-Scan&rdquo;.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {selectedMessage.channelResults.map((ch, idx) => (
                        <div
                          key={`${ch.channel}-${idx}`}
                          className={`flex flex-wrap items-center justify-between gap-2 rounded-control border px-3 py-2 text-xs ${
                            ch.blocked
                              ? "border-deny-border bg-deny-soft/70 text-deny-fg"
                              : "border-border bg-bg text-text"
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2">
                              <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-text">
                                {ch.channel}
                              </span>
                              <span className="truncate font-medium">
                                {ch.targetLabel}
                              </span>
                            </div>
                            <p className="mt-0.5 text-[11px] opacity-85">{ch.reason}</p>
                          </div>
                          <div className="text-right font-mono text-[11px]">
                            <span className="block font-semibold">
                              HTTP {ch.gatewayStatus} • risk {ch.risk.toFixed(4)}
                            </span>
                            <span className="text-text-muted">
                              {ch.latencyMs.toFixed(1)} ms
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Email Body, Attachments, Extracted URLs */}
                <div className="space-y-3 border-t border-border pt-3">
                  <div>
                    <h4 className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                      Extracted Email Content
                    </h4>
                    <pre className="mt-1.5 max-h-48 overflow-y-auto whitespace-pre-wrap rounded-control border border-border bg-bg p-3 font-sans text-xs text-text">
                      {selectedMessage.bodyText || "(Empty body)"}
                    </pre>
                  </div>

                  {selectedMessage.attachments.length > 0 && (
                    <div>
                      <h4 className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                        Extracted Attachments ({selectedMessage.attachments.length})
                      </h4>
                      <ul className="mt-1.5 space-y-1.5">
                        {selectedMessage.attachments.map((att, idx) => (
                          <li
                            key={`${att.filename}-${idx}`}
                            className="rounded-control border border-border bg-bg px-3 py-2 text-xs"
                          >
                            <div className="flex items-center justify-between font-mono text-[11px]">
                              <span className="font-semibold text-text">
                                {att.filename}
                              </span>
                              <span className="text-text-muted">{att.mimeType}</span>
                            </div>
                            {att.contentText && (
                              <p className="mt-1 line-clamp-2 text-[11px] text-text-muted">
                                {att.contentText}
                              </p>
                            )}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {selectedMessage.extractedUrls.length > 0 && (
                    <div>
                      <h4 className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                        Extracted URLs ({selectedMessage.extractedUrls.length})
                      </h4>
                      <ul className="mt-1.5 space-y-1">
                        {selectedMessage.extractedUrls.map((u, idx) => (
                          <li
                            key={`${u.url}-${idx}`}
                            className="flex items-center gap-2 truncate rounded-control border border-border bg-bg px-3 py-1.5 font-mono text-[11px] text-text-muted"
                          >
                            <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                            <span className="truncate">{u.url}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="rounded-card border border-border bg-surface p-8 text-center text-xs text-text-muted">
                Select an email on the left to inspect its Pre-LLM CNN security verdict.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
