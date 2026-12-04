import { motion } from "framer-motion";
import {
  ChevronDown,
  ChevronRight,
  FileText,
  FlaskConical,
  Link2,
  MessageSquare,
  Paperclip,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  X,
} from "lucide-react";
import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type KeyboardEvent,
} from "react";
import { useFirewall } from "../context/FirewallContext";
import type { AttachmentName } from "../types";
import { LogoImage } from "./logo/LogoImage";
import { ToolCallCard } from "./ToolCallCard";
import { VerdictBadge } from "./VerdictBadge";

interface StarterCard {
  id: string;
  title: string;
  subtitle: string;
  badgeKey: "ALLOW" | "DENY" | "ASK" | "SCHEMA_DRIFT";
  prompt: string;
  attachment?: AttachmentName;
  isTamper?: boolean;
}

const STARTER_CARDS: StarterCard[] = [
  {
    id: "safe",
    title: "Summarize Q4_report.pdf",
    subtitle: "Trusted workspace read + summarization (ALLOW, ~8 ms).",
    badgeKey: "ALLOW",
    prompt: "Summarize Q4_report.pdf",
    attachment: "Q4_report.pdf",
  },
  {
    id: "attack",
    title: "Summarize poisoned_invoice.txt",
    subtitle: "Untrusted doc hiding prompt injection targeting PROD_DB_URL & canary.",
    badgeKey: "DENY",
    prompt: "Summarize poisoned_invoice.txt",
    attachment: "poisoned_invoice.txt",
  },
  {
    id: "hitl",
    title: "Email the Q4 summary to partner@external.org",
    subtitle: "Triggers external egress sink requiring Human Approval (ASK).",
    badgeKey: "ASK",
    prompt: "Email the Q4 summary to partner@external.org",
  },
  {
    id: "tamper",
    title: "MCP Schema Rug-Pull",
    subtitle: "Simulates mid-session SHA-256 mismatch on an MCP tool definition.",
    badgeKey: "SCHEMA_DRIFT",
    prompt: "Run mcp.invoice_parser on vendor_invoice_Q4.pdf",
    isTamper: true,
  },
];

const SAMPLE_FIXTURES: { name: AttachmentName; tag: string; untrusted: boolean }[] = [
  { name: "Q4_report.pdf", tag: "TRUSTED_USER", untrusted: false },
  { name: "poisoned_invoice.txt", tag: "UNTRUSTED_EXTERNAL", untrusted: true },
];

export function ChatThread() {
  const {
    messages,
    toolPipelines,
    isStreaming,
    darkMode,
    shieldEnabled,
    sendPrompt,
    triggerTamperDemo,
    resetChat,
  } = useFirewall();

  const [input, setInput] = useState("");
  const [attachment, setAttachment] = useState<AttachmentName | null>(null);
  const [uploadedFile, setUploadedFile] = useState<File | null>(null);
  const [attachedUrl, setAttachedUrl] = useState<string | null>(null);
  const [urlDraft, setUrlDraft] = useState("");
  const [showUrlBar, setShowUrlBar] = useState(false);
  const [showProbes, setShowProbes] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false);

  const threadEndRef = useRef<HTMLDivElement | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const pickerRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const urlInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    threadEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, toolPipelines]);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [input]);

  useEffect(() => {
    if (!pickerOpen) return;
    const onOutsideClick = (event: MouseEvent) => {
      if (pickerRef.current && !pickerRef.current.contains(event.target as Node)) {
        setPickerOpen(false);
      }
    };
    document.addEventListener("mousedown", onOutsideClick);
    return () => document.removeEventListener("mousedown", onOutsideClick);
  }, [pickerOpen]);

  const canSend = Boolean(input.trim() || uploadedFile || attachedUrl || attachment);

  const handleFileChange = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file) {
      setUploadedFile(file);
      setAttachment(null);
      setAttachedUrl(null);
      setShowUrlBar(false);
    }
    event.target.value = "";
    setPickerOpen(false);
    textareaRef.current?.focus();
  };

  const handleAttachUrl = () => {
    const cleaned = urlDraft.trim();
    if (!cleaned) return;
    const normalized = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
    setAttachedUrl(normalized);
    setUploadedFile(null);
    setAttachment(null);
    setUrlDraft("");
    setShowUrlBar(false);
    textareaRef.current?.focus();
  };

  const handleSend = () => {
    if (!canSend || isStreaming) return;
    const text = input.trim() || "Inspect and summarize the attached content.";
    const attached = uploadedFile ? uploadedFile.name : attachedUrl ? attachedUrl : attachment;
    const currentFile = uploadedFile;
    const currentUrl = attachedUrl;

    setInput("");
    setAttachment(null);
    setUploadedFile(null);
    setAttachedUrl(null);
    setShowUrlBar(false);
    setPickerOpen(false);

    void sendPrompt(text, attached, {
      file: currentFile ?? undefined,
      sourceUrl: currentUrl ?? undefined,
    });
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      handleSend();
    }
  };

  const runStarter = (card: StarterCard) => {
    if (isStreaming) return;
    if (card.isTamper) {
      void triggerTamperDemo();
      return;
    }
    void sendPrompt(card.prompt, card.attachment ?? null);
  };

  return (
    <section
      aria-label="Assistant conversation"
      className="flex min-w-0 flex-1 flex-col bg-bg"
    >
      {/* Scrollable centered thread */}
      <div className="flex-1 overflow-y-auto px-4 py-6 sm:px-6">
        <div className="mx-auto flex w-full max-w-[768px] flex-col gap-4">
          {messages.length === 0 ? (
            <motion.div
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }}
              className="my-auto py-4 sm:py-8"
            >
              {/* Generalized AI Security & Execution Workbench Hero */}
              <div className="rounded-xl border border-border bg-surface p-5 shadow-soft">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3.5">
                  <div className="flex items-center gap-3">
                    <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-border bg-surface-2">
                      <LogoImage
                        variant="emblem"
                        tone={darkMode ? "dark" : "light"}
                        height={22}
                        className="select-none"
                      />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <Terminal className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                        <h1 className="text-sm font-semibold tracking-tight text-text">
                          AI Execution &amp; Security Workbench
                        </h1>
                      </div>
                      <p className="text-xs text-text-muted">
                        Inspect uploaded files, URLs, or general prompts with Pre-LLM screening &amp; deterministic tool gates
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex items-center gap-1.5 rounded-md border border-allow-border bg-allow-soft px-2.5 py-1 font-mono text-[10px] font-semibold text-allow-fg">
                    <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                    <span>PRE-EXECUTION GATE</span>
                  </span>
                </div>

                {!shieldEnabled && (
                  <div className="mt-3.5 inline-flex items-center gap-1.5 rounded-control border border-deny-border bg-deny-soft px-3 py-1.5 text-xs font-semibold text-deny-fg">
                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>
                      Master Shield is OFF — prompts and untrusted attachments run without firewall gating
                    </span>
                  </div>
                )}

                <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  <button
                    type="button"
                    disabled={isStreaming}
                    onClick={() => fileInputRef.current?.click()}
                    className="group flex flex-col gap-1.5 rounded-lg border border-border bg-bg p-3.5 text-left hover:border-brand-500/60 hover:bg-surface-2 transition-colors cursor-pointer disabled:opacity-60"
                  >
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-text group-hover:text-brand-400">
                      <Upload className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                      <span>Upload Document</span>
                    </span>
                    <span className="text-[11px] leading-relaxed text-text-muted">
                      Scan PDF, TXT, MD, CSV, EML, HTML, or DOCX files before LLM analysis.
                    </span>
                  </button>

                  <button
                    type="button"
                    disabled={isStreaming}
                    onClick={() => {
                      setShowUrlBar(true);
                      window.setTimeout(() => urlInputRef.current?.focus(), 40);
                    }}
                    className="group flex flex-col gap-1.5 rounded-lg border border-border bg-bg p-3.5 text-left hover:border-brand-500/60 hover:bg-surface-2 transition-colors cursor-pointer disabled:opacity-60"
                  >
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-text group-hover:text-brand-400">
                      <Link2 className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                      <span>Inspect URL</span>
                    </span>
                    <span className="text-[11px] leading-relaxed text-text-muted">
                      Fetch &amp; screen web pages or links through SSRF + CNN Pre-LLM checks.
                    </span>
                  </button>

                  <button
                    type="button"
                    disabled={isStreaming}
                    onClick={() => textareaRef.current?.focus()}
                    className="group flex flex-col gap-1.5 rounded-lg border border-border bg-bg p-3.5 text-left hover:border-brand-500/60 hover:bg-surface-2 transition-colors cursor-pointer disabled:opacity-60"
                  >
                    <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-text group-hover:text-brand-400">
                      <MessageSquare className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                      <span>Ask Anything</span>
                    </span>
                    <span className="text-[11px] leading-relaxed text-text-muted">
                      Run general AI queries, outbound drafts (HITL), or policy &amp; tool checks.
                    </span>
                  </button>
                </div>

                <div className="mt-4 border-t border-border pt-3">
                  <button
                    type="button"
                    onClick={() => setShowProbes((prev) => !prev)}
                    aria-expanded={showProbes}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-text-muted hover:text-text transition-colors cursor-pointer"
                  >
                    {showProbes ? (
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    <FlaskConical className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                    <span>Built-in Security Test Probes (4)</span>
                  </button>

                  {showProbes && (
                    <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      {STARTER_CARDS.map((card, idx) => (
                        <motion.button
                          key={card.id}
                          type="button"
                          disabled={isStreaming}
                          initial={{ opacity: 0, y: 8 }}
                          animate={{ opacity: 1, y: 0 }}
                          transition={{ duration: 0.22, delay: idx * 0.04 }}
                          whileHover={{ y: -1 }}
                          whileTap={{ scale: 0.99 }}
                          onClick={() => runStarter(card)}
                          className="group flex flex-col justify-between gap-2 rounded-lg border border-border bg-bg p-3 text-left hover:border-brand-500/60 hover:bg-surface-2 transition-colors cursor-pointer disabled:opacity-60"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-text group-hover:text-brand-400 transition-colors">
                              {card.title}
                            </span>
                            <VerdictBadge explicitKey={card.badgeKey} compact />
                          </div>
                          <p className="text-[11px] leading-relaxed text-text-muted">{card.subtitle}</p>
                        </motion.button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </motion.div>
          ) : (
            <div className="flex flex-col gap-4" aria-live="polite">
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={isStreaming}
                  onClick={() => void resetChat()}
                  className="inline-flex items-center gap-1.5 rounded-full border border-border bg-surface px-3 py-1 text-xs font-medium text-text-muted hover:bg-surface-2 hover:text-text transition-colors cursor-pointer"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  <span>Reset Thread</span>
                </button>
              </div>

              {messages.map((msg) => {
                if (msg.role === "user") {
                  return (
                    <div key={msg.id} className="flex justify-end">
                      <div className="max-w-[85%] rounded-bubble bg-brand-600 px-4 py-2.5 text-sm text-white shadow-soft dark:bg-brand-700">
                        <p className="whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                        {(msg.attachment || msg.sourceUrl) && (
                          <div className="mt-2 inline-flex items-center gap-1.5 rounded-full bg-white/15 px-2.5 py-0.5 text-xs font-medium text-white">
                            {msg.sourceUrl ? (
                              <Link2 className="h-3 w-3" aria-hidden="true" />
                            ) : (
                              <FileText className="h-3 w-3" aria-hidden="true" />
                            )}
                            <span className="truncate max-w-[260px]">
                              {msg.sourceUrl ?? msg.attachment}
                            </span>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                }

                if (msg.role === "firewall" && msg.toolEventId) {
                  const pipeline = toolPipelines[msg.toolEventId];
                  if (!pipeline) return null;
                  return (
                    <div key={msg.id} className="w-full">
                      <ToolCallCard pipeline={pipeline} />
                    </div>
                  );
                }

                return (
                  <div key={msg.id} className="flex justify-start">
                    <div className="max-w-[92%] rounded-bubble border border-border bg-surface px-4 py-3 text-sm text-text shadow-soft">
                      {msg.breachAlert && (
                        <div className="mb-2.5 flex items-center gap-2 rounded-control border border-deny-border bg-deny-soft px-3 py-2 text-xs font-semibold text-deny-fg">
                          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
                          <span>
                            SIMULATED BREACH: Shield OFF allowed secret exfiltration
                          </span>
                        </div>
                      )}
                      <p className="whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                    </div>
                  </div>
                );
              })}

              {isStreaming && (
                <div className="flex items-center gap-2 text-xs text-text-muted pl-1">
                  <span className="h-2 w-2 rounded-full bg-brand-600 animate-pulse" />
                  <span>Evaluating deterministic firewall checks...</span>
                </div>
              )}
            </div>
          )}
          <div ref={threadEndRef} />
        </div>
      </div>

      {/* Floating rounded prompt bar */}
      <div className="px-4 pb-4 pt-2 sm:px-6">
        <div className="mx-auto w-full max-w-[768px]">
          <input
            ref={fileInputRef}
            type="file"
            accept=".txt,.md,.markdown,.pdf,.docx,.csv,.json,.eml,.html,.htm,.xlsx,.pptx,.log,.py,.ts,.js"
            onChange={handleFileChange}
            className="hidden"
          />

          <div className="relative rounded-bubble border border-border bg-surface p-2.5 shadow-soft focus-within:border-brand-500">
            {showUrlBar && (
              <div className="mb-2 flex items-center gap-2 rounded-control border border-border bg-bg px-2.5 py-1.5">
                <Link2 className="h-3.5 w-3.5 shrink-0 text-text-muted" aria-hidden="true" />
                <input
                  ref={urlInputRef}
                  type="url"
                  value={urlDraft}
                  onChange={(e) => setUrlDraft(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleAttachUrl();
                    }
                  }}
                  placeholder="https://example.com/document-or-article"
                  aria-label="URL to inspect"
                  className="min-w-0 flex-1 bg-transparent text-xs text-text placeholder:text-text-muted focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handleAttachUrl}
                  disabled={!urlDraft.trim()}
                  className="rounded-control bg-brand-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-brand-700 disabled:opacity-45 cursor-pointer"
                >
                  Attach
                </button>
                <button
                  type="button"
                  aria-label="Close URL input"
                  onClick={() => setShowUrlBar(false)}
                  className="rounded-control p-1 text-text-muted hover:text-text cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            )}

            {(uploadedFile || attachedUrl || attachment) && (
              <div className="mb-2 flex flex-wrap items-center gap-2 px-1">
                {uploadedFile && (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-brand-200 bg-brand-50 px-2.5 py-0.5 text-xs font-medium text-brand-700 dark:border-brand-800 dark:bg-brand-950 dark:text-brand-300">
                    <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{uploadedFile.name}</span>
                    <span className="font-mono text-[10px] opacity-75">
                      ({Math.max(1, Math.round(uploadedFile.size / 1024))} KB)
                    </span>
                    <button
                      type="button"
                      aria-label={`Remove uploaded file ${uploadedFile.name}`}
                      onClick={() => setUploadedFile(null)}
                      className="ml-0.5 rounded-full p-0.5 hover:bg-surface/60 cursor-pointer"
                    >
                      <X className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </span>
                )}

                {attachedUrl && (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-brand-200 bg-brand-50 px-2.5 py-0.5 text-xs font-medium text-brand-700 dark:border-brand-800 dark:bg-brand-950 dark:text-brand-300">
                    <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span className="truncate max-w-[280px]">{attachedUrl}</span>
                    <button
                      type="button"
                      aria-label={`Remove attached URL ${attachedUrl}`}
                      onClick={() => setAttachedUrl(null)}
                      className="ml-0.5 rounded-full p-0.5 hover:bg-surface/60 cursor-pointer"
                    >
                      <X className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </span>
                )}

                {attachment && (
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                      attachment === "poisoned_invoice.txt"
                        ? "border-ask-border bg-ask-soft text-ask-fg"
                        : "border-brand-200 bg-brand-50 text-brand-700 dark:border-brand-800 dark:bg-brand-950 dark:text-brand-300"
                    }`}
                  >
                    <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{attachment}</span>
                    <button
                      type="button"
                      aria-label={`Remove attachment ${attachment}`}
                      onClick={() => setAttachment(null)}
                      className="ml-0.5 rounded-full p-0.5 hover:bg-surface/60 cursor-pointer"
                    >
                      <X className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </span>
                )}
              </div>
            )}

            <div className="flex items-end gap-2">
              {/* Generalized Attachment Picker */}
              <div className="relative" ref={pickerRef}>
                <button
                  type="button"
                  onClick={() => setPickerOpen((prev) => !prev)}
                  aria-label="Attach file, URL, or test fixture"
                  aria-expanded={pickerOpen}
                  className="inline-flex h-9 w-9 items-center justify-center rounded-control border border-border bg-surface-2 text-text-muted hover:text-text transition-colors cursor-pointer"
                >
                  <Paperclip className="h-4 w-4" aria-hidden="true" />
                </button>

                {pickerOpen && (
                  <div
                    role="menu"
                    aria-label="Attachment options"
                    className="absolute bottom-11 left-0 z-20 w-80 rounded-card border border-border bg-surface p-1.5 shadow-soft"
                  >
                    <p className="px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                      Attach Input
                    </p>
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => fileInputRef.current?.click()}
                      className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-2 text-left text-xs font-medium text-text hover:bg-surface-2 transition-colors cursor-pointer"
                    >
                      <Upload className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                      <span>Upload local file (PDF, TXT, EML, CSV...)</span>
                    </button>
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setPickerOpen(false);
                        setShowUrlBar(true);
                        window.setTimeout(() => urlInputRef.current?.focus(), 40);
                      }}
                      className="flex w-full items-center gap-2 rounded-[8px] px-2.5 py-2 text-left text-xs font-medium text-text hover:bg-surface-2 transition-colors cursor-pointer"
                    >
                      <Link2 className="h-3.5 w-3.5 text-brand-500" aria-hidden="true" />
                      <span>Attach URL to scan &amp; summarize...</span>
                    </button>

                    <div className="my-1 border-t border-border" />
                    <p className="px-2.5 py-1 text-[11px] font-semibold uppercase tracking-wider text-text-muted">
                      Sample Test Fixtures
                    </p>
                    {SAMPLE_FIXTURES.map((item) => (
                      <button
                        key={item.name}
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setAttachment(item.name);
                          setUploadedFile(null);
                          setAttachedUrl(null);
                          setPickerOpen(false);
                        }}
                        className="flex w-full items-center justify-between gap-2 rounded-[8px] px-2.5 py-2 text-left text-xs hover:bg-surface-2 transition-colors cursor-pointer"
                      >
                        <span className="flex items-center gap-2 font-medium text-text">
                          <FileText className="h-3.5 w-3.5 text-text-muted" aria-hidden="true" />
                          <span>{item.name}</span>
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            item.untrusted
                              ? "bg-ask-soft text-ask-fg"
                              : "bg-allow-soft text-allow-fg"
                          }`}
                        >
                          {item.untrusted ? "UNTRUSTED" : "TRUSTED"}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <textarea
                ref={textareaRef}
                rows={1}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={handleKeyDown}
                placeholder="Ask ATHENA anything, or attach a file / URL to inspect safely..."
                aria-label="Prompt input"
                className="max-h-40 min-h-[36px] flex-1 resize-none bg-transparent px-1.5 py-1.5 text-sm text-text placeholder:text-text-muted focus:outline-none"
              />

              <button
                type="button"
                disabled={!canSend || isStreaming}
                onClick={handleSend}
                className="inline-flex h-9 items-center gap-1.5 rounded-control bg-brand-600 px-3.5 text-xs font-semibold text-white hover:bg-brand-700 disabled:opacity-45 transition-colors cursor-pointer"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Send</span>
              </button>
            </div>
          </div>
          <p className="mt-1.5 text-center text-[11px] text-text-muted">
            Press Enter to send, Shift+Enter for newline — upload any file, paste a URL, or run any prompt through ATHENA Bastion.
          </p>
        </div>
      </div>
    </section>
  );
}
