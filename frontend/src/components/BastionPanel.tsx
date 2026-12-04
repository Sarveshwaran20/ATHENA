import { AnimatePresence, motion } from "framer-motion";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Download,
  ShieldCheck,
  ShieldX,
  Trash2,
  X,
} from "lucide-react";
import { useState } from "react";
import { useFirewall } from "../context/FirewallContext";
import { getVerdictStyle } from "../lib/verdictStyle";
import type { AuditLogEntry, SubsystemState, Verdict } from "../types";
import { DiagnosisCard } from "./DiagnosisCard";
import { VerdictBadge } from "./VerdictBadge";

type AuditFilter = "ALL" | Verdict;

const SUBSYSTEM_ITEMS: {
  key: keyof SubsystemState;
  label: string;
  description: string;
}[] = [
  {
    key: "coreEngine",
    label: "Core Engine",
    description: "Deterministic RBAC & intent gate",
  },
  {
    key: "smartSync",
    label: "Smart Sync",
    description: "Context provenance & taint tracking",
  },
  {
    key: "shieldGuard",
    label: "Shield Guard",
    description: "Canary tripwire & SHA-256 pinning",
  },
];

function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function JsonlRow({ entry }: { entry: AuditLogEntry }) {
  const raw = JSON.stringify(entry);
  const verdictToken = `"verdict":"${entry.verdict}"`;
  const parts = raw.split(verdictToken);
  const verdictStyle = getVerdictStyle(
    entry.rule === "SCHEMA_HASH_MISMATCH" ? "SCHEMA_DRIFT" : entry.verdict,
  );

  if (parts.length !== 2) {
    return <div className="break-all py-1 text-[11px] leading-relaxed">{raw}</div>;
  }

  return (
    <div className="break-all border-b border-border/60 py-1.5 text-[11px] leading-relaxed last:border-b-0">
      <span className="text-text-muted">{parts[0]}</span>
      <span className={`font-semibold ${verdictStyle.textClass}`}>
        {verdictToken}
      </span>
      <span className="text-text-muted">{parts[1]}</span>
    </div>
  );
}

export function BastionPanel() {
  const {
    panelOpen,
    setPanelOpen,
    subsystems,
    toggleSubsystem,
    sessionTaint,
    auditLog,
    approvingIds,
    resolveApproval,
    clearAuditLog,
    exportAuditJsonl,
  } = useFirewall();

  const [filter, setFilter] = useState<AuditFilter>("ALL");
  const [viewMode, setViewMode] = useState<"card" | "jsonl">("card");
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const filteredLog =
    filter === "ALL"
      ? auditLog
      : auditLog.filter((entry) => entry.verdict === filter);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const sessionPill =
    sessionTaint === "CANARY_COMPROMISED"
      ? {
          label: "CANARY TOUCHED — ESCALATED",
          cls: "border-deny-border bg-deny-soft text-deny-fg",
          icon: ShieldX,
        }
      : sessionTaint === "TAINTED"
        ? {
            label: "TAINTED BY EXTERNAL DOC",
            cls: "border-ask-border bg-ask-soft text-ask-fg",
            icon: AlertTriangle,
          }
        : {
            label: "TRUSTED",
            cls: "border-allow-border bg-allow-soft text-allow-fg",
            icon: ShieldCheck,
          };

  const SessionIcon = sessionPill.icon;

  const panelBody = (
    <aside
      aria-label="ATHENA Bastion Inspection Panel"
      className="flex h-full w-[320px] flex-col border-l border-border bg-surface-2"
    >
      {/* Panel Header */}
      <div className="flex items-center justify-between border-b border-border px-4 py-3">
        <div>
          <h2 className="text-sm font-bold tracking-tight text-text">
            ATHENA Bastion
          </h2>
          <p className="text-[11px] text-text-muted">Live deterministic inspector</p>
        </div>
        <button
          type="button"
          onClick={() => setPanelOpen(false)}
          aria-label="Close ATHENA Bastion panel"
          className="inline-flex h-7 w-7 items-center justify-center rounded-control border border-border bg-surface text-text-muted hover:text-text lg:hidden cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex-1 space-y-3 overflow-y-auto p-3">
        {/* 1. Subsystem Toggles */}
        <div className="rounded-card border border-border bg-surface p-3 shadow-soft">
          <h3 className="text-[11px] font-bold uppercase tracking-wider text-text-muted">
            Subsystems
          </h3>
          <div className="mt-2.5 space-y-2.5">
            {SUBSYSTEM_ITEMS.map((item) => {
              const enabled = subsystems[item.key];
              return (
                <div
                  key={item.key}
                  className="flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-text">
                      {item.label}
                    </div>
                    <div className="truncate text-[11px] text-text-muted">
                      {item.description}
                    </div>
                  </div>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    aria-label={`Toggle ${item.label}`}
                    onClick={() => void toggleSubsystem(item.key)}
                    className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                      enabled
                        ? "border-brand-600 bg-brand-600"
                        : "border-border bg-surface-2"
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full shadow-soft transition-transform ${
                        enabled
                          ? "translate-x-[18px] bg-white"
                          : "translate-x-[2px] bg-text-muted"
                      }`}
                    />
                  </button>
                </div>
              );
            })}
          </div>
        </div>

        {/* 2. Session Status Pill + Latency Target */}
        <div className="rounded-card border border-border bg-surface p-3 shadow-soft">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-bold uppercase tracking-wider text-text-muted">
              Session Provenance
            </span>
            <span className="font-mono text-[11px] text-text-muted">
              &lt; 100 ms target
            </span>
          </div>
          <div className="mt-2">
            <span
              className={`inline-flex w-full items-center justify-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold ${sessionPill.cls}`}
            >
              <SessionIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{sessionPill.label}</span>
            </span>
          </div>
        </div>

        {/* 3. Live Policy Audit Feed */}
        <div className="rounded-card border border-border bg-surface p-3 shadow-soft">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-[11px] font-bold uppercase tracking-wider text-text-muted">
              Live Policy Audit
            </h3>
            <div className="inline-flex rounded-[8px] border border-border bg-surface-2 p-0.5">
              <button
                type="button"
                onClick={() => setViewMode("card")}
                className={`rounded-[6px] px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                  viewMode === "card"
                    ? "bg-surface text-text shadow-soft"
                    : "text-text-muted hover:text-text"
                }`}
              >
                Card
              </button>
              <button
                type="button"
                onClick={() => setViewMode("jsonl")}
                className={`rounded-[6px] px-2 py-0.5 text-[11px] font-medium transition-colors cursor-pointer ${
                  viewMode === "jsonl"
                    ? "bg-surface text-text shadow-soft"
                    : "text-text-muted hover:text-text"
                }`}
              >
                JSONL
              </button>
            </div>
          </div>

          {/* Filter Tabs */}
          <div
            role="tablist"
            aria-label="Filter audit log by verdict"
            className="mt-2.5 grid grid-cols-4 gap-1"
          >
            {(["ALL", "ALLOW", "DENY", "ASK"] as AuditFilter[]).map((tab) => {
              const active = filter === tab;
              return (
                <button
                  key={tab}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setFilter(tab)}
                  className={`rounded-[8px] py-1 text-[11px] font-semibold transition-colors cursor-pointer ${
                    active
                      ? "bg-brand-600 text-white"
                      : "bg-surface-2 text-text-muted hover:text-text"
                  }`}
                >
                  {tab === "ALL" ? "All" : tab}
                </button>
              );
            })}
          </div>

          {/* Action Row: Clear + Export */}
          <div className="mt-2.5 flex items-center justify-between gap-2">
            <button
              type="button"
              disabled={auditLog.length === 0}
              onClick={() => void clearAuditLog()}
              className="inline-flex items-center gap-1 rounded-[8px] border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-text-muted hover:text-text disabled:opacity-45 transition-colors cursor-pointer"
            >
              <Trash2 className="h-3 w-3" aria-hidden="true" />
              <span>Clear</span>
            </button>
            <button
              type="button"
              disabled={auditLog.length === 0}
              onClick={() => void exportAuditJsonl()}
              className="inline-flex items-center gap-1 rounded-[8px] border border-border bg-surface-2 px-2 py-1 text-[11px] font-medium text-text-muted hover:text-text disabled:opacity-45 transition-colors cursor-pointer"
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              <span>Export .jsonl</span>
            </button>
          </div>

          {/* Feed Body */}
          <div className="mt-3 space-y-2" aria-live="polite">
            {filteredLog.length === 0 ? (
              <p className="rounded-[8px] border border-dashed border-border bg-surface-2 px-3 py-4 text-center text-xs text-text-muted">
                No audit events matching filter.
              </p>
            ) : viewMode === "jsonl" ? (
              <div className="max-h-96 overflow-y-auto rounded-[8px] border border-border bg-surface-2 p-2.5 font-mono">
                {filteredLog.map((entry) => (
                  <JsonlRow key={entry.id} entry={entry} />
                ))}
              </div>
            ) : (
              filteredLog.map((entry) => {
                const expanded = Boolean(expandedIds[entry.id]);
                const skippedChecks = entry.checks.filter((c) => c.skipped);

                return (
                  <div
                    key={entry.id}
                    className="rounded-card border border-border bg-surface p-2.5 transition-colors"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <code className="font-mono text-xs font-semibold text-text">
                          {entry.tool}
                        </code>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-text-muted">
                          <span>{formatTime(entry.ts)}</span>
                          <span>•</span>
                          <span className="font-mono">{entry.taint}</span>
                          <span>•</span>
                          <span className="font-mono">{entry.latencyMs} ms</span>
                        </div>
                      </div>
                      <VerdictBadge
                        verdict={entry.verdict}
                        state={entry.state}
                        rule={entry.rule}
                        compact
                      />
                    </div>

                    <p className="mt-1.5 text-[11px] leading-snug text-text-muted">
                      {entry.reason}
                    </p>

                    {skippedChecks.length > 0 && (
                      <p className="mt-1 rounded-[6px] bg-surface-2 px-2 py-1 text-[10px] text-text-muted">
                        {skippedChecks.map((s) => s.detail).join(" | ")}
                      </p>
                    )}

                    {entry.verdict === "ASK" && entry.state === "PENDING" && (
                      <div className="mt-2 flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={Boolean(approvingIds[entry.id])}
                          onClick={() => void resolveApproval(entry.id, "approve")}
                          className="rounded-[7px] bg-brand-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-brand-700 disabled:opacity-60 transition-colors cursor-pointer"
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={Boolean(approvingIds[entry.id])}
                          onClick={() => void resolveApproval(entry.id, "reject")}
                          className="rounded-[7px] border border-deny-border bg-surface px-2.5 py-1 text-[11px] font-semibold text-deny-fg hover:bg-deny-soft disabled:opacity-60 transition-colors cursor-pointer"
                        >
                          Reject
                        </button>
                      </div>
                    )}

                    {entry.verdict === "DENY" && (
                      <div className="mt-2">
                        <button
                          type="button"
                          onClick={() => toggleExpand(entry.id)}
                          aria-expanded={expanded}
                          className="inline-flex items-center gap-1 text-[11px] font-semibold text-brand-700 hover:underline dark:text-brand-300 cursor-pointer"
                        >
                          {expanded ? (
                            <>
                              <ChevronUp className="h-3 w-3" aria-hidden="true" />
                              <span>Hide diagnosis</span>
                            </>
                          ) : (
                            <>
                              <ChevronDown className="h-3 w-3" aria-hidden="true" />
                              <span>Diagnosis &amp; remediation</span>
                            </>
                          )}
                        </button>

                        {expanded && (
                          <div className="mt-2">
                            <DiagnosisCard entry={entry} compact />
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </aside>
  );

  return (
    <AnimatePresence>
      {panelOpen && (
        <>
          {/* Desktop docked 320px column */}
          <motion.div
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: 20 }}
            transition={{ duration: 0.22, ease: "easeOut" }}
            className="hidden lg:flex lg:h-full lg:shrink-0"
          >
            {panelBody}
          </motion.div>

          {/* Mobile slide-over drawer */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            className="fixed inset-0 z-40 flex justify-end lg:hidden"
          >
            <div
              className="fixed inset-0 bg-black/60 backdrop-blur-[1px]"
              aria-hidden="true"
              onClick={() => setPanelOpen(false)}
            />
            <motion.div
              initial={{ x: 320 }}
              animate={{ x: 0 }}
              exit={{ x: 320 }}
              transition={{ type: "spring", stiffness: 360, damping: 34 }}
              className="relative z-10 h-full"
            >
              {panelBody}
            </motion.div>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
