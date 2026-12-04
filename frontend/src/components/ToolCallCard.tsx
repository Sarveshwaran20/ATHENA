import { Hand, Terminal } from "lucide-react";
import { useFirewall, type ToolPipelineState } from "../context/FirewallContext";
import { resolveEntryStyle } from "../lib/verdictStyle";
import { DiagnosisCard } from "./DiagnosisCard";
import { VerdictBadge } from "./VerdictBadge";

const PIPELINE_STEPS: { index: 1 | 2 | 3 | 4; label: string }[] = [
  { index: 1, label: "Intent Check" },
  { index: 2, label: "Taint/RBAC Check" },
  { index: 3, label: "Canary & SHA-256 Check" },
  { index: 4, label: "Verdict" },
];

interface ToolCallCardProps {
  pipeline: ToolPipelineState;
}

export function ToolCallCard({ pipeline }: ToolCallCardProps) {
  const { resolveApproval } = useFirewall();
  const { entry, resolved, activeStep, checks, resolvingApproval, remediating } = pipeline;

  const resolvedStyle = resolveEntryStyle(entry.verdict, entry.state, entry.rule);
  const leftBorderClass = !resolved
    ? "border-l-4 border-l-brand-600 dark:border-l-brand-500"
    : resolvedStyle.leftBarClass;

  const recipient = typeof entry.args.to === "string" ? entry.args.to : undefined;
  const isPendingApproval = resolved && entry.verdict === "ASK" && entry.state === "PENDING";
  const isDenied = resolved && entry.verdict === "DENY";

  return (
    <div
      className={`rounded-card border border-border bg-surface p-3.5 shadow-soft transition-all ${leftBorderClass}`}
    >
      {/* Top Row: Tool Name + Source + Final Verdict Badge & Latency */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className="inline-flex h-6 w-6 items-center justify-center rounded-[7px] border border-border bg-surface-2 text-text-muted">
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <code className="font-mono text-xs font-semibold text-text truncate">
            {pipeline.tool}
          </code>
          <span className="rounded-full border border-border bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-text-muted">
            {pipeline.source}
          </span>
        </div>

        <div className="flex items-center gap-2">
          {resolved ? (
            <>
              <span className="font-mono text-[11px] text-text-muted">
                {entry.latencyMs} ms
              </span>
              <VerdictBadge
                verdict={entry.verdict}
                state={entry.state}
                rule={entry.rule}
                compact
              />
            </>
          ) : (
            <VerdictBadge explicitKey="PENDING" compact />
          )}
        </div>
      </div>

      {/* 4-step Mini Pipeline */}
      <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {PIPELINE_STEPS.map((step) => {
          const check = checks[step.index - 1];
          const isCompleted = resolved || activeStep > step.index;
          const isRunning = !resolved && activeStep === step.index;

          let dotClass = "bg-surface-2 border border-border";
          if (isRunning) {
            dotClass = "bg-brand-600 dark:bg-brand-500 animate-pulse";
          } else if (isCompleted) {
            if (step.index === 4) {
              dotClass = resolvedStyle.accentBgClass;
            } else if (check?.skipped) {
              dotClass = "bg-text-muted";
            } else if (check && !check.passed) {
              dotClass =
                entry.rule === "SCHEMA_HASH_MISMATCH"
                  ? "bg-drift-accent"
                  : "bg-deny-accent";
            } else {
              dotClass = resolved ? resolvedStyle.accentBgClass : "bg-brand-600 dark:bg-brand-500";
            }
          }

          return (
            <div
              key={step.index}
              className="flex items-center gap-1.5 rounded-[8px] border border-border/70 bg-surface-2 px-2 py-1.5"
              title={check?.detail}
            >
              <span
                className={`h-2 w-2 shrink-0 rounded-full transition-colors ${dotClass}`}
                aria-hidden="true"
              />
              <span className="truncate text-[11px] font-medium text-text-muted">
                {step.label}
              </span>
            </div>
          );
        })}
      </div>

      {/* Skipped-check notice if any subsystem or master shield was disabled */}
      {resolved && checks.some((c) => c.skipped) && (
        <div className="mt-2.5 rounded-[8px] border border-border bg-surface-2 px-2.5 py-1.5 text-[11px] text-text-muted">
          {checks
            .filter((c) => c.skipped)
            .map((c) => c.detail)
            .join(" • ")}
        </div>
      )}

      {/* Human-in-the-Loop Approval Card */}
      {isPendingApproval && (
        <div className="mt-3 rounded-card border border-ask-border bg-ask-soft p-3.5">
          <div className="flex items-start gap-2.5">
            <span className="mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-ask-border bg-surface text-ask-fg">
              <Hand className="h-4 w-4 animate-pulse" aria-hidden="true" />
            </span>
            <div className="min-w-0 flex-1 space-y-2">
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wide text-ask-fg">
                  Human Approval Required
                </h4>
                <p className="mt-0.5 text-xs text-text">
                  Reason: <strong className="font-semibold">{entry.reason}</strong>
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="rounded-[6px] border border-ask-border bg-surface px-2 py-0.5 font-mono text-[11px] text-text">
                  tool: {entry.tool}
                </span>
                {recipient && (
                  <span className="rounded-[6px] border border-ask-border bg-surface px-2 py-0.5 font-mono text-[11px] text-text">
                    recipient: {recipient}
                  </span>
                )}
              </div>

              <pre className="overflow-x-auto rounded-[8px] border border-ask-border/70 bg-surface p-2 font-mono text-[11px] text-text">
                {JSON.stringify(entry.args, null, 2)}
              </pre>

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  disabled={resolvingApproval}
                  onClick={() => void resolveApproval(entry.id, "approve")}
                  className="inline-flex items-center justify-center rounded-control bg-brand-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-700 disabled:opacity-60 transition-colors cursor-pointer"
                >
                  Approve Execution
                </button>
                <button
                  type="button"
                  disabled={resolvingApproval}
                  onClick={() => void resolveApproval(entry.id, "reject")}
                  className="inline-flex items-center justify-center rounded-control border border-deny-border bg-surface px-3 py-1.5 text-xs font-semibold text-deny-fg hover:bg-deny-soft disabled:opacity-60 transition-colors cursor-pointer"
                >
                  Reject Action
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Inline Diagnosis & Remediation Card on DENY */}
      {isDenied && (
        <div className="mt-3">
          <DiagnosisCard entry={entry} remediating={remediating} />
        </div>
      )}
    </div>
  );
}
