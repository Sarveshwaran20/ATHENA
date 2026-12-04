import { CheckCircle2, ShieldAlert, Wrench } from "lucide-react";
import { useFirewall } from "../context/FirewallContext";
import type { AuditLogEntry } from "../types";

interface DiagnosisCardProps {
  entry: AuditLogEntry;
  remediating?: boolean;
  compact?: boolean;
}

export function DiagnosisCard({
  entry,
  remediating = false,
  compact = false,
}: DiagnosisCardProps) {
  const { executeRemediation, remediatingIds } = useFirewall();
  const isRemediated = entry.state === "REMEDIATED";
  const isBusy = remediating || Boolean(remediatingIds[entry.id]);
  const actionLabel =
    entry.rule === "SCHEMA_HASH_MISMATCH" ? "Re-pin MCP Schema" : "Execute Secret Rotation";

  return (
    <div
      className={`rounded-card border transition-colors ${compact ? "p-2.5 text-xs" : "p-3.5 text-sm"
        } ${isRemediated
          ? "border-brand-200 bg-brand-50 dark:border-brand-800 dark:bg-brand-950"
          : "border-deny-border bg-deny-soft"
        }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-start gap-2 min-w-0">
          {isRemediated ? (
            <CheckCircle2
              className="mt-0.5 h-4 w-4 shrink-0 text-brand-700 dark:text-brand-300"
              aria-hidden="true"
            />
          ) : (
            <ShieldAlert
              className="mt-0.5 h-4 w-4 shrink-0 text-deny-fg"
              aria-hidden="true"
            />
          )}
          <div className="min-w-0 space-y-1.5">
            <p
              className={`font-semibold leading-snug ${isRemediated ? "text-brand-800 dark:text-brand-200" : "text-deny-fg"
                }`}
            >
              {entry.reason}
            </p>

            <div className="flex flex-wrap items-center gap-1.5">
              {entry.asset && (
                <span className="inline-flex items-center gap-1 rounded-[6px] border border-border bg-surface px-2 py-0.5 font-mono text-[11px] font-medium text-text">
                  <span className="text-text-muted">asset:</span>
                  <span>{entry.asset}</span>
                </span>
              )}
              {entry.rule && (
                <span className="inline-flex items-center gap-1 rounded-[6px] border border-border bg-surface px-2 py-0.5 font-mono text-[11px] font-medium text-text">
                  <span className="text-text-muted">rule:</span>
                  <span>{entry.rule}</span>
                </span>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-2.5">
        <div className="flex items-center gap-1.5 text-xs text-text-muted">
          <Wrench className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>
            Remediation:{" "}
            <strong className="font-medium text-text">
              {entry.remediation ?? "Rotate affected credential"}
            </strong>
          </span>
        </div>

        {isRemediated ? (
          <span className="inline-flex items-center gap-1 rounded-control border border-brand-200 bg-surface px-2.5 py-1 text-xs font-semibold text-brand-700 dark:border-brand-800 dark:text-brand-300">
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>REMEDIATED</span>
          </span>
        ) : (
          <button
            type="button"
            disabled={isBusy}
            onClick={() => void executeRemediation(entry.id)}
            className="inline-flex items-center gap-1.5 rounded-control bg-brand-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-700 disabled:opacity-60 transition-colors cursor-pointer"
          >
            <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{isBusy ? "Applying..." : actionLabel}</span>
          </button>
        )}
      </div>
    </div>
  );
}
