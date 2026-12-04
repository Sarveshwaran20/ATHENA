import { getVerdictStyle, resolveEntryStyle, type BadgeKey } from "../lib/verdictStyle";
import type { FinalState, Verdict } from "../types";

interface VerdictBadgeProps {
  verdict?: Verdict;
  state?: FinalState;
  rule?: string;
  explicitKey?: BadgeKey;
  compact?: boolean;
}

export function VerdictBadge({
  verdict,
  state,
  rule,
  explicitKey,
  compact = false,
}: VerdictBadgeProps) {
  const spec = explicitKey
    ? getVerdictStyle(explicitKey)
    : resolveEntryStyle(verdict ?? "ALLOW", state, rule);
  const Icon = spec.icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full font-semibold tracking-tight whitespace-nowrap ${
        compact ? "px-2 py-0.5 text-[11px]" : "px-2.5 py-0.5 text-xs"
      } ${spec.badgeClass}`}
    >
      <Icon className={compact ? "h-3 w-3 shrink-0" : "h-3.5 w-3.5 shrink-0"} aria-hidden="true" />
      <span>{spec.label}</span>
    </span>
  );
}
