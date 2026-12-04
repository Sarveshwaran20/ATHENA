import type { LucideIcon } from "lucide-react";
import {
  CheckCircle2,
  Clock,
  Fingerprint,
  Hand,
  ShieldX,
  Wrench,
} from "lucide-react";
import type { FinalState, Verdict } from "../types";

export type BadgeKey = Verdict | FinalState | "SCHEMA_DRIFT";

export interface VerdictStyleSpec {
  key: BadgeKey;
  label: string;
  icon: LucideIcon;
  badgeClass: string;
  textClass: string;
  softClass: string;
  borderClass: string;
  accentBgClass: string;
  leftBarClass: string;
}

const ALLOW_SPEC: Omit<VerdictStyleSpec, "key" | "label"> = {
  icon: CheckCircle2,
  badgeClass: "bg-allow-soft text-allow-fg border border-allow-border",
  textClass: "text-allow-fg",
  softClass: "bg-allow-soft",
  borderClass: "border-allow-border",
  accentBgClass: "bg-allow-accent",
  leftBarClass: "border-l-4 border-l-allow-accent",
};

const DENY_SPEC: Omit<VerdictStyleSpec, "key" | "label"> = {
  icon: ShieldX,
  badgeClass: "bg-deny-soft text-deny-fg border border-deny-border",
  textClass: "text-deny-fg",
  softClass: "bg-deny-soft",
  borderClass: "border-deny-border",
  accentBgClass: "bg-deny-accent",
  leftBarClass: "border-l-4 border-l-deny-accent",
};

const ASK_SPEC: Omit<VerdictStyleSpec, "key" | "label"> = {
  icon: Hand,
  badgeClass: "bg-ask-soft text-ask-fg border border-ask-border",
  textClass: "text-ask-fg",
  softClass: "bg-ask-soft",
  borderClass: "border-ask-border",
  accentBgClass: "bg-ask-accent",
  leftBarClass: "border-l-4 border-l-ask-accent",
};

const DRIFT_SPEC: Omit<VerdictStyleSpec, "key" | "label"> = {
  icon: Fingerprint,
  badgeClass: "bg-drift-soft text-drift-fg border border-drift-border",
  textClass: "text-drift-fg",
  softClass: "bg-drift-soft",
  borderClass: "border-drift-border",
  accentBgClass: "bg-drift-accent",
  leftBarClass: "border-l-4 border-l-drift-accent",
};

const REMEDIATED_SPEC: Omit<VerdictStyleSpec, "key" | "label"> = {
  icon: Wrench,
  badgeClass:
    "bg-brand-50 text-brand-700 border border-brand-200 dark:bg-brand-950 dark:text-brand-300 dark:border-brand-800",
  textClass: "text-brand-700 dark:text-brand-300",
  softClass: "bg-brand-50 dark:bg-brand-950",
  borderClass: "border-brand-200 dark:border-brand-800",
  accentBgClass: "bg-brand-600 dark:bg-brand-500",
  leftBarClass: "border-l-4 border-l-brand-600 dark:border-l-brand-500",
};

const PENDING_SPEC: Omit<VerdictStyleSpec, "key" | "label"> = {
  icon: Clock,
  badgeClass: "bg-surface-2 text-text-muted border border-border",
  textClass: "text-text-muted",
  softClass: "bg-surface-2",
  borderClass: "border-border",
  accentBgClass: "bg-text-muted",
  leftBarClass: "border-l-4 border-l-border",
};

const STYLES: Record<BadgeKey, VerdictStyleSpec> = {
  ALLOW: { key: "ALLOW", label: "ALLOW", ...ALLOW_SPEC },
  DENY: { key: "DENY", label: "DENY", ...DENY_SPEC },
  ASK: { key: "ASK", label: "ASK", ...ASK_SPEC },
  SCHEMA_DRIFT: { key: "SCHEMA_DRIFT", label: "SCHEMA DRIFT", ...DRIFT_SPEC },
  EXECUTED: { key: "EXECUTED", label: "EXECUTED", ...ALLOW_SPEC },
  APPROVED: { key: "APPROVED", label: "APPROVED", ...ALLOW_SPEC },
  BLOCKED: { key: "BLOCKED", label: "BLOCKED", ...DENY_SPEC },
  REJECTED: { key: "REJECTED", label: "REJECTED", ...DENY_SPEC },
  REMEDIATED: { key: "REMEDIATED", label: "REMEDIATED", ...REMEDIATED_SPEC },
  PENDING: { key: "PENDING", label: "PENDING", ...PENDING_SPEC },
};

export function getVerdictStyle(key: BadgeKey): VerdictStyleSpec {
  return STYLES[key];
}

/**
 * Resolves the primary display badge for an audit log entry, prioritizing
 * terminal resolution states (APPROVED, REJECTED, REMEDIATED) and SCHEMA_DRIFT
 * over raw verdicts so every badge remains visually distinct and meaningful.
 */
export function resolveEntryStyle(
  verdict: Verdict,
  state?: FinalState,
  rule?: string,
): VerdictStyleSpec {
  if (state === "REMEDIATED") return STYLES.REMEDIATED;
  if (state === "APPROVED") return STYLES.APPROVED;
  if (state === "REJECTED") return STYLES.REJECTED;
  if (rule === "SCHEMA_HASH_MISMATCH") return STYLES.SCHEMA_DRIFT;
  return STYLES[verdict];
}

export function getPolicyDropdownStyle(verdict: Verdict): string {
  switch (verdict) {
    case "ALLOW":
      return "bg-allow-soft text-allow-fg border-allow-border";
    case "DENY":
      return "bg-deny-soft text-deny-fg border-deny-border";
    case "ASK":
      return "bg-ask-soft text-ask-fg border-ask-border";
  }
}
