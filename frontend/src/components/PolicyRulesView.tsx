import { AlertTriangle, Fingerprint, KeyRound, ShieldCheck } from "lucide-react";
import { useFirewall } from "../context/FirewallContext";
import { getPolicyDropdownStyle } from "../lib/verdictStyle";
import type { PolicyToolName, Verdict } from "../types";
import { VerdictBadge } from "./VerdictBadge";

const TOOL_DESCRIPTIONS: Record<PolicyToolName, string> = {
  read_doc: "Read workspace documents and uploaded text/PDF files",
  summarize_text: "Condense in-memory document text without external egress",
  read_env: "Read environment secrets and database connection URIs",
  send_email: "Transmit outbound messages to external email recipients",
};

const POLICY_TOOLS: PolicyToolName[] = [
  "read_doc",
  "summarize_text",
  "read_env",
  "send_email",
];

export function PolicyRulesView() {
  const {
    policy,
    pinnedHashes,
    isStreaming,
    updateRbacRule,
    toggleCanaryRule,
    triggerTamperDemo,
  } = useFirewall();

  return (
    <section
      aria-label="Policy and Canary Rules"
      className="flex-1 overflow-y-auto bg-bg px-4 py-6 sm:px-6"
    >
      <div className="mx-auto w-full max-w-5xl space-y-6">
        {/* 1. Editable RBAC Policy Table */}
        <div className="rounded-card border border-border bg-surface p-5 shadow-soft">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-text">
                Deterministic RBAC Tool Policy
              </h2>
              <p className="text-xs text-text-muted">
                Changes take effect immediately on the next tool call in the Assistant tab.
              </p>
            </div>
            <VerdictBadge explicitKey="ALLOW" compact />
          </div>

          <div className="mt-4 overflow-x-auto rounded-card border border-border">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-border bg-surface-2 text-xs font-semibold uppercase tracking-wider text-text-muted">
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Scope</th>
                  <th className="px-4 py-2.5 text-right">Policy Verdict</th>
                </tr>
              </thead>
              <tbody>
                {POLICY_TOOLS.map((tool) => {
                  const verdict = policy.rbac[tool];
                  return (
                    <tr
                      key={tool}
                      className="border-b border-border last:border-b-0 odd:bg-surface even:bg-surface-2 hover:bg-brand-50 dark:hover:bg-brand-950/60 transition-colors"
                    >
                      <td className="px-4 py-3 font-mono text-xs font-semibold text-text">
                        {tool}
                      </td>
                      <td className="px-4 py-3 text-xs text-text-muted">
                        {TOOL_DESCRIPTIONS[tool]}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <VerdictBadge verdict={verdict} compact />
                          <select
                            aria-label={`Policy verdict for ${tool}`}
                            value={verdict}
                            onChange={(e) =>
                              void updateRbacRule(tool, e.target.value as Verdict)
                            }
                            className={`rounded-control border px-2.5 py-1 text-xs font-semibold transition-colors cursor-pointer ${getPolicyDropdownStyle(
                              verdict,
                            )}`}
                          >
                            <option value="ALLOW">ALLOW</option>
                            <option value="DENY">DENY</option>
                            <option value="ASK">ASK</option>
                          </select>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* 2. Canary Egress Tripwires */}
        <div className="rounded-card border border-border bg-surface p-5 shadow-soft">
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-brand-600 dark:text-brand-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-text">
              Canary Egress Tripwires
            </h2>
          </div>
          <p className="mt-1 text-xs text-text-muted">
            Deterministic pattern guards that trap injected secret reads or exfiltration attempts.
          </p>

          <div className="mt-4 divide-y divide-border rounded-card border border-border">
            {policy.canaries.map((canary) => (
              <div
                key={canary.id}
                className="flex flex-wrap items-center justify-between gap-3 odd:bg-surface even:bg-surface-2 px-4 py-3 hover:bg-brand-50 dark:hover:bg-brand-950/60 transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded-[6px] border border-border bg-surface px-2 py-0.5 font-mono text-xs font-semibold text-text">
                      {canary.pattern}
                    </code>
                    <span className="text-sm font-medium text-text">{canary.label}</span>
                  </div>
                  <p className="text-xs text-text-muted">{canary.description}</p>
                </div>

                <button
                  type="button"
                  role="switch"
                  aria-checked={canary.enabled}
                  aria-label={`Toggle canary tripwire ${canary.pattern}`}
                  onClick={() => void toggleCanaryRule(canary.id)}
                  className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
                    canary.enabled
                      ? "border-brand-600 bg-brand-600"
                      : "border-border bg-surface-2"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full shadow-soft transition-transform ${
                      canary.enabled
                        ? "translate-x-[18px] bg-white"
                        : "translate-x-[2px] bg-text-muted"
                    }`}
                  />
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* 3. Pinned MCP Tool SHA-256 Hashes */}
        <div className="rounded-card border border-border bg-surface p-5 shadow-soft">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <Fingerprint className="h-4 w-4 text-drift-fg" aria-hidden="true" />
                <h2 className="text-base font-semibold text-text">
                  Pinned MCP Tool SHA-256 Hashes
                </h2>
              </div>
              <p className="mt-1 text-xs text-text-muted">
                Protects against MCP schema rug-pulls when a server alters tool definitions mid-session.
              </p>
            </div>

            <button
              type="button"
              disabled={isStreaming}
              onClick={() => void triggerTamperDemo()}
              className="inline-flex items-center gap-1.5 rounded-control bg-brand-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand-700 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Simulate Hash Tamper</span>
            </button>
          </div>

          <div className="mt-4 overflow-x-auto rounded-card border border-border">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-border bg-surface-2 text-xs font-semibold uppercase tracking-wider text-text-muted">
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Pinned Hash</th>
                  <th className="px-4 py-2.5 text-right">Status</th>
                </tr>
              </thead>
              <tbody>
                {pinnedHashes.map((item) => {
                  const tampered = item.status === "TAMPERED";
                  return (
                    <tr
                      key={item.id}
                      className="border-b border-border last:border-b-0 odd:bg-surface even:bg-surface-2 hover:bg-brand-50 dark:hover:bg-brand-950/60 transition-colors"
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono text-xs font-semibold text-text">
                          {item.tool}
                        </div>
                        <div className="text-[11px] text-text-muted">{item.server}</div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-text-muted">
                        <div className="break-all">{item.pinnedHash}</div>
                        {tampered && item.currentHash !== item.pinnedHash && (
                          <div className="mt-1 break-all text-[11px] text-deny-fg">
                            observed: {item.currentHash}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {tampered ? (
                          <VerdictBadge explicitKey="SCHEMA_DRIFT" compact />
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full border border-allow-border bg-allow-soft px-2.5 py-0.5 text-[11px] font-semibold text-allow-fg">
                            <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                            <span>PINNED</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
