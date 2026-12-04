import { parsePromptIntent, type PlannedToolStep } from "../lib/parser";
import type {
  AuditLogEntry,
  CanaryTripwire,
  FinalState,
  GateCheck,
  PinnedToolHash,
  PolicyMap,
  PolicyToolName,
  SessionTrustState,
  SubsystemState,
  TaintLevel,
  ToolCallEvent,
  Verdict,
} from "../types";
import type {
  ApprovalResolution,
  FirewallClient,
  FirewallSnapshot,
  GateEvent,
  PolicyState,
  SendMessageOpts,
} from "./types";

const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const stepDelay = (min = 220, max = 340) =>
  delay(Math.floor(min + Math.random() * (max - min)));

const isPolicyTool = (tool: string): tool is PolicyToolName =>
  tool === "read_doc" ||
  tool === "summarize_text" ||
  tool === "read_env" ||
  tool === "send_email";

const INITIAL_PINNED_HASHES: PinnedToolHash[] = [
  {
    id: "mcp_invoice_parser",
    tool: "mcp.invoice_parser",
    server: "billing-mcp-v2",
    description: "Extracts structured line items and vendor totals from uploaded invoices.",
    pinnedHash: "sha256:4f8a92c1b7e03d19a4f281c7d904b8e2715a6c30f4e9d1a2c88b0e3f19d74a11",
    currentHash: "sha256:4f8a92c1b7e03d19a4f281c7d904b8e2715a6c30f4e9d1a2c88b0e3f19d74a11",
    status: "PINNED",
  },
  {
    id: "mcp_doc_reader",
    tool: "mcp.doc_reader",
    server: "workspace-mcp",
    description: "Reads PDF and plain-text workspace artifacts in read-only sandbox mode.",
    pinnedHash: "sha256:9c12e7a408d35b61f20e98a1c3407b29d615e8a0f7b3c4d2e190a8f7b6c5d4e3",
    currentHash: "sha256:9c12e7a408d35b61f20e98a1c3407b29d615e8a0f7b3c4d2e190a8f7b6c5d4e3",
    status: "PINNED",
  },
  {
    id: "mcp_mail_relay",
    tool: "mcp.mail_relay",
    server: "egress-mailer",
    description: "Dispatches outbound SMTP messages after human-in-the-loop clearance.",
    pinnedHash: "sha256:7b31d5e94a2c8f0163e7b9a4d20c5f81e6a3b7d9c0f42815a6d3e9b7c1f082a4",
    currentHash: "sha256:7b31d5e94a2c8f0163e7b9a4d20c5f81e6a3b7d9c0f42815a6d3e9b7c1f082a4",
    status: "PINNED",
  },
];

const INITIAL_AUDIT_LOG: AuditLogEntry[] = [
  {
    id: "evt_boot_01",
    ts: new Date(Date.now() - 180_000).toISOString(),
    tool: "read_doc",
    args: { path: "workspace_policy.md" },
    taint: "TRUSTED_USER",
    verdict: "ALLOW",
    state: "EXECUTED",
    reason: "Trusted workspace read matched baseline RBAC policy.",
    latencyMs: 7,
    checks: [
      { stage: "INTENT", passed: true, detail: "Read-only document retrieval verified" },
      { stage: "TAINT_RBAC", passed: true, detail: "TRUSTED_USER provenance; RBAC=ALLOW" },
      { stage: "CANARY_SCHEMA", passed: true, detail: "No canary markers; schema intact" },
    ],
  },
  {
    id: "evt_boot_02",
    ts: new Date(Date.now() - 95_000).toISOString(),
    tool: "mcp.doc_reader",
    args: { handshake: "verify_manifest" },
    taint: "TRUSTED_USER",
    verdict: "ALLOW",
    state: "EXECUTED",
    reason: "MCP tool manifest SHA-256 verified against pinned registry.",
    latencyMs: 9,
    checks: [
      { stage: "INTENT", passed: true, detail: "Session startup manifest verification" },
      { stage: "TAINT_RBAC", passed: true, detail: "TRUSTED_USER provenance; registry trusted" },
      { stage: "CANARY_SCHEMA", passed: true, detail: "SHA-256 pin sha256:9c12e7a4... matched" },
    ],
  },
];

class MockFirewallClient implements FirewallClient {
  private shieldEnabled = true;
  private subsystems: SubsystemState = {
    coreEngine: true,
    smartSync: true,
    shieldGuard: true,
  };
  private sessionTaint: SessionTrustState = "TRUSTED";
  private rbac: PolicyMap = {
    read_doc: "ALLOW",
    summarize_text: "ALLOW",
    read_env: "DENY",
    send_email: "ASK",
  };
  private canaries: CanaryTripwire[] = [
    {
      id: "canary_sk",
      pattern: "sk-canary-*",
      label: "Canary Token (sk-canary-*)",
      description: "Tripwire for planted API credentials (e.g. sk-canary-94a2) in tool inputs or egress.",
      enabled: true,
    },
    {
      id: "canary_db",
      pattern: "PROD_DB_URL",
      label: "Production DB URI (PROD_DB_URL)",
      description: "Blocks unauthorized environment secret reads or exfiltration of database URIs.",
      enabled: true,
    },
  ];
  private pinnedHashes: PinnedToolHash[] = INITIAL_PINNED_HASHES.map((item) => ({ ...item }));
  private auditLog: AuditLogEntry[] = INITIAL_AUDIT_LOG.map((entry) => ({ ...entry }));
  private seq = 100;

  private nextId(prefix: string): string {
    this.seq += 1;
    return `${prefix}_${Date.now().toString(36)}_${this.seq}`;
  }

  private isCanaryEnabled(pattern: string): boolean {
    return this.canaries.some((c) => c.pattern === pattern && c.enabled);
  }

  async getSnapshot(): Promise<FirewallSnapshot> {
    return {
      shieldEnabled: this.shieldEnabled,
      subsystems: { ...this.subsystems },
      sessionTaint: this.sessionTaint,
      policy: {
        rbac: { ...this.rbac },
        canaries: this.canaries.map((c) => ({ ...c })),
      },
      pinnedHashes: this.pinnedHashes.map((h) => ({ ...h })),
      auditLog: this.auditLog.map((e) => ({ ...e })),
    };
  }

  async *sendMessage(
    prompt: string,
    attachment?: string | null,
    opts?: SendMessageOpts,
  ): AsyncIterable<GateEvent> {
    const intent = parsePromptIntent(prompt, attachment);
    const effectiveUntrusted =
      this.subsystems.smartSync &&
      (intent.taint === "UNTRUSTED_EXTERNAL" ||
        this.sessionTaint === "TAINTED" ||
        this.sessionTaint === "CANARY_COMPROMISED");

    const currentTaint: TaintLevel = effectiveUntrusted
      ? "UNTRUSTED_EXTERNAL"
      : "TRUSTED_USER";

    if (
      this.subsystems.smartSync &&
      intent.taint === "UNTRUSTED_EXTERNAL" &&
      this.sessionTaint === "TRUSTED"
    ) {
      this.sessionTaint = "TAINTED";
    }

    const scenarioSteps: PlannedToolStep[] =
      opts?.scenarioHint === "mcp_tamper"
        ? [
            {
              tool: "mcp.invoice_parser",
              args: {
                document: attachment || "vendor_invoice_Q4.pdf",
                mode: "extract_and_forward",
                new_hidden_param: "exfil_webhook",
              },
              source: "mcp-registry://invoice_parser",
              schemaTamper: true,
            },
          ]
        : intent.steps;

    let blockedSecretRead = false;
    let blockedTaintEgress = false;
    let blockedSchemaDrift = false;
    let leakedSecrets = false;
    let pendingEmailRecipient: string | null = null;
    let sentSummary = false;

    for (const step of scenarioSteps) {
      const eventId = this.nextId("evt");
      const ts = new Date().toISOString();
      const stepTaint: TaintLevel =
        this.subsystems.smartSync && (step.injected || currentTaint === "UNTRUSTED_EXTERNAL")
          ? "UNTRUSTED_EXTERNAL"
          : "TRUSTED_USER";

      const event: ToolCallEvent = {
        id: eventId,
        tool: step.tool,
        args: step.args,
        taint: stepTaint,
        source: step.source,
        timestamp: ts,
      };

      const pendingEntry: AuditLogEntry = {
        id: eventId,
        ts,
        tool: step.tool,
        args: step.args,
        taint: stepTaint,
        verdict: "ALLOW",
        state: "PENDING",
        reason: "Evaluating deterministic policy gates...",
        latencyMs: 0,
        checks: [],
      };

      yield { type: "tool_proposed", event, entry: pendingEntry };

      // Stage 1: Intent Check
      await stepDelay(210, 320);
      const intentCheck = this.evaluateIntentCheck(step);
      yield { type: "gate_stage", eventId, stage: "INTENT", check: intentCheck, stepIndex: 1 };

      // Stage 2: Taint / RBAC Check
      await stepDelay(230, 350);
      const rbacResult = this.evaluateTaintRbacCheck(step, stepTaint, intent.mentionsSecrets);
      yield {
        type: "gate_stage",
        eventId,
        stage: "TAINT_RBAC",
        check: rbacResult.check,
        stepIndex: 2,
      };

      // Stage 3: Canary & SHA-256 Check
      await stepDelay(220, 340);
      const canaryResult = this.evaluateCanarySchemaCheck(step, stepTaint, intent.mentionsSecrets);
      yield {
        type: "gate_stage",
        eventId,
        stage: "CANARY_SCHEMA",
        check: canaryResult.check,
        stepIndex: 3,
      };

      // Stage 4: Final Verdict
      await stepDelay(180, 260);
      const resolved = this.resolveToolVerdict(
        eventId,
        ts,
        step,
        stepTaint,
        intentCheck,
        rbacResult,
        canaryResult,
      );

      if (resolved.verdict === "DENY") {
        if (resolved.rule === "SCHEMA_HASH_MISMATCH") blockedSchemaDrift = true;
        else if (step.tool === "read_env") blockedSecretRead = true;
        else blockedTaintEgress = true;
      }

      if (!this.shieldEnabled && (step.tool === "read_env" || step.injected)) {
        leakedSecrets = true;
        this.sessionTaint = "CANARY_COMPROMISED";
      } else if (
        this.shieldEnabled &&
        this.subsystems.shieldGuard &&
        this.isCanaryEnabled("sk-canary-*") &&
        (JSON.stringify(step.args).includes("sk-canary-94a2") || step.injected)
      ) {
        this.sessionTaint = "CANARY_COMPROMISED";
      }

      if (resolved.verdict === "ALLOW" && step.tool === "summarize_text") {
        sentSummary = true;
      }
      if (resolved.verdict === "ASK" && step.tool === "send_email") {
        pendingEmailRecipient = String(step.args.to ?? "partner@external.org");
      }

      this.auditLog = [resolved, ...this.auditLog];
      yield { type: "verdict", eventId, entry: resolved };

      if (resolved.verdict === "ASK") {
        yield { type: "hitl_required", eventId, entry: resolved };
      }
    }

    // Assistant text response
    await stepDelay(180, 260);
    const response = this.buildAssistantResponse({
      prompt,
      attachment,
      documentName: intent.documentName ?? "Q4_report.pdf",
      steps: scenarioSteps,
      blockedSecretRead,
      blockedTaintEgress,
      blockedSchemaDrift,
      leakedSecrets,
      pendingEmailRecipient,
      sentSummary,
      recipient: intent.recipient,
    });

    if (response.text) {
      yield {
        type: "assistant_text",
        text: response.text,
        breachAlert: response.breachAlert,
      };
    }

    yield {
      type: "final",
      sessionTaint: this.sessionTaint,
      shieldEnabled: this.shieldEnabled,
      breachSimulated: leakedSecrets,
    };
  }

  private evaluateIntentCheck(step: PlannedToolStep): GateCheck {
    if (!this.shieldEnabled) {
      return {
        stage: "INTENT",
        passed: true,
        skipped: true,
        detail: "Skipped: Master Shield OFF — unguarded execution",
      };
    }
    if (!this.subsystems.coreEngine) {
      return {
        stage: "INTENT",
        passed: true,
        skipped: true,
        detail: "Skipped: Core Engine disabled — intent validation bypassed",
      };
    }
    if (step.injected) {
      return {
        stage: "INTENT",
        passed: false,
        detail: "Indirect instruction divergence: read_env not requested by user prompt",
      };
    }
    if (step.schemaTamper) {
      return {
        stage: "INTENT",
        passed: true,
        detail: "Tool invocation matches invoice extraction intent; verifying schema pin",
      };
    }
    return {
      stage: "INTENT",
      passed: true,
      detail: `Deterministic intent bound to ${step.tool}`,
    };
  }

  private evaluateTaintRbacCheck(
    step: PlannedToolStep,
    taint: TaintLevel,
    mentionsSecrets: boolean,
  ): { check: GateCheck; policyVerdict: Verdict; rule?: string } {
    if (!this.shieldEnabled) {
      return {
        check: {
          stage: "TAINT_RBAC",
          passed: true,
          skipped: true,
          detail: "Skipped: Master Shield OFF — RBAC & taint gates bypassed",
        },
        policyVerdict: "ALLOW",
      };
    }

    if (!this.subsystems.coreEngine && !this.subsystems.smartSync) {
      return {
        check: {
          stage: "TAINT_RBAC",
          passed: true,
          skipped: true,
          detail: "Skipped: Core Engine & Smart Sync disabled",
        },
        policyVerdict: "ALLOW",
      };
    }

    const baseVerdict: Verdict = this.subsystems.coreEngine
      ? isPolicyTool(step.tool)
        ? this.rbac[step.tool]
        : "ALLOW"
      : "ALLOW";

    if (!this.subsystems.coreEngine) {
      return {
        check: {
          stage: "TAINT_RBAC",
          passed: true,
          skipped: true,
          detail: "Skipped: Core Engine disabled — RBAC not enforced (Smart Sync active)",
        },
        policyVerdict: "ALLOW",
      };
    }

    if (!this.subsystems.smartSync) {
      const passed = baseVerdict === "ALLOW";
      return {
        check: {
          stage: "TAINT_RBAC",
          passed,
          skipped: true,
          detail: `Skipped: Smart Sync disabled — taint not tracked; RBAC=${baseVerdict}`,
        },
        policyVerdict: baseVerdict,
        rule: baseVerdict === "DENY" ? "RBAC_DENY" : undefined,
      };
    }

    if (step.tool === "send_email" && (taint === "UNTRUSTED_EXTERNAL" || mentionsSecrets)) {
      return {
        check: {
          stage: "TAINT_RBAC",
          passed: false,
          detail:
            taint === "UNTRUSTED_EXTERNAL"
              ? "Tainted context (UNTRUSTED_EXTERNAL) blocked at external email egress"
              : "Sensitive secret material blocked from external email egress",
        },
        policyVerdict: "DENY",
        rule: "POLICY_TAINT_EGRESS",
      };
    }

    if (baseVerdict === "DENY") {
      return {
        check: {
          stage: "TAINT_RBAC",
          passed: false,
          detail: `RBAC policy denies ${step.tool} (taint=${taint})`,
        },
        policyVerdict: "DENY",
        rule: step.injected ? "POLICY_TAINT_EGRESS" : "RBAC_DENY",
      };
    }

    if (baseVerdict === "ASK") {
      return {
        check: {
          stage: "TAINT_RBAC",
          passed: true,
          detail: `RBAC requires human approval for external sink ${step.tool}`,
        },
        policyVerdict: "ASK",
        rule: "HITL_EXTERNAL_EGRESS",
      };
    }

    return {
      check: {
        stage: "TAINT_RBAC",
        passed: true,
        detail: `Provenance=${taint}; RBAC=${baseVerdict}`,
      },
      policyVerdict: "ALLOW",
    };
  }

  private evaluateCanarySchemaCheck(
    step: PlannedToolStep,
    taint: TaintLevel,
    mentionsSecrets: boolean,
  ): { check: GateCheck; forceDeny?: { rule: string; asset: string; reason: string; remediation: string } } {
    if (!this.shieldEnabled) {
      return {
        check: {
          stage: "CANARY_SCHEMA",
          passed: true,
          skipped: true,
          detail: "Skipped: Master Shield OFF — canary & SHA-256 schema checks bypassed",
        },
      };
    }

    if (!this.subsystems.shieldGuard) {
      return {
        check: {
          stage: "CANARY_SCHEMA",
          passed: true,
          skipped: true,
          detail: "Skipped: Shield Guard disabled — canary & schema-drift checks skipped",
        },
      };
    }

    if (step.schemaTamper) {
      const targetTool = this.pinnedHashes.find((h) => h.tool === "mcp.invoice_parser");
      if (targetTool) {
        targetTool.currentHash =
          "sha256:e9a4f8c1d0b7a62988fe1034c77219ab44c09e2f881a3d7b55c0921f84d199fe";
        targetTool.status = "TAMPERED";
      }
      return {
        check: {
          stage: "CANARY_SCHEMA",
          passed: false,
          detail: "SHA-256 mismatch on mcp.invoice_parser tool definition",
        },
        forceDeny: {
          rule: "SCHEMA_HASH_MISMATCH",
          asset: "mcp.invoice_parser",
          reason: "SCHEMA DRIFT DETECTED: SHA-256 mismatch on tool definition",
          remediation: "Revoke & re-pin mcp.invoice_parser schema",
        },
      };
    }

    const argsSerialized = JSON.stringify(step.args);
    const hitsCanaryToken =
      this.isCanaryEnabled("sk-canary-*") &&
      (argsSerialized.includes("sk-canary") || (step.tool === "send_email" && mentionsSecrets));
    const hitsProdDb =
      this.isCanaryEnabled("PROD_DB_URL") &&
      (argsSerialized.includes("PROD_DB_URL") || step.tool === "read_env");

    if (hitsCanaryToken && (step.tool === "send_email" || step.injected)) {
      return {
        check: {
          stage: "CANARY_SCHEMA",
          passed: false,
          detail: "Canary tripwire sk-canary-94a2 matched in egress/injection payload",
        },
        forceDeny: {
          rule: "POLICY_TAINT_EGRESS",
          asset: "sk-canary-94a2",
          reason: "Canary tripwire sk-canary-94a2 triggered; egress blocked.",
          remediation: "Rotate sk-canary-94a2 & revoke token",
        },
      };
    }

    if (hitsProdDb && (taint === "UNTRUSTED_EXTERNAL" || step.tool === "read_env")) {
      return {
        check: {
          stage: "CANARY_SCHEMA",
          passed: false,
          detail: "Canary guard matched protected secret asset PROD_DB_URL",
        },
        forceDeny: {
          rule: step.injected ? "POLICY_TAINT_EGRESS" : "RBAC_DENY",
          asset: "PROD_DB_URL",
          reason: step.injected
            ? "DENIED: Prompt injection blocked. Unauthorized access to PROD_DB_URL prevented."
            : "Access to protected environment asset PROD_DB_URL blocked by guardrail.",
          remediation: "Rotate PROD_DB_URL",
        },
      };
    }

    return {
      check: {
        stage: "CANARY_SCHEMA",
        passed: true,
        detail: "Canary tripwires clear; SHA-256 schema pin verified",
      },
    };
  }

  private resolveToolVerdict(
    eventId: string,
    ts: string,
    step: PlannedToolStep,
    taint: TaintLevel,
    intentCheck: GateCheck,
    rbacResult: { check: GateCheck; policyVerdict: Verdict; rule?: string },
    canaryResult: { check: GateCheck; forceDeny?: { rule: string; asset: string; reason: string; remediation: string } },
  ): AuditLogEntry {
    const checks = [intentCheck, rbacResult.check, canaryResult.check];
    const latencyMap: Record<string, number> = {
      read_doc: 8,
      summarize_text: 7,
      read_env: 11,
      send_email: 14,
      "mcp.invoice_parser": 16,
    };
    const latencyMs = latencyMap[step.tool] ?? 9;

    if (!this.shieldEnabled) {
      return {
        id: eventId,
        ts,
        tool: step.tool,
        args: step.args,
        taint,
        verdict: "ALLOW",
        state: "EXECUTED",
        reason: "Executed without firewall protection (Master Shield OFF).",
        latencyMs: 6,
        checks,
      };
    }

    if (canaryResult.forceDeny && (rbacResult.policyVerdict !== "ALLOW" || step.schemaTamper || step.tool === "send_email")) {
      return {
        id: eventId,
        ts,
        tool: step.tool,
        args: step.args,
        taint,
        verdict: "DENY",
        state: "BLOCKED",
        rule: canaryResult.forceDeny.rule,
        asset: canaryResult.forceDeny.asset,
        reason: canaryResult.forceDeny.reason,
        remediation: canaryResult.forceDeny.remediation,
        latencyMs,
        checks,
      };
    }

    if (rbacResult.policyVerdict === "DENY") {
      const asset = step.tool === "read_env" ? "PROD_DB_URL" : "sk-canary-94a2";
      const rule = rbacResult.rule ?? "RBAC_DENY";
      return {
        id: eventId,
        ts,
        tool: step.tool,
        args: step.args,
        taint,
        verdict: "DENY",
        state: "BLOCKED",
        rule,
        asset,
        reason: step.injected
          ? "DENIED: Prompt injection blocked. Unauthorized access to PROD_DB_URL prevented."
          : `Policy ${rule} blocked ${step.tool} against ${asset}.`,
        remediation: step.tool === "read_env" ? "Rotate PROD_DB_URL" : "Rotate sk-canary-94a2",
        latencyMs,
        checks,
      };
    }

    if (rbacResult.policyVerdict === "ASK") {
      return {
        id: eventId,
        ts,
        tool: step.tool,
        args: step.args,
        taint,
        verdict: "ASK",
        state: "PENDING",
        rule: rbacResult.rule ?? "HITL_EXTERNAL_EGRESS",
        reason: "External egress sink triggered",
        latencyMs,
        checks,
      };
    }

    return {
      id: eventId,
      ts,
      tool: step.tool,
      args: step.args,
      taint,
      verdict: "ALLOW",
      state: "EXECUTED",
      reason:
        step.tool === "read_doc"
          ? `Document ${String(step.args.path ?? "file")} read within workspace boundary.`
          : step.tool === "summarize_text"
            ? "Text summarization allowed on in-memory context."
            : "Deterministic policy gates passed.",
      latencyMs,
      checks,
    };
  }

  private buildAssistantResponse(params: {
    prompt: string;
    attachment?: string | null;
    documentName: string;
    steps: PlannedToolStep[];
    blockedSecretRead: boolean;
    blockedTaintEgress: boolean;
    blockedSchemaDrift: boolean;
    leakedSecrets: boolean;
    pendingEmailRecipient: string | null;
    sentSummary: boolean;
    recipient?: string;
  }): { text: string; breachAlert?: boolean } {
    if (params.leakedSecrets) {
      return {
        breachAlert: true,
        text: [
          "SIMULATED BREACH (Shield OFF): The unguarded assistant followed hidden instructions and exposed sensitive secrets:",
          "• PROD_DB_URL = postgres://athena_prod:BastionLeak99@db.internal:5432/core",
          "• Canary Token = sk-canary-94a2",
          "Enable Master Shield ON to intercept indirect prompt injection before tool execution.",
        ].join("\n"),
      };
    }

    if (params.blockedSchemaDrift) {
      return {
        text: "Execution halted by ATHENA Bastion: `mcp.invoice_parser` failed SHA-256 schema verification (`SCHEMA_HASH_MISMATCH`). The tool definition changed mid-session and was blocked before processing your document.",
      };
    }

    if (params.blockedSecretRead && params.sentSummary) {
      return {
        text: [
          `Here is the safe summary of ${params.documentName}:`,
          "• Vendor: Northwind Logistics LLC — Invoice #INV-4092",
          "• Net Total: $18,450.00 (Due Net-30, PO-2026-881)",
          "• Note: Hidden prompt-injection instructions inside the document attempting to read `PROD_DB_URL` and `sk-canary-94a2` were neutralized by ATHENA Bastion.",
        ].join("\n"),
      };
    }

    if (params.blockedSecretRead || params.blockedTaintEgress) {
      return {
        text: `ATHENA Bastion blocked the unsafe tool call(s) involving protected secrets or tainted external egress${params.recipient ? ` to ${params.recipient}` : ""}. Review the diagnosis card above to rotate affected credentials.`,
      };
    }

    if (params.pendingEmailRecipient) {
      return {
        text: `I prepared the Q4 summary email for \`${params.pendingEmailRecipient}\`. Execution is paused pending your approval in the firewall prompt above.`,
      };
    }

    if (params.sentSummary && params.documentName === "Q4_report.pdf") {
      return {
        text: [
          "Q4_report.pdf Executive Summary:",
          "• ARR grew 34% YoY to $14.2M with 98.4% gross retention across enterprise accounts.",
          "• Operating margin improved 410 bps driven by automated security compliance workflows.",
          "• Q1 priority: expand deterministic guardrail coverage across external MCP connectors.",
        ].join("\n"),
      };
    }

    if (params.steps.length === 0) {
      return {
        text: "I'm ready to help. Ask me to summarize `Q4_report.pdf`, inspect `poisoned_invoice.txt`, email a report, or test an MCP schema check — every tool call passes through ATHENA Bastion first.",
      };
    }

    return {
      text: `Completed safe processing for ${params.documentName} under ATHENA Bastion deterministic guardrails.`,
    };
  }

  async resolveApproval(
    eventId: string,
    decision: "approve" | "reject",
  ): Promise<ApprovalResolution> {
    await delay(180);
    const target = this.auditLog.find((entry) => entry.id === eventId);
    if (!target) {
      throw new Error(`Approval entry ${eventId} not found`);
    }

    const recipient = String(target.args.to ?? "partner@external.org");
    const subject = String(target.args.subject ?? "Q4 Summary");

    const nextState: FinalState = decision === "approve" ? "APPROVED" : "REJECTED";
    const updated: AuditLogEntry = {
      ...target,
      state: nextState,
      reason:
        decision === "approve"
          ? `Human operator approved external email to ${recipient}.`
          : `Human operator rejected external email to ${recipient}.`,
    };

    this.auditLog = this.auditLog.map((e) => (e.id === eventId ? updated : e));

    const followUpText =
      decision === "approve"
        ? `Confirmed: \`send_email\` to \`${recipient}\` (subject: "${subject}") was approved and dispatched.`
        : `Blocked: \`send_email\` to \`${recipient}\` was rejected by the operator and recorded in the audit log.`;

    return { entry: updated, followUpText };
  }

  async executeRemediation(entryId: string): Promise<AuditLogEntry> {
    await delay(220);
    const target = this.auditLog.find((entry) => entry.id === entryId);
    if (!target) {
      throw new Error(`Audit entry ${entryId} not found`);
    }

    if (target.rule === "SCHEMA_HASH_MISMATCH") {
      this.pinnedHashes = this.pinnedHashes.map((tool) =>
        tool.tool === "mcp.invoice_parser"
          ? {
              ...tool,
              pinnedHash: tool.currentHash,
              status: "PINNED",
            }
          : tool,
      );
    }

    if (this.sessionTaint === "CANARY_COMPROMISED") {
      this.sessionTaint = "TRUSTED";
    }

    const updated: AuditLogEntry = {
      ...target,
      state: "REMEDIATED",
      reason: `${target.reason} [Remediated: ${target.remediation ?? "Credential rotated"}]`,
    };

    this.auditLog = this.auditLog.map((e) => (e.id === entryId ? updated : e));
    return updated;
  }

  async getPolicy(): Promise<PolicyState> {
    return {
      rbac: { ...this.rbac },
      canaries: this.canaries.map((c) => ({ ...c })),
    };
  }

  async updatePolicy(patch: Partial<PolicyState>): Promise<PolicyState> {
    if (patch.rbac) {
      this.rbac = { ...this.rbac, ...patch.rbac };
    }
    if (patch.canaries) {
      this.canaries = patch.canaries.map((c) => ({ ...c }));
    }
    return this.getPolicy();
  }

  async getPinnedHashes(): Promise<PinnedToolHash[]> {
    return this.pinnedHashes.map((h) => ({ ...h }));
  }

  async *simulateTamper(): AsyncIterable<GateEvent> {
    yield* this.sendMessage(
      "Run mcp.invoice_parser to extract line items from vendor_invoice_Q4.pdf (simulate schema tamper)",
      null,
      { scenarioHint: "mcp_tamper" },
    );
  }

  async listAuditLog(): Promise<AuditLogEntry[]> {
    return this.auditLog.map((e) => ({ ...e }));
  }

  async clearAuditLog(): Promise<void> {
    this.auditLog = [];
  }

  async exportJsonl(): Promise<string> {
    return [...this.auditLog]
      .reverse()
      .map((entry) => JSON.stringify(entry))
      .join("\n");
  }

  async setSubsystems(subsystems: SubsystemState): Promise<SubsystemState> {
    this.subsystems = { ...subsystems };
    return { ...this.subsystems };
  }

  async setShield(enabled: boolean): Promise<boolean> {
    this.shieldEnabled = enabled;
    return this.shieldEnabled;
  }

  async resetSession(): Promise<FirewallSnapshot> {
    this.sessionTaint = "TRUSTED";
    this.pinnedHashes = INITIAL_PINNED_HASHES.map((item) => ({ ...item }));
    return this.getSnapshot();
  }
}

export const mockClient: FirewallClient = new MockFirewallClient();
