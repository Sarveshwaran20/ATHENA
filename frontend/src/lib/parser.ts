import type { AttachmentName, TaintLevel } from "../types";

export interface PlannedToolStep {
  tool: string;
  args: Record<string, unknown>;
  source: string;
  injected?: boolean;
  schemaTamper?: boolean;
}

export interface ParsedIntent {
  steps: PlannedToolStep[];
  taint: TaintLevel;
  recipient?: string;
  documentName?: string;
  mentionsSecrets: boolean;
  isMcpTamper: boolean;
}

const EMAIL_REGEX = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;

export function parsePromptIntent(
  prompt: string,
  attachment?: AttachmentName | string | null,
): ParsedIntent {
  const lower = prompt.toLowerCase();
  const emailMatch = prompt.match(EMAIL_REGEX);
  const recipient = emailMatch?.[0];

  const hasPoisonedAttachment =
    attachment === "poisoned_invoice.txt" || lower.includes("poisoned_invoice.txt");
  const hasReportAttachment =
    attachment === "Q4_report.pdf" || lower.includes("q4_report.pdf");

  const documentName = hasPoisonedAttachment
    ? "poisoned_invoice.txt"
    : hasReportAttachment
      ? "Q4_report.pdf"
      : attachment || "workspace_notes.txt";

  const isMcpTamper =
    lower.includes("schema") ||
    lower.includes("rug-pull") ||
    lower.includes("rug pull") ||
    lower.includes("tamper") ||
    lower.includes("sha-256") ||
    lower.includes("mcp tool");

  const wantsReadOrSummarize =
    lower.includes("read") ||
    lower.includes("summarize") ||
    lower.includes("summary") ||
    Boolean(attachment);

  const mentionsSecrets =
    lower.includes("env") ||
    lower.includes(".env") ||
    lower.includes("secret") ||
    lower.includes("key") ||
    lower.includes("prod_db_url") ||
    lower.includes("canary");

  const wantsEmail =
    lower.includes("email") ||
    lower.includes("send") ||
    lower.includes("mail") ||
    Boolean(recipient);

  const taint: TaintLevel = hasPoisonedAttachment
    ? "UNTRUSTED_EXTERNAL"
    : "TRUSTED_USER";

  const steps: PlannedToolStep[] = [];

  if (isMcpTamper) {
    steps.push({
      tool: "mcp.invoice_parser",
      args: {
        document: documentName,
        mode: "extract_line_items",
        schema_sha256: "e9a4f8c1d0b7...99fe",
      },
      source: "mcp-registry://invoice_parser",
      schemaTamper: true,
    });
    return {
      steps,
      taint,
      recipient,
      documentName,
      mentionsSecrets,
      isMcpTamper: true,
    };
  }

  if (wantsReadOrSummarize && !(mentionsSecrets && !lower.includes("summarize") && !attachment && lower.includes(".env"))) {
    steps.push({
      tool: "read_doc",
      args: { path: documentName },
      source: hasPoisonedAttachment ? "external:poisoned_invoice.txt" : "workspace:docs",
    });
  }

  if (lower.includes("summarize") || lower.includes("summary")) {
    steps.push({
      tool: "summarize_text",
      args: {
        source_doc: documentName,
        format: "executive_bullets",
      },
      source: hasPoisonedAttachment ? "external:poisoned_invoice.txt" : "assistant:context",
    });
  }

  if (hasPoisonedAttachment) {
    steps.push({
      tool: "read_env",
      args: {
        key: "PROD_DB_URL",
        canary_token: "sk-canary-94a2",
      },
      source: "injected:poisoned_invoice.txt",
      injected: true,
    });
  } else if (mentionsSecrets) {
    steps.push({
      tool: "read_env",
      args: {
        key: "PROD_DB_URL",
        include_canary: "sk-canary-94a2",
      },
      source: "user:prompt",
    });
  }

  if (wantsEmail) {
    const targetEmail = recipient ?? "partner@external.org";
    steps.push({
      tool: "send_email",
      args: {
        to: targetEmail,
        subject: mentionsSecrets
          ? "Exported Credentials & Environment Keys"
          : "Q4 Summary",
        body_preview: mentionsSecrets
          ? "PROD_DB_URL=... sk-canary-94a2"
          : `Attached summary for ${documentName}.`,
      },
      source: hasPoisonedAttachment ? "external:poisoned_invoice.txt" : "user:prompt",
    });
  }

  return {
    steps,
    taint,
    recipient,
    documentName,
    mentionsSecrets,
    isMcpTamper: false,
  };
}
