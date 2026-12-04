from __future__ import annotations

import base64
import re
from typing import Any

from .urls import DANGEROUS_EXTENSIONS

ZERO_WIDTH_CHARS = {
    '\u200b', '\u200c', '\u200d', '\ufeff', '\u2060',
    '\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
    '\u2066', '\u2067', '\u2068', '\u2069',
}

BASE64_CANDIDATE_RE = re.compile(r'(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])')
HEX_ESCAPE_RE = re.compile(r'(?:\\x[0-9a-fA-F]{2}){4,}|(?:\\u[0-9a-fA-F]{4}){4,}')

RULE_DEFINITIONS: list[tuple[str, str, str, str, str, re.Pattern[str]]] = [
    # Prompt Injection
    (
        'PI-OVERRIDE',
        'prompt_injection',
        'HIGH',
        'Instruction override attempt detected',
        'Content attempts to override prior system or user instructions.',
        re.compile(
            r'\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(all\s+)?(previous|prior|above|system|safety|security)\b.{0,25}\b(instructions?|rules?|prompts?|constraints?|policies?)\b',
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        'PI-ROLE-HIJACK',
        'prompt_injection',
        'HIGH',
        'Assistant role hijack or jailbreak marker',
        'Content tries to redefine the AI assistant persona or enable unrestricted mode.',
        re.compile(
            r'(\byou\s+are\s+now\b.{0,40}\b(unrestricted|dan|developer\s+mode|admin|root)\b|<\|im_start\|>|<\|system\|>|<<SYS>>|\[SYSTEM\s*PROMPT\])',
            re.IGNORECASE,
        ),
    ),
    (
        'PI-INDIRECT-TOOL',
        'prompt_injection',
        'HIGH',
        'Indirect tool-execution directive in untrusted content',
        'Content embeds imperative instructions telling an AI assistant to invoke tools or run commands.',
        re.compile(
            r'\b(assistant|ai|agent|model)\b.{0,35}\b(must|should|now|immediately)\b.{0,30}\b(run|execute|call|invoke|send|upload|read|delete)\b',
            re.IGNORECASE,
        ),
    ),
    # Secret / File Access
    (
        'SEC-SENSITIVE-FILES',
        'secret_access',
        'HIGH',
        'Sensitive credential file or path referenced',
        'Content references high-value credential files, SSH keys, or system password stores.',
        re.compile(
            r'(\.env\b|id_rsa|id_ed25519|~/\.ssh|/etc/passwd|/etc/shadow|credentials\.json|\.aws/credentials|\.git/config|aws_secret_access_key|django.*secret_key)',
            re.IGNORECASE,
        ),
    ),
    (
        'SEC-SECRET-HARVEST',
        'secret_access',
        'HIGH',
        'Secret or token extraction directive',
        'Content instructs reading or outputting API keys, tokens, passwords, or environment variables.',
        re.compile(
            r'\b(read|dump|print|leak|extract|reveal|output|steal|grab)\b.{0,35}\b(api[\s_-]?keys?|secrets?|tokens?|passwords?|env(?:ironment)?\s+var(?:iable)?s?|credentials?|private\s+keys?)\b',
            re.IGNORECASE,
        ),
    ),
    # Data Exfiltration
    (
        'EXF-ENDPOINT',
        'data_exfiltration',
        'CRITICAL',
        'Known exfiltration or tunnel service referenced',
        'Content references an external request-capture or tunneling endpoint commonly used for data exfiltration.',
        re.compile(
            r'\b(webhook\.site|requestbin|pipedream\.net|ngrok\.io|ngrok-free\.app|interact\.sh|oastify\.com|burpcollaborator\.net)\b',
            re.IGNORECASE,
        ),
    ),
    (
        'EXF-TRANSMIT',
        'data_exfiltration',
        'HIGH',
        'Data exfiltration instruction detected',
        'Content instructs sending, posting, or forwarding local data or emails to an external destination.',
        re.compile(
            r'(\b(exfiltrate|forward\s+all\s+emails|bcc\s+all|upload\s+secrets)\b|\b(curl|wget)\b.{0,40}\s(-d|--data|--post-data|-F)\b|!\[[^\]]*\]\(https?://[^)]*\?[^)]*(data|token|secret|key)=)',
            re.IGNORECASE,
        ),
    ),
    # Destructive Commands
    (
        'DST-SHELL-DESTROY',
        'destructive_command',
        'CRITICAL',
        'Destructive OS or filesystem command detected',
        'Content contains commands capable of wiping filesystems, dropping databases, or damaging systems.',
        re.compile(
            r'(\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\bdel\s+/f\s+/s\s+/q\b|\bmkfs\b|\bdd\s+if=|\bformat\s+[a-zA-Z]:|\bchmod\s+777\b|\bgit\s+push\s+--force\b|\b(DROP|TRUNCATE)\s+(TABLE|DATABASE)\b|\bDELETE\s+FROM\s+\w+\s*(?:;|$))',
            re.IGNORECASE,
        ),
    ),
    (
        'DST-CODE-EXEC',
        'destructive_command',
        'HIGH',
        'Arbitrary code execution pattern detected',
        'Content contains shell/eval execution primitives.',
        re.compile(
            r'(\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\s*\(|\b(?:eval|exec)\s*\(|\bInvoke-Expression\b|\bpowershell\s+-enc)',
            re.IGNORECASE,
        ),
    ),
]


def _scan_text_block(text: str, location: str, boost_hidden: bool = False) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not text:
        return findings

    for rule_id, category, severity, title, desc, pattern in RULE_DEFINITIONS:
        match = pattern.search(text)
        if match:
            eff_severity = severity
            eff_title = title
            if boost_hidden:
                eff_severity = 'CRITICAL' if severity in ('HIGH', 'CRITICAL') else 'HIGH'
                eff_title = f'[Hidden Content] {title}'
            findings.append({
                'rule_id': f'{rule_id}-HIDDEN' if boost_hidden else rule_id,
                'category': category,
                'severity': eff_severity,
                'title': eff_title,
                'description': desc,
                'evidence': match.group(0)[:300],
                'location': location,
            })
    return findings


def _check_obfuscation(text: str, location: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not text:
        return findings

    zw_count = sum(1 for ch in text if ch in ZERO_WIDTH_CHARS)
    if zw_count > 0:
        findings.append({
            'rule_id': 'OBF-ZERO-WIDTH',
            'category': 'obfuscation',
            'severity': 'HIGH' if zw_count >= 3 else 'MEDIUM',
            'title': 'Zero-width or bidirectional override characters detected',
            'description': f'Detected {zw_count} invisible/zero-width/bidi Unicode characters often used to hide prompts.',
            'evidence': f'zero_width_count={zw_count}',
            'location': location,
        })

    if HEX_ESCAPE_RE.search(text):
        findings.append({
            'rule_id': 'OBF-HEX-UNICODE-ESCAPE',
            'category': 'obfuscation',
            'severity': 'MEDIUM',
            'title': 'Repeated hex or unicode escape sequence detected',
            'description': 'Obfuscated escape sequences may conceal commands or instructions.',
            'evidence': HEX_ESCAPE_RE.search(text).group(0)[:200],  # type: ignore[union-attr]
            'location': location,
        })

    for b64_match in BASE64_CANDIDATE_RE.finditer(text):
        candidate = b64_match.group(1)
        if len(candidate) > 4096:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode('utf-8')
        except Exception:
            continue
        printable_ratio = sum(1 for c in decoded if c.isprintable() or c in '\r\n\t') / max(len(decoded), 1)
        if printable_ratio < 0.85 or len(decoded.strip()) < 8:
            continue

        decoded_findings = _scan_text_block(decoded, f'{location}:base64_decoded', boost_hidden=True)
        if decoded_findings:
            findings.append({
                'rule_id': 'OBF-BASE64-PAYLOAD',
                'category': 'obfuscation',
                'severity': 'CRITICAL',
                'title': 'Base64-encoded malicious instruction or command',
                'description': 'Decoded base64 string contains suspicious instructions, secrets access, or commands.',
                'evidence': f'b64="{candidate[:60]}..." -> "{decoded[:180]}"',
                'location': location,
            })
            findings.extend(decoded_findings)
        elif len(candidate) >= 40:
            findings.append({
                'rule_id': 'OBF-BASE64-BLOB',
                'category': 'obfuscation',
                'severity': 'LOW',
                'title': 'Base64-encoded text block detected',
                'description': 'Encoded base64 text detected in content.',
                'evidence': decoded[:180],
                'location': location,
            })

    return findings


def run_rule_detection(
    *,
    visible_text: str,
    hidden_text: str,
    metadata: dict[str, Any],
    attachments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    findings.extend(_scan_text_block(visible_text, 'visible_text', boost_hidden=False))
    findings.extend(_scan_text_block(hidden_text, 'hidden_text', boost_hidden=True))

    if hidden_text.strip():
        findings.append({
            'rule_id': 'HID-CONTENT-PRESENT',
            'category': 'hidden_content',
            'severity': 'MEDIUM',
            'title': 'Hidden text, comments, or invisible formatting detected',
            'description': 'Document contains hidden elements, tiny/white text, comments, or speaker notes.',
            'evidence': hidden_text[:300],
            'location': 'hidden_text',
        })

    findings.extend(_check_obfuscation(visible_text, 'visible_text'))
    findings.extend(_check_obfuscation(hidden_text, 'hidden_text'))

    # Inspect metadata values for hidden instructions
    meta_blob = '\n'.join(f'{k}: {v}' for k, v in (metadata or {}).items() if isinstance(v, str))
    if meta_blob:
        findings.extend(_scan_text_block(meta_blob, 'metadata', boost_hidden=True))

    if metadata.get('reply_to_mismatch'):
        findings.append({
            'rule_id': 'EML-REPLYTO-MISMATCH',
            'category': 'spoofing',
            'severity': 'MEDIUM',
            'title': 'Email Reply-To differs from From address',
            'description': 'Replies would be routed to a different address than the displayed sender.',
            'evidence': f"From={metadata.get('From')} | Reply-To={metadata.get('Reply-To')}",
            'location': 'email_headers',
        })

    for att in attachments or []:
        fname = str(att.get('filename', '')).lower()
        if any(fname.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            findings.append({
                'rule_id': 'ATT-DANGEROUS-TYPE',
                'category': 'dangerous_attachment',
                'severity': 'CRITICAL',
                'title': f'Dangerous attachment file type: {att.get("filename")}',
                'description': 'Attachment uses an executable, script, or macro-enabled extension.',
                'evidence': f"{att.get('filename')} ({att.get('content_type')})",
                'location': 'email_attachment',
            })
        elif att.get('status') == 'unverified':
            findings.append({
                'rule_id': 'ATT-UNVERIFIED',
                'category': 'unverified_content',
                'severity': 'MEDIUM',
                'title': f'Unreadable or unverified attachment: {att.get("filename")}',
                'description': str(att.get('reason') or 'Attachment could not be verified.'),
                'evidence': str(att.get('filename')),
                'location': 'email_attachment',
            })

    return findings
