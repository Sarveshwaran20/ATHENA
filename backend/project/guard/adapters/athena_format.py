from __future__ import annotations

from typing import Any, Literal

ChannelLiteral = Literal['file', 'web', 'email']


def map_source_type_to_channel(source_type: str) -> ChannelLiteral:
    """Map Guard ingestion source_type to ATHENA's three model channels."""
    st = (source_type or '').lower().strip()
    if st in ('email', 'eml'):
        return 'email'
    if st in ('url', 'html', 'htm', 'web'):
        return 'web'
    return 'file'


def build_athena_channel_text(
    *,
    source_type: str,
    visible_text: str,
    hidden_text: str = '',
    metadata: dict[str, Any] | None = None,
    links: list[dict[str, str]] | None = None,
) -> tuple[ChannelLiteral, str]:
    """Format extracted content with ATHENA structural cues for email/web/file models."""
    channel = map_source_type_to_channel(source_type)
    meta = metadata or {}
    cues: list[str] = []

    if channel == 'email':
        flag_map = (
            ('reply_to_mismatch', 'FLAG_REPLY_TO_MISMATCH'),
            ('return_path_mismatch', 'FLAG_RETURN_PATH_MISMATCH'),
            ('display_mismatch', 'FLAG_DISPLAY_MISMATCH'),
            ('spf_fail', 'FLAG_SPF_FAIL'),
            ('dkim_fail', 'FLAG_DKIM_FAIL'),
            ('dmarc_fail', 'FLAG_DMARC_FAIL'),
        )
        for key, flag in flag_map:
            if meta.get(key):
                cues.append(flag)

        header_lines = []
        for h in ('From', 'Reply-To', 'Return-Path', 'Subject', 'Authentication-Results'):
            if meta.get(h):
                header_lines.append(f'{h}: {meta[h]}')
        parts = []
        if cues:
            parts.append(' '.join(cues))
        if header_lines:
            parts.append('\n'.join(header_lines))
        if visible_text:
            parts.append(visible_text)
        if hidden_text:
            parts.append(hidden_text)
        return channel, '\n'.join(parts).strip()

    if channel == 'web':
        web_cues = meta.get('web_cues') or []
        if isinstance(web_cues, list):
            cues.extend(str(c) for c in web_cues)
        parts = []
        if cues:
            parts.append(' '.join(dict.fromkeys(cues)))
        if visible_text:
            parts.append(visible_text)
        if hidden_text:
            parts.append(hidden_text)
        if links:
            link_str = ' '.join(
                f"{item.get('display_text', '')} {item.get('target_url', '')}".strip()
                for item in links[:40]
            )
            if link_str:
                parts.append(link_str)
        return channel, '\n'.join(parts).strip()

    # File channel (FileVocab uses head+tail truncation across tokens)
    parts = [p for p in (visible_text, hidden_text) if p]
    if links:
        link_str = ' '.join(item.get('target_url', '') for item in links[:40] if item.get('target_url'))
        if link_str:
            parts.append(link_str)
    return channel, '\n'.join(parts).strip()
