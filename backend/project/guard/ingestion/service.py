from __future__ import annotations

import hashlib

from .extractors import (
    ExtractedContent,
    extract_csv_bytes,
    extract_docx_bytes,
    extract_email_bytes,
    extract_html_bytes,
    extract_markdown_bytes,
    extract_pdf_bytes,
    extract_pptx_bytes,
    extract_raw_text,
    extract_txt_bytes,
    extract_xlsx_bytes,
)
from .ssrf import safe_fetch_url

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB upload cap

SUPPORTED_FILE_TYPES = {
    'eml': 'email',
    'email': 'email',
    'pdf': 'pdf',
    'docx': 'docx',
    'txt': 'txt',
    'html': 'html',
    'htm': 'html',
    'md': 'md',
    'markdown': 'md',
    'csv': 'csv',
    'xlsx': 'xlsx',
    'pptx': 'pptx',
}


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ingest_raw_text(text: str, source_type: str = 'raw_text', source_name: str = 'raw_input') -> tuple[ExtractedContent, str]:
    raw_bytes = (text or '').encode('utf-8', errors='replace')
    digest = compute_sha256(raw_bytes)
    st = (source_type or 'raw_text').lower().strip()

    if st == 'html':
        return extract_html_bytes(raw_bytes, source_name=source_name), digest
    if st in ('md', 'markdown'):
        return extract_markdown_bytes(raw_bytes, source_name=source_name), digest
    if st == 'csv':
        return extract_csv_bytes(raw_bytes, source_name=source_name), digest
    if st in ('eml', 'email'):
        return extract_email_bytes(raw_bytes, source_name=source_name), digest
    if st == 'txt':
        return extract_txt_bytes(raw_bytes, source_name=source_name), digest
    return extract_raw_text(text, source_name=source_name), digest


def ingest_url(url: str) -> tuple[ExtractedContent, str, list[str]]:
    fetched = safe_fetch_url(url)
    if not fetched.ok:
        digest = compute_sha256(fetched.content_bytes or url.encode('utf-8'))
        return (
            ExtractedContent(
                source_type='url',
                source_name=url,
                metadata={
                    'final_url': fetched.final_url,
                    'status_code': fetched.status_code,
                    'redirect_chain': fetched.redirect_chain,
                    'fetch_error': fetched.error,
                },
                verified=False,
                unverified_reason=fetched.error or 'Unable to fetch URL safely',
            ),
            digest,
            fetched.redirect_chain,
        )

    digest = compute_sha256(fetched.content_bytes)
    ctype = fetched.content_type.lower()
    if 'pdf' in ctype:
        extracted = extract_pdf_bytes(fetched.content_bytes, source_name=fetched.final_url)
    elif 'html' in ctype or b'<html' in fetched.content_bytes[:512].lower():
        extracted = extract_html_bytes(fetched.content_bytes, source_name=fetched.final_url)
    else:
        extracted = extract_txt_bytes(fetched.content_bytes, source_name=fetched.final_url)

    extracted.source_type = 'url'
    extracted.metadata.update({
        'final_url': fetched.final_url,
        'status_code': fetched.status_code,
        'content_type': fetched.content_type,
        'redirect_chain': fetched.redirect_chain,
    })
    return extracted, digest, fetched.redirect_chain


def ingest_uploaded_file(uploaded_file, declared_type: str = '') -> tuple[ExtractedContent, str]:
    filename = getattr(uploaded_file, 'name', 'upload') or 'upload'
    size = getattr(uploaded_file, 'size', None)
    if size is not None and size > MAX_UPLOAD_BYTES:
        return (
            ExtractedContent(
                source_type='unknown',
                source_name=filename,
                verified=False,
                unverified_reason=f'File size ({size} bytes) exceeds {MAX_UPLOAD_BYTES} byte limit',
            ),
            '',
        )

    data = uploaded_file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return (
            ExtractedContent(
                source_type='unknown',
                source_name=filename,
                verified=False,
                unverified_reason=f'File exceeded {MAX_UPLOAD_BYTES} byte limit',
            ),
            '',
        )

    digest = compute_sha256(data)
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    canonical_type = SUPPORTED_FILE_TYPES.get(declared_type.lower().strip()) or SUPPORTED_FILE_TYPES.get(ext)

    if not canonical_type:
        return (
            ExtractedContent(
                source_type=ext or 'unknown',
                source_name=filename,
                verified=False,
                unverified_reason=f'Unsupported file type: .{ext or "unknown"}',
            ),
            digest,
        )

    dispatch = {
        'email': extract_email_bytes,
        'pdf': extract_pdf_bytes,
        'docx': extract_docx_bytes,
        'txt': extract_txt_bytes,
        'html': extract_html_bytes,
        'md': extract_markdown_bytes,
        'csv': extract_csv_bytes,
        'xlsx': extract_xlsx_bytes,
        'pptx': extract_pptx_bytes,
    }
    extractor = dispatch[canonical_type]
    return extractor(data, source_name=filename), digest
