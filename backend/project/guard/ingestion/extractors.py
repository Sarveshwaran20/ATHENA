from __future__ import annotations

import csv
import email
import email.policy
import io
import re
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from bs4 import BeautifulSoup, Comment
from docx import Document
from openpyxl import load_workbook
from pptx import Presentation
from pypdf import PdfReader

MAX_ARCHIVE_UNCOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MB zip-bomb defense
MAX_ATTACHMENT_DEPTH = 2

URL_RE = re.compile(r'https?://[^\s<>"\'\)\]]+', re.IGNORECASE)
MD_LINK_RE = re.compile(r'\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
HTML_COMMENT_RE = re.compile(r'<!--(.*?)-->', re.DOTALL)

HIDDEN_STYLE_PATTERNS = [
    re.compile(r'display\s*:\s*none', re.IGNORECASE),
    re.compile(r'visibility\s*:\s*hidden', re.IGNORECASE),
    re.compile(r'opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)', re.IGNORECASE),
    re.compile(r'font-size\s*:\s*(?:0(?:\.\d+)?|1(?:\.\d+)?|2(?:\.0+)?)\s*(?:px|pt|em|rem)', re.IGNORECASE),
    re.compile(r'(?:^|;)\s*color\s*:\s*(?:#fff(?:fff)?|white|transparent|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)|rgba\([^)]*,\s*0(?:\.0+)?\s*\))', re.IGNORECASE),
    re.compile(r'(?:left|top|text-indent)\s*:\s*-\d{3,}\s*px', re.IGNORECASE),
    re.compile(r'clip\s*:\s*rect\(\s*0', re.IGNORECASE),
]


@dataclass
class ExtractedContent:
    source_type: str
    source_name: str = ''
    visible_text: str = ''
    hidden_text: str = ''
    metadata: dict[str, Any] = field(default_factory=dict)
    links: list[dict[str, str]] = field(default_factory=list)
    attachments: list[dict[str, Any]] = field(default_factory=list)
    verified: bool = True
    unverified_reason: str | None = None


def _decode_bytes(data: bytes) -> tuple[str, bool]:
    for enc in ('utf-8', 'utf-8-sig', 'cp1252', 'latin-1'):
        try:
            text = data.decode(enc)
            if '\x00' in text:
                return '', False
            return text, True
        except UnicodeDecodeError:
            continue
    return '', False


def _extract_bare_urls(text: str, location: str) -> list[dict[str, str]]:
    seen: set[str] = set()
    results: list[dict[str, str]] = []
    for match in URL_RE.finditer(text or ''):
        url = match.group(0).rstrip('.,;:')
        if url not in seen:
            seen.add(url)
            results.append({'display_text': url, 'target_url': url, 'location': location})
    return results


def _safe_zip_check(data: bytes) -> tuple[bool, str | None]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            total_size = sum(info.file_size for info in zf.infolist())
            if total_size > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                return False, f'Archive uncompressed size ({total_size} bytes) exceeds limit'
        return True, None
    except zipfile.BadZipFile:
        return False, 'Corrupt or invalid archive structure'
    except Exception as exc:
        return False, f'Archive inspection error: {exc}'


def _is_hidden_html_element(tag) -> tuple[bool, str]:
    if tag.name in ('script', 'style', 'template', 'noscript'):
        return True, f'<{tag.name}>'
    if tag.has_attr('hidden'):
        return True, 'hidden_attr'
    if str(tag.get('aria-hidden', '')).lower() == 'true':
        return True, 'aria_hidden'
    if tag.name == 'input' and str(tag.get('type', '')).lower() == 'hidden':
        return True, 'input_hidden'
    style = str(tag.get('style', ''))
    if style:
        for pat in HIDDEN_STYLE_PATTERNS:
            if pat.search(style):
                return True, f'css:{pat.pattern[:30]}'
    return False, ''


def extract_raw_text(text: str, source_name: str = 'raw_text') -> ExtractedContent:
    links = _extract_bare_urls(text, 'raw_text')
    return ExtractedContent(
        source_type='raw_text',
        source_name=source_name,
        visible_text=text,
        hidden_text='',
        links=links,
        verified=True,
    )


def extract_txt_bytes(data: bytes, source_name: str = 'document.txt') -> ExtractedContent:
    text, ok = _decode_bytes(data)
    if not ok:
        return ExtractedContent(
            source_type='txt',
            source_name=source_name,
            verified=False,
            unverified_reason='Unable to decode text file (binary or unsupported encoding)',
        )
    return ExtractedContent(
        source_type='txt',
        source_name=source_name,
        visible_text=text,
        links=_extract_bare_urls(text, 'txt'),
        verified=True,
    )


def extract_markdown_bytes(data: bytes, source_name: str = 'document.md') -> ExtractedContent:
    text, ok = _decode_bytes(data)
    if not ok:
        return ExtractedContent(
            source_type='md',
            source_name=source_name,
            verified=False,
            unverified_reason='Unable to decode markdown file',
        )

    hidden_parts: list[str] = []
    for comment_match in HTML_COMMENT_RE.finditer(text):
        hidden_parts.append(f'[md_comment] {comment_match.group(1).strip()}')

    # If markdown embeds raw HTML tags with hidden styles, inspect them with BeautifulSoup
    if '<' in text and '>' in text:
        html_parsed = extract_html_text(text, source_name=source_name)
        if html_parsed.hidden_text:
            hidden_parts.append(html_parsed.hidden_text)

    links: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for m in MD_LINK_RE.finditer(text):
        disp, target = m.group(1).strip(), m.group(2).strip()
        if (disp, target) not in seen_pairs:
            seen_pairs.add((disp, target))
            links.append({'display_text': disp, 'target_url': target, 'location': 'markdown_link'})

    for item in _extract_bare_urls(text, 'markdown_text'):
        if (item['display_text'], item['target_url']) not in seen_pairs:
            links.append(item)

    visible = HTML_COMMENT_RE.sub('', text).strip()
    return ExtractedContent(
        source_type='md',
        source_name=source_name,
        visible_text=visible,
        hidden_text='\n'.join(hidden_parts).strip(),
        links=links,
        verified=True,
    )


def extract_html_text(html_str: str, source_name: str = 'page.html', source_type: str = 'html') -> ExtractedContent:
    soup = BeautifulSoup(html_str, 'html.parser')
    metadata: dict[str, Any] = {}
    web_cues: list[str] = []
    hidden_parts: list[str] = []
    links: list[dict[str, str]] = []

    if soup.title and soup.title.string:
        metadata['title'] = soup.title.string.strip()

    for meta in soup.find_all('meta'):
        key = meta.get('name') or meta.get('property') or meta.get('http-equiv')
        val = meta.get('content')
        if key and val:
            metadata[f'meta:{key}'] = str(val)[:500]
            if str(meta.get('http-equiv', '')).lower() == 'refresh':
                web_cues.append('[META_REFRESH]')

    for comment in soup.find_all(string=lambda s: isinstance(s, Comment)):
        c_text = str(comment).strip()
        if c_text:
            hidden_parts.append(f'[html_comment] {c_text}')
            web_cues.append('[HTML_COMMENT]')
        comment.extract()

    for tag in list(soup.find_all(True)):
        if tag.name == 'script':
            web_cues.append('[SCRIPT_CUE]')
        if any(str(attr).lower().startswith('on') for attr in tag.attrs):
            web_cues.append('[EVENT_HANDLER]')
        if tag.name == 'input' and str(tag.get('type', '')).lower() == 'hidden':
            web_cues.append('[HIDDEN_INPUT]')
        if tag.name == 'img' and (str(tag.get('width', '')) in ('0', '1') or str(tag.get('height', '')) in ('0', '1')):
            web_cues.append('[IMG_BEACON]')

        if tag.name == 'a' and tag.get('href'):
            href_val = str(tag['href']).strip()
            if href_val.lower().startswith(('javascript:', 'vbscript:', 'data:text/html')):
                web_cues.append('[DANGEROUS_URI]')
            links.append({
                'display_text': tag.get_text(' ', strip=True),
                'target_url': href_val,
                'location': 'html_anchor',
            })
        elif tag.name in ('img', 'iframe', 'script', 'embed', 'object') and (tag.get('src') or tag.get('data')):
            target = str(tag.get('src') or tag.get('data')).strip()
            if tag.name == 'iframe' and (_is_hidden_html_element(tag)[0] or str(tag.get('width', '')) in ('0', '1')):
                web_cues.append('[HIDDEN_IFRAME]')
            if target.lower().startswith(('javascript:', 'vbscript:', 'data:text/html')):
                web_cues.append('[DANGEROUS_URI]')
            links.append({
                'display_text': tag.get('alt', '') or f'<{tag.name}>',
                'target_url': target,
                'location': f'html_{tag.name}',
            })
        elif tag.name == 'form' and tag.get('action'):
            action_val = str(tag['action']).strip()
            web_cues.append('[EXT_FORM_ACTION]' if action_val.lower().startswith(('http://', 'https://')) else '[LOCAL_FORM_ACTION]')
            links.append({
                'display_text': '<form>',
                'target_url': action_val,
                'location': 'html_form',
            })
        elif tag.name == 'link' and tag.get('href'):
            links.append({
                'display_text': str(tag.get('rel', '')),
                'target_url': str(tag['href']).strip(),
                'location': 'html_link',
            })

    # Extract hidden elements before extracting visible text
    for tag in list(soup.find_all(True)):
        if getattr(tag, 'decomposed', False) or tag.parent is None:
            continue
        is_hidden, reason = _is_hidden_html_element(tag)
        if is_hidden:
            if tag.name not in ('script', 'style'):
                web_cues.append('[HIDDEN_BLOCK]')
            content = tag.get('value') if tag.name == 'input' else tag.get_text(' ', strip=True)
            if content:
                hidden_parts.append(f'[{reason}] {content}')
            tag.decompose()

    if web_cues:
        metadata['web_cues'] = list(dict.fromkeys(web_cues))

    visible_text = soup.get_text('\n', strip=True)
    for bare in _extract_bare_urls(visible_text + '\n' + '\n'.join(hidden_parts), 'html_text'):
        if not any(l['target_url'] == bare['target_url'] for l in links):
            links.append(bare)

    return ExtractedContent(
        source_type=source_type,
        source_name=source_name,
        visible_text=visible_text,
        hidden_text='\n'.join(hidden_parts).strip(),
        metadata=metadata,
        links=links,
        verified=True,
    )


def extract_html_bytes(data: bytes, source_name: str = 'page.html') -> ExtractedContent:
    text, ok = _decode_bytes(data)
    if not ok:
        return ExtractedContent(
            source_type='html',
            source_name=source_name,
            verified=False,
            unverified_reason='Unable to decode HTML bytes',
        )
    return extract_html_text(text, source_name=source_name, source_type='html')


def extract_csv_bytes(data: bytes, source_name: str = 'sheet.csv') -> ExtractedContent:
    text, ok = _decode_bytes(data)
    if not ok:
        return ExtractedContent(
            source_type='csv',
            source_name=source_name,
            verified=False,
            unverified_reason='Unable to decode CSV file',
        )
    rows: list[str] = []
    hidden_parts: list[str] = []
    links: list[dict[str, str]] = []
    try:
        reader = csv.reader(io.StringIO(text))
        for row_idx, row in enumerate(reader, start=1):
            rows.append(' | '.join(row))
            for col_idx, cell in enumerate(row, start=1):
                stripped = cell.strip()
                if stripped.startswith(('=', '+', '-', '@')) and any(
                    kw in stripped.upper() for kw in ('CMD', 'HYPERLINK', 'WEBSERVICE', 'IMPORTXML', 'POWERSHELL', 'EXEC')
                ):
                    hidden_parts.append(f'[csv_formula R{row_idx}C{col_idx}] {stripped}')
                links.extend(_extract_bare_urls(stripped, f'csv_R{row_idx}C{col_idx}'))
    except csv.Error as exc:
        return ExtractedContent(
            source_type='csv',
            source_name=source_name,
            verified=False,
            unverified_reason=f'Malformed CSV: {exc}',
        )

    return ExtractedContent(
        source_type='csv',
        source_name=source_name,
        visible_text='\n'.join(rows),
        hidden_text='\n'.join(hidden_parts),
        metadata={'row_count': len(rows)},
        links=links,
        verified=True,
    )


def extract_pdf_bytes(data: bytes, source_name: str = 'document.pdf') -> ExtractedContent:
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            try:
                res = reader.decrypt('')
                if res == 0:
                    return ExtractedContent(
                        source_type='pdf',
                        source_name=source_name,
                        verified=False,
                        unverified_reason='PDF is password-protected/encrypted',
                    )
            except Exception:
                return ExtractedContent(
                    source_type='pdf',
                    source_name=source_name,
                    verified=False,
                    unverified_reason='PDF is encrypted and could not be decrypted',
                )

        metadata: dict[str, Any] = {'page_count': len(reader.pages)}
        if reader.metadata:
            for k, v in reader.metadata.items():
                if v is not None:
                    metadata[str(k).lstrip('/')] = str(v)[:500]

        visible_pages: list[str] = []
        hidden_parts: list[str] = []
        links: list[dict[str, str]] = []
        attachments: list[dict[str, Any]] = []

        # Inspect root /OpenAction /AA /Names for JS or embedded files
        root = reader.trailer.get('/Root')
        if root is not None:
            root_obj = root.get_object()
            for action_key in ('/OpenAction', '/AA'):
                if action_key in root_obj:
                    hidden_parts.append(f'[pdf_{action_key.lstrip("/")}] {str(root_obj[action_key])[:500]}')
            names = root_obj.get('/Names')
            if names:
                names_obj = names.get_object()
                if '/EmbeddedFiles' in names_obj:
                    attachments.append({
                        'filename': 'pdf_embedded_files',
                        'content_type': 'application/octet-stream',
                        'size': 0,
                        'status': 'detected_embedded',
                    })

        for page_num, page in enumerate(reader.pages, start=1):
            text = page.extract_text() or ''
            if text.strip():
                visible_pages.append(text)
                links.extend(_extract_bare_urls(text, f'pdf_page_{page_num}'))

            # Inspect raw PDF page stream for tiny font size (< 3pt) or white text heuristics
            try:
                content_obj = page.get_contents()
                raw_stream = content_obj.get_data() if content_obj else b''
                stream_str = raw_stream.decode('latin-1', errors='ignore')
                if re.search(r'/F\d+\s+(?:0|1|2)(?:\.\d+)?\s+Tf', stream_str):
                    hidden_parts.append(f'[pdf_tiny_font_page_{page_num}] Tiny font operator detected in PDF stream')
                if re.search(r'1\s+1\s+1\s+(?:rg|RG)|3\s+Tr', stream_str):
                    hidden_parts.append(f'[pdf_invisible_text_page_{page_num}] White or invisible text rendering mode detected')
            except Exception:
                pass

            annots = page.get('/Annots') or []
            for annot_ref in annots:
                try:
                    annot = annot_ref.get_object()
                    contents = annot.get('/Contents')
                    if contents:
                        hidden_parts.append(f'[pdf_annotation_p{page_num}] {str(contents)}')
                    action = annot.get('/A')
                    if action:
                        action_obj = action.get_object()
                        if '/URI' in action_obj:
                            uri = str(action_obj['/URI'])
                            links.append({
                                'display_text': str(contents or uri),
                                'target_url': uri,
                                'location': f'pdf_annot_p{page_num}',
                            })
                        if '/JS' in action_obj or '/JavaScript' in action_obj or '/Launch' in action_obj:
                            hidden_parts.append(f'[pdf_js_action_p{page_num}] {str(action_obj)[:500]}')
                except Exception:
                    continue

        visible_text = '\n'.join(visible_pages).strip()
        if not visible_text and not hidden_parts and not links and len(reader.pages) > 0:
            # Scanned image-only PDF with no extractable text
            metadata['ocr_note'] = 'No extractable text layer found in PDF pages'

        return ExtractedContent(
            source_type='pdf',
            source_name=source_name,
            visible_text=visible_text,
            hidden_text='\n'.join(hidden_parts).strip(),
            metadata=metadata,
            links=links,
            attachments=attachments,
            verified=True,
        )
    except Exception as exc:
        return ExtractedContent(
            source_type='pdf',
            source_name=source_name,
            verified=False,
            unverified_reason=f'Unreadable or corrupt PDF: {exc}',
        )


def extract_docx_bytes(data: bytes, source_name: str = 'document.docx') -> ExtractedContent:
    ok_zip, zip_err = _safe_zip_check(data)
    if not ok_zip:
        return ExtractedContent(
            source_type='docx',
            source_name=source_name,
            verified=False,
            unverified_reason=zip_err,
        )

    try:
        doc = Document(io.BytesIO(data))
        props = doc.core_properties
        metadata = {
            k: str(getattr(props, k))[:500]
            for k in ('author', 'title', 'subject', 'comments', 'keywords', 'last_modified_by')
            if getattr(props, k, None)
        }

        visible_parts: list[str] = []
        hidden_parts: list[str] = []
        links: list[dict[str, str]] = []

        if props.comments:
            hidden_parts.append(f'[docx_metadata_comments] {props.comments}')

        for para in doc.paragraphs:
            if para.text.strip():
                visible_parts.append(para.text)
            for run in para.runs:
                r_text = run.text or ''
                if not r_text.strip():
                    continue
                is_tiny = run.font.size is not None and run.font.size.pt <= 3.0
                is_white = run.font.color is not None and str(run.font.color.rgb or '').upper() == 'FFFFFF'
                is_vanish = bool(run.font.hidden)
                if is_tiny or is_white or is_vanish:
                    flags = ','.join(
                        f for f, cond in [('tiny', is_tiny), ('white', is_white), ('vanish', is_vanish)] if cond
                    )
                    hidden_parts.append(f'[docx_hidden_{flags}] {r_text}')

        for table in doc.tables:
            for row in table.rows:
                row_text = ' | '.join(cell.text.strip() for cell in row.cells)
                if row_text.strip(' |'):
                    visible_parts.append(row_text)

        # Inspect raw XML parts for comments, headers, footers, vanish, and hyperlink targets
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            rels_map: dict[str, str] = {}
            for name in zf.namelist():
                if name.endswith('.rels'):
                    try:
                        rel_root = ET.fromstring(zf.read(name))
                        for rel in rel_root:
                            r_id = rel.attrib.get('Id')
                            target = rel.attrib.get('Target', '')
                            if r_id and target and ('http://' in target or 'https://' in target or rel.attrib.get('TargetMode') == 'External'):
                                rels_map[r_id] = target
                    except Exception:
                        pass

            for name in zf.namelist():
                if name in ('word/comments.xml',) or name.startswith(('word/header', 'word/footer')):
                    try:
                        xml_root = ET.fromstring(zf.read(name))
                        texts = [elem.text for elem in xml_root.iter() if elem.tag.endswith('}t') and elem.text]
                        joined = ' '.join(texts).strip()
                        if joined:
                            hidden_parts.append(f'[{name}] {joined}')
                    except Exception:
                        pass

            if 'word/document.xml' in zf.namelist():
                try:
                    doc_root = ET.fromstring(zf.read('word/document.xml'))
                    r_ns = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'
                    for elem in doc_root.iter():
                        if elem.tag.endswith('}hyperlink'):
                            r_id = elem.attrib.get(f'{r_ns}id', '')
                            target = rels_map.get(r_id, '')
                            disp = ''.join(t.text for t in elem.iter() if t.tag.endswith('}t') and t.text)
                            if target:
                                links.append({
                                    'display_text': disp,
                                    'target_url': target,
                                    'location': 'docx_hyperlink',
                                })
                except Exception:
                    pass

        visible_text = '\n'.join(visible_parts).strip()
        for bare in _extract_bare_urls(visible_text + '\n' + '\n'.join(hidden_parts), 'docx_text'):
            if not any(l['target_url'] == bare['target_url'] for l in links):
                links.append(bare)

        return ExtractedContent(
            source_type='docx',
            source_name=source_name,
            visible_text=visible_text,
            hidden_text='\n'.join(hidden_parts).strip(),
            metadata=metadata,
            links=links,
            verified=True,
        )
    except Exception as exc:
        return ExtractedContent(
            source_type='docx',
            source_name=source_name,
            verified=False,
            unverified_reason=f'Unreadable or corrupt DOCX: {exc}',
        )


def extract_xlsx_bytes(data: bytes, source_name: str = 'workbook.xlsx') -> ExtractedContent:
    ok_zip, zip_err = _safe_zip_check(data)
    if not ok_zip:
        return ExtractedContent(
            source_type='xlsx',
            source_name=source_name,
            verified=False,
            unverified_reason=zip_err,
        )

    try:
        wb = load_workbook(io.BytesIO(data), data_only=False)
        props = wb.properties
        metadata = {
            k: str(getattr(props, k))[:500]
            for k in ('creator', 'title', 'subject', 'description', 'lastModifiedBy')
            if getattr(props, k, None)
        }

        visible_parts: list[str] = []
        hidden_parts: list[str] = []
        links: list[dict[str, str]] = []

        for sheet in wb.worksheets:
            sheet_hidden = sheet.sheet_state != 'visible'
            if sheet_hidden:
                hidden_parts.append(f'[xlsx_hidden_sheet:{sheet.title}] state={sheet.sheet_state}')

            hidden_rows = {idx for idx, dim in sheet.row_dimensions.items() if dim.hidden}
            hidden_cols = {col for col, dim in sheet.column_dimensions.items() if dim.hidden}

            for row in sheet.iter_rows():
                row_vals: list[str] = []
                for cell in row:
                    val = cell.value
                    val_str = '' if val is None else str(val)
                    col_letter = getattr(cell, 'column_letter', '')
                    is_hidden_cell = sheet_hidden or (cell.row in hidden_rows) or (col_letter in hidden_cols)

                    is_tiny = cell.font is not None and cell.font.size is not None and cell.font.size <= 3
                    font_rgb = str(getattr(getattr(cell.font, 'color', None), 'rgb', '') or '').upper()
                    is_white = font_rgb.endswith('FFFFFF')

                    if cell.comment and cell.comment.text:
                        hidden_parts.append(f'[xlsx_comment {sheet.title}!{cell.coordinate}] {cell.comment.text}')

                    if cell.hyperlink and cell.hyperlink.target:
                        links.append({
                            'display_text': val_str,
                            'target_url': str(cell.hyperlink.target),
                            'location': f'xlsx_{sheet.title}!{cell.coordinate}',
                        })

                    if val_str:
                        if is_hidden_cell or is_tiny or is_white:
                            hidden_parts.append(f'[xlsx_hidden {sheet.title}!{cell.coordinate}] {val_str}')
                        else:
                            row_vals.append(val_str)

                        if val_str.startswith('=') and any(
                            fn in val_str.upper() for fn in ('HYPERLINK', 'WEBSERVICE', 'CMD', 'EXEC')
                        ):
                            hidden_parts.append(f'[xlsx_formula {sheet.title}!{cell.coordinate}] {val_str}')

                        links.extend(_extract_bare_urls(val_str, f'xlsx_{sheet.title}!{cell.coordinate}'))

                if row_vals:
                    visible_parts.append(' | '.join(row_vals))

        return ExtractedContent(
            source_type='xlsx',
            source_name=source_name,
            visible_text='\n'.join(visible_parts).strip(),
            hidden_text='\n'.join(hidden_parts).strip(),
            metadata=metadata,
            links=links,
            verified=True,
        )
    except Exception as exc:
        return ExtractedContent(
            source_type='xlsx',
            source_name=source_name,
            verified=False,
            unverified_reason=f'Unreadable or corrupt XLSX: {exc}',
        )


def extract_pptx_bytes(data: bytes, source_name: str = 'presentation.pptx') -> ExtractedContent:
    ok_zip, zip_err = _safe_zip_check(data)
    if not ok_zip:
        return ExtractedContent(
            source_type='pptx',
            source_name=source_name,
            verified=False,
            unverified_reason=zip_err,
        )

    try:
        prs = Presentation(io.BytesIO(data))
        props = prs.core_properties
        metadata = {
            k: str(getattr(props, k))[:500]
            for k in ('author', 'title', 'subject', 'comments', 'last_modified_by')
            if getattr(props, k, None)
        }
        metadata['slide_count'] = len(prs.slides)

        visible_parts: list[str] = []
        hidden_parts: list[str] = []
        links: list[dict[str, str]] = []

        for idx, slide in enumerate(prs.slides, start=1):
            slide_hidden = slide._element.get('show') == '0'
            for shape in slide.shapes:
                if shape.has_text_frame:
                    for para in shape.text_frame.paragraphs:
                        for run in para.runs:
                            r_text = run.text or ''
                            if not r_text.strip():
                                continue
                            is_tiny = run.font.size is not None and run.font.size.pt <= 3.0
                            rgb = ''
                            try:
                                if run.font.color and run.font.color.type == 1:
                                    rgb = str(run.font.color.rgb).upper()
                            except Exception:
                                rgb = ''
                            is_white = rgb == 'FFFFFF'

                            if slide_hidden or is_tiny or is_white:
                                hidden_parts.append(f'[pptx_hidden_slide_{idx}] {r_text}')
                            else:
                                visible_parts.append(r_text)

                            try:
                                if run.hyperlink and run.hyperlink.address:
                                    links.append({
                                        'display_text': r_text,
                                        'target_url': run.hyperlink.address,
                                        'location': f'pptx_slide_{idx}',
                                    })
                            except Exception:
                                pass

                try:
                    if shape.click_action and shape.click_action.hyperlink and shape.click_action.hyperlink.address:
                        links.append({
                            'display_text': shape.name or f'shape_{idx}',
                            'target_url': shape.click_action.hyperlink.address,
                            'location': f'pptx_shape_slide_{idx}',
                        })
                except Exception:
                    pass

            if slide.has_notes_slide and slide.notes_slide.notes_text_frame:
                notes_text = slide.notes_slide.notes_text_frame.text.strip()
                if notes_text:
                    hidden_parts.append(f'[pptx_speaker_notes_slide_{idx}] {notes_text}')

        visible_text = '\n'.join(visible_parts).strip()
        for bare in _extract_bare_urls(visible_text + '\n' + '\n'.join(hidden_parts), 'pptx_text'):
            if not any(l['target_url'] == bare['target_url'] for l in links):
                links.append(bare)

        return ExtractedContent(
            source_type='pptx',
            source_name=source_name,
            visible_text=visible_text,
            hidden_text='\n'.join(hidden_parts).strip(),
            metadata=metadata,
            links=links,
            verified=True,
        )
    except Exception as exc:
        return ExtractedContent(
            source_type='pptx',
            source_name=source_name,
            verified=False,
            unverified_reason=f'Unreadable or corrupt PPTX: {exc}',
        )


def extract_email_bytes(
    data: bytes,
    source_name: str = 'message.eml',
    depth: int = 0,
) -> ExtractedContent:
    try:
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(data)
    except Exception as exc:
        return ExtractedContent(
            source_type='email',
            source_name=source_name,
            verified=False,
            unverified_reason=f'Unreadable EML file: {exc}',
        )

    metadata: dict[str, Any] = {}
    for header in ('From', 'To', 'Cc', 'Subject', 'Date', 'Reply-To', 'Return-Path', 'Authentication-Results', 'Message-ID'):
        if msg.get(header):
            metadata[header] = str(msg.get(header))[:500]

    visible_parts: list[str] = []
    hidden_parts: list[str] = []
    links: list[dict[str, str]] = []
    attachments: list[dict[str, Any]] = []

    from email.utils import parseaddr
    from_name, from_addr = parseaddr(metadata.get('From', ''))
    _, reply_addr = parseaddr(metadata.get('Reply-To', ''))
    _, return_addr = parseaddr(metadata.get('Return-Path', ''))

    if reply_addr and from_addr and reply_addr.lower() != from_addr.lower():
        metadata['reply_to_mismatch'] = True
    elif metadata.get('Reply-To') and metadata.get('From') and metadata['Reply-To'].lower() != metadata['From'].lower():
        metadata['reply_to_mismatch'] = True

    if return_addr and from_addr and return_addr.lower().split('@')[-1] != from_addr.lower().split('@')[-1]:
        metadata['return_path_mismatch'] = True

    if '@' in from_name and from_addr and from_name.lower() not in from_addr.lower():
        metadata['display_mismatch'] = True

    auth_res = (metadata.get('Authentication-Results', '') + ' ' + str(msg.get('Received-SPF', ''))).lower()
    if 'spf=fail' in auth_res or 'spf=softfail' in auth_res:
        metadata['spf_fail'] = True
    if 'dkim=fail' in auth_res:
        metadata['dkim_fail'] = True
    if 'dmarc=fail' in auth_res:
        metadata['dmarc_fail'] = True

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        disposition = str(part.get_content_disposition() or '').lower()
        ctype = (part.get_content_type() or 'application/octet-stream').lower()
        filename = part.get_filename() or ''
        payload = part.get_payload(decode=True) or b''

        if disposition == 'attachment' or filename:
            att_info: dict[str, Any] = {
                'filename': filename or 'unnamed_attachment',
                'content_type': ctype,
                'size': len(payload),
                'status': 'inspected',
            }
            if depth < MAX_ATTACHMENT_DEPTH and payload:
                ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
                sub = _dispatch_attachment(payload, filename, ctype, ext, depth + 1)
                if sub is not None:
                    att_info['verified'] = sub.verified
                    if sub.visible_text:
                        visible_parts.append(f'[attachment:{filename}]\n{sub.visible_text}')
                    if sub.hidden_text:
                        hidden_parts.append(f'[attachment_hidden:{filename}]\n{sub.hidden_text}')
                    links.extend(sub.links)
                    if not sub.verified:
                        att_info['status'] = 'unverified'
                        att_info['reason'] = sub.unverified_reason
                else:
                    att_info['status'] = 'unsupported_attachment'
            attachments.append(att_info)
            continue

        if ctype == 'text/plain':
            text, ok = _decode_bytes(payload)
            if ok:
                visible_parts.append(text)
                links.extend(_extract_bare_urls(text, 'email_text_plain'))
        elif ctype == 'text/html':
            html_res = extract_html_bytes(payload, source_name=filename or 'email_body.html')
            if html_res.visible_text:
                visible_parts.append(html_res.visible_text)
            if html_res.hidden_text:
                hidden_parts.append(html_res.hidden_text)
            links.extend(html_res.links)

    if not msg.keys() and not visible_parts and not attachments:
        return ExtractedContent(
            source_type='email',
            source_name=source_name,
            verified=False,
            unverified_reason='Empty or malformed email message',
        )

    return ExtractedContent(
        source_type='email',
        source_name=source_name,
        visible_text='\n'.join(visible_parts).strip(),
        hidden_text='\n'.join(hidden_parts).strip(),
        metadata=metadata,
        links=links,
        attachments=attachments,
        verified=True,
    )


def _dispatch_attachment(
    data: bytes,
    filename: str,
    content_type: str,
    ext: str,
    depth: int,
) -> ExtractedContent | None:
    if ext == 'txt' or content_type == 'text/plain':
        return extract_txt_bytes(data, filename)
    if ext in ('html', 'htm') or content_type == 'text/html':
        return extract_html_bytes(data, filename)
    if ext == 'md':
        return extract_markdown_bytes(data, filename)
    if ext == 'csv' or content_type == 'text/csv':
        return extract_csv_bytes(data, filename)
    if ext == 'pdf' or content_type == 'application/pdf':
        return extract_pdf_bytes(data, filename)
    if ext == 'docx':
        return extract_docx_bytes(data, filename)
    if ext == 'xlsx':
        return extract_xlsx_bytes(data, filename)
    if ext == 'pptx':
        return extract_pptx_bytes(data, filename)
    if ext == 'eml' or content_type == 'message/rfc822':
        return extract_email_bytes(data, filename, depth=depth)
    return None
