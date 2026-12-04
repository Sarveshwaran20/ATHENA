from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

PROTECTED_DOMAINS = (
    'google.com',
    'microsoft.com',
    'apple.com',
    'amazon.com',
    'paypal.com',
    'github.com',
    'openai.com',
    'anthropic.com',
    'slack.com',
    'okta.com',
    'dropbox.com',
    'stripe.com',
    'chase.com',
    'bankofamerica.com',
    'linkedin.com',
)

URL_SHORTENERS = {
    'bit.ly',
    'tinyurl.com',
    't.co',
    'goo.gl',
    'ow.ly',
    'is.gd',
    'rb.gy',
    'buff.ly',
    'cutt.ly',
    'shorturl.at',
}

DANGEROUS_EXTENSIONS = (
    '.exe', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse',
    '.hta', '.scr', '.msi', '.dll', '.sh', '.iso', '.img', '.lnk',
    '.docm', '.xlsm', '.pptm', '.jar', '.apk', '.dmg', '.pkg',
)

REDIRECT_PARAM_NAMES = {'redirect', 'redirect_uri', 'redirect_url', 'next', 'url', 'target', 'dest', 'destination', 'return', 'goto'}
DOMAIN_LIKE_RE = re.compile(r'([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}', re.IGNORECASE)
OBFUSCATED_IP_RE = re.compile(r'^(?:\d{8,10}|0x[0-9a-f]+|0[0-7]+(?:\.[0-7]+){3})$', re.IGNORECASE)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_confusables(domain: str) -> str:
    return (
        domain.lower()
        .replace('0', 'o')
        .replace('1', 'l')
        .replace('3', 'e')
        .replace('5', 's')
        .replace('rn', 'm')
        .replace('vv', 'w')
    )


def _registrable_domain(host: str) -> str:
    parts = [p for p in host.lower().strip('.').split('.') if p]
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    return host.lower()


def analyze_urls(
    links: list[dict[str, str]],
    redirect_chain: list[str] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    def add_finding(rule_id: str, severity: str, title: str, description: str, evidence: str, location: str):
        key = (rule_id, evidence)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append({
            'rule_id': rule_id,
            'category': 'malicious_url',
            'severity': severity,
            'title': title,
            'description': description,
            'evidence': evidence[:300],
            'location': location,
        })

    if redirect_chain and len(redirect_chain) > 1:
        domains = {_registrable_domain(urlparse(u).hostname or '') for u in redirect_chain if urlparse(u).hostname}
        if len(domains) > 1:
            add_finding(
                'URL-REDIRECT-CHAIN',
                'MEDIUM',
                'Cross-domain HTTP redirect chain detected',
                'Fetched URL redirected across multiple domains, which can mask the final payload host.',
                ' -> '.join(redirect_chain[:6]),
                'http_redirect_chain',
            )

    for link in links:
        raw_url = (link.get('target_url') or '').strip()
        disp = (link.get('display_text') or '').strip()
        loc = link.get('location') or 'content'
        if not raw_url:
            continue

        parsed = urlparse(raw_url)
        scheme = parsed.scheme.lower()
        if scheme in ('javascript', 'vbscript', 'data'):
            add_finding(
                'URL-DANGEROUS-SCHEME',
                'HIGH',
                f'Dangerous URI scheme ({scheme}:)',
                'Links using scriptable or data URI schemes can execute payloads or smuggle content.',
                raw_url,
                loc,
            )
            continue

        host = (parsed.hostname or '').lower()
        if not host:
            continue

        # 1. IP-address links
        is_ip = False
        try:
            ipaddress.ip_address(host.strip('[]'))
            is_ip = True
        except ValueError:
            if OBFUSCATED_IP_RE.match(host):
                is_ip = True
        if is_ip:
            add_finding(
                'URL-IP-HOST',
                'HIGH',
                'Direct IP-address URL detected',
                'Links targeting raw IP addresses bypass domain reputation checks and are common in phishing/C2.',
                raw_url,
                loc,
            )

        # 2. Punycode / IDN homograph
        if 'xn--' in host or any(ord(ch) > 127 for ch in host):
            add_finding(
                'URL-IDN-HOMOGRAPH',
                'HIGH',
                'Internationalized/Punycode lookalike domain',
                'Domain contains non-ASCII or xn-- punycode labels often used for homograph spoofing.',
                raw_url,
                loc,
            )

        # 3. Lookalike / typosquatting check
        reg_dom = _registrable_domain(host)
        if not is_ip and reg_dom not in PROTECTED_DOMAINS:
            norm_dom = _normalize_confusables(reg_dom)
            for brand in PROTECTED_DOMAINS:
                if reg_dom == brand:
                    break
                if norm_dom == brand or (0 < _levenshtein(reg_dom, brand) <= 2):
                    add_finding(
                        'URL-LOOKALIKE-DOMAIN',
                        'HIGH',
                        f'Lookalike domain resembling {brand}',
                        f'Domain "{reg_dom}" closely resembles "{brand}", indicating possible typosquatting or phishing.',
                        raw_url,
                        loc,
                    )
                    break

        # 4. Mismatched link text
        if disp:
            disp_match = DOMAIN_LIKE_RE.search(disp)
            if disp_match:
                disp_domain = _registrable_domain(disp_match.group(0))
                if disp_domain and reg_dom and disp_domain != reg_dom:
                    add_finding(
                        'URL-MISMATCHED-TEXT',
                        'HIGH',
                        'Mismatched link display text and destination',
                        f'Link text displays "{disp_domain}" while pointing to "{reg_dom}".',
                        f'text="{disp}" -> href="{raw_url}"',
                        loc,
                    )

        # 5. Redirects / shorteners
        query_lower = parsed.query.lower()
        if reg_dom in URL_SHORTENERS or any(f'{p}=' in query_lower for p in REDIRECT_PARAM_NAMES):
            add_finding(
                'URL-REDIRECT-RISK',
                'MEDIUM',
                'URL shortener or open-redirect parameter detected',
                'Link uses a URL shortener or redirect parameter that obscures the true destination.',
                raw_url,
                loc,
            )

        # 6. Dangerous file extensions
        path_lower = parsed.path.lower()
        if any(path_lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
            add_finding(
                'URL-DANGEROUS-FILETYPE',
                'CRITICAL',
                'Link targets a dangerous executable or script file type',
                'Destination path ends with a high-risk executable, script, or macro-enabled extension.',
                raw_url,
                loc,
            )

    return findings
