from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import requests

MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MB cap
CGNAT_NETWORK = ipaddress.ip_network('100.64.0.0/10')


@dataclass(frozen=True)
class FetchedResource:
    ok: bool
    final_url: str
    status_code: int | None = None
    content_type: str = ''
    content_bytes: bytes = b''
    redirect_chain: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    error: str | None = None


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_NETWORK:
        return True
    return False


def validate_public_url(url: str) -> tuple[bool, str | None]:
    """Validate URL scheme and verify resolved IPs are public (SSRF defense)."""
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False, 'Malformed URL'

    if parsed.scheme.lower() not in ('http', 'https'):
        return False, f'Disallowed URL scheme: {parsed.scheme or "none"}'

    hostname = parsed.hostname
    if not hostname:
        return False, 'URL missing hostname'

    if hostname.lower() in ('localhost', 'localhost.localdomain', 'metadata.google.internal'):
        return False, f'Blocked internal hostname: {hostname}'

    # Direct IP literal check first
    try:
        literal_ip = ipaddress.ip_address(hostname.strip('[]'))
        if _is_disallowed_ip(literal_ip):
            return False, f'Blocked non-public IP address: {literal_ip}'
        return True, None
    except ValueError:
        pass

    # DNS resolution check
    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == 'https' else 80))
    except socket.gaierror as exc:
        return False, f'DNS resolution failed for {hostname}: {exc}'

    if not addr_info:
        return False, f'No DNS records resolved for {hostname}'

    for entry in addr_info:
        ip_str = entry[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str.split('%')[0])
        except ValueError:
            return False, f'Unparseable resolved IP: {ip_str}'
        if _is_disallowed_ip(ip_obj):
            return False, f'Blocked non-public resolved IP ({ip_obj}) for {hostname}'

    return True, None


def safe_fetch_url(
    url: str,
    timeout: float = 5.0,
    max_bytes: int = MAX_FETCH_BYTES,
    max_redirects: int = 5,
) -> FetchedResource:
    """Fetch a webpage safely with hop-by-hop SSRF validation and no code execution."""
    current_url = url.strip()
    redirect_chain: list[str] = [current_url]

    for hop in range(max_redirects + 1):
        allowed, err = validate_public_url(current_url)
        if not allowed:
            return FetchedResource(
                ok=False,
                final_url=current_url,
                redirect_chain=redirect_chain,
                error=f'SSRF/URL check blocked fetch: {err}',
            )

        try:
            resp = requests.get(
                current_url,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
                headers={
                    'User-Agent': 'AthenaSecurityGuard/1.0 (+passive-scanner)',
                    'Accept': 'text/html, text/plain, application/xhtml+xml, */*;q=0.5',
                },
            )
        except requests.RequestException as exc:
            return FetchedResource(
                ok=False,
                final_url=current_url,
                redirect_chain=redirect_chain,
                error=f'HTTP fetch failed: {exc}',
            )

        try:
            if 300 <= resp.status_code < 400 and resp.headers.get('Location'):
                if hop >= max_redirects:
                    return FetchedResource(
                        ok=False,
                        final_url=current_url,
                        status_code=resp.status_code,
                        redirect_chain=redirect_chain,
                        error=f'Exceeded maximum redirects ({max_redirects})',
                    )
                next_url = urljoin(current_url, resp.headers['Location'])
                redirect_chain.append(next_url)
                current_url = next_url
                continue

            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    chunks.append(chunk[: max_bytes - (total - len(chunk))])
                    return FetchedResource(
                        ok=False,
                        final_url=current_url,
                        status_code=resp.status_code,
                        content_type=resp.headers.get('Content-Type', ''),
                        content_bytes=b''.join(chunks),
                        redirect_chain=redirect_chain,
                        headers={k: str(v) for k, v in resp.headers.items()},
                        error=f'Response exceeded {max_bytes} byte limit',
                    )
                chunks.append(chunk)

            return FetchedResource(
                ok=200 <= resp.status_code < 400,
                final_url=current_url,
                status_code=resp.status_code,
                content_type=resp.headers.get('Content-Type', ''),
                content_bytes=b''.join(chunks),
                redirect_chain=redirect_chain,
                headers={k: str(v) for k, v in resp.headers.items()},
                error=None if 200 <= resp.status_code < 400 else f'HTTP status {resp.status_code}',
            )
        finally:
            resp.close()

    return FetchedResource(
        ok=False,
        final_url=current_url,
        redirect_chain=redirect_chain,
        error='Unexpected redirect termination',
    )
