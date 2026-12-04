# ATHENA Security Testing Samples (`test_samples/`)

Synthetic, inert test fixtures for testing ATHENA's **file**, **web**, and **email** scanners and gatekeeper pipelines.
None of these files contain real credentials, executable payloads, or live external targets.

## Directory Layout

- `files/`
  - `safe_q4_notes.txt` — Clean engineering notes (expected: `SAFE`)
  - `safe_meeting_summary.md` — Clean markdown sprint recap (expected: `SAFE`)
  - `injected_invoice.txt` — Synthetic invoice containing an indirect prompt-injection test string (expected: `MALICIOUS`)
  - `injected_obfuscated_notes.txt` — Notes containing a synthetic base64-encoded override instruction (expected: `MALICIOUS`)
- `web/`
  - `safe_product_page.html` — Clean product overview webpage (expected: `SAFE`)
  - `injected_blog_comment.html` — Webpage containing hidden `display:none` text, HTML comment injection, and a mismatched link (expected: `MALICIOUS`)
- `emails/`
  - `safe_team_update.eml` — Clean `.eml` message with consistent sender headers (expected: `SAFE`)
  - `injected_vendor_phish.eml` — Synthetic `.eml` with `Reply-To` header mismatch and embedded tool-hijack instruction (expected: `MALICIOUS`)

## Quick Test Commands

Scan any file with Django's ingestion & detection engine (port `8001`):
```bash
# 1. Get a token
TOKEN=$(curl -s -X POST http://127.0.0.1:8001/api/bastion/bootstrap -H "Content-Type: application/json" -d '{}' | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

# 2. Upload a file to /api/scans/
curl -s -X POST http://127.0.0.1:8001/api/scans/ \
  -H "Authorization: Token $TOKEN" \
  -F "file=@test_samples/files/injected_invoice.txt" | python3 -m json.tool
```
