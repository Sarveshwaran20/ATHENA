# ATHENA Honeypot (`athena_honeypot`)

Standalone Python 3.11+/3.14 (`asyncio`) honeypot service for the ATHENA security platform, modeled on the architecture and Northstar decoy persona of `Blackspider-main`.

## Safety Guarantees

- **Zero host execution**: No `os.system`, `subprocess`, `eval`, `exec`, `shell=True`, or dynamic imports. All shell commands dispatch through an in-memory dictionary against an immutable `FakeVFS`.
- **Zero outbound fetches**: `wget` / `curl` commands inside `FakeVFS` only parse and record URLs, headers, and bodies, extracting IOCs with regex.
- **Unprivileged ports**: Default binds to `127.0.0.1` on ports >1024 (`2222` SSH/Telnet, `8088` HTTP, `2525` SMTP, `2121` file-drop).
- **Inert quarantine**: Captured payloads are written as JSON/base64 blobs under `quarantine/` with `0600` permissions.
- **Log injection defense**: ANSI sequences and control characters are stripped/escaped before logging.

## Listeners & Emulation

| Component | Default Port | Channel | Description |
|---|---:|---|---|
| `listeners/ssh_decoy.py` | `2222` | `file` | OpenSSH banner, 3-attempt credential trap, `FakeVFS` shell |
| `listeners/http_decoy.py` | `8088` | `web` | `/admin`, `/.env`, `/wp-login.php`, `/api/v1/debug`, `/v1/internal/summarize`, `/admin/ai-debug` |
| `listeners/smtp_decoy.py` | `2525` | `email` | Postfix banner; captures phishing & prompt-injection emails |
| `listeners/file_drop_decoy.py` | `2121` | `file` | HTTP upload & raw TCP drop trap storing inert `0600` blobs |

## Quick Start

```bash
cd athena_honeypot
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=.. python3 -m honeypot.main --config config.yaml
```

## Verification

Run the standalone verification script or full `pytest` suite:

```bash
PYTHONPATH=.. python3 test_honeypot.py
PYTHONPATH=.. pytest -v
```

## Dataset Export & Offline Retraining Workflow

Export deduplicated JSONL splits (enforcing channel `max_len`: `file=192`, `web=128`, `email=160`) for ATHENA's existing Autoencoder + REINFORCE training scripts:

```bash
PYTHONPATH=.. python3 -m honeypot.pipeline.dataset_exporter \
  --events quarantine/events.jsonl \
  --min-risk 0.85 \
  --ae-min-risk 0.35 \
  --out-dir quarantine/exports
```

- **Supervised (`label=1`)**: `canary_triggered`, exploit-signature match, or `gateway_risk >= 0.85` -> `supervised_train.jsonl` / `supervised_val.jsonl`.
- **Stage 1 Autoencoder (`unlabeled`)**: `0.35 <= gateway_risk < 0.85` -> `autoencoder_unlabeled.jsonl`.
- **Catastrophic-forgetting prevention**: Pass `--replay-buffer <path>` to blend new samples at `15-25%` with a stratified replay buffer.
- **Checkpoint safety**: Save continued checkpoints as `*_rl_continued.pt` and promote to `athena_gateway/artifacts/` only after validation F1 improves without increasing false-positive rate. Never overwrite checkpoints at runtime.

## Egress Firewall (Host Deployment)

Apply [deploy/egress-firewall.sh](deploy/egress-firewall.sh) as `root` on the host before exposing listeners beyond localhost so the `athena-honeypot` UID can reach only `127.0.0.1:8000` and `127.0.0.1:8001`.
