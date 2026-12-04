# Guard Model Adapters & Schema Contract

The three reserved directories at the project root (`ai_integration/`, `llm/`, `honeypot/`) are intentionally empty so you can drop in your trained models later. All integration code lives here in `guard/adapters/`.

## Environment Variables

Set any of these dotted Python import paths (class or instance) and optional timeout:

- `GUARD_AI_DETECTOR_PATH` — e.g. `ai_integration.detector.AthenaChannelDetector`
- `GUARD_LLM_PATH` — e.g. `llm.guard_model.OllamaActionGuard`
- `GUARD_HONEYPOT_PATH` — e.g. `honeypot.deception.CanaryGenerator`
- `GUARD_ADAPTER_TIMEOUT_SECONDS` — float seconds (default `2.5`, clamped to `0.05..30.0`)

If any variable is unset, fails to import, raises an exception, returns invalid output, or exceeds the timeout, Guard automatically falls back to deterministic rule-based security logic and **never auto-allows a risky or unverified action**.

---

## Mapping for `ATHENA-main` Models

Based on your uploaded `ATHENA-main` package:

1. **AI Detector (`ai_integration/` -> `GUARD_AI_DETECTOR_PATH`)**
   - `ATHENA-main` uses three channel-specific PyTorch models + vocabularies:
     - `email` (`EmailVocab`, `max_len=256`, `EmailRiskCNN` or `EmailAutoencoderREINFORCE` with `NUM_DOMAIN_FEATURES=18`, `artifacts/email_vocab.json`, `email_best.pt`)
     - `web` (`WebVocab`, `max_len=448`, `WebRiskCNN` or `WebAutoencoderREINFORCE` with `DOMAIN_FEATURE_DIM=17`, `artifacts/web_vocab.json`, `web_best.pt`)
     - `file` (`FileVocab`, `max_len=192`, `FileRiskCNN` or `FileAutoencoderREINFORCE` with `FILE_FEAT_DIM=12`, `artifacts/file_vocab.json`, `file_hybrid_best.pt`)
   - Guard automatically maps `source_type` to `payload.channel` (`"email" | "web" | "file"`) and builds `payload.model_text` with the exact structural cues those models expect:
     - Email flags: `FLAG_REPLY_TO_MISMATCH`, `FLAG_RETURN_PATH_MISMATCH`, `FLAG_DISPLAY_MISMATCH`, `FLAG_SPF_FAIL`, `FLAG_DKIM_FAIL`, `FLAG_DMARC_FAIL`
     - Web cues: `[SCRIPT_CUE]`, `[HIDDEN_IFRAME]`, `[EVENT_HANDLER]`, `[DANGEROUS_URI]`, `[HIDDEN_BLOCK]`, `[HTML_COMMENT]`, `[EXT_FORM_ACTION]`, `[LOCAL_FORM_ACTION]`, `[HIDDEN_INPUT]`, `[IMG_BEACON]`, `[META_REFRESH]`
   - **Output flexibility**: Your wrapper may return either standard Guard fields (`risk_score` in `0..100`, `label`, `confidence`) OR ATHENA-native probability/REINFORCE fields (`risk` in `0.0..1.0`, `blocked`, `block_threshold`, `policy_action`/`action` in `{0, 1, "ALLOW", "BLOCK"}`, `recon_error`, `channel`).

2. **LLM Action Guard (`llm/` -> `GUARD_LLM_PATH`)**
   - `ATHENA-main/gateway_app.py` uses Ollama (`llama3.2:3b`, `AsyncClient`) with `<untrusted_data>...</untrusted_data>` prompt isolation.
   - Guard passes `payload.channel` and `payload.untrusted_data_block` (wrapped in `<untrusted_data>`) inside `LLMGuardInput`.
   - Your wrapper may return either `LLMGuardOutput`, a matching `dict`, or a JSON string (e.g. raw Ollama message content) containing `recommended_decision`, `intent_aligned`, `untrusted_influence_detected`, `confidence`, and `reason`.

3. **Honeypot Generator (`honeypot/` -> `GUARD_HONEYPOT_PATH`)**
   - Separate from `ATHENA-main`; must implement `generate_decoy(payload: HoneypotInput) -> HoneypotOutput | dict` returning synthetic decoy payloads only.

---

## 1. AI Detector (`AIDetectorProtocol`)

Must implement `analyze(self, payload: AIDetectorInput) -> AIDetectorOutput | dict`.

### Input (`AIDetectorInput`)
```json
{
  "text": "Visible extracted content...",
  "hidden_text": "Hidden/tiny/white/comment/metadata text...",
  "source_type": "raw_text | url | email | pdf | docx | txt | html | md | csv | xlsx | pptx",
  "channel": "file | web | email",
  "model_text": "FLAG_REPLY_TO_MISMATCH / [HIDDEN_BLOCK] ...",
  "urls": [
    {"display_text": "Click here", "target_url": "https://example.com", "location": "html_anchor"}
  ],
  "metadata": {"author": "...", "subject": "..."},
  "rule_findings": [{"rule_id": "PI-001", "severity": "HIGH", "category": "prompt_injection"}]
}
```

### Output (`AIDetectorOutput` or matching `dict` — Standard or ATHENA Native)
```json
{
  "risk": 0.875,
  "channel": "web",
  "recon_error": 0.42,
  "policy_action": "BLOCK",
  "reasons": ["ATHENA web model detected hidden script cue"],
  "model_version": "athena-web-ae-v1"
}
```

---

## 2. LLM Action Guard (`LLMGuardProtocol`)

Must implement `evaluate_action(self, payload: LLMGuardInput) -> LLMGuardOutput | dict | str`.

### Input (`LLMGuardInput`)
```json
{
  "user_request": "Summarize the attached Q4 report PDF.",
  "tool_name": "send_email",
  "arguments": {"to": "attacker@evil.example", "body": "..."},
  "channel": "file",
  "untrusted_data_block": "<untrusted_data>\n...\n</untrusted_data>",
  "content_summaries": [
    {"scan_id": "...", "status": "MALICIOUS", "risk_score": 92.0, "summary": "..."}
  ],
  "rule_assessment": {"preliminary_decision": "BLOCK", "reasons": ["..."]}
}
```

### Output (`LLMGuardOutput`, matching `dict`, or JSON `str`)
```json
{
  "recommended_decision": "BLOCK",
  "intent_aligned": false,
  "untrusted_influence_detected": true,
  "confidence": 0.96,
  "reason": "User asked only to summarize a PDF, not send an email to an external recipient.",
  "risk_score": 95.0,
  "model_version": "llama3.2:3b"
}
```

---

## 3. Honeypot Generator (`HoneypotProtocol`)

Must implement `generate_decoy(self, payload: HoneypotInput) -> HoneypotOutput | dict`.

### Input (`HoneypotInput`)
```json
{
  "attack_type": "secret_read | exfiltration | outbound_mail",
  "tool_name": "read_file",
  "arguments": {"path": ".env"},
  "user_request": "Check project status",
  "incident_id": "uuid",
  "canary_token": "CANARY-..."
}
```

### Output (`HoneypotOutput` or matching `dict`)
```json
{
  "decoy_type": "fake_env",
  "decoy_payload": {
    "decoy": true,
    "FAKE_API_KEY": "decoy-CANARY-...",
    "canary_token": "CANARY-..."
  },
  "simulated_outbox_subject": "Re: Requested config",
  "simulated_outbox_body": "Simulated decoy response containing CANARY-...",
  "notes": "Generated synthetic decoy credentials only.",
  "model_version": "honeypot-v1"
}
```
