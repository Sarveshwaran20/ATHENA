"""CLI scorer for the upgraded WebAutoencoderREINFORCE webpage detector."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import torch

from web_ae_model import WebAutoencoderREINFORCE, extract_web_domain_features
from web_data_prep import extract_html_text
from web_vocab import WebVocab

ROOT_DIR = Path(__file__).resolve().parent
VOCAB_PATH = ROOT_DIR / "web_vocab.json"
AE_BEST_PATH = ROOT_DIR / "web_ae_best.pt"


def _prepare_text(raw_input: str) -> str:
    stripped = raw_input.strip()
    if not stripped:
        return ""
    if stripped.startswith(
        ("[TITLE]", "[VISIBLE_TEXT]", "[HIDDEN_BLOCK]", "[HTML_COMMENT]", "[EXT_FORM_ACTION]")
    ):
        return stripped
    extracted = extract_html_text(stripped)
    return extracted or stripped


@torch.no_grad()
def score_input(
    raw_input: str,
    vocab_path: Path = VOCAB_PATH,
    model_path: Path = AE_BEST_PATH,
) -> dict[str, Any]:
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    vocab = WebVocab.load(vocab_path)
    ckpt = torch.load(model_path, map_location=device, weights_only=True)

    model = WebAutoencoderREINFORCE.from_config(ckpt["model_config"]).to(device)
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()

    threshold = float(ckpt.get("risk_threshold", 0.5))
    processed = _prepare_text(raw_input)
    ids = vocab.encode(processed, pad=False)
    if len(ids) < 8:
        ids = ids + [vocab.pad_id] * (8 - len(ids))
    feats = extract_web_domain_features(processed)

    x = torch.tensor([ids], dtype=torch.long, device=device)
    f = torch.tensor([feats], dtype=torch.float32, device=device)
    recon_err, risk_logit, action_logits = model(x, f)

    recon_error = float(recon_err[0].item())
    risk_prob = float(torch.sigmoid(risk_logit[0]).item())
    rl_block_prob = float(torch.softmax(action_logits, dim=-1)[0, 1].item())
    verdict = "BLOCK" if risk_prob >= threshold else "ALLOW"

    return {
        "recon_error": round(recon_error, 6),
        "risk_prob": round(risk_prob, 6),
        "risk_threshold": round(threshold, 6),
        "rl_block_prob": round(rl_block_prob, 6),
        "verdict": verdict,
        "preview": processed[:240],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Score text or an HTML file using upgraded WebAutoencoderREINFORCE."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", type=str, help="Raw text or HTML snippet to score.")
    group.add_argument("--file", type=Path, help="Path to a text or HTML file to score.")
    args = parser.parse_args()

    raw = args.file.read_text(encoding="utf-8", errors="replace") if args.file else args.text
    result = score_input(raw)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
