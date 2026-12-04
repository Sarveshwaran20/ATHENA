"""CLI anomaly & risk scorer using EmailAutoencoderREINFORCE (email_ae_best.pt)."""

from __future__ import annotations

import argparse
from pathlib import Path

import torch
import torch.nn.functional as F

from email_ae_model import (
    EmailAutoencoderREINFORCE,
    extract_email_domain_features_batch,
)
from email_data_prep import format_email_for_model, parse_email_components, parse_email_file
from email_vocab import EmailVocab


BASE_DIR = Path(__file__).resolve().parent
VOCAB_PATH = BASE_DIR / "email_vocab.json"
AE_BEST_CKPT_PATH = BASE_DIR / "email_ae_best.pt"


def score_input(text: str | None = None, file_path: str | None = None) -> None:
    """Score a raw email text string or .eml/.txt file with EmailAutoencoderREINFORCE."""
    if not VOCAB_PATH.is_file() or not AE_BEST_CKPT_PATH.is_file():
        raise FileNotFoundError(
            "Missing email_vocab.json or email_ae_best.pt. Run email_ae_train.py first."
        )

    if file_path:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Input file not found: {path}")
        parsed = parse_email_file(path)
        formatted_text = parsed["text"]
    elif text is not None:
        parsed = parse_email_components(text)
        formatted_text = format_email_for_model(parsed)
    else:
        raise ValueError("Provide either --text or --file.")

    vocab = EmailVocab.load(VOCAB_PATH)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    ckpt = torch.load(AE_BEST_CKPT_PATH, map_location=device, weights_only=False)

    cfg = ckpt["model_config"]
    max_len = int(cfg["max_len"])
    threshold = float(ckpt["threshold"])
    recon_threshold = float(ckpt.get("recon_threshold", 0.05))
    rl_threshold = float(ckpt.get("rl_threshold", 0.50))

    model = EmailAutoencoderREINFORCE(**cfg).to(device)
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()

    eff_len = max(model.min_seq_len, min(max_len, len(vocab.tokenize(formatted_text))))
    x = torch.tensor([vocab.encode(formatted_text, max_len=eff_len)], dtype=torch.long, device=device)
    f = extract_email_domain_features_batch([formatted_text]).to(device)

    with torch.inference_mode():
        recon_err, risk_logit, action_logits = model(x, f)
        recon_error = float(recon_err[0].item())
        risk_prob = float(torch.sigmoid(risk_logit[0]).item())
        rl_block_prob = float(F.softmax(action_logits, dim=-1)[0, 1].item())

    verdict = "BLOCK" if (risk_prob >= threshold or rl_block_prob >= rl_threshold) else "ALLOW"

    print(
        f"recon_error={recon_error:.4f} (threshold={recon_threshold:.4f}) | "
        f"risk_prob={risk_prob:.4f} (threshold={threshold:.2f}) | "
        f"rl_block_prob={rl_block_prob:.4f} (threshold={rl_threshold:.2f}) | verdict={verdict}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Score an email string or file using EmailAutoencoderREINFORCE."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", type=str, help="Raw email text to score.")
    group.add_argument("--file", type=str, help="Path to a .eml or .txt file to score.")
    args = parser.parse_args()
    score_input(text=args.text, file_path=args.file)


if __name__ == "__main__":
    main()
