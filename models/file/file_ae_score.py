import argparse
import json

import torch

from data_prep import extract_text_from_file, normalize_text
from file_ae_model import FILE_FEAT_DIM, FileAutoencoderREINFORCE, extract_file_features
from vocab import FileVocab


def parse_args():
    parser = argparse.ArgumentParser(description="Score text or a file with upgraded FileAutoencoderREINFORCE.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text", type=str, help="Raw text string to score.")
    group.add_argument("--file", type=str, help="Path to local file to score.")
    parser.add_argument("--vocab-file", default="file_vocab.json")
    parser.add_argument("--ckpt", default="file_ae_best.pt")
    return parser.parse_args()


def main():
    args = parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    vocab = FileVocab()
    with open(args.vocab_file, encoding="utf-8") as f:
        vocab.token2id = json.load(f)

    ckpt = torch.load(args.ckpt, map_location=device, weights_only=False)
    model = FileAutoencoderREINFORCE(
        vocab_size=ckpt.get("vocab_size", len(vocab.token2id)),
        embed_dim=ckpt.get("embed_dim", 160),
        num_filters=ckpt.get("num_filters", 128),
        latent_dim=ckpt.get("latent_dim", 128),
        feat_dim=ckpt.get("feat_dim", FILE_FEAT_DIM),
        max_len=ckpt.get("max_len", 192),
    ).to(device)
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()

    threshold = float(ckpt["threshold"])
    max_len = int(ckpt.get("max_len", 192))

    if args.file:
        cleaned = extract_text_from_file(args.file)
        label_prefix = args.file
    else:
        cleaned = normalize_text(args.text)
        label_prefix = "<text>"

    ids = vocab.encode(cleaned, max_len=max_len)
    non_pad = max(5, sum(1 for tok_id in ids if tok_id != 0))
    x = torch.tensor([ids[:non_pad]], dtype=torch.long, device=device)
    feats = torch.tensor([extract_file_features(cleaned)], dtype=torch.float32, device=device)

    with torch.no_grad():
        recon_err, risk_logit, action_logits = model(x, feats)
        err_val = float(recon_err[0].item())
        risk_prob = float(torch.sigmoid(risk_logit[0]).item())
        rl_block_prob = float(torch.softmax(action_logits, dim=1)[0, 1].item())

    verdict = "BLOCK" if risk_prob >= threshold else "ALLOW"
    print(
        f"{label_prefix} -> recon_error={err_val:.4f}, risk_prob={risk_prob:.4f} "
        f"(th={threshold:.2f}), rl_block_prob={rl_block_prob:.4f}, verdict={verdict}"
    )


if __name__ == "__main__":
    main()
