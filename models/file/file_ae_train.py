import argparse
import json
import os
import random

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from file_ae_model import FILE_FEAT_DIM, FileAutoencoderREINFORCE, extract_file_features
from vocab import FileVocab


def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def make_bucketed_batches(
    X: torch.Tensor,
    F_mat: torch.Tensor,
    y: torch.Tensor,
    batch_size: int = 256,
):
    lens = (X != 0).sum(dim=1).clamp(min=5)
    jitter = torch.randint(0, 16, lens.shape)
    order = torch.argsort(lens + jitter)
    batches = []
    for start in range(0, len(order), batch_size):
        idx = order[start : start + batch_size]
        max_seq = max(5, int(lens[idx].max().item()))
        batches.append((X[idx, :max_seq], F_mat[idx], y[idx]))
    return batches


def compute_security_rewards(actions: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
    """Cost-sensitive rewards: +1.0 TP/TN, -2.5 FN, -1.0 FP."""
    rewards = torch.zeros_like(actions, dtype=torch.float32)
    tp = (actions == 1) & (targets == 1)
    tn = (actions == 0) & (targets == 0)
    fn = (actions == 0) & (targets == 1)
    fp = (actions == 1) & (targets == 0)
    rewards[tp] = 1.0
    rewards[tn] = 1.0
    rewards[fn] = -2.5
    rewards[fp] = -1.0
    return rewards


@torch.no_grad()
def evaluate_split(
    model: FileAutoencoderREINFORCE,
    X: torch.Tensor,
    F_mat: torch.Tensor,
    y: torch.Tensor,
    device: torch.device,
    batch_size: int = 512,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    model.eval()
    n = len(X)
    recon_errors = np.zeros(n, dtype=np.float32)
    risk_probs = np.zeros(n, dtype=np.float32)
    rl_probs = np.zeros(n, dtype=np.float32)

    lens = (X != 0).sum(dim=1).clamp(min=5)
    order = torch.argsort(lens)

    for start in range(0, n, batch_size):
        idx = order[start : start + batch_size]
        max_seq = max(5, int(lens[idx].max().item()))
        bx = X[idx, :max_seq].to(device)
        bf = F_mat[idx].to(device)
        err, r_logit, a_logits = model(bx, bf)
        recon_errors[idx.numpy()] = err.cpu().numpy()
        risk_probs[idx.numpy()] = torch.sigmoid(r_logit).cpu().numpy()
        rl_probs[idx.numpy()] = torch.softmax(a_logits, dim=1)[:, 1].cpu().numpy()

    return recon_errors, risk_probs, rl_probs, y.numpy()


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> tuple[float, float, float, float, int, int]:
    acc = float(accuracy_score(y_true, y_pred))
    f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    prec = float(precision_score(y_true, y_pred, pos_label=1, zero_division=0))
    rec = float(recall_score(y_true, y_pred, pos_label=1, zero_division=0))
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    return acc, f1, prec, rec, fp, fn


def sweep_best_threshold(y_true: np.ndarray, probs: np.ndarray) -> tuple[float, float]:
    best_th = 0.50
    best_f1 = -1.0
    for th in np.arange(0.20, 0.81, 0.02):
        preds = (probs >= th).astype(np.int64)
        f1 = float(f1_score(y_true, preds, average="macro", zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            best_th = float(round(float(th), 2))
    return best_th, best_f1


def encode_split(pairs, vocab: FileVocab, max_len: int) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
    X = torch.tensor([vocab.encode(t, max_len=max_len) for t, _ in pairs], dtype=torch.long)
    F_mat = torch.tensor([extract_file_features(t) for t, _ in pairs], dtype=torch.float32)
    y = torch.tensor([lbl for _, lbl in pairs], dtype=torch.long)
    return X, F_mat, y


def parse_args():
    parser = argparse.ArgumentParser(description="Train upgraded FileAutoencoderREINFORCE.")
    parser.add_argument("--dataset", default="file_dataset.json")
    parser.add_argument("--vocab-file", default="file_vocab.json")
    parser.add_argument("--ckpt-out", default="file_ae_best.pt")
    parser.add_argument("--max-len", type=int, default=192)
    parser.add_argument("--embed-dim", type=int, default=160)
    parser.add_argument("--num-filters", type=int, default=128)
    parser.add_argument("--latent-dim", type=int, default=128)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--patience", type=int, default=3)
    parser.add_argument("--lr", type=float, default=2.0e-3)
    parser.add_argument("--recon-weight", type=float, default=0.30)
    parser.add_argument("--rl-weight", type=float, default=0.25)
    parser.add_argument("--margin", type=float, default=0.20)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def main():
    args = parse_args()
    set_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    vocab = FileVocab()
    with open(args.vocab_file, encoding="utf-8") as f:
        vocab.token2id = json.load(f)
    vocab_size = len(vocab.token2id)

    with open(args.dataset, encoding="utf-8") as f:
        splits = json.load(f)

    X_tr, F_tr, y_tr = encode_split(splits["train"], vocab, args.max_len)
    X_va, F_va, y_va = encode_split(splits["val"], vocab, args.max_len)
    X_te, F_te, y_te = encode_split(splits["test"], vocab, args.max_len)

    model = FileAutoencoderREINFORCE(
        vocab_size=vocab_size,
        embed_dim=args.embed_dim,
        num_filters=args.num_filters,
        latent_dim=args.latent_dim,
        feat_dim=FILE_FEAT_DIM,
        max_len=args.max_len,
    ).to(device)
    n_params = sum(p.numel() for p in model.parameters())
    print(
        f"Training upgraded FileAutoencoderREINFORCE ({n_params:,} params | "
        f"vocab={vocab_size}, train={len(X_tr)}, max_len={args.max_len}) on {device}",
        flush=True,
    )

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=5e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs, eta_min=1e-4)
    bce_fn = nn.BCEWithLogitsLoss()

    tr_batches = make_bucketed_batches(X_tr, F_tr, y_tr, batch_size=args.batch_size)
    best_val_f1 = -1.0
    best_threshold = 0.50
    best_epoch = 0
    no_improve = 0

    for epoch in range(1, args.epochs + 1):
        model.train()
        random.shuffle(tr_batches)
        ep_loss = 0.0
        ep_reward = 0.0
        total_seen = 0

        for bx, bf, by in tr_batches:
            bx, bf, by = bx.to(device), bf.to(device), by.to(device)
            optimizer.zero_grad()

            recon_err, risk_logit, action_logits = model(bx, bf)

            # 1. Contrastive AE reconstruction: low error on benign, >= margin on attacks
            benign_mask = by == 0
            attack_mask = by == 1
            recon_benign = recon_err[benign_mask].mean() if benign_mask.any() else recon_err.new_tensor(0.0)
            recon_margin = F.relu(args.margin - recon_err[attack_mask]).mean() if attack_mask.any() else recon_err.new_tensor(0.0)
            ae_loss = recon_benign + recon_margin

            # 2. Supervised BCE on calibrated risk_logit
            sup_loss = bce_fn(risk_logit, by.float())

            # 3. Cost-sensitive REINFORCE policy gradient
            actions, log_probs = model.sample_action(action_logits)
            rewards = compute_security_rewards(actions, by)
            adv = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-6)
            rl_loss = -(log_probs * adv.detach()).mean()

            loss = args.recon_weight * ae_loss + sup_loss + args.rl_weight * rl_loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()

            ep_loss += loss.item() * len(by)
            ep_reward += rewards.sum().item()
            total_seen += len(by)

        scheduler.step()

        va_err, va_risk_p, va_rl_p, va_true = evaluate_split(model, X_va, F_va, y_va, device)
        th, va_f1 = sweep_best_threshold(va_true, va_risk_p)
        va_preds = (va_risk_p >= th).astype(np.int64)
        va_acc = float(accuracy_score(va_true, va_preds))
        va_auc = float(roc_auc_score(va_true, va_risk_p))
        benign_err_m = float(va_err[va_true == 0].mean())
        atk_err_m = float(va_err[va_true == 1].mean())

        print(
            f"Epoch {epoch:02d}/{args.epochs:02d} | loss={ep_loss / total_seen:.4f} | "
            f"avg_reward={ep_reward / total_seen:+.3f} | err(B/A)={benign_err_m:.4f}/{atk_err_m:.4f} | "
            f"th={th:.2f} | val_acc={va_acc:.4f} | val_f1={va_f1:.4f} | val_auc={va_auc:.4f}",
            flush=True,
        )

        if va_f1 > best_val_f1:
            best_val_f1 = va_f1
            best_threshold = th
            best_epoch = epoch
            no_improve = 0
            torch.save(
                {
                    "model_state_dict": model.state_dict(),
                    "threshold": best_threshold,
                    "vocab_size": vocab_size,
                    "embed_dim": args.embed_dim,
                    "num_filters": args.num_filters,
                    "latent_dim": args.latent_dim,
                    "feat_dim": FILE_FEAT_DIM,
                    "max_len": args.max_len,
                    "best_epoch": best_epoch,
                },
                args.ckpt_out,
            )
        else:
            no_improve += 1
            if epoch >= 5 and no_improve >= args.patience:
                print(f"Early stopping at epoch {epoch:02d} (best_epoch={best_epoch:02d}, best_val_f1={best_val_f1:.4f})")
                break

    ckpt = torch.load(args.ckpt_out, map_location=device, weights_only=False)
    model.load_state_dict(ckpt["model_state_dict"])
    threshold = float(ckpt["threshold"])
    te_err, te_risk_p, te_rl_p, te_true = evaluate_split(model, X_te, F_te, y_te, device)

    te_preds = (te_risk_p >= threshold).astype(np.int64)
    acc, f1, prec, rec, fp, fn = compute_metrics(te_true, te_preds)
    auc = float(roc_auc_score(te_true, te_risk_p))

    rl_preds = (te_rl_p >= 0.5).astype(np.int64)
    r_acc, r_f1, r_prec, r_rec, r_fp, r_fn = compute_metrics(te_true, rl_preds)
    r_auc = float(roc_auc_score(te_true, te_rl_p))

    size_mb = os.path.getsize(args.ckpt_out) / (1024 * 1024)
    print()
    print(f"Saved {args.ckpt_out} ({size_mb:.2f} MB) | best_epoch={best_epoch:02d} | val_threshold={threshold:.2f}")
    print(
        f"Test (Risk Head th={threshold:.2f}) -> "
        f"Acc={acc:.4f} | MacroF1={f1:.4f} | AtkPrec={prec:.4f} | AtkRec={rec:.4f} | "
        f"FP={fp} | FN={fn} | ROC-AUC={auc:.4f}"
    )
    print(
        f"Test (RL Policy >=0.50) -> "
        f"Acc={r_acc:.4f} | MacroF1={r_f1:.4f} | AtkPrec={r_prec:.4f} | AtkRec={r_rec:.4f} | "
        f"FP={r_fp} | FN={r_fn} | ROC-AUC={r_auc:.4f}"
    )


if __name__ == "__main__":
    main()
