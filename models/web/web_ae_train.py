"""Upgraded AE + Domain Features + Supervised BCE + REINFORCE trainer for WebAutoencoderREINFORCE."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from torch.utils.data import DataLoader, Dataset

from web_ae_model import WebAutoencoderREINFORCE, extract_web_domain_features
from web_vocab import WebVocab

ROOT_DIR = Path(__file__).resolve().parent
DATASET_PATH = ROOT_DIR / "web_dataset.json"
VOCAB_PATH = ROOT_DIR / "web_vocab.json"
AE_BEST_PATH = ROOT_DIR / "web_ae_best.pt"

SEED = 42
REWARD_MATCH = 1.0
REWARD_FN = -2.5
REWARD_FP = -1.0


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


class _WebAEDataset(Dataset):
    def __init__(
        self, seqs: list[list[int]], feats: list[list[float]], labels: list[int]
    ) -> None:
        self.seqs = seqs
        self.feats = feats
        self.labels = labels

    def __len__(self) -> int:
        return len(self.seqs)

    def __getitem__(self, idx: int) -> tuple[list[int], list[float], int]:
        return self.seqs[idx], self.feats[idx], self.labels[idx]


def _make_collate_fn(pad_id: int, min_len: int = 8):
    def collate(
        batch: list[tuple[list[int], list[float], int]],
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        seqs, feats, lbls = zip(*batch)
        max_b = max(min_len, max(len(s) for s in seqs))
        padded = [s + [pad_id] * (max_b - len(s)) for s in seqs]
        return (
            torch.tensor(padded, dtype=torch.long),
            torch.tensor(feats, dtype=torch.float32),
            torch.tensor(lbls, dtype=torch.long),
        )

    return collate


def _make_bucketed_batches(
    seqs: list[list[int]], batch_size: int, seed: int
) -> list[list[int]]:
    rng = np.random.default_rng(seed)
    order = sorted(range(len(seqs)), key=lambda i: len(seqs[i]) + float(rng.uniform(-4.0, 4.0)))
    batches = [order[i : i + batch_size] for i in range(0, len(order), batch_size)]
    rng.shuffle(batches)
    return batches


def _compute_rl_rewards(actions: torch.Tensor, labels: torch.Tensor) -> torch.Tensor:
    """Cost-sensitive rewards: +1.0 TP/TN, -2.5 FN, -1.0 FP."""
    return torch.where(
        actions == labels,
        torch.full_like(actions, REWARD_MATCH, dtype=torch.float32),
        torch.where(
            labels == 1,
            torch.full_like(actions, REWARD_FN, dtype=torch.float32),
            torch.full_like(actions, REWARD_FP, dtype=torch.float32),
        ),
    )


@torch.no_grad()
def collect_scores(
    model: WebAutoencoderREINFORCE,
    loader: DataLoader,
    device: torch.device,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    model.eval()
    all_errors: list[float] = []
    all_risk_probs: list[float] = []
    all_rl_probs: list[float] = []
    all_labels: list[int] = []

    for x, f, y in loader:
        x = x.to(device)
        f = f.to(device)
        recon_err, risk_logit, action_logits = model(x, f)
        risk_p = torch.sigmoid(risk_logit)
        rl_p = torch.softmax(action_logits, dim=-1)[:, 1]
        all_errors.extend(recon_err.cpu().tolist())
        all_risk_probs.extend(risk_p.cpu().tolist())
        all_rl_probs.extend(rl_p.cpu().tolist())
        all_labels.extend(y.tolist())

    return (
        np.asarray(all_errors, dtype=np.float64),
        np.asarray(all_risk_probs, dtype=np.float64),
        np.asarray(all_rl_probs, dtype=np.float64),
        np.asarray(all_labels, dtype=np.int64),
    )


def compute_metrics(
    probs: np.ndarray, labels: np.ndarray, threshold: float
) -> dict[str, float | int]:
    preds = (probs >= threshold).astype(np.int64)
    fp = int(((preds == 1) & (labels == 0)).sum())
    fn = int(((preds == 0) & (labels == 1)).sum())
    return {
        "accuracy": float(accuracy_score(labels, preds)),
        "macro_f1": float(f1_score(labels, preds, average="macro", zero_division=0)),
        "attack_prec": float(precision_score(labels, preds, pos_label=1, zero_division=0)),
        "attack_rec": float(recall_score(labels, preds, pos_label=1, zero_division=0)),
        "fp": fp,
        "fn": fn,
        "roc_auc": float(roc_auc_score(labels, probs)),
    }


def _sweep_best_threshold(probs: np.ndarray, labels: np.ndarray) -> float:
    best_thr = 0.5
    best_f1 = -1.0
    best_rec = -1.0
    for thr in np.linspace(0.15, 0.85, 141):
        preds = (probs >= thr).astype(np.int64)
        mf1 = float(f1_score(labels, preds, average="macro", zero_division=0))
        rec = float(recall_score(labels, preds, pos_label=1, zero_division=0))
        if mf1 > best_f1 or (abs(mf1 - best_f1) < 1e-6 and rec > best_rec):
            best_f1 = mf1
            best_rec = rec
            best_thr = float(thr)
    return best_thr


def train(
    dataset_path: Path = DATASET_PATH,
    vocab_path: Path = VOCAB_PATH,
    best_model_path: Path = AE_BEST_PATH,
    epochs: int = 8,
    batch_size: int = 96,
    lr: float = 1.0e-3,
    weight_decay: float = 2e-4,
    recon_weight: float = 0.25,
    margin: float = 2.0,
    rl_weight: float = 0.25,
    grad_clip: float = 1.0,
) -> dict[str, Any]:
    set_seed(SEED)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    vocab = WebVocab.load(vocab_path)
    splits = json.loads(dataset_path.read_text(encoding="utf-8"))

    def _prep(rows: list[dict[str, Any]]) -> tuple[list[list[int]], list[list[float]], list[int]]:
        seqs = [vocab.encode(r["text"], pad=False) for r in rows]
        feats = [extract_web_domain_features(r["text"]) for r in rows]
        lbls = [int(r["label"]) for r in rows]
        return seqs, feats, lbls

    tr_seqs, tr_feats, tr_lbls = _prep(splits["train"])
    va_seqs, va_feats, va_lbls = _prep(splits["val"])
    te_seqs, te_feats, te_lbls = _prep(splits["test"])

    collate_fn = _make_collate_fn(vocab.pad_id)
    train_ds = _WebAEDataset(tr_seqs, tr_feats, tr_lbls)
    val_loader = DataLoader(
        _WebAEDataset(va_seqs, va_feats, va_lbls),
        batch_size=96,
        shuffle=False,
        collate_fn=collate_fn,
    )
    test_loader = DataLoader(
        _WebAEDataset(te_seqs, te_feats, te_lbls),
        batch_size=96,
        shuffle=False,
        collate_fn=collate_fn,
    )

    model = WebAutoencoderREINFORCE(
        vocab_size=len(vocab),
        embed_dim=80,
        num_filters=96,
        kernel_sizes=(2, 3, 5),
        latent_dim=128,
        dec_dim=48,
        dropout=0.35,
        pad_idx=vocab.pad_id,
        max_len=vocab.max_len,
    ).to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-4)

    best_val_score = float("-inf")
    best_epoch = -1
    best_threshold = 0.5
    best_val_metrics: dict[str, Any] = {}

    print(
        f"[web_ae_train] Training upgraded WebAutoencoderREINFORCE on {device} "
        f"(train={len(tr_seqs)}, val={len(va_seqs)}, test={len(te_seqs)}, "
        f"vocab={len(vocab)}, params={sum(p.numel() for p in model.parameters()):,}, epochs={epochs})",
        flush=True,
    )

    for epoch in range(1, epochs + 1):
        model.train()
        batches = _make_bucketed_batches(tr_seqs, batch_size, SEED + epoch)
        sum_bce = 0.0
        sum_recon = 0.0
        sum_rl = 0.0
        sum_rew = 0.0
        steps = 0

        for idxs in batches:
            x, f, y = collate_fn([train_ds[i] for i in idxs])
            x, f, y = x.to(device), f.to(device), y.to(device)

            optimizer.zero_grad(set_to_none=True)
            recon_err, risk_logit, action_logits = model(x, f)

            # 1. Benign reconstruction + margin separation on attacks
            is_ben = y == 0
            is_atk = y == 1
            if is_ben.any():
                ben_recon = recon_err[is_ben].mean()
                model.update_error_stats(recon_err[is_ben].detach(), momentum=0.2)
            else:
                ben_recon = recon_err.new_tensor(0.0)

            if is_atk.any():
                target_atk = model.err_mean.detach() + margin
                atk_margin_loss = F.relu(target_atk - recon_err[is_atk]).mean()
            else:
                atk_margin_loss = recon_err.new_tensor(0.0)
            recon_loss = ben_recon + atk_margin_loss

            # 2. Supervised BCE on risk_logit
            bce_loss = F.binary_cross_entropy_with_logits(risk_logit, y.float())

            # 3. REINFORCE policy-gradient update with cost-sensitive rewards
            dist = torch.distributions.Categorical(logits=action_logits)
            actions = dist.sample()
            rewards = _compute_rl_rewards(actions, y)
            advantage = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-8)
            rl_loss = -(dist.log_prob(actions) * advantage.detach()).mean() - 0.01 * dist.entropy().mean()

            loss = bce_loss + recon_weight * recon_loss + rl_weight * rl_loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=grad_clip)
            optimizer.step()

            sum_bce += float(bce_loss.item())
            sum_recon += float(recon_loss.item())
            sum_rl += float(rl_loss.item())
            sum_rew += float(rewards.mean().item())
            steps += 1

        scheduler.step()

        # Validation evaluation & threshold sweep maximizing Macro F1
        val_err, val_risk_probs, val_rl_probs, val_y = collect_scores(model, val_loader, device)
        thr = _sweep_best_threshold(val_risk_probs, val_y)
        val_metrics = compute_metrics(val_risk_probs, val_y, thr)
        val_recon_auc = float(roc_auc_score(val_y, val_err))
        val_rl_f1 = float(
            f1_score(val_y, (val_rl_probs >= 0.5).astype(np.int64), average="macro", zero_division=0)
        )

        score = float(val_metrics["macro_f1"]) + 0.1 * float(val_metrics["roc_auc"])
        marker = ""
        if score > best_val_score:
            best_val_score = score
            best_epoch = epoch
            best_threshold = thr
            best_val_metrics = {
                **val_metrics,
                "val_recon_auc": val_recon_auc,
                "val_ben_err_mean": float(val_err[val_y == 0].mean()),
                "val_atk_err_mean": float(val_err[val_y == 1].mean()),
                "val_rl_f1": val_rl_f1,
            }
            torch.save(
                {
                    "model_state_dict": model.state_dict(),
                    "model_config": model.config,
                    "risk_threshold": best_threshold,
                    "best_epoch": best_epoch,
                    "val_metrics": best_val_metrics,
                },
                best_model_path,
            )
            marker = " *BEST*"

        print(
            f"Epoch {epoch:02d}/{epochs:02d} | "
            f"bce={sum_bce/steps:.4f} recon={sum_recon/steps:.4f} "
            f"rl={sum_rl/steps:+.4f} rew={sum_rew/steps:+.3f} | "
            f"val_ben={val_err[val_y==0].mean():.3f} val_atk={val_err[val_y==1].mean():.3f} "
            f"r_auc={val_recon_auc:.4f} thr={thr:.3f} "
            f"acc={val_metrics['accuracy']:.4f} f1={val_metrics['macro_f1']:.4f} "
            f"auc={val_metrics['roc_auc']:.4f} rl_f1={val_rl_f1:.4f}{marker}",
            flush=True,
        )

    # Final held-out test evaluation at calibrated validation threshold
    ckpt = torch.load(best_model_path, map_location=device, weights_only=True)
    best_model = WebAutoencoderREINFORCE.from_config(ckpt["model_config"]).to(device)
    best_model.load_state_dict(ckpt["model_state_dict"])
    threshold = float(ckpt["risk_threshold"])

    te_err, te_risk_probs, te_rl_probs, te_y = collect_scores(best_model, test_loader, device)
    test_metrics = compute_metrics(te_risk_probs, te_y, threshold)
    te_recon_auc = float(roc_auc_score(te_y, te_err))
    te_rl_metrics = compute_metrics(te_rl_probs, te_y, 0.5)

    print(
        f"\n[web_ae_train] Best Checkpoint: epoch={best_epoch}, "
        f"val_threshold={threshold:.4f} -> {best_model_path.name}"
    )
    print(
        f"[web_ae_train] Test Metrics (n={len(te_y)}, benign={(te_y==0).sum()}, "
        f"attack={(te_y==1).sum()}):\n"
        f"  Accuracy        : {test_metrics['accuracy']:.4f}\n"
        f"  Macro F1        : {test_metrics['macro_f1']:.4f}\n"
        f"  Attack Precision: {test_metrics['attack_prec']:.4f}\n"
        f"  Attack Recall   : {test_metrics['attack_rec']:.4f}\n"
        f"  FP / FN         : {test_metrics['fp']} / {test_metrics['fn']}\n"
        f"  ROC-AUC         : {test_metrics['roc_auc']:.4f}\n"
        f"  Recon Error AUC : {te_recon_auc:.4f} "
        f"(ben_mean={te_err[te_y==0].mean():.3f}, atk_mean={te_err[te_y==1].mean():.3f})\n"
        f"  RL Policy Head  : acc={te_rl_metrics['accuracy']:.4f}, "
        f"macro_f1={te_rl_metrics['macro_f1']:.4f}, "
        f"rec={te_rl_metrics['attack_rec']:.4f}, fp={te_rl_metrics['fp']}, fn={te_rl_metrics['fn']}"
    )

    return {
        "best_epoch": best_epoch,
        "risk_threshold": threshold,
        "val_metrics": best_val_metrics,
        "test_metrics": test_metrics,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Train upgraded WebAutoencoderREINFORCE with recon margin + BCE + REINFORCE."
    )
    parser.add_argument("--epochs", type=int, default=8, help="Number of training epochs.")
    parser.add_argument("--batch-size", type=int, default=96, help="Mini-batch size.")
    parser.add_argument("--lr", type=float, default=1.0e-3, help="Initial AdamW learning rate.")
    args = parser.parse_args()
    train(epochs=args.epochs, batch_size=args.batch_size, lr=args.lr)
