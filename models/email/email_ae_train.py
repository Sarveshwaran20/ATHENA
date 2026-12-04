"""Hybrid Autoencoder + Supervised Risk + REINFORCE training for EmailAutoencoderREINFORCE."""

from __future__ import annotations

import json
from pathlib import Path
import random

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset

from email_ae_model import (
    NUM_DOMAIN_FEATURES,
    EmailAutoencoderREINFORCE,
    extract_email_domain_features_batch,
)
from email_vocab import EmailVocab


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "email_dataset.json"
VOCAB_PATH = BASE_DIR / "email_vocab.json"
AE_BEST_CKPT_PATH = BASE_DIR / "email_ae_best.pt"

SEED = 42
MAX_LEN = 256
BATCH_SIZE = 128
EPOCHS = 20
FINETUNE_EPOCHS = 10
LR = 1.5e-3
FINETUNE_LR = 3.0e-4
WEIGHT_DECAY = 5e-4
DROPOUT = 0.35
TOKEN_DROPOUT = 0.06
LATENT_DIM = 128
RECON_WEIGHT = 0.50
RECON_MARGIN = 0.25
RL_WEIGHT = 0.28
RL_ENTROPY_COEF = 0.01
GRAD_CLIP = 1.0


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def make_bucketed_batches(
    x: torch.Tensor,
    f: torch.Tensor,
    y: torch.Tensor,
    batch_size: int,
    pad_idx: int = 0,
) -> list[tuple[torch.Tensor, torch.Tensor, torch.Tensor]]:
    """Create noisy length-bucketed batches for fast CPU training."""
    lengths = (x != pad_idx).sum(dim=1).tolist()
    noisy_order = sorted(
        range(len(lengths)),
        key=lambda i: lengths[i] + random.randint(-16, 16),
    )
    batches = [
        (
            x[noisy_order[i : i + batch_size]],
            f[noisy_order[i : i + batch_size]],
            y[noisy_order[i : i + batch_size]],
        )
        for i in range(0, len(noisy_order), batch_size)
    ]
    random.shuffle(batches)
    return batches


@torch.inference_mode()
def evaluate_split(
    model: EmailAutoencoderREINFORCE,
    x_tensor: torch.Tensor,
    f_tensor: torch.Tensor,
    device: torch.device,
    batch_size: int = 128,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (recon_errors, risk_probs, rl_block_probs) on a split."""
    model.eval()
    loader = DataLoader(TensorDataset(x_tensor, f_tensor), batch_size=batch_size, shuffle=False)
    recon_errs: list[float] = []
    risk_probs: list[float] = []
    rl_probs: list[float] = []

    for xb, fb in loader:
        xb, fb = xb.to(device), fb.to(device)
        r_err, r_logit, a_logits = model(xb, fb)
        recon_errs.extend(r_err.cpu().tolist())
        risk_probs.extend(torch.sigmoid(r_logit).cpu().tolist())
        rl_probs.extend(F.softmax(a_logits, dim=-1)[:, 1].cpu().tolist())

    return (
        np.array(recon_errs, dtype=np.float64),
        np.array(risk_probs, dtype=np.float64),
        np.array(rl_probs, dtype=np.float64),
    )


def compute_metrics(
    y_true: np.ndarray,
    probs: np.ndarray,
    threshold: float,
) -> dict[str, float | int]:
    """Compute Accuracy, Macro F1, Attack Precision, Attack Recall, FP, FN, and ROC-AUC."""
    preds = (probs >= threshold).astype(np.int64)
    return {
        "acc": float(accuracy_score(y_true, preds)),
        "macro_f1": float(f1_score(y_true, preds, average="macro", zero_division=0)),
        "atk_prec": float(precision_score(y_true, preds, pos_label=1, zero_division=0)),
        "atk_rec": float(recall_score(y_true, preds, pos_label=1, zero_division=0)),
        "fp": int(((preds == 1) & (y_true == 0)).sum()),
        "fn": int(((preds == 0) & (y_true == 1)).sum()),
        "roc_auc": float(roc_auc_score(y_true, probs)),
    }


def sweep_best_threshold(
    y_val: np.ndarray,
    val_scores: np.ndarray,
    low: float | None = None,
    high: float | None = None,
    steps: int = 101,
) -> tuple[float, float]:
    """Sweep thresholds on validation set to maximize Macro F1."""
    lo = float(val_scores.min()) if low is None else low
    hi = float(np.percentile(val_scores, 99)) if high is None else high
    best_t = 0.5 * (lo + hi)
    best_f1 = -1.0
    for t in np.linspace(lo, hi, steps):
        preds = (val_scores >= t).astype(np.int64)
        mf1 = float(f1_score(y_val, preds, average="macro", zero_division=0))
        if mf1 > best_f1:
            best_f1 = mf1
            best_t = float(t)
    return best_t, best_f1


def train_ae() -> None:
    set_seed(SEED)
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Missing {DATASET_PATH}. Run email_data_prep.py first.")
    if not VOCAB_PATH.is_file():
        raise FileNotFoundError(f"Missing {VOCAB_PATH}. Run email_train.py first.")

    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    vocab = EmailVocab.load(VOCAB_PATH)

    train_texts = [r["text"] for r in data["train"]]
    train_labels = np.array([int(r["label"]) for r in data["train"]], dtype=np.float32)
    val_texts = [r["text"] for r in data["val"]]
    val_labels = np.array([int(r["label"]) for r in data["val"]], dtype=np.int64)
    test_texts = [r["text"] for r in data["test"]]
    test_labels = np.array([int(r["label"]) for r in data["test"]], dtype=np.int64)

    x_train = torch.tensor(vocab.encode_batch(train_texts, max_len=MAX_LEN), dtype=torch.long)
    f_train = extract_email_domain_features_batch(train_texts)
    y_train = torch.tensor(train_labels, dtype=torch.float32)

    x_val = torch.tensor(vocab.encode_batch(val_texts, max_len=MAX_LEN), dtype=torch.long)
    f_val = extract_email_domain_features_batch(val_texts)

    x_test = torch.tensor(vocab.encode_batch(test_texts, max_len=MAX_LEN), dtype=torch.long)
    f_test = extract_email_domain_features_batch(test_texts)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(
        f"[AE-Train] Device: {device} | Train: {len(train_texts)} | "
        f"Val: {len(val_texts)} | Test: {len(test_texts)}",
        flush=True,
    )

    model_config = {
        "vocab_size": len(vocab),
        "max_len": MAX_LEN,
        "embed_dim": 64,
        "num_filters": 64,
        "kernel_sizes": (2, 3, 5),
        "latent_dim": LATENT_DIM,
        "dec_hidden": 64,
        "pos_dim": 32,
        "num_domain_features": NUM_DOMAIN_FEATURES,
        "dropout": DROPOUT,
        "pad_idx": vocab.pad_id,
    }
    model = EmailAutoencoderREINFORCE(**model_config).to(device)

    bce_criterion = nn.BCEWithLogitsLoss()
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
    warmup = torch.optim.lr_scheduler.LinearLR(optimizer, start_factor=0.25, total_iters=2)
    cosine = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=max(1, EPOCHS - 2), eta_min=1e-4
    )
    scheduler = torch.optim.lr_scheduler.SequentialLR(
        optimizer, schedulers=[warmup, cosine], milestones=[2]
    )

    best_val_f1 = -1.0

    header = (
        f"{'Epoch':>5} | {'TrLoss':>7} | {'TrRec':>6} | {'TrBCE':>6} | "
        f"{'ValBenR':>7} | {'ValAtkR':>7} | {'ValAcc':>6} | {'ValF1':>6} | {'AUC':>6} | {'Thr':>5}"
    )
    print(header, flush=True)
    print("-" * len(header), flush=True)

    for epoch in range(1, EPOCHS + 1):
        model.train()
        sum_loss = 0.0
        sum_recon = 0.0
        sum_bce = 0.0
        n_batches = 0

        for xb, fb, yb in make_bucketed_batches(x_train, f_train, y_train, BATCH_SIZE, vocab.pad_id):
            xb, fb, yb = xb.to(device), fb.to(device), yb.to(device)

            if TOKEN_DROPOUT > 0.0:
                drop_mask = (
                    torch.rand(xb.shape, device=xb.device) < TOKEN_DROPOUT
                ) & (xb != vocab.pad_id)
                x_in = xb.masked_fill(drop_mask, vocab.unk_id)
            else:
                x_in = xb

            optimizer.zero_grad(set_to_none=True)
            recon_err, risk_logit, action_logits = model(x_in, fb)

            # 1. Benign reconstruction + contrastive margin separation for attacks
            ben_mask = yb < 0.5
            atk_mask = yb >= 0.5
            recon_loss = torch.tensor(0.0, device=device)
            if ben_mask.any():
                recon_loss = recon_loss + recon_err[ben_mask].mean()
            if atk_mask.any():
                margin_target = (recon_err[ben_mask].mean().detach() if ben_mask.any() else 0.0) + RECON_MARGIN
                recon_loss = recon_loss + 0.5 * F.relu(margin_target - recon_err[atk_mask]).mean()

            # 2. Supervised BCE with light label smoothing on calibrated risk_logit
            smooth_yb = yb * 0.97 + 0.015
            bce_loss = bce_criterion(risk_logit, smooth_yb)

            # 3. REINFORCE policy-gradient with baseline-normalized asymmetric rewards + entropy bonus
            probs = F.softmax(action_logits, dim=-1)
            dist = torch.distributions.Categorical(probs=probs)
            actions = dist.sample()
            log_probs = dist.log_prob(actions)

            y_int = yb.long()
            rewards = torch.empty_like(actions, dtype=torch.float32)
            rewards[(actions == 0) & (y_int == 0)] = 1.0
            rewards[(actions == 1) & (y_int == 1)] = 1.0
            rewards[(actions == 0) & (y_int == 1)] = -2.5
            rewards[(actions == 1) & (y_int == 0)] = -1.0

            advantage = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-8)
            rl_loss = -(log_probs * advantage.detach()).mean() - RL_ENTROPY_COEF * dist.entropy().mean()

            loss = bce_loss + RECON_WEIGHT * recon_loss + RL_WEIGHT * rl_loss
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), GRAD_CLIP)
            optimizer.step()

            sum_loss += float(loss.item())
            sum_recon += float(recon_loss.item())
            sum_bce += float(bce_loss.item())
            n_batches += 1

        scheduler.step()

        val_errs, val_risk_probs, val_rl_probs = evaluate_split(model, x_val, f_val, device)
        thr, val_f1 = sweep_best_threshold(val_labels, val_risk_probs, low=0.15, high=0.85, steps=71)
        recon_thr, _ = sweep_best_threshold(val_labels, val_errs)
        rl_thr, _ = sweep_best_threshold(val_labels, val_rl_probs, low=0.20, high=0.80, steps=61)
        vm = compute_metrics(val_labels, val_risk_probs, thr)

        val_ben_r = float(val_errs[val_labels == 0].mean())
        val_atk_r = float(val_errs[val_labels == 1].mean())

        marker = ""
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            ckpt = {
                "epoch": epoch,
                "best_val_f1": best_val_f1,
                "threshold": thr,
                "recon_threshold": recon_thr,
                "rl_threshold": rl_thr,
                "model_config": model_config,
                "model_state_dict": model.state_dict(),
            }
            torch.save(ckpt, AE_BEST_CKPT_PATH)
            marker = " *"

        print(
            f"{epoch:5d} | {sum_loss/n_batches:7.4f} | {sum_recon/n_batches:6.4f} | "
            f"{sum_bce/n_batches:6.4f} | {val_ben_r:7.4f} | {val_atk_r:7.4f} | "
            f"{vm['acc']:6.4f} | {vm['macro_f1']:6.4f} | {vm['roc_auc']:6.4f} | {thr:5.2f}{marker}",
            flush=True,
        )

    # Phase 2: Low-LR joint fine-tuning from best Phase-1 checkpoint
    best_ckpt = torch.load(AE_BEST_CKPT_PATH, map_location=device, weights_only=False)
    model.load_state_dict(best_ckpt["model_state_dict"])
    print(
        f"\n[AE-FineTune] Phase 2: Fine-tuning {FINETUNE_EPOCHS} epochs from epoch={best_ckpt['epoch']} (lr={FINETUNE_LR}) ...",
        flush=True,
    )
    ft_optimizer = torch.optim.AdamW(model.parameters(), lr=FINETUNE_LR, weight_decay=WEIGHT_DECAY)
    ft_scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        ft_optimizer, T_max=FINETUNE_EPOCHS, eta_min=5e-5
    )

    for ft_ep in range(1, FINETUNE_EPOCHS + 1):
        model.train()
        for xb, fb, yb in make_bucketed_batches(x_train, f_train, y_train, BATCH_SIZE, vocab.pad_id):
            xb, fb, yb = xb.to(device), fb.to(device), yb.to(device)
            drop_mask = (torch.rand(xb.shape, device=xb.device) < 0.02) & (xb != vocab.pad_id)
            x_in = xb.masked_fill(drop_mask, vocab.unk_id)

            ft_optimizer.zero_grad(set_to_none=True)
            recon_err, risk_logit, action_logits = model(x_in, fb)

            ben_mask = yb < 0.5
            atk_mask = yb >= 0.5
            recon_loss = torch.tensor(0.0, device=device)
            if ben_mask.any():
                recon_loss = recon_loss + recon_err[ben_mask].mean()
            if atk_mask.any():
                margin_target = (recon_err[ben_mask].mean().detach() if ben_mask.any() else 0.0) + RECON_MARGIN
                recon_loss = recon_loss + 0.5 * F.relu(margin_target - recon_err[atk_mask]).mean()

            bce_loss = bce_criterion(risk_logit, yb * 0.97 + 0.015)

            probs = F.softmax(action_logits, dim=-1)
            dist = torch.distributions.Categorical(probs=probs)
            actions = dist.sample()
            log_probs = dist.log_prob(actions)
            y_int = yb.long()
            rewards = torch.empty_like(actions, dtype=torch.float32)
            rewards[(actions == 0) & (y_int == 0)] = 1.0
            rewards[(actions == 1) & (y_int == 1)] = 1.0
            rewards[(actions == 0) & (y_int == 1)] = -2.5
            rewards[(actions == 1) & (y_int == 0)] = -1.0
            advantage = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-8)
            rl_loss = -(log_probs * advantage.detach()).mean()

            loss = bce_loss + RECON_WEIGHT * recon_loss + RL_WEIGHT * rl_loss
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), GRAD_CLIP)
            ft_optimizer.step()

        ft_scheduler.step()
        val_errs, val_risk_probs, val_rl_probs = evaluate_split(model, x_val, f_val, device)
        thr, val_f1 = sweep_best_threshold(val_labels, val_risk_probs, low=0.15, high=0.85, steps=71)
        recon_thr, _ = sweep_best_threshold(val_labels, val_errs)
        rl_thr, _ = sweep_best_threshold(val_labels, val_rl_probs, low=0.20, high=0.80, steps=61)
        vm = compute_metrics(val_labels, val_risk_probs, thr)
        marker = ""
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            torch.save(
                {
                    "epoch": f"{best_ckpt['epoch']}+ft{ft_ep}",
                    "best_val_f1": best_val_f1,
                    "threshold": thr,
                    "recon_threshold": recon_thr,
                    "rl_threshold": rl_thr,
                    "model_config": model_config,
                    "model_state_dict": model.state_dict(),
                },
                AE_BEST_CKPT_PATH,
            )
            marker = " *"
        print(
            f"  FT {ft_ep:2d}/{FINETUNE_EPOCHS} | ValAcc={vm['acc']:.4f} | ValF1={vm['macro_f1']:.4f} | "
            f"AUC={vm['roc_auc']:.4f} | Thr={thr:.2f}{marker}",
            flush=True,
        )

    best_ckpt = torch.load(AE_BEST_CKPT_PATH, map_location=device, weights_only=False)
    model.load_state_dict(best_ckpt["model_state_dict"])
    best_thr = float(best_ckpt["threshold"])
    best_recon_thr = float(best_ckpt["recon_threshold"])
    best_rl_thr = float(best_ckpt["rl_threshold"])

    test_errs, test_risk_probs, test_rl_probs = evaluate_split(model, x_test, f_test, device)
    tm_recon = compute_metrics(test_labels, test_errs, best_recon_thr)
    tm = compute_metrics(test_labels, test_risk_probs, best_thr)
    tm_rl_05 = compute_metrics(test_labels, test_rl_probs, 0.50)
    tm_rl_cal = compute_metrics(test_labels, test_rl_probs, best_rl_thr)

    print(
        f"\n[AE-Train] Best checkpoint saved to {AE_BEST_CKPT_PATH} "
        f"(epoch={best_ckpt['epoch']}, risk_thr={best_thr:.2f}, recon_thr={best_recon_thr:.4f}, rl_thr={best_rl_thr:.2f})",
        flush=True,
    )
    print(
        f"[AE-Test Recon-Only @ {best_recon_thr:.4f}] Accuracy={tm_recon['acc']:.4f} | Macro F1={tm_recon['macro_f1']:.4f} | "
        f"Attack Precision={tm_recon['atk_prec']:.4f} | Attack Recall={tm_recon['atk_rec']:.4f} | "
        f"FP={tm_recon['fp']} | FN={tm_recon['fn']} | ROC-AUC={tm_recon['roc_auc']:.4f}",
        flush=True,
    )
    print(
        f"[AE-Test Risk Head @ {best_thr:.2f}]    Accuracy={tm['acc']:.4f} | Macro F1={tm['macro_f1']:.4f} | "
        f"Attack Precision={tm['atk_prec']:.4f} | Attack Recall={tm['atk_rec']:.4f} | "
        f"FP={tm['fp']} | FN={tm['fn']} | ROC-AUC={tm['roc_auc']:.4f}",
        flush=True,
    )
    print(
        f"[AE-Test RL Policy @ 0.50]   Accuracy={tm_rl_05['acc']:.4f} | Macro F1={tm_rl_05['macro_f1']:.4f} | "
        f"Attack Precision={tm_rl_05['atk_prec']:.4f} | Attack Recall={tm_rl_05['atk_rec']:.4f} | "
        f"FP={tm_rl_05['fp']} | FN={tm_rl_05['fn']} | ROC-AUC={tm_rl_05['roc_auc']:.4f}",
        flush=True,
    )
    print(
        f"[AE-Test RL Policy @ {best_rl_thr:.2f}]   Accuracy={tm_rl_cal['acc']:.4f} | Macro F1={tm_rl_cal['macro_f1']:.4f} | "
        f"Attack Precision={tm_rl_cal['atk_prec']:.4f} | Attack Recall={tm_rl_cal['atk_rec']:.4f} | "
        f"FP={tm_rl_cal['fp']} | FN={tm_rl_cal['fn']} | ROC-AUC={tm_rl_cal['roc_auc']:.4f} | "
        f"Mean Recon (Atk/Ben)={test_errs[test_labels == 1].mean():.4f}/{test_errs[test_labels == 0].mean():.4f}",
        flush=True,
    )


if __name__ == "__main__":
    train_ae()
