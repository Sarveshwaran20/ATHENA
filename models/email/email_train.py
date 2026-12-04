"""Hybrid Supervised + REINFORCE training script for EmailRiskCNN."""

from __future__ import annotations

import json
from pathlib import Path
import random

import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset

from email_model import EmailRiskCNN
from email_vocab import EmailVocab


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "email_dataset.json"
VOCAB_PATH = BASE_DIR / "email_vocab.json"
BEST_CKPT_PATH = BASE_DIR / "email_best.pt"

SEED = 42
MAX_TOKENS = 10000
MAX_LEN = 256
BATCH_SIZE = 128
EPOCHS = 25
LR = 1.0e-3
WEIGHT_DECAY = 1e-3
DROPOUT = 0.45
TOKEN_DROPOUT = 0.08
LABEL_SMOOTHING = 0.05
RL_WEIGHT = 0.25
GRAD_CLIP = 1.0


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def compute_asymmetric_rewards(actions: torch.Tensor, targets: torch.Tensor) -> torch.Tensor:
    """Compute asymmetric security rewards:
    +1.0 TP/TN, -2.5 FN (missed attack), -1.0 FP (false alarm).
    """
    rewards = torch.empty_like(actions, dtype=torch.float32)
    tp = (actions == 1) & (targets == 1)
    tn = (actions == 0) & (targets == 0)
    fn = (actions == 0) & (targets == 1)
    fp = (actions == 1) & (targets == 0)

    rewards[tp] = 1.0
    rewards[tn] = 1.0
    rewards[fn] = -2.5
    rewards[fp] = -1.0
    return rewards


def make_bucketed_batches(
    x: torch.Tensor,
    y: torch.Tensor,
    batch_size: int,
    pad_idx: int = 0,
) -> list[tuple[torch.Tensor, torch.Tensor]]:
    """Create noisy length-bucketed batches with shuffled batch order for fast CPU training."""
    lengths = (x != pad_idx).sum(dim=1).tolist()
    noisy_order = sorted(
        range(len(lengths)),
        key=lambda i: lengths[i] + random.randint(-16, 16),
    )
    batches = [
        (x[noisy_order[i : i + batch_size]], y[noisy_order[i : i + batch_size]])
        for i in range(0, len(noisy_order), batch_size)
    ]
    random.shuffle(batches)
    return batches


@torch.inference_mode()
def evaluate(
    model: nn.Module,
    loader: DataLoader,
    criterion: nn.Module,
    device: torch.device,
) -> dict[str, float]:
    model.eval()
    total_loss = 0.0
    total_samples = 0
    all_preds: list[int] = []
    all_targets: list[int] = []

    for x_batch, y_batch in loader:
        x_batch = x_batch.to(device)
        y_batch = y_batch.to(device)
        logits = model(x_batch)
        loss = criterion(logits, y_batch)
        bs = y_batch.size(0)
        total_loss += float(loss.item()) * bs
        total_samples += bs
        preds = logits.argmax(dim=1)
        all_preds.extend(preds.cpu().tolist())
        all_targets.extend(y_batch.cpu().tolist())

    avg_loss = total_loss / max(1, total_samples)
    acc = accuracy_score(all_targets, all_preds)
    macro_f1 = f1_score(all_targets, all_preds, average="macro", zero_division=0)
    atk_prec = precision_score(all_targets, all_preds, pos_label=1, zero_division=0)
    atk_rec = recall_score(all_targets, all_preds, pos_label=1, zero_division=0)
    fp = sum(1 for p, y in zip(all_preds, all_targets) if p == 1 and y == 0)
    fn = sum(1 for p, y in zip(all_preds, all_targets) if p == 0 and y == 1)

    return {
        "loss": avg_loss,
        "acc": float(acc),
        "macro_f1": float(macro_f1),
        "atk_prec": float(atk_prec),
        "atk_rec": float(atk_rec),
        "fp": float(fp),
        "fn": float(fn),
    }


def train() -> None:
    set_seed(SEED)
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Dataset not found at {DATASET_PATH}. Run email_data_prep.py first.")

    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    train_records = data["train"]
    val_records = data["val"]

    train_texts = [r["text"] for r in train_records]
    train_labels = [int(r["label"]) for r in train_records]
    val_texts = [r["text"] for r in val_records]
    val_labels = [int(r["label"]) for r in val_records]

    # Build vocabulary strictly on the train split.
    vocab = EmailVocab(max_tokens=MAX_TOKENS).fit(train_texts)
    vocab.save(VOCAB_PATH)
    print(f"[Train] Built EmailVocab on train split: {len(vocab)} tokens -> {VOCAB_PATH}")

    x_train = torch.tensor(vocab.encode_batch(train_texts, max_len=MAX_LEN), dtype=torch.long)
    y_train = torch.tensor(train_labels, dtype=torch.long)
    x_val = torch.tensor(vocab.encode_batch(val_texts, max_len=MAX_LEN), dtype=torch.long)
    y_val = torch.tensor(val_labels, dtype=torch.long)

    val_loader = DataLoader(TensorDataset(x_val, y_val), batch_size=BATCH_SIZE, shuffle=False)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[Train] Device: {device} | Train: {len(train_records)} | Val: {len(val_records)}")

    model_config = {
        "vocab_size": len(vocab),
        "embed_dim": 48,
        "num_filters": 48,
        "kernel_sizes": (2, 3, 5),
        "num_classes": 2,
        "dropout": DROPOUT,
        "pad_idx": vocab.pad_id,
    }
    model = EmailRiskCNN(**model_config).to(device)

    ce_criterion = nn.CrossEntropyLoss(label_smoothing=LABEL_SMOOTHING)
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
    warmup = torch.optim.lr_scheduler.LinearLR(optimizer, start_factor=0.25, total_iters=2)
    cosine = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=max(1, EPOCHS - 2), eta_min=1e-4)
    scheduler = torch.optim.lr_scheduler.SequentialLR(optimizer, schedulers=[warmup, cosine], milestones=[2])

    best_val_loss = float("inf")

    header = (
        f"{'Epoch':>5} | {'TrLoss':>7} | {'TrCE':>7} | {'TrRL':>7} | {'TrAcc':>6} | "
        f"{'ValLoss':>7} | {'ValAcc':>6} | {'ValF1':>6} | {'AtkRec':>6} | {'FP':>4} | {'FN':>4}"
    )
    print(header)
    print("-" * len(header))

    for epoch in range(1, EPOCHS + 1):
        model.train()
        sum_loss = 0.0
        sum_ce = 0.0
        sum_rl = 0.0
        correct = 0
        total = 0

        for x_batch, y_batch in make_bucketed_batches(x_train, y_train, BATCH_SIZE, vocab.pad_id):
            x_batch = x_batch.to(device)
            y_batch = y_batch.to(device)

            if TOKEN_DROPOUT > 0.0:
                drop_mask = (
                    torch.rand(x_batch.shape, device=x_batch.device) < TOKEN_DROPOUT
                ) & (x_batch != vocab.pad_id)
                x_input = x_batch.masked_fill(drop_mask, vocab.unk_id)
            else:
                x_input = x_batch

            optimizer.zero_grad(set_to_none=True)
            logits = model(x_input)

            ce_loss = ce_criterion(logits, y_batch)

            # REINFORCE policy gradient with normalized asymmetric security advantage
            probs = F.softmax(logits, dim=-1)
            dist = torch.distributions.Categorical(probs=probs)
            actions = dist.sample()
            log_probs = dist.log_prob(actions)
            rewards = compute_asymmetric_rewards(actions, y_batch)
            advantage = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-8)
            rl_loss = -(log_probs * advantage.detach()).mean()

            loss = ce_loss + RL_WEIGHT * rl_loss
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), GRAD_CLIP)
            optimizer.step()

            bs = y_batch.size(0)
            sum_loss += float(loss.item()) * bs
            sum_ce += float(ce_loss.item()) * bs
            sum_rl += float(rl_loss.item()) * bs
            correct += int((logits.argmax(dim=1) == y_batch).sum().item())
            total += bs

        scheduler.step()

        tr_loss = sum_loss / max(1, total)
        tr_ce = sum_ce / max(1, total)
        tr_rl = sum_rl / max(1, total)
        tr_acc = correct / max(1, total)

        val_metrics = evaluate(model, val_loader, ce_criterion, device)

        marker = ""
        if val_metrics["loss"] < best_val_loss:
            best_val_loss = val_metrics["loss"]
            checkpoint = {
                "epoch": epoch,
                "best_val_loss": best_val_loss,
                "val_metrics": val_metrics,
                "max_len": MAX_LEN,
                "model_config": model_config,
                "model_state_dict": model.state_dict(),
            }
            torch.save(checkpoint, BEST_CKPT_PATH)
            marker = " *"

        print(
            f"{epoch:5d} | {tr_loss:7.4f} | {tr_ce:7.4f} | {tr_rl:7.4f} | {tr_acc:6.4f} | "
            f"{val_metrics['loss']:7.4f} | {val_metrics['acc']:6.4f} | {val_metrics['macro_f1']:6.4f} | "
            f"{val_metrics['atk_rec']:6.4f} | {int(val_metrics['fp']):4d} | {int(val_metrics['fn']):4d}{marker}",
            flush=True,
        )

    print(f"[Train] Best validation loss: {best_val_loss:.4f} saved to {BEST_CKPT_PATH}")


if __name__ == "__main__":
    train()
