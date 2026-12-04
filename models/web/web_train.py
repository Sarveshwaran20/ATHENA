"""Hybrid Supervised (CrossEntropy) + RL (REINFORCE) trainer for WebRiskCNN."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from torch.utils.data import DataLoader, Dataset

from web_model import WebRiskCNN
from web_vocab import WebVocab

ROOT_DIR = Path(__file__).resolve().parent
DATASET_PATH = ROOT_DIR / "web_dataset.json"
VOCAB_PATH = ROOT_DIR / "web_vocab.json"
BEST_MODEL_PATH = ROOT_DIR / "web_best.pt"

SEED = 42
REWARD_TP_TN = 1.0
REWARD_FN = -2.5
REWARD_FP = -1.0


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


class EncodedWebDataset(Dataset):
    """Dataset of pre-tokenized variable-length webpage token sequences."""

    def __init__(self, sequences: list[list[int]], labels: list[int]) -> None:
        self.sequences = sequences
        self.labels = labels

    def __len__(self) -> int:
        return len(self.sequences)

    def __getitem__(self, idx: int) -> tuple[list[int], int]:
        return self.sequences[idx], self.labels[idx]


def make_collate_fn(pad_id: int, min_len: int = 8):
    def collate(batch: list[tuple[list[int], int]]) -> tuple[torch.Tensor, torch.Tensor]:
        seqs, lbls = zip(*batch)
        max_b = max(min_len, max(len(s) for s in seqs))
        padded = [s + [pad_id] * (max_b - len(s)) for s in seqs]
        return torch.tensor(padded, dtype=torch.long), torch.tensor(lbls, dtype=torch.long)

    return collate


def compute_security_rewards(actions: torch.Tensor, labels: torch.Tensor) -> torch.Tensor:
    """Asymmetric security rewards: +1.0 TP/TN, -2.5 FN (missed attack), -1.0 FP."""
    return torch.where(
        actions == labels,
        torch.full_like(actions, REWARD_TP_TN, dtype=torch.float32),
        torch.where(
            labels == 1,
            torch.full_like(actions, REWARD_FN, dtype=torch.float32),
            torch.full_like(actions, REWARD_FP, dtype=torch.float32),
        ),
    )


@torch.no_grad()
def evaluate(
    model: WebRiskCNN,
    loader: DataLoader,
    device: torch.device,
) -> dict[str, float]:
    model.eval()
    total_loss = 0.0
    total_count = 0
    all_preds: list[int] = []
    all_labels: list[int] = []

    for x, y in loader:
        x = x.to(device)
        y = y.to(device)
        logits = model(x)
        loss = F.cross_entropy(logits, y, reduction="sum")
        total_loss += float(loss.item())
        total_count += y.size(0)
        preds = logits.argmax(dim=-1)
        all_preds.extend(preds.cpu().tolist())
        all_labels.extend(y.cpu().tolist())

    mean_loss = total_loss / max(total_count, 1)
    y_true = np.array(all_labels)
    y_pred = np.array(all_preds)
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    rewards = compute_security_rewards(
        torch.tensor(all_preds, dtype=torch.long),
        torch.tensor(all_labels, dtype=torch.long),
    )
    return {
        "val_loss": mean_loss,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "precision": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "fp": fp,
        "fn": fn,
        "avg_reward": float(rewards.mean().item()),
    }


def train(
    dataset_path: Path = DATASET_PATH,
    vocab_path: Path = VOCAB_PATH,
    best_model_path: Path = BEST_MODEL_PATH,
    epochs: int = 10,
    batch_size: int = 128,
    lr: float = 9e-4,
    weight_decay: float = 2e-4,
    rl_weight: float = 0.30,
    grad_clip: float = 1.0,
) -> dict[str, Any]:
    set_seed(SEED)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    splits = json.loads(dataset_path.read_text(encoding="utf-8"))
    train_rows = splits["train"]
    val_rows = splits["val"]

    train_texts = [r["text"] for r in train_rows]
    train_labels = [int(r["label"]) for r in train_rows]
    val_texts = [r["text"] for r in val_rows]
    val_labels = [int(r["label"]) for r in val_rows]

    # Build vocab strictly from training split
    vocab = WebVocab.build(train_texts, max_vocab=25000, min_freq=2, max_len=448)
    vocab.save(vocab_path)
    print(f"[web_train] Built WebVocab strictly on train split: size={len(vocab)} -> {vocab_path.name}")

    train_seqs = [vocab.encode(t, pad=False) for t in train_texts]
    val_seqs = [vocab.encode(t, pad=False) for t in val_texts]

    collate_fn = make_collate_fn(vocab.pad_id)
    train_loader = DataLoader(
        EncodedWebDataset(train_seqs, train_labels),
        batch_size=batch_size,
        shuffle=True,
        collate_fn=collate_fn,
    )
    val_loader = DataLoader(
        EncodedWebDataset(val_seqs, val_labels),
        batch_size=128,
        shuffle=False,
        collate_fn=collate_fn,
    )

    model = WebRiskCNN(
        vocab_size=len(vocab),
        embed_dim=80,
        num_filters=96,
        kernel_sizes=(2, 3, 5),
        hidden_dim=96,
        dropout=0.35,
        num_classes=2,
        pad_idx=vocab.pad_id,
        max_len=vocab.max_len,
    ).to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-4)

    best_val_loss = float("inf")
    best_epoch = -1
    best_metrics: dict[str, float] = {}

    print(
        f"[web_train] Training WebRiskCNN from scratch on {device} "
        f"(params={sum(p.numel() for p in model.parameters()):,}, epochs={epochs}, rl_weight={rl_weight})"
    )

    for epoch in range(1, epochs + 1):
        model.train()
        sum_total_loss = 0.0
        sum_ce_loss = 0.0
        sum_rl_loss = 0.0
        sum_reward = 0.0
        steps = 0

        for x, y in train_loader:
            x = x.to(device)
            y = y.to(device)

            optimizer.zero_grad(set_to_none=True)
            logits = model(x)

            ce_loss = F.cross_entropy(logits, y)
            dist = torch.distributions.Categorical(logits=logits)
            actions = dist.sample()
            rewards = compute_security_rewards(actions, y)
            advantage = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-8)
            rl_loss = -(dist.log_prob(actions) * advantage.detach()).mean()

            loss = ce_loss + rl_weight * rl_loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=grad_clip)
            optimizer.step()

            sum_total_loss += float(loss.item())
            sum_ce_loss += float(ce_loss.item())
            sum_rl_loss += float(rl_loss.item())
            sum_reward += float(rewards.mean().item())
            steps += 1

        scheduler.step()
        val_metrics = evaluate(model, val_loader, device)

        marker = ""
        if val_metrics["val_loss"] < best_val_loss:
            best_val_loss = val_metrics["val_loss"]
            best_epoch = epoch
            best_metrics = dict(val_metrics)
            torch.save(
                {
                    "model_state_dict": model.state_dict(),
                    "model_config": model.config,
                    "best_epoch": best_epoch,
                    "best_val_loss": best_val_loss,
                    "val_metrics": best_metrics,
                },
                best_model_path,
            )
            marker = " *BEST*"

        print(
            f"Epoch {epoch:02d}/{epochs:02d} | "
            f"train_loss={sum_total_loss/steps:.4f} (ce={sum_ce_loss/steps:.4f}, "
            f"rl={sum_rl_loss/steps:+.4f}, rew={sum_reward/steps:+.3f}) | "
            f"val_loss={val_metrics['val_loss']:.4f} acc={val_metrics['accuracy']:.4f} "
            f"f1={val_metrics['macro_f1']:.4f} prec={val_metrics['precision']:.4f} "
            f"rec={val_metrics['recall']:.4f} fp={val_metrics['fp']} fn={val_metrics['fn']}{marker}"
        )

    print(
        f"[web_train] Saved best checkpoint (epoch {best_epoch}, val_loss={best_val_loss:.4f}) "
        f"-> {best_model_path.name}"
    )
    return {"best_epoch": best_epoch, "best_val_loss": best_val_loss, "val_metrics": best_metrics}


if __name__ == "__main__":
    train()
