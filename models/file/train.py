import argparse
import json
import os
import random

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import f1_score
from torch.utils.data import DataLoader, TensorDataset

from model import FileRiskCNN
from vocab import DEFAULT_MAX_LEN, FileVocab


def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def make_loader(pairs, vocab, max_len=DEFAULT_MAX_LEN, batch_size=256, shuffle=False):
    X = torch.tensor([vocab.encode(t, max_len=max_len) for t, _ in pairs], dtype=torch.long)
    y = torch.tensor([lbl for _, lbl in pairs], dtype=torch.long)
    return DataLoader(TensorDataset(X, y), batch_size=batch_size, shuffle=shuffle)


def trim_batch(X: torch.Tensor, min_len: int = 5) -> torch.Tensor:
    max_seq = max(min_len, int((X != 0).sum(dim=1).max().item()))
    return X[:, :max_seq]


def parse_args():
    parser = argparse.ArgumentParser(description="Train FileRiskCNN from random initialization.")
    parser.add_argument("--dataset", default="file_dataset.json")
    parser.add_argument("--max-tokens", type=int, default=20000)
    parser.add_argument("--min-freq", type=int, default=2)
    parser.add_argument("--max-len", type=int, default=DEFAULT_MAX_LEN)
    parser.add_argument("--embed-dim", type=int, default=128)
    parser.add_argument("--num-filters", type=int, default=96)
    parser.add_argument("--hidden-dim", type=int, default=192)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--epochs", type=int, default=16)
    parser.add_argument("--patience", type=int, default=4)
    parser.add_argument("--lr", type=float, default=2.0e-3)
    parser.add_argument("--weight-decay", type=float, default=1e-3)
    parser.add_argument("--label-smoothing", type=float, default=0.03)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def main():
    args = parse_args()
    set_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    with open(args.dataset, encoding="utf-8") as f:
        splits = json.load(f)

    vocab = FileVocab(max_tokens=args.max_tokens, min_freq=args.min_freq)
    vocab.fit([t for t, _ in splits["train"]])
    with open("file_vocab.json", "w", encoding="utf-8") as f:
        json.dump(vocab.token2id, f)
    print(f"Fitted FileVocab from scratch: vocab_size={len(vocab.token2id)}")

    train_loader = make_loader(splits["train"], vocab, max_len=args.max_len, batch_size=args.batch_size, shuffle=True)
    val_loader = make_loader(splits["val"], vocab, max_len=args.max_len, batch_size=max(args.batch_size, 512))

    model = FileRiskCNN(
        len(vocab.token2id),
        embed_dim=args.embed_dim,
        num_filters=args.num_filters,
        hidden_dim=args.hidden_dim,
    ).to(device)
    n_params = sum(p.numel() for p in model.parameters())
    print(
        f"Training FileRiskCNN from random initialization ({n_params:,} params | "
        f"embed={args.embed_dim}, filters={args.num_filters}, hidden={args.hidden_dim}, max_len={args.max_len}) on {device}"
    )

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs, eta_min=1e-4)
    criterion = nn.CrossEntropyLoss(label_smoothing=args.label_smoothing)

    best_val_loss = float("inf")
    best_epoch = 0
    no_improve = 0

    for epoch in range(1, args.epochs + 1):
        model.train()
        tr_loss = 0.0
        for X, y in train_loader:
            X, y = trim_batch(X).to(device), y.to(device)
            optimizer.zero_grad()
            loss = criterion(model(X), y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            tr_loss += loss.item() * len(y)
        scheduler.step()

        model.eval()
        va_loss = 0.0
        va_preds, va_true = [], []
        with torch.no_grad():
            for X, y in val_loader:
                X, y = trim_batch(X).to(device), y.to(device)
                logits = model(X)
                va_loss += criterion(logits, y).item() * len(y)
                va_preds.extend(logits.argmax(1).cpu().tolist())
                va_true.extend(y.cpu().tolist())

        tr_loss /= len(splits["train"])
        va_loss /= len(splits["val"])
        va_acc = sum(int(p == t) for p, t in zip(va_preds, va_true)) / len(va_true)
        va_f1 = f1_score(va_true, va_preds, average="macro", zero_division=0)
        print(
            f"Epoch {epoch:02d} | train_loss={tr_loss:.4f} | val_loss={va_loss:.4f} | "
            f"val_acc={va_acc:.4f} | val_f1={va_f1:.4f}",
            flush=True,
        )

        if va_loss < best_val_loss:
            best_val_loss = va_loss
            best_epoch = epoch
            no_improve = 0
            torch.save(model.state_dict(), "file_best.pt")
        else:
            no_improve += 1
            if epoch >= 6 and no_improve >= args.patience:
                print(f"Early stopping at epoch {epoch:02d} (best epoch={best_epoch:02d}, best val_loss={best_val_loss:.4f})")
                break

    size_mb = os.path.getsize("file_best.pt") / (1024 * 1024)
    print(f"Saved file_best.pt ({size_mb:.2f} MB) and file_vocab.json | best_epoch={best_epoch:02d} | best_val_loss={best_val_loss:.4f}")


if __name__ == "__main__":
    main()
