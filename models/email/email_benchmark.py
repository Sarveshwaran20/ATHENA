"""7-model benchmark and single-email CLI scorer for ATHENA Bastion Email Analysis."""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import pickle
import random
import time
from typing import Any

import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset

from email_baselines import (
    BiGRUClassifier,
    EmbBagMLP,
    fit_sklearn_models,
    rule_predict_batch,
)
from email_data_prep import parse_email_file
from email_model import EmailRiskCNN
from email_vocab import EmailVocab


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "email_dataset.json"
VOCAB_PATH = BASE_DIR / "email_vocab.json"
BEST_CKPT_PATH = BASE_DIR / "email_best.pt"

SEED = 42


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def compute_metrics(
    y_true: list[int],
    y_pred: list[int],
    elapsed_sec: float,
    size_mb: float,
) -> dict[str, float | int]:
    """Compute security and latency metrics on test predictions."""
    acc = accuracy_score(y_true, y_pred)
    macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
    atk_prec = precision_score(y_true, y_pred, pos_label=1, zero_division=0)
    atk_rec = recall_score(y_true, y_pred, pos_label=1, zero_division=0)
    fp = sum(1 for p, y in zip(y_pred, y_true) if p == 1 and y == 0)
    fn = sum(1 for p, y in zip(y_pred, y_true) if p == 0 and y == 1)
    ms_per_mail = (elapsed_sec * 1000.0) / max(1, len(y_true))
    return {
        "Accuracy": float(acc),
        "Macro F1": float(macro_f1),
        "Attack Precision": float(atk_prec),
        "Attack Recall": float(atk_rec),
        "FP": int(fp),
        "FN": int(fn),
        "ms/mail": float(ms_per_mail),
        "MB": float(size_mb),
    }


def torch_model_size_mb(model: nn.Module) -> float:
    """Compute in-memory parameter + buffer size of a PyTorch model in MB."""
    total_bytes = sum(p.numel() * p.element_size() for p in model.parameters())
    total_bytes += sum(b.numel() * b.element_size() for b in model.buffers())
    return total_bytes / (1024.0 * 1024.0)


def train_torch_baseline(
    model: nn.Module,
    x_train: torch.Tensor,
    y_train: torch.Tensor,
    x_val: torch.Tensor,
    y_val: torch.Tensor,
    device: torch.device,
    epochs: int = 8,
    batch_size: int = 64,
    lr: float = 1e-3,
) -> nn.Module:
    """Train a baseline PyTorch classifier from scratch selecting best val-loss weights."""
    model = model.to(device)
    train_loader = DataLoader(TensorDataset(x_train, y_train), batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(TensorDataset(x_val, y_val), batch_size=batch_size, shuffle=False)

    criterion = nn.CrossEntropyLoss()
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)

    best_val_loss = float("inf")
    best_state = copy.deepcopy(model.state_dict())

    for epoch in range(1, epochs + 1):
        model.train()
        for xb, yb in train_loader:
            xb, yb = xb.to(device), yb.to(device)
            optimizer.zero_grad(set_to_none=True)
            logits = model(xb)
            loss = criterion(logits, yb)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()

        model.eval()
        val_loss = 0.0
        n_val = 0
        with torch.no_grad():
            for xb, yb in val_loader:
                xb, yb = xb.to(device), yb.to(device)
                logits = model(xb)
                val_loss += float(criterion(logits, yb).item()) * yb.size(0)
                n_val += yb.size(0)
        avg_val = val_loss / max(1, n_val)
        print(f"  epoch {epoch}/{epochs} val_loss={avg_val:.4f}", flush=True)
        if avg_val < best_val_loss:
            best_val_loss = avg_val
            best_state = copy.deepcopy(model.state_dict())

    model.load_state_dict(best_state)
    model.eval()
    return model


@torch.inference_mode()
def predict_torch_batch(
    model: nn.Module,
    x_tensor: torch.Tensor,
    device: torch.device,
    batch_size: int = 128,
    pad_idx: int = 0,
    bucket_by_length: bool = True,
) -> tuple[list[int], float]:
    """Run timed batch inference on a PyTorch model with optional length bucketing."""
    model.eval()
    n = len(x_tensor)
    if n == 0:
        return [], 0.0

    # Warm up one small batch before timing.
    _ = model(x_tensor[: min(8, n)].to(device))

    if bucket_by_length:
        lengths = (x_tensor != pad_idx).sum(dim=1)
        order = torch.argsort(lengths)
        x_sorted = x_tensor[order]

        t0 = time.perf_counter()
        sorted_preds: list[int] = []
        for start in range(0, n, batch_size):
            xb = x_sorted[start : start + batch_size].to(device)
            logits = model(xb)
            sorted_preds.extend(logits.argmax(dim=1).cpu().tolist())
        elapsed = time.perf_counter() - t0

        preds = [0] * n
        for orig_idx, pred in zip(order.tolist(), sorted_preds):
            preds[orig_idx] = pred
        return preds, elapsed

    loader = DataLoader(TensorDataset(x_tensor), batch_size=batch_size, shuffle=False)
    preds = []
    t0 = time.perf_counter()
    for (xb,) in loader:
        xb = xb.to(device)
        logits = model(xb)
        preds.extend(logits.argmax(dim=1).cpu().tolist())
    elapsed = time.perf_counter() - t0
    return preds, elapsed


def run_benchmark() -> None:
    """Benchmark all 7 models on the email_dataset.json test split."""
    set_seed(SEED)
    if not DATASET_PATH.is_file():
        raise FileNotFoundError(f"Missing {DATASET_PATH}. Run email_data_prep.py first.")
    if not VOCAB_PATH.is_file() or not BEST_CKPT_PATH.is_file():
        raise FileNotFoundError("Missing email_vocab.json or email_best.pt. Run email_train.py first.")

    data = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    train_records = data["train"]
    val_records = data["val"]
    test_records = data["test"]

    train_texts = [r["text"] for r in train_records]
    train_labels = [int(r["label"]) for r in train_records]
    val_texts = [r["text"] for r in val_records]
    val_labels = [int(r["label"]) for r in val_records]
    test_texts = [r["text"] for r in test_records]
    test_labels = [int(r["label"]) for r in test_records]

    vocab = EmailVocab.load(VOCAB_PATH)
    ckpt = torch.load(BEST_CKPT_PATH, map_location="cpu", weights_only=False)
    max_len = int(ckpt.get("max_len", 320))
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    meta = data.get("metadata", {})
    print(
        f"[Benchmark] Dataset total={meta.get('total_deduped', len(train_records) + len(val_records) + len(test_records))} | "
        f"Train={len(train_records)} | Val={len(val_records)} | Test={len(test_records)} "
        f"(benign={test_labels.count(0)}, attack={test_labels.count(1)}) | device={device}",
        flush=True,
    )
    if meta.get("source_counts"):
        print(f"[Benchmark] Sources: {json.dumps(meta['source_counts'])}", flush=True)

    results: dict[str, dict[str, float | int]] = {}

    # 1. Rule & Regex heuristic
    t0 = time.perf_counter()
    rule_preds = rule_predict_batch(test_records)
    t_rule = time.perf_counter() - t0
    results["1_Rule_Regex"] = compute_metrics(test_labels, rule_preds, t_rule, 0.01)

    # 2, 3, 4. TF-IDF + sklearn baselines
    sklearn_models = fit_sklearn_models(train_texts, train_labels, seed=SEED)
    for name, pipe in sklearn_models.items():
        t0 = time.perf_counter()
        preds = [int(x) for x in pipe.predict(test_texts)]
        elapsed = time.perf_counter() - t0
        size_mb = len(pickle.dumps(pipe)) / (1024.0 * 1024.0)
        results[name] = compute_metrics(test_labels, preds, elapsed, size_mb)

    # Encode sequences once for PyTorch baselines & EmailRiskCNN
    x_train = torch.tensor(vocab.encode_batch(train_texts, max_len=max_len), dtype=torch.long)
    y_train = torch.tensor(train_labels, dtype=torch.long)
    x_val = torch.tensor(vocab.encode_batch(val_texts, max_len=max_len), dtype=torch.long)
    y_val = torch.tensor(val_labels, dtype=torch.long)
    x_test = torch.tensor(vocab.encode_batch(test_texts, max_len=max_len), dtype=torch.long)

    # 5. EmbBag_MLP
    print("[Benchmark] Training 5_EmbBag_MLP baseline ...", flush=True)
    embbag = EmbBagMLP(vocab_size=len(vocab), pad_idx=vocab.pad_id)
    embbag = train_torch_baseline(
        embbag, x_train, y_train, x_val, y_val, device=device, epochs=8, batch_size=128, lr=2e-3
    )
    embbag_preds, t_embbag = predict_torch_batch(embbag, x_test, device=device)
    results["5_EmbBag_MLP"] = compute_metrics(
        test_labels, embbag_preds, t_embbag, torch_model_size_mb(embbag)
    )

    # 6. BiGRU_Scratch
    print("[Benchmark] Training 6_BiGRU_Scratch baseline ...", flush=True)
    bigru = BiGRUClassifier(vocab_size=len(vocab), pad_idx=vocab.pad_id)
    bigru = train_torch_baseline(
        bigru, x_train, y_train, x_val, y_val, device=device, epochs=4, batch_size=128, lr=3e-3
    )
    bigru_preds, t_bigru = predict_torch_batch(bigru, x_test, device=device)
    results["6_BiGRU_Scratch"] = compute_metrics(
        test_labels, bigru_preds, t_bigru, torch_model_size_mb(bigru)
    )

    # 7. EmailRiskCNN_Best loaded from email_best.pt
    cnn_cfg = ckpt["model_config"]
    cnn_model = EmailRiskCNN(**cnn_cfg).to(device)
    cnn_model.load_state_dict(ckpt["model_state_dict"])
    cnn_preds, t_cnn = predict_torch_batch(cnn_model, x_test, device=device)
    results["7_EmailRiskCNN_Best"] = compute_metrics(
        test_labels, cnn_preds, t_cnn, torch_model_size_mb(cnn_model)
    )

    print("\n=== ATHENA Bastion Email Analysis — 7-Model Benchmark (Test Split) ===")
    header = (
        f"{'Model':<23} | {'Accuracy':>8} | {'Macro F1':>8} | {'Atk Prec':>8} | "
        f"{'Atk Rec':>8} | {'FP':>5} | {'FN':>5} | {'ms/mail':>8} | {'MB':>7}"
    )
    print(header)
    print("-" * len(header))
    for model_name in [
        "1_Rule_Regex",
        "2_TFIDF_LogReg",
        "3_TFIDF_LinearSVC",
        "4_TFIDF_MultinomialNB",
        "5_EmbBag_MLP",
        "6_BiGRU_Scratch",
        "7_EmailRiskCNN_Best",
    ]:
        m = results[model_name]
        print(
            f"{model_name:<23} | {m['Accuracy']:8.4f} | {m['Macro F1']:8.4f} | "
            f"{m['Attack Precision']:8.4f} | {m['Attack Recall']:8.4f} | "
            f"{m['FP']:5d} | {m['FN']:5d} | {m['ms/mail']:8.4f} | {m['MB']:7.2f}"
        )


def score_single_file(file_path: Path) -> None:
    """Score a single .eml or .txt file using EmailRiskCNN (email_best.pt) and rule heuristics."""
    if not file_path.is_file():
        raise FileNotFoundError(f"Email file not found: {file_path}")
    if not VOCAB_PATH.is_file() or not BEST_CKPT_PATH.is_file():
        raise FileNotFoundError("Missing email_vocab.json or email_best.pt. Run email_train.py first.")

    parsed = parse_email_file(file_path)
    vocab = EmailVocab.load(VOCAB_PATH)
    ckpt = torch.load(BEST_CKPT_PATH, map_location="cpu", weights_only=False)
    max_len = int(ckpt.get("max_len", 320))

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = EmailRiskCNN(**ckpt["model_config"]).to(device)
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()

    tokens_len = len(vocab.tokenize(parsed["text"]))
    eff_len = max(5, min(max_len, tokens_len))
    x = torch.tensor([vocab.encode(parsed["text"], max_len=eff_len)], dtype=torch.long, device=device)
    # Warmup / inference timing
    with torch.inference_mode():
        t0 = time.perf_counter()
        logits = model(x)
        probs = F.softmax(logits, dim=-1)[0].cpu().tolist()
        latency_ms = (time.perf_counter() - t0) * 1000.0

    attack_prob = float(probs[1])
    pred_label = 1 if attack_prob >= 0.5 else 0
    rule_pred = rule_predict_batch([parsed])[0]

    print(f"File: {file_path}")
    print(f"From: {parsed['from_addr'] or '(none)'}")
    print(f"Reply-To: {parsed['reply_to'] or '(none)'}")
    print(f"Return-Path: {parsed['return_path'] or '(none)'}")
    print(f"Subject: {parsed['subject'] or '(none)'}")
    print(f"Signals: {json.dumps(parsed['signals'])}")
    print(f"Rule Heuristic: {'ATTACK' if rule_pred == 1 else 'BENIGN'}")
    print(
        f"EmailRiskCNN Prediction: {'ATTACK (phishing/injection)' if pred_label == 1 else 'BENIGN'} "
        f"| attack_prob={attack_prob:.4f} | benign_prob={probs[0]:.4f} | latency={latency_ms:.2f} ms"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="ATHENA Bastion Email Analysis benchmark & CLI scorer.")
    parser.add_argument("email_path", nargs="?", help="Optional path to a .eml or .txt file to score.")
    parser.add_argument("--file", dest="file_flag", help="Optional path to a .eml or .txt file to score.")
    args = parser.parse_args()

    target = args.file_flag or args.email_path
    if target:
        score_single_file(Path(target))
    else:
        run_benchmark()


if __name__ == "__main__":
    main()
