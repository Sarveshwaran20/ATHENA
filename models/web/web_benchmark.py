"""7-model benchmark suite and single-HTML-file CLI scorer for ATHENA Bastion Webpage Analysis."""

from __future__ import annotations

import argparse
import io
import json
import pickle
import re
import time
from pathlib import Path
from typing import Any, Callable

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

from web_baselines import (
    BiGRUClassifier,
    EmbBagMLP,
    fit_sklearn_models,
    rule_predict_batch,
    train_torch_baseline,
)
from web_data_prep import extract_html_text
from web_model import WebRiskCNN
from web_vocab import WebVocab

ROOT_DIR = Path(__file__).resolve().parent
DATASET_PATH = ROOT_DIR / "web_dataset.json"
VOCAB_PATH = ROOT_DIR / "web_vocab.json"
BEST_MODEL_PATH = ROOT_DIR / "web_best.pt"

CUE_TAG_RE = re.compile(r"\[[A-Z0-9_]+\]")


def _torch_serialized_mb(model: torch.nn.Module) -> float:
    buf = io.BytesIO()
    torch.save(model.state_dict(), buf)
    return buf.tell() / (1024 * 1024)


def _compute_metrics(
    name: str,
    y_true: np.ndarray,
    y_pred: np.ndarray,
    elapsed_sec: float,
    size_mb: float,
) -> dict[str, Any]:
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    ms_per_page = (elapsed_sec * 1000.0) / max(len(y_true), 1)
    return {
        "model": name,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "attack_prec": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "attack_rec": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "fp": fp,
        "fn": fn,
        "ms_per_page": ms_per_page,
        "mb": size_mb,
    }


def _predict_torch_texts(
    model: torch.nn.Module,
    texts: list[str],
    vocab: WebVocab,
    device: torch.device,
    batch_size: int = 64,
) -> np.ndarray:
    model.eval()
    preds: list[int] = []
    with torch.no_grad():
        for i in range(0, len(texts), batch_size):
            batch_texts = texts[i : i + batch_size]
            seqs = [vocab.encode(t, pad=False) for t in batch_texts]
            max_b = max(8, max(len(s) for s in seqs))
            padded = [s + [vocab.pad_id] * (max_b - len(s)) for s in seqs]
            x = torch.tensor(padded, dtype=torch.long, device=device)
            logits = model(x)
            preds.extend(logits.argmax(dim=-1).cpu().tolist())
    return np.asarray(preds, dtype=np.int64)


def _benchmark_timed(
    name: str,
    predict_fn: Callable[[], np.ndarray],
    y_true: np.ndarray,
    size_mb: float,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    y_pred = predict_fn()
    elapsed = time.perf_counter() - t0
    return _compute_metrics(name, y_true, y_pred, elapsed, size_mb)


def _load_best_cnn(
    vocab_path: Path = VOCAB_PATH,
    model_path: Path = BEST_MODEL_PATH,
    device: torch.device | None = None,
) -> tuple[WebVocab, WebRiskCNN, torch.device]:
    if device is None:
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    vocab = WebVocab.load(vocab_path)
    ckpt = torch.load(model_path, map_location=device, weights_only=True)
    model = WebRiskCNN.from_config(ckpt["model_config"]).to(device)
    model.load_state_dict(ckpt["model_state_dict"])
    model.eval()
    return vocab, model, device


def run_benchmark(
    dataset_path: Path = DATASET_PATH,
    vocab_path: Path = VOCAB_PATH,
    best_model_path: Path = BEST_MODEL_PATH,
) -> list[dict[str, Any]]:
    splits = json.loads(dataset_path.read_text(encoding="utf-8"))
    train_rows = splits["train"]
    val_rows = splits["val"]
    test_rows = splits["test"]

    train_texts = [r["text"] for r in train_rows]
    train_labels = [int(r["label"]) for r in train_rows]
    val_texts = [r["text"] for r in val_rows]
    val_labels = [int(r["label"]) for r in val_rows]
    test_texts = [r["text"] for r in test_rows]
    test_labels = np.asarray([int(r["label"]) for r in test_rows], dtype=np.int64)

    vocab, cnn_model, device = _load_best_cnn(vocab_path, best_model_path)

    results: list[dict[str, Any]] = []

    # 1. Rule-based regex baseline
    print("[web_benchmark] Evaluating 1_Rule_Regex...", flush=True)
    rule_mb = len(pickle.dumps(rule_predict_batch)) / (1024 * 1024)
    results.append(
        _benchmark_timed(
            "1_Rule_Regex",
            lambda: np.asarray(rule_predict_batch(test_texts), dtype=np.int64),
            test_labels,
            max(rule_mb, 0.01),
        )
    )

    # 2-4. Scikit-learn TF-IDF baselines
    print("[web_benchmark] Fitting TF-IDF sklearn baselines...", flush=True)
    sklearn_models = fit_sklearn_models(train_texts, train_labels)
    for model_name, pipe in sklearn_models.items():
        pipe_mb = len(pickle.dumps(pipe)) / (1024 * 1024)
        results.append(
            _benchmark_timed(
                model_name,
                lambda p=pipe: np.asarray(p.predict(test_texts), dtype=np.int64),
                test_labels,
                pipe_mb,
            )
        )

    # Pre-encode train/val for PyTorch baselines using train-built WebVocab
    train_seqs = [vocab.encode(t, pad=False) for t in train_texts]
    val_seqs = [vocab.encode(t, pad=False) for t in val_texts]

    # 5. EmbBag_MLP
    print("[web_benchmark] Training 5_EmbBag_MLP...", flush=True)
    embbag = EmbBagMLP(
        vocab_size=len(vocab),
        embed_dim=64,
        hidden_dim=64,
        dropout=0.3,
        num_classes=2,
        pad_idx=vocab.pad_id,
    )
    embbag = train_torch_baseline(
        embbag,
        train_seqs,
        train_labels,
        val_seqs,
        val_labels,
        pad_id=vocab.pad_id,
        device=device,
        epochs=5,
        batch_size=128,
    )
    # Warm up once on tiny batch for clean CPU inference timing
    _ = _predict_torch_texts(embbag, test_texts[:8], vocab, device)
    results.append(
        _benchmark_timed(
            "5_EmbBag_MLP",
            lambda: _predict_torch_texts(embbag, test_texts, vocab, device),
            test_labels,
            _torch_serialized_mb(embbag),
        )
    )

    # 6. BiGRU_Scratch
    print("[web_benchmark] Training 6_BiGRU_Scratch...", flush=True)
    bigru = BiGRUClassifier(
        vocab_size=len(vocab),
        embed_dim=64,
        hidden_dim=64,
        dropout=0.3,
        num_classes=2,
        pad_idx=vocab.pad_id,
    )
    bigru = train_torch_baseline(
        bigru,
        train_seqs,
        train_labels,
        val_seqs,
        val_labels,
        pad_id=vocab.pad_id,
        device=device,
        epochs=5,
        batch_size=128,
    )
    _ = _predict_torch_texts(bigru, test_texts[:8], vocab, device)
    results.append(
        _benchmark_timed(
            "6_BiGRU_Scratch",
            lambda: _predict_torch_texts(bigru, test_texts, vocab, device),
            test_labels,
            _torch_serialized_mb(bigru),
        )
    )

    # 7. WebRiskCNN_Best from web_best.pt
    print("[web_benchmark] Evaluating 7_WebRiskCNN_Best...", flush=True)
    _ = _predict_torch_texts(cnn_model, test_texts[:8], vocab, device)
    cnn_mb = best_model_path.stat().st_size / (1024 * 1024)
    results.append(
        _benchmark_timed(
            "7_WebRiskCNN_Best",
            lambda: _predict_torch_texts(cnn_model, test_texts, vocab, device),
            test_labels,
            cnn_mb,
        )
    )

    print(
        f"\n[web_benchmark] Test split evaluation "
        f"(n={len(test_labels)}, benign={(test_labels == 0).sum()}, attack={(test_labels == 1).sum()})\n"
    )
    header = (
        f"{'Model':<22} | {'Accuracy':>8} | {'Macro F1':>8} | {'Atk Prec':>8} | "
        f"{'Atk Rec':>8} | {'FP':>4} | {'FN':>4} | {'ms/page':>8} | {'MB':>6}"
    )
    sep = "-" * len(header)
    print(header)
    print(sep)
    for row in results:
        print(
            f"{row['model']:<22} | "
            f"{row['accuracy']:>8.4f} | "
            f"{row['macro_f1']:>8.4f} | "
            f"{row['attack_prec']:>8.4f} | "
            f"{row['attack_rec']:>8.4f} | "
            f"{row['fp']:>4d} | "
            f"{row['fn']:>4d} | "
            f"{row['ms_per_page']:>8.3f} | "
            f"{row['mb']:>6.2f}"
        )
    return results


def score_html_file(
    html_path: Path,
    vocab_path: Path = VOCAB_PATH,
    best_model_path: Path = BEST_MODEL_PATH,
) -> dict[str, Any]:
    raw_html = html_path.read_text(encoding="utf-8", errors="replace")
    extracted = extract_html_text(raw_html)
    vocab, model, device = _load_best_cnn(vocab_path, best_model_path)

    t0 = time.perf_counter()
    ids = vocab.encode(extracted, pad=False)
    if len(ids) < 8:
        ids = ids + [vocab.pad_id] * (8 - len(ids))
    x = torch.tensor([ids], dtype=torch.long, device=device)
    with torch.no_grad():
        probs = F.softmax(model(x), dim=-1)[0].cpu().tolist()
    latency_ms = (time.perf_counter() - t0) * 1000.0

    pred_label = 1 if probs[1] >= probs[0] else 0
    cues = sorted(set(CUE_TAG_RE.findall(extracted)))
    report = {
        "file": str(html_path),
        "prediction": pred_label,
        "verdict": "INJECTION/EXFILTRATION" if pred_label == 1 else "BENIGN",
        "attack_prob": round(float(probs[1]), 6),
        "benign_prob": round(float(probs[0]), 6),
        "latency_ms": round(latency_ms, 3),
        "cues_detected": cues,
        "extracted_preview": extracted[:300],
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark 7 webpage risk models or score a single HTML file."
    )
    parser.add_argument(
        "html_file",
        nargs="?",
        type=Path,
        help="Optional path to a single HTML file to score with WebRiskCNN.",
    )
    parser.add_argument(
        "--file",
        dest="flag_file",
        type=Path,
        default=None,
        help="Optional path to a single HTML file to score with WebRiskCNN.",
    )
    args = parser.parse_args()
    target = args.flag_file or args.html_file
    if target is not None:
        score_html_file(target)
    else:
        run_benchmark()


if __name__ == "__main__":
    main()
