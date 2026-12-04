import argparse
import copy
import io
import json
import os
import pickle
import random
import time

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from data_prep import extract_text_from_file
from model import FileRiskCNN
from vocab import DEFAULT_MAX_LEN, FileVocab

LABELS = ["BENIGN_FILE", "POISONED_OR_EXFIL"]


def load_file_risk_cnn(ckpt_path: str, vocab_size: int, device: torch.device) -> FileRiskCNN:
    """Load FileRiskCNN while auto-inferring architecture dimensions from checkpoint weights."""
    state = torch.load(ckpt_path, map_location=device, weights_only=True)
    embed_dim = state["embedding.weight"].shape[1]
    num_filters = state["convs.0.weight"].shape[0]
    hidden_dim = state["classifier.1.weight"].shape[0]
    cnn = FileRiskCNN(
        vocab_size=vocab_size,
        embed_dim=embed_dim,
        num_filters=num_filters,
        hidden_dim=hidden_dim,
    ).to(device)
    cnn.load_state_dict(state)
    cnn.eval()
    return cnn


def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def torch_state_mb(model: nn.Module) -> float:
    buf = io.BytesIO()
    torch.save(model.state_dict(), buf)
    return buf.tell() / (1024 * 1024)


def make_bucketed_batches(X: torch.Tensor, y: torch.Tensor, batch_size: int = 256) -> list[tuple[torch.Tensor, torch.Tensor]]:
    """Group similar-length sequences so RNNs and Transformers skip excess padding."""
    lens = (X != 0).sum(dim=1).clamp(min=1)
    jitter = torch.randint(0, 16, lens.shape)
    order = torch.argsort(lens + jitter)
    batches = []
    for start in range(0, len(order), batch_size):
        idx = order[start : start + batch_size]
        max_seq = max(5, int(lens[idx].max().item()))
        batches.append((X[idx, :max_seq], y[idx]))
    return batches


def train_torch_baseline(
    name: str,
    net: nn.Module,
    X_tr: torch.Tensor,
    y_tr: torch.Tensor,
    X_va: torch.Tensor,
    y_va: torch.Tensor,
    device: torch.device,
    epochs: int = 5,
    patience: int = 2,
    batch_size: int = 256,
) -> nn.Module:
    """Train a baseline PyTorch architecture from random init and keep best val_loss weights."""
    tr_batches = make_bucketed_batches(X_tr, y_tr, batch_size=batch_size)
    va_batches = make_bucketed_batches(X_va, y_va, batch_size=512)

    opt = torch.optim.AdamW(net.parameters(), lr=2.5e-3, weight_decay=5e-4)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs, eta_min=2e-4)
    crit = nn.CrossEntropyLoss()

    best_val_loss = float("inf")
    best_state = copy.deepcopy(net.state_dict())
    no_improve = 0

    for epoch in range(1, epochs + 1):
        net.train()
        random.shuffle(tr_batches)
        for bx, by in tr_batches:
            bx, by = bx.to(device), by.to(device)
            opt.zero_grad()
            loss = crit(net(bx), by)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
        sched.step()

        net.eval()
        va_loss = 0.0
        with torch.no_grad():
            for bx, by in va_batches:
                bx, by = bx.to(device), by.to(device)
                va_loss += crit(net(bx), by).item() * len(by)
        va_loss /= len(y_va)
        print(f"  [{name}] epoch {epoch:02d}/{epochs} | val_loss={va_loss:.4f}", flush=True)

        if va_loss < best_val_loss:
            best_val_loss = va_loss
            best_state = copy.deepcopy(net.state_dict())
            no_improve = 0
        else:
            no_improve += 1
            if epoch >= 3 and no_improve >= patience:
                break

    net.load_state_dict(best_state)
    net.eval()
    return net


def predict_torch_batched(net: nn.Module, X_te: torch.Tensor, device: torch.device, batch_size: int = 256) -> tuple[list[int], float]:
    loader = DataLoader(TensorDataset(X_te), batch_size=batch_size)
    preds = []
    t0 = time.perf_counter()
    with torch.no_grad():
        for (bx,) in loader:
            max_seq = max(5, int((bx != 0).sum(dim=1).max().item()))
            preds.extend(net(bx[:, :max_seq].to(device)).argmax(1).cpu().tolist())
    ms_per_file = (time.perf_counter() - t0) * 1000.0 / len(X_te)
    return preds, ms_per_file


def eval_preds(y_true: list[int], y_pred: list[int]):
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

    acc = accuracy_score(y_true, y_pred)
    f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
    prec_atk = precision_score(y_true, y_pred, pos_label=1, zero_division=0)
    rec_atk = recall_score(y_true, y_pred, pos_label=1, zero_division=0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    return acc, f1, prec_atk, rec_atk, fp, fn


def run_benchmark(fast: bool = False, max_len: int = DEFAULT_MAX_LEN):
    from baselines import (
        BiGRUClassifier,
        BiLSTMAttnClassifier,
        EmbBagMLP,
        RULE_PATTERN,
        TinyTransformerClassifier,
        fit_sklearn_models,
        rule_predict_batch,
    )

    set_seed(42)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    with open("file_dataset.json", encoding="utf-8") as f:
        splits = json.load(f)

    vocab = FileVocab()
    with open("file_vocab.json", encoding="utf-8") as f:
        vocab.token2id = json.load(f)
    vocab_size = len(vocab.token2id)

    tr_texts = [t for t, _ in splits["train"]]
    tr_labels = [y for _, y in splits["train"]]
    va_texts = [t for t, _ in splits["val"]]
    va_labels = [y for _, y in splits["val"]]
    te_texts = [t for t, _ in splits["test"]]
    te_labels = [y for _, y in splits["test"]]

    X_te_t = torch.tensor([vocab.encode(t, max_len=max_len) for t in te_texts], dtype=torch.long)

    results = []

    # 1. Rule regex baseline
    t0 = time.perf_counter()
    p1 = rule_predict_batch(te_texts)
    ms1 = (time.perf_counter() - t0) * 1000.0 / len(te_texts)
    rule_mb = max(0.01, len(RULE_PATTERN.pattern.encode("utf-8")) / (1024 * 1024))
    results.append(("1_Rule_Regex", *eval_preds(te_labels, p1), ms1, rule_mb))

    # 2-6. Classical sklearn models trained from scratch
    print("Training classical sklearn models from scratch...", flush=True)
    sk_models = fit_sklearn_models(tr_texts, tr_labels)
    for name, (vec, clf) in sk_models.items():
        t0 = time.perf_counter()
        X_te_vec = vec.transform(te_texts)
        preds = clf.predict(X_te_vec).tolist()
        ms = (time.perf_counter() - t0) * 1000.0 / len(te_texts)
        mb = len(pickle.dumps((vec, clf))) / (1024 * 1024)
        results.append((name, *eval_preds(te_labels, preds), ms, mb))

    # 7-10. Neural baselines (skipped when --fast is passed for sub-10s benchmark checks)
    if not fast:
        X_tr_t = torch.tensor([vocab.encode(t, max_len=max_len) for t in tr_texts], dtype=torch.long)
        y_tr_t = torch.tensor(tr_labels, dtype=torch.long)
        X_va_t = torch.tensor([vocab.encode(t, max_len=max_len) for t in va_texts], dtype=torch.long)
        y_va_t = torch.tensor(va_labels, dtype=torch.long)

        neural_specs = [
            ("7_EmbBag_MLP", lambda: EmbBagMLP(vocab_size)),
            ("8_BiGRU_Scratch", lambda: BiGRUClassifier(vocab_size)),
            ("9_BiLSTM_Attn", lambda: BiLSTMAttnClassifier(vocab_size)),
            ("10_Transformer_Scratch", lambda: TinyTransformerClassifier(vocab_size, max_len=max_len)),
        ]
        for name, ctor in neural_specs:
            print(f"Training {name} from random initialization...", flush=True)
            set_seed(42)
            net = train_torch_baseline(name, ctor().to(device), X_tr_t, y_tr_t, X_va_t, y_va_t, device)
            preds, ms = predict_torch_batched(net, X_te_t, device)
            results.append((name, *eval_preds(te_labels, preds), ms, torch_state_mb(net)))

    # 11-12. Main FileRiskCNN (file_best.pt) and Hybrid SL+RL FileRiskCNN (file_hybrid_best.pt)
    checkpoints = [
        ("11_FileRiskCNN_Best", "file_best.pt"),
        ("12_FileRiskCNN_Hybrid", "file_hybrid_best.pt"),
    ]
    for ckpt_name, ckpt_path in checkpoints:
        if not os.path.exists(ckpt_path):
            continue
        cnn = load_file_risk_cnn(ckpt_path, vocab_size, device)
        p_cnn, ms_cnn = predict_torch_batched(cnn, X_te_t, device)
        cnn_mb = os.path.getsize(ckpt_path) / (1024 * 1024)
        results.append((ckpt_name, *eval_preds(te_labels, p_cnn), ms_cnn, cnn_mb))

    print()
    header = f"{'Model':<24} {'Acc':>7} {'MacroF1':>8} {'AtkPrec':>8} {'AtkRec':>8} {'FP':>5} {'FN':>5} {'ms/file':>9} {'MB':>7}"
    print(header)
    print("-" * len(header))
    for name, acc, f1, prec, rec, fp, fn, ms, mb in results:
        print(f"{name:<24} {acc:>7.4f} {f1:>8.4f} {prec:>8.4f} {rec:>8.4f} {fp:>5d} {fn:>5d} {ms:>9.4f} {mb:>7.2f}")


def score_files(paths: list[str], ckpt_path: str | None = None, max_len: int = DEFAULT_MAX_LEN):
    device = torch.device("cpu")
    vocab = FileVocab()
    with open("file_vocab.json", encoding="utf-8") as f:
        vocab.token2id = json.load(f)
    if ckpt_path is None:
        ckpt_path = "file_best.pt" if os.path.exists("file_best.pt") else "file_hybrid_best.pt"
    model = load_file_risk_cnn(ckpt_path, len(vocab.token2id), device)

    for path in paths:
        t0 = time.perf_counter()
        cleaned = extract_text_from_file(path)
        ids = vocab.encode(cleaned, max_len=max_len)
        non_pad = max(5, sum(1 for tok_id in ids if tok_id != 0))
        x = torch.tensor([ids[:non_pad]], dtype=torch.long)
        with torch.no_grad():
            probs = torch.softmax(model(x), dim=1)[0]
        ms = (time.perf_counter() - t0) * 1000.0
        risk_score = float(probs[1].item())
        pred_idx = int(probs.argmax().item())
        print(f"{path} ({ckpt_path}) -> {LABELS[pred_idx]} (risk={risk_score:.3f}, {ms:.2f} ms)")


def parse_args():
    parser = argparse.ArgumentParser(description="Benchmark file risk models or score files directly.")
    parser.add_argument("files", nargs="*", help="Optional file path(s) to score with FileRiskCNN.")
    parser.add_argument("--ckpt", default=None, help="Optional checkpoint path for single-file scoring.")
    parser.add_argument("--max-len", type=int, default=DEFAULT_MAX_LEN, help="Max token length for encoding.")
    parser.add_argument("--fast", action="store_true", help="Benchmark rule + sklearn + FileRiskCNN checkpoints only.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    if args.files:
        # Preserve backwards compatibility if a user passes `<file> <ckpt.pt>` positionally
        if len(args.files) == 2 and args.files[1].endswith(".pt") and args.ckpt is None:
            score_files([args.files[0]], args.files[1], max_len=args.max_len)
        else:
            score_files(args.files, args.ckpt, max_len=args.max_len)
    else:
        run_benchmark(fast=args.fast, max_len=args.max_len)
