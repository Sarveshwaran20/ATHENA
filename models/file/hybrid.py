import argparse
import copy
import json
import os
import random

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from torch.distributions import Categorical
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


def make_bucketed_x_batches(X: torch.Tensor, batch_size: int = 64) -> list[torch.Tensor]:
    """Bucket sequences by length for fast, low-memory unsupervised sequence reconstruction."""
    lens = (X != 0).sum(dim=1).clamp(min=5)
    jitter = torch.randint(0, 16, lens.shape)
    order = torch.argsort(lens + jitter)
    batches = []
    for start in range(0, len(order), batch_size):
        idx = order[start : start + batch_size]
        max_seq = max(5, int(lens[idx].max().item()))
        batches.append(X[idx, :max_seq])
    return batches


def trim_batch(X: torch.Tensor, min_len: int = 5) -> torch.Tensor:
    max_seq = max(min_len, int((X != 0).sum(dim=1).max().item()))
    return X[:, :max_seq]


def compute_security_rewards(
    actions: torch.Tensor,
    targets: torch.Tensor,
    fn_penalty: float = -3.0,
    fp_penalty: float = -1.5,
) -> torch.Tensor:
    """Asymmetric security rewards: penalize missed attacks (FN) more heavily than false alarms (FP)."""
    rewards = torch.zeros_like(actions, dtype=torch.float32)
    tp = (actions == 1) & (targets == 1)
    tn = (actions == 0) & (targets == 0)
    fn = (actions == 0) & (targets == 1)
    fp = (actions == 1) & (targets == 0)

    rewards[tp] = 1.0
    rewards[tn] = 1.0
    rewards[fn] = fn_penalty
    rewards[fp] = fp_penalty
    return rewards


class TiedSequenceDecoder(nn.Module):
    """Temporary decoder over FileRiskCNN encoder representations for unsupervised continuation."""

    def __init__(self, pooled_dim: int, embed_dim: int, max_len: int, bottle_dim: int = 128):
        super().__init__()
        self.to_latent = nn.Sequential(
            nn.Dropout(0.25),
            nn.Linear(pooled_dim, bottle_dim),
            nn.GELU(),
        )
        self.pos_emb = nn.Embedding(max_len, bottle_dim)
        self.proj = nn.Sequential(
            nn.Conv1d(bottle_dim, embed_dim, kernel_size=3, padding=1),
            nn.GELU(),
        )

    def forward(self, model: FileRiskCNN, x: torch.Tensor) -> torch.Tensor:
        min_len = max(model.kernels)
        if x.size(1) < min_len:
            x = F.pad(x, (0, min_len - x.size(1)), value=0)
        feat = model.emb_drop(model.embedding(x)).transpose(1, 2)
        pooled = [
            F.max_pool1d(F.relu(conv(feat)), feat.size(2) - conv.kernel_size[0] + 1).squeeze(2)
            for conv in model.convs
        ]
        enc = model.norm(torch.cat(pooled, dim=1))
        z = self.to_latent(enc)

        seq_len = x.size(1)
        pos_ids = torch.arange(seq_len, device=x.device).unsqueeze(0).expand(x.size(0), seq_len)
        dec_in = (z.unsqueeze(1) + self.pos_emb(pos_ids)).transpose(1, 2)
        dec_h = self.proj(dec_in).transpose(1, 2)
        logits = F.linear(dec_h, model.embedding.weight)
        return F.cross_entropy(
            logits.reshape(-1, model.embedding.num_embeddings),
            x.reshape(-1),
            ignore_index=0,
        )


@torch.no_grad()
def evaluate_deterministic(
    model: FileRiskCNN,
    loader: DataLoader,
    device: torch.device,
    threshold: float = 0.75,
    fp_penalty: float = -1.5,
    fn_penalty: float = -3.0,
) -> dict[str, float]:
    model.eval()
    all_probs, all_true = [], []
    for X, y in loader:
        X = trim_batch(X).to(device)
        probs = torch.softmax(model(X), dim=1)[:, 1]
        all_probs.extend(probs.cpu().tolist())
        all_true.extend(y.tolist())

    y_true = np.array(all_true, dtype=np.int64)
    y_pred = (np.array(all_probs, dtype=np.float32) >= threshold).astype(np.int64)

    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())

    return {
        "acc": float(accuracy_score(y_true, y_pred)),
        "prec": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "rec": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "fpr": fp / max(fp + tn, 1),
        "fnr": fn / max(fn + tp, 1),
        "avg_reward": (tp + tn + fp_penalty * fp + fn_penalty * fn) / max(len(y_true), 1),
        "fp": fp,
        "fn": fn,
    }


def format_metrics(tag: str, m: dict[str, float]) -> str:
    return (
        f"{tag} | Acc={m['acc']:.4f} | Prec={m['prec']:.4f} | Rec={m['rec']:.4f} | "
        f"F1={m['f1']:.4f} (MacroF1={m['macro_f1']:.4f}) | FPR={m['fpr']:.4f} | "
        f"FNR={m['fnr']:.4f} | AvgRew={m['avg_reward']:+.4f} (FP={m['fp']}, FN={m['fn']})"
    )


def parse_args():
    parser = argparse.ArgumentParser(description="Train or continue-train FileRiskCNN with AE + REINFORCE.")
    parser.add_argument("--dataset", default="file_dataset.json")
    parser.add_argument("--vocab-file", default="file_vocab.json")
    parser.add_argument("--init-ckpt", default=None, help="Existing FileRiskCNN checkpoint to continue training from.")
    parser.add_argument("--ckpt-out", default="file_hybrid_best.pt")
    parser.add_argument("--max-tokens", type=int, default=30000)
    parser.add_argument("--min-freq", type=int, default=2)
    parser.add_argument("--max-len", type=int, default=192)
    parser.add_argument("--embed-dim", type=int, default=192)
    parser.add_argument("--num-filters", type=int, default=128)
    parser.add_argument("--hidden-dim", type=int, default=256)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--ae-batch-size", type=int, default=64)
    parser.add_argument("--ae-epochs", type=int, default=0)
    parser.add_argument("--ae-lr", type=float, default=1.0e-4)
    parser.add_argument("--ae-max-samples", type=int, default=0, help="Optional cap on unlabeled AE train samples (0=all).")
    parser.add_argument("--rl-epochs", type=int, default=0, help="REINFORCE policy fine-tuning epochs (when continuing).")
    parser.add_argument("--rl-lr", type=float, default=5.0e-5)
    parser.add_argument("--epochs", type=int, default=16, help="Scratch hybrid SL+RL epochs when --init-ckpt is not set.")
    parser.add_argument("--patience", type=int, default=4)
    parser.add_argument("--lr", type=float, default=2.0e-3)
    parser.add_argument("--weight-decay", type=float, default=1e-3)
    parser.add_argument("--label-smoothing", type=float, default=0.03)
    parser.add_argument("--sl-weight", type=float, default=0.7)
    parser.add_argument("--rl-weight", type=float, default=0.3)
    parser.add_argument("--entropy-coef", type=float, default=0.01)
    parser.add_argument("--ema-decay", type=float, default=0.95)
    parser.add_argument("--fn-penalty", type=float, default=-3.0)
    parser.add_argument("--fp-penalty", type=float, default=-1.5)
    parser.add_argument("--eval-threshold", type=float, default=0.75)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def run_continued_training(args, splits, vocab, device):
    state = torch.load(args.init_ckpt, map_location=device, weights_only=True)
    embed_dim = state["embedding.weight"].shape[1]
    num_filters = state["convs.0.weight"].shape[0]
    hidden_dim = state["classifier.1.weight"].shape[0]

    model = FileRiskCNN(
        len(vocab.token2id),
        embed_dim=embed_dim,
        num_filters=num_filters,
        hidden_dim=hidden_dim,
    ).to(device)
    model.load_state_dict(state)

    n_params = sum(p.numel() for p in model.parameters())
    print(
        f"Resumed FileRiskCNN from {args.init_ckpt} ({n_params:,} params | "
        f"embed={embed_dim}, filters={num_filters}, hidden={hidden_dim}, max_len={args.max_len}) on {device}",
        flush=True,
    )

    train_loader = make_loader(splits["train"], vocab, max_len=args.max_len, batch_size=args.batch_size, shuffle=True)
    val_loader = make_loader(splits["val"], vocab, max_len=args.max_len, batch_size=max(args.batch_size, 512))
    test_loader = make_loader(splits["test"], vocab, max_len=args.max_len, batch_size=max(args.batch_size, 512))

    baseline_val = evaluate_deterministic(
        model, val_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
    )
    baseline_test = evaluate_deterministic(
        model, test_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
    )
    print(f"Baseline (th={args.eval_threshold:.2f}) -> {format_metrics('VAL ', baseline_val)}", flush=True)
    print(f"Baseline (th={args.eval_threshold:.2f}) -> {format_metrics('TEST', baseline_test)}", flush=True)

    # Stage 1: Unsupervised sequence reconstruction continuation on unlabeled train inputs
    if args.ae_epochs > 0:
        train_texts = [t for t, _ in splits["train"]]
        if args.ae_max_samples > 0 and len(train_texts) > args.ae_max_samples:
            rng = random.Random(args.seed)
            train_texts = rng.sample(train_texts, args.ae_max_samples)
        X_unlabeled = torch.tensor([vocab.encode(t, max_len=args.max_len) for t in train_texts], dtype=torch.long)
        ae_batches = make_bucketed_x_batches(X_unlabeled, batch_size=args.ae_batch_size)

        pooled_dim = num_filters * len(model.kernels)
        decoder = TiedSequenceDecoder(pooled_dim, embed_dim, args.max_len).to(device)
        ae_opt = torch.optim.AdamW(
            list(model.parameters()) + list(decoder.parameters()),
            lr=args.ae_lr,
            weight_decay=args.weight_decay,
        )

        print(f"\n[Stage 1] Unsupervised Reconstruction ({args.ae_epochs} epochs, lr={args.ae_lr}, n={len(X_unlabeled)})", flush=True)
        for ep in range(1, args.ae_epochs + 1):
            model.train()
            decoder.train()
            random.shuffle(ae_batches)
            ep_loss, seen = 0.0, 0
            for bx in ae_batches:
                bx = bx.to(device)
                ae_opt.zero_grad()
                loss = decoder(model, bx)
                loss.backward()
                torch.nn.utils.clip_grad_norm_(list(model.parameters()) + list(decoder.parameters()), 1.0)
                ae_opt.step()
                ep_loss += loss.item() * bx.size(0)
                seen += bx.size(0)
            va_m = evaluate_deterministic(
                model, val_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
            )
            te_m = evaluate_deterministic(
                model, test_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
            )
            print(f"AE Epoch {ep:02d}/{args.ae_epochs:02d} | recon_loss={ep_loss / seen:.4f}", flush=True)
            print(f"  {format_metrics('VAL ', va_m)}", flush=True)
            print(f"  {format_metrics('TEST', te_m)}", flush=True)

    # Stage 2: REINFORCE policy fine-tuning with EMA baseline and entropy bonus
    rl_epochs = args.rl_epochs if args.rl_epochs > 0 else 4
    rl_opt = torch.optim.AdamW(model.parameters(), lr=args.rl_lr, weight_decay=args.weight_decay)
    rl_sched = torch.optim.lr_scheduler.CosineAnnealingLR(rl_opt, T_max=rl_epochs, eta_min=args.rl_lr * 0.1)

    best_score = -float("inf")
    best_state = copy.deepcopy(model.state_dict())
    best_epoch = 0
    ema_baseline = None

    print(
        f"\n[Stage 2] REINFORCE Fine-Tuning ({rl_epochs} epochs, lr={args.rl_lr}, "
        f"entropy_coef={args.entropy_coef}, fp={args.fp_penalty}, fn={args.fn_penalty})",
        flush=True,
    )
    for ep in range(1, rl_epochs + 1):
        model.train()
        ep_reward, ep_entropy, seen = 0.0, 0.0, 0
        for X, y in train_loader:
            X, y = trim_batch(X).to(device), y.to(device)
            rl_opt.zero_grad()

            logits = model(X)
            dist = Categorical(logits=logits)
            actions = dist.sample()
            entropy = dist.entropy().mean()
            rewards = compute_security_rewards(actions, y, fn_penalty=args.fn_penalty, fp_penalty=args.fp_penalty)

            batch_mean_r = float(rewards.mean().item())
            if ema_baseline is None:
                ema_baseline = batch_mean_r
            else:
                ema_baseline = args.ema_decay * ema_baseline + (1.0 - args.ema_decay) * batch_mean_r

            adv = rewards - ema_baseline
            adv = adv / (adv.std(unbiased=False) + 1e-6)
            rl_loss = -(dist.log_prob(actions) * adv.detach()).mean() - args.entropy_coef * entropy

            rl_loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            rl_opt.step()

            ep_reward += rewards.sum().item()
            ep_entropy += entropy.item() * len(y)
            seen += len(y)
        rl_sched.step()

        va_m = evaluate_deterministic(
            model, val_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
        )
        te_m = evaluate_deterministic(
            model, test_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
        )
        print(
            f"RL Epoch {ep:02d}/{rl_epochs:02d} | train_avg_rew={ep_reward / seen:+.4f} | "
            f"entropy={ep_entropy / seen:.4f} | ema_b={ema_baseline:+.4f}",
            flush=True,
        )
        print(f"  {format_metrics('VAL ', va_m)}", flush=True)
        print(f"  {format_metrics('TEST', te_m)}", flush=True)

        score = va_m["macro_f1"] + 0.1 * va_m["avg_reward"]
        if score > best_score:
            best_score = score
            best_state = copy.deepcopy(model.state_dict())
            best_epoch = ep

    model.load_state_dict(best_state)
    torch.save(model.state_dict(), args.ckpt_out)
    final_val = evaluate_deterministic(
        model, val_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
    )
    final_test = evaluate_deterministic(
        model, test_loader, device, threshold=args.eval_threshold, fp_penalty=args.fp_penalty, fn_penalty=args.fn_penalty
    )
    size_mb = os.path.getsize(args.ckpt_out) / (1024 * 1024)
    print(f"\nSaved updated checkpoint {args.ckpt_out} ({size_mb:.2f} MB) | best_rl_epoch={best_epoch:02d}", flush=True)
    print(f"Final (th={args.eval_threshold:.2f}) -> {format_metrics('VAL ', final_val)}", flush=True)
    print(f"Final (th={args.eval_threshold:.2f}) -> {format_metrics('TEST', final_test)}", flush=True)


def main():
    args = parse_args()
    set_seed(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    with open(args.dataset, encoding="utf-8") as f:
        splits = json.load(f)

    if args.init_ckpt:
        vocab = FileVocab(max_tokens=args.max_tokens, min_freq=args.min_freq)
        if args.vocab_file and os.path.exists(args.vocab_file):
            with open(args.vocab_file, encoding="utf-8") as f:
                vocab.token2id = json.load(f)
        else:
            vocab.fit([t for t, _ in splits["train"]])
            with open("file_vocab.json", "w", encoding="utf-8") as f:
                json.dump(vocab.token2id, f)
        run_continued_training(args, splits, vocab, device)
        return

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
        f"Training Hybrid SL+RL FileRiskCNN from random initialization ({n_params:,} params | "
        f"embed={args.embed_dim}, filters={args.num_filters}, hidden={args.hidden_dim}, max_len={args.max_len}) on {device}"
    )

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs, eta_min=1e-4)
    ce_loss_fn = nn.CrossEntropyLoss(label_smoothing=args.label_smoothing)

    best_val_loss = float("inf")
    best_epoch = 0
    no_improve = 0

    for epoch in range(1, args.epochs + 1):
        model.train()
        tr_total_loss, tr_reward = 0.0, 0.0

        for X, y in train_loader:
            X, y = trim_batch(X).to(device), y.to(device)
            optimizer.zero_grad()

            logits = model(X)
            sl_loss = ce_loss_fn(logits, y)

            dist = Categorical(logits=logits)
            actions = dist.sample()
            rewards = compute_security_rewards(actions, y, fn_penalty=args.fn_penalty, fp_penalty=args.fp_penalty)
            adv = (rewards - rewards.mean()) / (rewards.std(unbiased=False) + 1e-6)
            rl_loss = -(dist.log_prob(actions) * adv.detach()).mean()

            loss = args.sl_weight * sl_loss + args.rl_weight * rl_loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()

            tr_total_loss += loss.item() * len(y)
            tr_reward += rewards.sum().item()
        scheduler.step()

        model.eval()
        va_loss = 0.0
        va_preds, va_true = [], []
        with torch.no_grad():
            for X, y in val_loader:
                X, y = trim_batch(X).to(device), y.to(device)
                logits = model(X)
                va_loss += ce_loss_fn(logits, y).item() * len(y)
                va_preds.extend(logits.argmax(1).cpu().tolist())
                va_true.extend(y.cpu().tolist())

        tr_total_loss /= len(splits["train"])
        tr_avg_reward = tr_reward / len(splits["train"])
        va_loss /= len(splits["val"])
        va_acc = sum(int(p == t) for p, t in zip(va_preds, va_true)) / len(va_true)
        va_f1 = f1_score(va_true, va_preds, average="macro", zero_division=0)

        print(
            f"Epoch {epoch:02d} | loss={tr_total_loss:.4f} | avg_reward={tr_avg_reward:+.3f} "
            f"| val_loss={va_loss:.4f} | val_acc={va_acc:.4f} | val_f1={va_f1:.4f}",
            flush=True,
        )

        if va_loss < best_val_loss:
            best_val_loss = va_loss
            best_epoch = epoch
            no_improve = 0
            torch.save(model.state_dict(), args.ckpt_out)
        else:
            no_improve += 1
            if epoch >= 6 and no_improve >= args.patience:
                print(
                    f"Early stopping at epoch {epoch:02d} "
                    f"(best epoch={best_epoch:02d}, best val_loss={best_val_loss:.4f})"
                )
                break

    size_mb = os.path.getsize(args.ckpt_out) / (1024 * 1024)
    print(
        f"Saved {args.ckpt_out} ({size_mb:.2f} MB) and file_vocab.json | "
        f"best_epoch={best_epoch:02d} | best_val_loss={best_val_loss:.4f}"
    )


if __name__ == "__main__":
    main()
