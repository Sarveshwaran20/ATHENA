"""Compact multi-kernel Conv1d classifier trained from scratch for webpage risk analysis."""

from __future__ import annotations

from typing import Any, Sequence

import torch
import torch.nn as nn
import torch.nn.functional as F


class WebRiskCNN(nn.Module):
    """Multi-kernel 1D CNN (kernels 2, 3, 5) initialized randomly from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 64,
        num_filters: int = 64,
        kernel_sizes: Sequence[int] = (2, 3, 5),
        hidden_dim: int = 64,
        dropout: float = 0.3,
        num_classes: int = 2,
        pad_idx: int = 0,
        max_len: int = 448,
    ) -> None:
        super().__init__()
        self.pad_idx = int(pad_idx)
        self.kernel_sizes = tuple(int(k) for k in kernel_sizes)
        self.config: dict[str, Any] = {
            "vocab_size": int(vocab_size),
            "embed_dim": int(embed_dim),
            "num_filters": int(num_filters),
            "kernel_sizes": list(self.kernel_sizes),
            "hidden_dim": int(hidden_dim),
            "dropout": float(dropout),
            "num_classes": int(num_classes),
            "pad_idx": int(pad_idx),
            "max_len": int(max_len),
        }

        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=pad_idx)
        self.embed_dropout = nn.Dropout(dropout)
        self.convs = nn.ModuleList(
            [
                nn.Conv1d(
                    in_channels=embed_dim,
                    out_channels=num_filters,
                    kernel_size=k,
                    padding=k // 2,
                )
                for k in self.kernel_sizes
            ]
        )
        pooled_dim = num_filters * len(self.kernel_sizes) * 2
        self.classifier = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(pooled_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_classes),
        )
        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.05)
        if self.pad_idx is not None:
            with torch.no_grad():
                self.embedding.weight[self.pad_idx].zero_()
        for conv in self.convs:
            nn.init.kaiming_normal_(conv.weight, nonlinearity="relu")
            if conv.bias is not None:
                nn.init.zeros_(conv.bias)
        for module in self.classifier:
            if isinstance(module, nn.Linear):
                nn.init.xavier_uniform_(module.weight)
                nn.init.zeros_(module.bias)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        """Compute classification logits of shape [batch_size, num_classes]."""
        seq_len = input_ids.size(1)
        mask = (input_ids != self.pad_idx).unsqueeze(1)  # [B, 1, L]
        lengths = mask.sum(dim=-1).clamp(min=1).float()  # [B, 1]

        emb = self.embed_dropout(self.embedding(input_ids))  # [B, L, E]
        x = emb.transpose(1, 2)  # [B, E, L]

        pooled_features: list[torch.Tensor] = []
        for conv in self.convs:
            act = F.relu(conv(x)[:, :, :seq_len])  # [B, C, L]
            masked_max = act.masked_fill(~mask, -1e9).amax(dim=-1).clamp(min=0.0)
            masked_mean = (act * mask.float()).sum(dim=-1) / lengths
            pooled_features.append(masked_max)
            pooled_features.append(masked_mean)

        feat = torch.cat(pooled_features, dim=-1)
        return self.classifier(feat)

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> "WebRiskCNN":
        return cls(
            vocab_size=config["vocab_size"],
            embed_dim=config["embed_dim"],
            num_filters=config["num_filters"],
            kernel_sizes=config["kernel_sizes"],
            hidden_dim=config["hidden_dim"],
            dropout=config["dropout"],
            num_classes=config["num_classes"],
            pad_idx=config["pad_idx"],
            max_len=config["max_len"],
        )
