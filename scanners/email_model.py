"""PyTorch neural classifier for ATHENA Bastion Email Analysis."""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F


class EmailRiskCNN(nn.Module):
    """Multi-kernel 1D CNN classifier initialized randomly from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 48,
        num_filters: int = 48,
        kernel_sizes: tuple[int, ...] = (2, 3, 5),
        num_classes: int = 2,
        dropout: float = 0.45,
        pad_idx: int = 0,
    ) -> None:
        super().__init__()
        self.pad_idx = pad_idx
        self.kernel_sizes = tuple(kernel_sizes)
        self.min_seq_len = max(self.kernel_sizes)

        self.embedding = nn.Embedding(
            num_embeddings=vocab_size,
            embedding_dim=embed_dim,
            padding_idx=pad_idx,
        )
        self.embed_dropout = nn.Dropout(dropout * 0.5)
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
        total_filters = num_filters * len(self.kernel_sizes)
        self.dropout = nn.Dropout(dropout)
        self.fc = nn.Sequential(
            nn.Linear(total_filters, num_filters),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(num_filters, num_classes),
        )

        self._init_weights()

    def _init_weights(self) -> None:
        """Initialize all parameters randomly from scratch (no pretrained weights)."""
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.1)
        if self.pad_idx is not None:
            with torch.no_grad():
                self.embedding.weight[self.pad_idx].zero_()

        for conv in self.convs:
            nn.init.kaiming_uniform_(conv.weight, nonlinearity="relu")
            if conv.bias is not None:
                nn.init.zeros_(conv.bias)

        for module in self.fc:
            if isinstance(module, nn.Linear):
                nn.init.xavier_uniform_(module.weight)
                if module.bias is not None:
                    nn.init.zeros_(module.bias)

    def forward(self, token_ids: torch.Tensor) -> torch.Tensor:
        """Compute risk logits for a batch of padded token ID sequences."""
        # Dynamically trim trailing <PAD> columns to eliminate wasted Conv1d FLOPs.
        if token_ids.size(1) > self.min_seq_len:
            non_pad_cols = (token_ids != self.pad_idx).any(dim=0)
            if non_pad_cols.any():
                last_valid = int(torch.nonzero(non_pad_cols, as_tuple=False)[-1].item()) + 1
                token_ids = token_ids[:, : max(self.min_seq_len, last_valid)]
            else:
                token_ids = token_ids[:, : self.min_seq_len]

        emb = self.embed_dropout(self.embedding(token_ids))  # (B, L, E)
        x = emb.transpose(1, 2)  # (B, E, L)

        pooled = [F.relu(conv(x)).amax(dim=2) for conv in self.convs]
        feat = self.dropout(torch.cat(pooled, dim=1))
        return self.fc(feat)
