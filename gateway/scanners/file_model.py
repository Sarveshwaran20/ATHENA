import torch
import torch.nn as nn
import torch.nn.functional as F


class FileRiskCNN(nn.Module):
    """Scaled multi-scale 1D TextCNN trained purely from random initialization."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 128,
        num_filters: int = 96,
        hidden_dim: int = 192,
        num_classes: int = 2,
    ):
        super().__init__()
        self.kernels = (1, 2, 3, 5)
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.emb_drop = nn.Dropout(0.25)
        self.convs = nn.ModuleList([
            nn.Conv1d(in_channels=embed_dim, out_channels=num_filters, kernel_size=k)
            for k in self.kernels
        ])
        pooled_dim = num_filters * len(self.convs)
        self.norm = nn.LayerNorm(pooled_dim)
        self.classifier = nn.Sequential(
            nn.Dropout(0.4),
            nn.Linear(pooled_dim, hidden_dim),
            nn.GELU(),
            nn.Dropout(0.35),
            nn.Linear(hidden_dim, num_classes),
        )
        self._init_weights()

    def _init_weights(self):
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.05)
        if self.embedding.padding_idx is not None:
            with torch.no_grad():
                self.embedding.weight[self.embedding.padding_idx].zero_()
        for conv in self.convs:
            nn.init.kaiming_normal_(conv.weight, nonlinearity="relu")
            if conv.bias is not None:
                nn.init.zeros_(conv.bias)
        for mod in self.classifier:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                nn.init.zeros_(mod.bias)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        min_len = max(self.kernels)
        if x.size(1) < min_len:
            x = F.pad(x, (0, min_len - x.size(1)), value=0)
        feat = self.emb_drop(self.embedding(x)).transpose(1, 2)
        pooled = []
        for conv in self.convs:
            h = F.relu(conv(feat))
            p = F.max_pool1d(h, h.size(2)).squeeze(2)
            pooled.append(p)
        out = self.norm(torch.cat(pooled, dim=1))
        return self.classifier(out)
