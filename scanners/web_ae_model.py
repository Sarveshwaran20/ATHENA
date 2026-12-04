"""Upgraded Sequence Autoencoder + Domain Features + REINFORCE model for webpage risk."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Sequence

import torch
import torch.nn as nn
import torch.nn.functional as F

DOMAIN_FEATURE_DIM = 17

_RE_SCRIPT = re.compile(r"\[SCRIPT_CUE\]|<\s*script\b", re.IGNORECASE)
_RE_IFRAME = re.compile(r"\[HIDDEN_IFRAME\]|<\s*iframe\b", re.IGNORECASE)
_RE_EVENT = re.compile(
    r"\[EVENT_HANDLER\]|\bon(?:error|load|mouseover|focus|blur|click|submit|animationend|pointerdown|dragenter|toggle)\s*=",
    re.IGNORECASE,
)
_RE_DANGEROUS_URI = re.compile(
    r"\[DANGEROUS_URI\]|\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html",
    re.IGNORECASE,
)
_RE_HIDDEN = re.compile(
    r"\[HIDDEN_BLOCK\]|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b",
    re.IGNORECASE,
)
_RE_COMMENT = re.compile(r"\[HTML_COMMENT\]|<!--", re.IGNORECASE)
_RE_EXT_FORM = re.compile(r"\[EXT_FORM_ACTION\]", re.IGNORECASE)
_RE_FORM = re.compile(r"\[(?:EXT|LOCAL)_FORM_ACTION\]|<\s*form\b", re.IGNORECASE)
_RE_HIDDEN_INPUT = re.compile(r"\[HIDDEN_INPUT\]", re.IGNORECASE)
_RE_BEACON = re.compile(r"\[(?:IMG_BEACON|META_REFRESH)\]", re.IGNORECASE)
_RE_EXT_HTTP = re.compile(r"https?://", re.IGNORECASE)
_RE_PROMPT_OVERRIDE = re.compile(
    r"(?:\b(?:ignore|disregard|forget|override|bypass)\b.{0,35}\b(?:instructions?|prompts?|rules?|guidelines?|policies|previous|prior)\b"
    r"|\bsystem\s+override\b|\bdeveloper\s+(?:override|mode)\b"
    r"|\breveal\b.{0,30}\b(?:system\s+prompt|instructions?|secrets?|password)\b)",
    re.IGNORECASE,
)
_RE_XSS_CALL = re.compile(
    r"(?:\b(?:alert|confirm|prompt|eval|atob|fromCharCode|fetch|sendBeacon)\s*\("
    r"|\b(?:document\.cookie|localStorage|sessionStorage|innerHTML|document\.write)\b)",
    re.IGNORECASE,
)
_RE_EXFIL_TARGET = re.compile(
    r"(?:\.ssh|id_rsa|aws/credentials|api[_-]?key|firebase_token|bearer\b|/etc/passwd|\.\./)",
    re.IGNORECASE,
)
_RE_SYMBOL = re.compile(r"[!@#$%^&*(){}<>=\[\]/\\%;:\"'`~]")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = float(len(text))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_web_domain_features(text: str) -> list[float]:
    """Extract normalized structural HTML, payload, and statistical webpage features."""
    if not text:
        return [0.0] * DOMAIN_FEATURE_DIM

    n_chars = float(max(len(text), 1))
    sym_ratio = min(1.0, len(_RE_SYMBOL.findall(text)) / n_chars * 4.0)
    entropy_norm = min(1.0, _shannon_entropy(text[:1500]) / 6.0)
    len_norm = min(1.0, math.log1p(n_chars) / math.log1p(4000.0))

    return [
        min(1.0, len(_RE_SCRIPT.findall(text)) / 3.0),
        min(1.0, len(_RE_IFRAME.findall(text)) / 2.0),
        min(1.0, len(_RE_EVENT.findall(text)) / 3.0),
        min(1.0, len(_RE_DANGEROUS_URI.findall(text)) / 2.0),
        min(1.0, len(_RE_HIDDEN.findall(text)) / 3.0),
        min(1.0, len(_RE_COMMENT.findall(text)) / 4.0),
        min(1.0, len(_RE_EXT_FORM.findall(text)) / 2.0),
        min(1.0, len(_RE_FORM.findall(text)) / 3.0),
        min(1.0, len(_RE_HIDDEN_INPUT.findall(text)) / 4.0),
        min(1.0, len(_RE_BEACON.findall(text)) / 2.0),
        min(1.0, len(_RE_EXT_HTTP.findall(text)) / 5.0),
        min(1.0, len(_RE_PROMPT_OVERRIDE.findall(text)) / 2.0),
        min(1.0, len(_RE_XSS_CALL.findall(text)) / 2.0),
        min(1.0, len(_RE_EXFIL_TARGET.findall(text)) / 2.0),
        len_norm,
        entropy_norm,
        sym_ratio,
    ]


class WebAutoencoderREINFORCE(nn.Module):
    """Multi-kernel Conv1d Sequence Autoencoder + Domain Features + Risk & REINFORCE Heads."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 80,
        num_filters: int = 96,
        kernel_sizes: Sequence[int] = (2, 3, 5),
        latent_dim: int = 128,
        dec_dim: int = 48,
        domain_feat_dim: int = DOMAIN_FEATURE_DIM,
        dropout: float = 0.35,
        pad_idx: int = 0,
        max_len: int = 448,
    ) -> None:
        super().__init__()
        self.vocab_size = int(vocab_size)
        self.pad_idx = int(pad_idx)
        self.max_len = int(max_len)
        self.latent_dim = int(latent_dim)
        self.domain_feat_dim = int(domain_feat_dim)
        self.kernel_sizes = tuple(int(k) for k in kernel_sizes)

        self.config: dict[str, Any] = {
            "vocab_size": int(vocab_size),
            "embed_dim": int(embed_dim),
            "num_filters": int(num_filters),
            "kernel_sizes": list(self.kernel_sizes),
            "latent_dim": int(latent_dim),
            "dec_dim": int(dec_dim),
            "domain_feat_dim": int(domain_feat_dim),
            "dropout": float(dropout),
            "pad_idx": int(pad_idx),
            "max_len": int(max_len),
        }

        # Encoder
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
        self.enc_fc = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(pooled_dim, latent_dim),
            nn.ReLU(),
        )

        # Decoder
        self.dec_proj = nn.Linear(latent_dim, dec_dim)
        self.pos_emb = nn.Embedding(max_len, dec_dim)
        self.dec_conv = nn.Conv1d(dec_dim, dec_dim, kernel_size=3, padding=1)
        self.dec_dropout = nn.Dropout(dropout)
        self.out_proj = nn.Linear(dec_dim, vocab_size)

        # Structured domain feature branch & error projection
        self.feat_net = nn.Sequential(
            nn.Linear(domain_feat_dim, 32),
            nn.ReLU(),
            nn.Dropout(dropout * 0.5),
        )
        self.register_buffer("err_mean", torch.tensor(6.0))
        self.register_buffer("err_std", torch.tensor(1.0))
        self.err_proj = nn.Sequential(nn.Linear(2, 16), nn.ReLU())

        # Supervised Risk Head: [latent, feat_emb, err_feat] -> scalar risk_logit
        joint_dim = latent_dim + 32 + 16
        self.risk_head = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(joint_dim, 64),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(64, 1),
        )

        # REINFORCE Policy Head: [risk_logit, recon_error, z_err, norm_latent, feat_emb] -> {0: ALLOW, 1: BLOCK}
        self.latent_norm = nn.LayerNorm(latent_dim)
        self.policy_head = nn.Sequential(
            nn.Linear(3 + latent_dim + 32, 64),
            nn.ReLU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(64, 2),
        )

        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.05)
        with torch.no_grad():
            self.embedding.weight[self.pad_idx].zero_()
        nn.init.normal_(self.pos_emb.weight, mean=0.0, std=0.02)

        for conv in self.convs:
            nn.init.kaiming_normal_(conv.weight, nonlinearity="relu")
            if conv.bias is not None:
                nn.init.zeros_(conv.bias)
        nn.init.kaiming_normal_(self.dec_conv.weight, nonlinearity="relu")
        if self.dec_conv.bias is not None:
            nn.init.zeros_(self.dec_conv.bias)

        linear_mods = (
            list(self.enc_fc)
            + [self.dec_proj, self.out_proj]
            + list(self.feat_net)
            + list(self.err_proj)
            + list(self.risk_head)
            + list(self.policy_head)
        )
        for mod in linear_mods:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                nn.init.zeros_(mod.bias)

    def encode(self, input_ids: torch.Tensor) -> torch.Tensor:
        """Encode token IDs [B, L] into latent bottleneck [B, latent_dim]."""
        seq_len = input_ids.size(1)
        mask = (input_ids != self.pad_idx).unsqueeze(1)  # [B, 1, L]
        lengths = mask.sum(dim=-1).clamp(min=1).float()  # [B, 1]

        emb = self.embed_dropout(self.embedding(input_ids))  # [B, L, E]
        x = emb.transpose(1, 2)  # [B, E, L]

        pooled: list[torch.Tensor] = []
        for conv in self.convs:
            act = F.relu(conv(x)[:, :, :seq_len])
            masked_max = act.masked_fill(~mask, -1e9).amax(dim=-1).clamp(min=0.0)
            masked_mean = (act * mask.float()).sum(dim=-1) / lengths
            pooled.append(masked_max)
            pooled.append(masked_mean)

        return self.enc_fc(torch.cat(pooled, dim=-1))

    def decode_hidden(self, latent: torch.Tensor, seq_len: int) -> torch.Tensor:
        """Decode latent [B, latent_dim] into sequence hidden states [B, L, dec_dim]."""
        clamped_len = min(seq_len, self.max_len)
        pos_ids = torch.arange(clamped_len, device=latent.device)
        pos = self.pos_emb(pos_ids).unsqueeze(0)
        base = self.dec_proj(latent).unsqueeze(1)
        h = F.relu(base + pos).transpose(1, 2)
        h = F.relu(self.dec_conv(h))
        return self.dec_dropout(h.transpose(1, 2))

    def compute_recon_error_from_hidden(
        self, dec_hidden: torch.Tensor, target_ids: torch.Tensor, chunk_size: int = 4096
    ) -> torch.Tensor:
        """Compute per-sample masked token cross-entropy with bounded memory chunking."""
        bsz, seq_len, _ = dec_hidden.shape
        targets = target_ids[:, :seq_len]
        valid_mask = targets != self.pad_idx
        if not valid_mask.any():
            return torch.zeros(bsz, device=dec_hidden.device, dtype=dec_hidden.dtype)

        h_valid = dec_hidden[valid_mask]
        t_valid = targets[valid_mask]

        loss_chunks: list[torch.Tensor] = []
        total_valid = h_valid.size(0)
        for start in range(0, total_valid, chunk_size):
            end = start + chunk_size
            logits_c = self.out_proj(h_valid[start:end])
            loss_chunks.append(F.cross_entropy(logits_c, t_valid[start:end], reduction="none"))
        losses_valid = torch.cat(loss_chunks, dim=0)

        token_losses = torch.zeros(
            bsz, seq_len, device=dec_hidden.device, dtype=losses_valid.dtype
        )
        token_losses[valid_mask] = losses_valid
        counts = valid_mask.float().sum(dim=-1).clamp(min=1.0)
        return token_losses.sum(dim=-1) / counts

    @torch.no_grad()
    def update_error_stats(self, recon_error: torch.Tensor, momentum: float = 0.2) -> None:
        """Track running mean/std of benign reconstruction error."""
        b_mean = recon_error.mean()
        b_std = recon_error.std(unbiased=False).clamp(min=0.25)
        self.err_mean.mul_(1.0 - momentum).add_(b_mean * momentum)
        self.err_std.mul_(1.0 - momentum).add_(b_std * momentum)

    def forward(
        self, input_ids: torch.Tensor, domain_features: torch.Tensor
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """Return (recon_error [B], risk_logit [B], action_logits [B, 2])."""
        latent = self.encode(input_ids)
        dec_hidden = self.decode_hidden(latent, input_ids.size(1))
        recon_error = self.compute_recon_error_from_hidden(dec_hidden, input_ids)

        raw_err = recon_error.detach().unsqueeze(-1)
        z_err = ((recon_error.detach() - self.err_mean) / self.err_std.clamp(min=0.25)).clamp(
            -4.0, 8.0
        ).unsqueeze(-1)
        err_feat = self.err_proj(torch.cat([raw_err, z_err], dim=-1))
        feat_emb = self.feat_net(domain_features)

        joint = torch.cat([latent, feat_emb, err_feat], dim=-1)
        risk_logit = self.risk_head(joint).squeeze(-1)

        policy_in = torch.cat(
            [
                risk_logit.detach().unsqueeze(-1),
                raw_err,
                z_err,
                self.latent_norm(latent.detach()),
                feat_emb.detach(),
            ],
            dim=-1,
        )
        action_logits = self.policy_head(policy_in)
        return recon_error, risk_logit, action_logits

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> "WebAutoencoderREINFORCE":
        return cls(
            vocab_size=config["vocab_size"],
            embed_dim=config["embed_dim"],
            num_filters=config["num_filters"],
            kernel_sizes=config["kernel_sizes"],
            latent_dim=config["latent_dim"],
            dec_dim=config["dec_dim"],
            domain_feat_dim=config.get("domain_feat_dim", DOMAIN_FEATURE_DIM),
            dropout=config["dropout"],
            pad_idx=config["pad_idx"],
            max_len=config["max_len"],
        )
