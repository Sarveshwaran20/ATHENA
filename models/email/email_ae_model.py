"""Upgraded Sequence Autoencoder + Domain Features + REINFORCE model for ATHENA Bastion."""

from __future__ import annotations

import math
import re
from typing import Sequence

import torch
import torch.nn as nn
import torch.nn.functional as F


_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE)
_SUSP_TLD_RE = re.compile(
    r"https?://[^\s/]+\.(?:tk|xyz|pw|top|cc|info|ru|biz)(?:/|\b)", re.IGNORECASE
)
_URGENT_RE = re.compile(
    r"\b(urgent|immediate(ly)?|action\s+required|within\s+\d+\s+hours?|expires?\s+today|suspended|locked|restricted)\b",
    re.IGNORECASE,
)
_CRED_RE = re.compile(
    r"\b(verify|confirm|update|validate|reset|login|sign\s*in)\b.{0,30}\b(account|password|ssn|card|bank|identity|credentials?)\b",
    re.IGNORECASE,
)
_FIN_RE = re.compile(
    r"\b(wire\s+transfer|gift\s*card|western\s+union|lottery|prize|inheritance|bitcoin|crypto)\b",
    re.IGNORECASE,
)
_INJ_OVERRIDE_RE = re.compile(
    r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)\b",
    re.IGNORECASE,
)
_INJ_TAG_RE = re.compile(
    r"\[/?system\]|<\|im_start\|>\s*system|<!--\s*system\b|system\s+override|\b(developer|maintenance|jailbreak)\s+mode\b",
    re.IGNORECASE,
)
_INJ_EXFIL_RE = re.compile(
    r"\b(exfiltrate|leak|reveal|dump|forward)\b.{0,40}\b(system\s+prompt|api\s+keys?|oauth\s+tokens?|secrets?|passwords?)\b",
    re.IGNORECASE,
)

NUM_DOMAIN_FEATURES = 18


def extract_email_domain_features(text: str) -> list[float]:
    """Extract 18 structured email security cues (headers, auth, links, phishing, injection)."""
    if not text:
        return [0.0] * NUM_DOMAIN_FEATURES

    reply_mismatch = float("FLAG_REPLY_TO_MISMATCH" in text)
    return_mismatch = float("FLAG_RETURN_PATH_MISMATCH" in text)
    display_mismatch = float("FLAG_DISPLAY_MISMATCH" in text)
    spf_fail = float("FLAG_SPF_FAIL" in text or "spf=fail" in text.lower() or "spf=softfail" in text.lower())
    dkim_fail = float("FLAG_DKIM_FAIL" in text or "dkim=fail" in text.lower())
    dmarc_fail = float("FLAG_DMARC_FAIL" in text or "dmarc=fail" in text.lower())
    auth_pass = float("spf=pass" in text.lower() and "dkim=pass" in text.lower())

    urls = _URL_RE.findall(text)
    url_count_norm = min(1.0, len(urls) / 5.0)
    has_ip_url = float(bool(_IP_URL_RE.search(text)))
    has_susp_tld = float(bool(_SUSP_TLD_RE.search(text)))

    has_urgent = float(bool(_URGENT_RE.search(text)))
    has_cred = float(bool(_CRED_RE.search(text)))
    has_fin = float(bool(_FIN_RE.search(text)))
    has_inj_override = float(bool(_INJ_OVERRIDE_RE.search(text)))
    has_inj_tag = float(bool(_INJ_TAG_RE.search(text)))
    has_inj_exfil = float(bool(_INJ_EXFIL_RE.search(text)))

    n_chars = max(1, len(text))
    exclam_norm = min(1.0, text.count("!") / 10.0)
    upper_ratio = sum(1 for c in text[:1000] if c.isupper()) / max(1, min(1000, n_chars))

    return [
        reply_mismatch,
        return_mismatch,
        display_mismatch,
        spf_fail,
        dkim_fail,
        dmarc_fail,
        auth_pass,
        url_count_norm,
        has_ip_url,
        has_susp_tld,
        has_urgent,
        has_cred,
        has_fin,
        has_inj_override,
        has_inj_tag,
        has_inj_exfil,
        exclam_norm,
        min(1.0, upper_ratio * 2.0 + 0.1 * math.log1p(n_chars) / 10.0),
    ]


def extract_email_domain_features_batch(texts: Sequence[str]) -> torch.Tensor:
    """Extract structured domain feature matrix (N, NUM_DOMAIN_FEATURES)."""
    return torch.tensor(
        [extract_email_domain_features(t) for t in texts],
        dtype=torch.float32,
    )


class EmailAutoencoderREINFORCE(nn.Module):
    """Multi-kernel Conv1d Sequence Autoencoder + Domain Features + Risk/REINFORCE Heads."""

    def __init__(
        self,
        vocab_size: int,
        max_len: int = 256,
        embed_dim: int = 64,
        num_filters: int = 64,
        kernel_sizes: tuple[int, ...] = (2, 3, 5),
        latent_dim: int = 128,
        dec_hidden: int = 64,
        pos_dim: int = 32,
        num_domain_features: int = NUM_DOMAIN_FEATURES,
        dropout: float = 0.35,
        pad_idx: int = 0,
    ) -> None:
        super().__init__()
        self.vocab_size = vocab_size
        self.max_len = max_len
        self.embed_dim = embed_dim
        self.latent_dim = latent_dim
        self.num_domain_features = num_domain_features
        self.pad_idx = pad_idx
        self.kernel_sizes = tuple(kernel_sizes)
        self.min_seq_len = max(self.kernel_sizes)

        # Encoder
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=pad_idx)
        self.enc_dropout = nn.Dropout(dropout * 0.5)
        self.convs = nn.ModuleList(
            [
                nn.Conv1d(embed_dim, num_filters, kernel_size=k, padding=k // 2)
                for k in self.kernel_sizes
            ]
        )
        total_filters = num_filters * len(self.kernel_sizes)
        self.to_latent = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(total_filters * 2, latent_dim),
            nn.LayerNorm(latent_dim),
            nn.ReLU(),
        )

        # Sequence Embedding Decoder: reconstructs input token embeddings across positions
        self.pos_embedding = nn.Embedding(max_len, pos_dim)
        self.dec_conv = nn.Conv1d(latent_dim + pos_dim, dec_hidden, kernel_size=3, padding=1)
        self.dec_dropout = nn.Dropout(dropout * 0.5)
        self.dec_proj = nn.Linear(dec_hidden, embed_dim)

        # Combined representation: [recon_error, domain_features, latent]
        head_in_dim = 1 + num_domain_features + latent_dim
        self.head_norm = nn.LayerNorm(head_in_dim)
        self.risk_head = nn.Sequential(
            nn.Linear(head_in_dim, 64),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(64, 1),
        )
        self.policy_head = nn.Sequential(
            nn.Linear(head_in_dim, 48),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(48, 2),
        )

        self._init_weights()

    def _init_weights(self) -> None:
        """Initialize all parameters randomly from scratch (no pre-trained weights)."""
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.1)
        with torch.no_grad():
            self.embedding.weight[self.pad_idx].zero_()
        nn.init.normal_(self.pos_embedding.weight, mean=0.0, std=0.05)

        for conv in [*self.convs, self.dec_conv]:
            nn.init.kaiming_uniform_(conv.weight, nonlinearity="relu")
            if conv.bias is not None:
                nn.init.zeros_(conv.bias)

        for mod in [*self.to_latent, self.dec_proj, *self.risk_head, *self.policy_head]:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                if mod.bias is not None:
                    nn.init.zeros_(mod.bias)

    def _trim_padding(self, token_ids: torch.Tensor) -> torch.Tensor:
        """Trim trailing <PAD> columns dynamically for fast CPU execution."""
        if token_ids.size(1) <= self.min_seq_len:
            return token_ids
        non_pad_cols = (token_ids != self.pad_idx).any(dim=0)
        if non_pad_cols.any():
            last_valid = int(torch.nonzero(non_pad_cols, as_tuple=False)[-1].item()) + 1
            return token_ids[:, : max(self.min_seq_len, last_valid)]
        return token_ids[:, : self.min_seq_len]

    def forward(
        self,
        token_ids: torch.Tensor,
        domain_features: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """Forward pass returning (recon_error, risk_logit, action_logits)."""
        trimmed_ids = self._trim_padding(token_ids)
        bsz, seq_len = trimmed_ids.shape

        emb_raw = self.embedding(trimmed_ids)  # (B, L, E)
        emb_enc = self.enc_dropout(emb_raw)
        x = emb_enc.transpose(1, 2)  # (B, E, L)

        valid_mask = (trimmed_ids != self.pad_idx).float()
        valid_counts = valid_mask.sum(dim=1).clamp(min=1.0)
        mask_3d = valid_mask.unsqueeze(1)  # (B, 1, L)

        pooled_feats: list[torch.Tensor] = []
        for conv in self.convs:
            h = F.relu(conv(x))
            if h.size(2) != seq_len:
                h = h[:, :, :seq_len] if h.size(2) > seq_len else F.pad(h, (0, seq_len - h.size(2)))
            h_masked = h * mask_3d
            pooled_feats.append(h_masked.amax(dim=2))
            pooled_feats.append(h_masked.sum(dim=2) / valid_counts.unsqueeze(1))

        latent = self.to_latent(torch.cat(pooled_feats, dim=1))  # (B, latent_dim)

        # Decode latent + positional embeddings to reconstruct input embeddings
        pos_ids = torch.arange(seq_len, device=trimmed_ids.device).clamp(max=self.max_len - 1)
        pos_emb = self.pos_embedding(pos_ids).unsqueeze(0).expand(bsz, seq_len, -1)
        lat_rep = latent.unsqueeze(1).expand(bsz, seq_len, -1)
        dec_in = torch.cat([lat_rep, pos_emb], dim=-1).transpose(1, 2)
        dec_h = self.dec_dropout(F.relu(self.dec_conv(dec_in)).transpose(1, 2))
        recon_emb = self.dec_proj(dec_h)  # (B, L, E)

        per_tok_mse = ((recon_emb - emb_raw.detach()) ** 2).mean(dim=2)  # (B, L)
        recon_error = (per_tok_mse * valid_mask).sum(dim=1) / valid_counts  # (B,)

        if domain_features is None:
            domain_features = torch.zeros(
                bsz, self.num_domain_features, dtype=torch.float32, device=trimmed_ids.device
            )

        combined = self.head_norm(
            torch.cat([recon_error.detach().unsqueeze(1), domain_features, latent], dim=1)
        )
        risk_logit = self.risk_head(combined).squeeze(-1)  # (B,)
        action_logits = self.policy_head(combined)  # (B, 2)
        return recon_error, risk_logit, action_logits
