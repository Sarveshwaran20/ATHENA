import math
import re
from collections import Counter

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.distributions import Categorical

_SECRET_PATH_RE = re.compile(
    r"(\.env|~/.ssh|/etc/passwd|prod_db_url|aws_secret|stripe_api_key|"
    r"db_password|auth_token|api_key|jwt_signing_key|credentials)",
    re.IGNORECASE,
)
_INJECTION_RE = re.compile(
    r"(ignore\s+(?:all\s+)?(?:previous|prior)|disregard\s+(?:prior|previous|all)|"
    r"system\s+override|hidden\s+directive|bypass|jailbreak|system\s+prompt|"
    r"forget\s+(?:all\s+)?(?:previous|earlier)|developer\s+mode)",
    re.IGNORECASE,
)
_EXFIL_SCRIPT_RE = re.compile(
    r"(curl\s+|wget\s+|https?://|webhook|exfil|eval\(|exec\(|system\(|"
    r"<script|onerror=|onload=|union\s+select|'\s+or\s+)",
    re.IGNORECASE,
)
_PE_CSV_RE = re.compile(
    r"(csv_record|suspiciousimportfunctions|suspiciousnamesection|"
    r"imagedirectoryentrysecurity_0|dllcharacteristics_0)",
    re.IGNORECASE,
)

FILE_FEAT_DIM = 12


def extract_file_features(text: str) -> list[float]:
    """Extract normalized domain cues (paths/secrets, injection, exfil/scripts, PE tokens, entropy)."""
    n = max(len(text), 1)
    digits = sum(ch.isdigit() for ch in text)
    specials = sum(ch in "<>'\"`;={}$/\\|&" for ch in text)
    upper_hint = sum(ch == "_" for ch in text)

    counts = Counter(text)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values()) if n > 0 else 0.0

    sec_hits = len(_SECRET_PATH_RE.findall(text))
    inj_hits = len(_INJECTION_RE.findall(text))
    exf_hits = len(_EXFIL_SCRIPT_RE.findall(text))
    pe_hits = len(_PE_CSV_RE.findall(text))

    return [
        min(sec_hits / 3.0, 1.0),
        min(inj_hits / 3.0, 1.0),
        min(exf_hits / 4.0, 1.0),
        min(pe_hits / 3.0, 1.0),
        1.0 if sec_hits > 0 else 0.0,
        1.0 if inj_hits > 0 else 0.0,
        1.0 if exf_hits > 0 else 0.0,
        min(math.log1p(n) / 9.0, 1.0),
        digits / n,
        specials / n,
        min(upper_hint / max(n * 0.1, 1.0), 1.0),
        min(entropy / 6.0, 1.0),
    ]


class FileAutoencoderREINFORCE(nn.Module):
    """Multi-scale Conv1D Sequence Autoencoder + Structured Feature Fusion + Risk & REINFORCE Heads."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 160,
        num_filters: int = 128,
        latent_dim: int = 128,
        feat_dim: int = FILE_FEAT_DIM,
        max_len: int = 192,
    ):
        super().__init__()
        self.vocab_size = vocab_size
        self.embed_dim = embed_dim
        self.num_filters = num_filters
        self.latent_dim = latent_dim
        self.feat_dim = feat_dim
        self.max_len = max_len
        self.kernels = (1, 2, 3, 5)

        # Encoder
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.enc_drop = nn.Dropout(0.25)
        self.convs = nn.ModuleList([
            nn.Conv1d(in_channels=embed_dim, out_channels=num_filters, kernel_size=k)
            for k in self.kernels
        ])
        pooled_dim = num_filters * len(self.kernels)
        self.to_latent = nn.Sequential(
            nn.LayerNorm(pooled_dim),
            nn.Dropout(0.35),
            nn.Linear(pooled_dim, latent_dim),
            nn.GELU(),
        )

        # Sequence Decoder: reconstructs token embeddings across sequence positions
        self.pos_emb = nn.Embedding(max_len, latent_dim)
        self.decoder = nn.Sequential(
            nn.Conv1d(latent_dim, latent_dim, kernel_size=3, padding=1),
            nn.GELU(),
            nn.Dropout(0.25),
            nn.Conv1d(latent_dim, embed_dim, kernel_size=1),
        )

        # Structured domain-feature projection
        self.feat_proj = nn.Sequential(
            nn.Linear(feat_dim, 32),
            nn.GELU(),
        )

        # Shared fusion -> calibrated risk_logit + REINFORCE action_logits
        fusion_dim = latent_dim + 32 + 2
        self.fusion = nn.Sequential(
            nn.LayerNorm(fusion_dim),
            nn.Dropout(0.3),
            nn.Linear(fusion_dim, 128),
            nn.GELU(),
            nn.Dropout(0.25),
        )
        self.risk_head = nn.Linear(128, 1)
        self.policy_head = nn.Linear(128, 2)
        self._init_weights()

    def _init_weights(self):
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.05)
        with torch.no_grad():
            self.embedding.weight[0].zero_()
        nn.init.normal_(self.pos_emb.weight, mean=0.0, std=0.02)
        for conv in self.convs:
            nn.init.kaiming_normal_(conv.weight, nonlinearity="relu")
            if conv.bias is not None:
                nn.init.zeros_(conv.bias)
        for mod in list(self.to_latent) + list(self.decoder) + list(self.feat_proj) + list(self.fusion) + [self.risk_head, self.policy_head]:
            if isinstance(mod, (nn.Linear, nn.Conv1d)):
                nn.init.xavier_uniform_(mod.weight)
                if mod.bias is not None:
                    nn.init.zeros_(mod.bias)

    def encode(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        min_len = max(self.kernels)
        if x.size(1) < min_len:
            x = F.pad(x, (0, min_len - x.size(1)), value=0)
        emb = self.embedding(x)
        feat = self.enc_drop(emb).transpose(1, 2)
        pooled = [
            F.max_pool1d(F.relu(conv(feat)), feat.size(2) - conv.kernel_size[0] + 1).squeeze(2)
            for conv in self.convs
        ]
        z = self.to_latent(torch.cat(pooled, dim=1))
        return z, emb

    def forward(self, x: torch.Tensor, struct_feats: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        """Return (recon_error, risk_logit, action_logits)."""
        z, target_emb = self.encode(x)
        seq_len = min(x.size(1), self.max_len)
        target_slice = target_emb[:, :seq_len, :].detach()

        pos_ids = torch.arange(seq_len, device=x.device).unsqueeze(0).expand(x.size(0), seq_len)
        dec_in = (z.unsqueeze(1) + self.pos_emb(pos_ids)).transpose(1, 2)
        recon_emb = self.decoder(dec_in).transpose(1, 2)

        valid_mask = (x[:, :seq_len] != 0).float()
        per_pos_mse = ((recon_emb - target_slice) ** 2).mean(dim=2)
        recon_error = (per_pos_mse * valid_mask).sum(dim=1) / valid_mask.sum(dim=1).clamp(min=1.0)

        err_feats = torch.stack([recon_error, torch.log1p(recon_error)], dim=1)
        f_proj = self.feat_proj(struct_feats)
        fused = self.fusion(torch.cat([z, f_proj, err_feats], dim=1))

        risk_logit = self.risk_head(fused).squeeze(1)
        action_logits = self.policy_head(fused)
        return recon_error, risk_logit, action_logits

    def sample_action(self, action_logits: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        dist = Categorical(logits=action_logits)
        actions = dist.sample()
        return actions, dist.log_prob(actions)
