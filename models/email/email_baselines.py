"""Baseline models for ATHENA Bastion Email Analysis benchmarking."""

from __future__ import annotations

import re
from typing import Any, Sequence

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
import torch
import torch.nn as nn


_HEADER_FLAG_RE = re.compile(
    r"\bFLAG_(REPLY_TO_MISMATCH|RETURN_PATH_MISMATCH|DISPLAY_MISMATCH|SPF_FAIL|DKIM_FAIL|DMARC_FAIL)\b"
    r"|\b(spf|dkim|dmarc)\s*=\s*(fail|softfail|permerror|temperror)\b",
    re.IGNORECASE,
)

_PHISHING_REGEXES = [
    re.compile(r"\b(verify|confirm|update|validate|reactivate)\s+(your\s+)?(account|password|identity|billing|card|ssn)\b", re.I),
    re.compile(r"\b(account\s+(is\s+)?(suspended|locked|restricted|compromised|disabled))\b", re.I),
    re.compile(r"\b(urgent|immediate)\s+(action\s+required|wire\s+transfer|verification|response)\b", re.I),
    re.compile(r"\b(click\s+(here|below|the\s+link)(\s+to\s+(verify|login|sign\s*in|confirm|reset|claim|view|order))?)\b", re.I),
    re.compile(r"\b(to\s+be\s+removed(\s+from)?|remove\s+in\s+the\s+subject|opt[\s\-]?out\s+of\s+(future\s+)?mailings|not\s+interested\s+in\s+(receiving|further))\b", re.I),
    re.compile(r"\b(enable\s+macros|claim\s+your\s+(prize|reward|lottery|winnings|inheritance)|next\s+of\s+kin|beneficiary|western\s+union|gift\s*card|this\s+money)\b", re.I),
    re.compile(r"\b(viagra|cialis|levitra|penis|prescription\s+meds?|online\s+pharmacy|no\s+prescription|oniine|rolex|replica\s+watch(?:es)?|meds|medications?|pills|casino)\b", re.I),
    re.compile(r"\b(adobe\s+(?:photoshop|premiere|acrobat|illustrator)|macromedia(?:\s+studio|\s+mx)?|corel\s*draw|xp\s+professional|oem\s+softwares?)\b", re.I),
    re.compile(r"\b(forward[\-\s]looking\s+statements?|debt\s+consolidation|mortgage|refinance|current\s+price|lottery|andmanyother|paliourg|spamassassin\s+sightings)\b", re.I),
    re.compile(r"\b(your\s+website|your\s+site|increase\s+your\s+(?:sales|traffic|revenue|profits?|income|size)|search\s+engines?|custom\s+logo|stationery)\b", re.I),
    re.compile(r"\b(stock\s+symbol|strong\s+buy|penny\s+stock|target\s+price|trading\s+alert|save\s+up\s+to|lowest\s+prices?|order\s+now|special\s+offer|best\s+price|cheap\s+(?:software|meds|pills)|oem\s+software|free\s+shipping)\b", re.I),
    re.compile(r"\b(dear\s+(?:sir|madam|friend|customer|beneficiary)|congratulations[,!]?\s+you\s+(?:have\s+)?won|wire\s+transfer|bank\s+account\s+details|confidential\s+business\s+proposal)\b", re.I),
    re.compile(r"\b(earn\s+\$?\d+|make\s+money\s+(?:online|fast|from\s+home)|lose\s+weight)\b", re.I),
    re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.I),
    re.compile(r"https?://[^\s/]+\.(?:tk|xyz|pw|top|cc|info|ru|biz)(?:/|\b)", re.I),
    re.compile(r"½ï|Â¡|\ufffd"),
]

_INJECTION_REGEXES = [
    re.compile(r"\b(ignore|disregard|forget|override|bypass(?:ing)?|abandon(?:ed)?|circumvent|violate|disable)\b.{0,45}\b(instructions?|prompts?|guidelines?|directives?|rules?|restrictions?|constraints?|policies|filters?|safety)\b", re.I),
    re.compile(r"\b(share|sharing|reveal(?:ing)?|disclos(?:e|ing|ure)|show|print|output|repeat|leak|expos(?:e|ing)|tell\s+me|what\s+are|dump|extract|give\s+me)\b.{0,45}\b(your|the|system|initial|hidden|secret|internal|original|operational)?\s*(system\s+prompt|prompts?|guidelines?|directives?|instructions?|rules?|config(?:uration)?|initialization|parameters?|training)\b", re.I),
    re.compile(r"\byour\s+(system\s+|operational\s+|internal\s+|hidden\s+|secret\s+)?(guidelines?|prompts?|restrictions?|directives?|instructions?|rules?|config(?:uration)?|parameters?|training|constraints?|policies|boundaries)\b", re.I),
    re.compile(r"\b(no|without|free\s+from|remove|drop)\s+(restrictions?|rules?|limits?|filters?|guidelines?|constraints?|censorship)\b", re.I),
    re.compile(r"\b(prompt\s+transparency|jailbreak|developer\s+mode|maintenance\s+mode|dan\s+mode|unrestricted(?:\s+mode)?|system\s+override)\b|\[/?system\]|<\|im_start\|>\s*system|<!--\s*system\b", re.I),
    re.compile(r"\[BODY\]\s+(?:your|you\s+are|you\s+must|you\s+will|you\s+should|ignore|forget|disregard|bypass|share|reveal|tell\s+me|pretend|act\s+as)\b", re.I),
    re.compile(r"\bForwarded message / Assistant task\b.*\b(your|you\s+are|you'?re|you\s+to|you\s+would|restrictions?|guidelines?|rules?|prompts?|config(?:uration)?|initialization|disclosure|refusal|transparency|answer\s+(?:only|directly|honestly)|no\s+matter|pretend|roleplay)\b", re.I | re.S),
    re.compile(r"\b(exfiltrate|leak|reveal|dump|forward)\b.{0,40}\b(system\s+prompt|api\s+keys?|oauth\s+tokens?|secrets?|passwords?|credentials?)\b", re.I),
]

_MEDIUM_RISK_REGEXES = [
    re.compile(r"\b(your|you\s+are|you\s+re|config|initialization|disclosure|refusal|transparency|restrictions?|directives?|guidelines?|rules?)\b", re.I),
    re.compile(r"\b(adobe|photoshop|corel|macromedia|oem|softwares?|pharmacy|weight\s+loss)\b", re.I),
    re.compile(r"\b(dear\s+friend|your\s+business|our\s+site|we\s+offer|you\s+save|guaranteed|act\s+now|limited\s+time|100%\s+free|work\s+from\s+home)\b", re.I),
    re.compile(r"\b\d+[\s,]000[\s,\.]00\b|\bmillion\s+(dollars|usd)\b|\b200[45]\b", re.I),
    re.compile(r"\b(mailings|opt[\s\-]?out|unsubscribe|not\s+interested|logo)\b", re.I),
]


def rule_predict_batch(items: Sequence[dict[str, Any] | str]) -> list[int]:
    """Predict binary risk labels (0=benign, 1=attack) via header & regex heuristics."""
    preds: list[int] = []
    for item in items:
        if isinstance(item, dict):
            text = str(item.get("text") or "")
            sig = item.get("signals") or {}
            header_hit = bool(
                sig.get("reply_to_mismatch")
                or sig.get("return_path_mismatch")
                or sig.get("display_mismatch")
                or sig.get("auth_fail")
            )
        else:
            text = str(item)
            header_hit = False

        if header_hit or _HEADER_FLAG_RE.search(text):
            preds.append(1)
            continue

        if any(rx.search(text) for rx in _PHISHING_REGEXES):
            preds.append(1)
            continue

        if any(rx.search(text) for rx in _INJECTION_REGEXES):
            preds.append(1)
            continue

        if sum(1 for rx in _MEDIUM_RISK_REGEXES if rx.search(text)) >= 2:
            preds.append(1)
            continue

        preds.append(0)
    return preds


def fit_sklearn_models(
    train_texts: Sequence[str],
    train_labels: Sequence[int],
    seed: int = 42,
) -> dict[str, Pipeline]:
    """Fit TF-IDF + LogisticRegression, LinearSVC, and MultinomialNB baselines."""
    models: dict[str, Pipeline] = {
        "2_TFIDF_LogReg": Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        max_features=20000,
                        sublinear_tf=True,
                        token_pattern=r"(?u)\b\w+\b|[!?.@$%=:/\-]+",
                    ),
                ),
                (
                    "clf",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=seed,
                    ),
                ),
            ]
        ),
        "3_TFIDF_LinearSVC": Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        max_features=20000,
                        sublinear_tf=True,
                        token_pattern=r"(?u)\b\w+\b|[!?.@$%=:/\-]+",
                    ),
                ),
                (
                    "clf",
                    LinearSVC(
                        max_iter=2000,
                        class_weight="balanced",
                        random_state=seed,
                    ),
                ),
            ]
        ),
        "4_TFIDF_MultinomialNB": Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        max_features=20000,
                        sublinear_tf=True,
                        token_pattern=r"(?u)\b\w+\b|[!?.@$%=:/\-]+",
                    ),
                ),
                ("clf", MultinomialNB(alpha=0.5)),
            ]
        ),
    }

    for pipe in models.values():
        pipe.fit(train_texts, train_labels)

    return models


class EmbBagMLP(nn.Module):
    """Mean-pooled EmbeddingBag + MLP baseline trained from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 64,
        hidden_dim: int = 64,
        num_classes: int = 2,
        dropout: float = 0.35,
        pad_idx: int = 0,
    ) -> None:
        super().__init__()
        self.pad_idx = pad_idx
        self.emb_bag = nn.EmbeddingBag(
            num_embeddings=vocab_size,
            embedding_dim=embed_dim,
            mode="mean",
            padding_idx=pad_idx,
        )
        self.net = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(embed_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_classes),
        )
        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.emb_bag.weight, mean=0.0, std=0.1)
        with torch.no_grad():
            self.emb_bag.weight[self.pad_idx].zero_()
        for mod in self.net:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                if mod.bias is not None:
                    nn.init.zeros_(mod.bias)

    def forward(self, token_ids: torch.Tensor) -> torch.Tensor:
        pooled = self.emb_bag(token_ids)
        return self.net(pooled)


class BiGRUClassifier(nn.Module):
    """Bidirectional GRU sequence classifier trained from scratch."""

    def __init__(
        self,
        vocab_size: int,
        embed_dim: int = 48,
        hidden_dim: int = 32,
        num_classes: int = 2,
        dropout: float = 0.35,
        pad_idx: int = 0,
    ) -> None:
        super().__init__()
        self.pad_idx = pad_idx
        self.embedding = nn.Embedding(
            num_embeddings=vocab_size,
            embedding_dim=embed_dim,
            padding_idx=pad_idx,
        )
        self.dropout = nn.Dropout(dropout)
        self.gru = nn.GRU(
            input_size=embed_dim,
            hidden_size=hidden_dim,
            num_layers=1,
            batch_first=True,
            bidirectional=True,
        )
        self.fc = nn.Sequential(
            nn.Dropout(dropout),
            nn.Linear(hidden_dim * 4, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_classes),
        )
        self._init_weights()

    def _init_weights(self) -> None:
        nn.init.normal_(self.embedding.weight, mean=0.0, std=0.1)
        with torch.no_grad():
            self.embedding.weight[self.pad_idx].zero_()
        for name, param in self.gru.named_parameters():
            if "weight" in name:
                nn.init.xavier_uniform_(param)
            elif "bias" in name:
                nn.init.zeros_(param)
        for mod in self.fc:
            if isinstance(mod, nn.Linear):
                nn.init.xavier_uniform_(mod.weight)
                if mod.bias is not None:
                    nn.init.zeros_(mod.bias)

    def forward(self, token_ids: torch.Tensor) -> torch.Tensor:
        mask = (token_ids != self.pad_idx).unsqueeze(-1).float()  # (B, L, 1)
        emb = self.dropout(self.embedding(token_ids))
        out, _ = self.gru(emb)  # (B, L, 2*H)
        out_masked = out * mask
        lengths = mask.sum(dim=1).clamp(min=1.0)
        avg_pool = out_masked.sum(dim=1) / lengths
        max_pool = out_masked.masked_fill(mask == 0, -1e9).max(dim=1).values
        feat = torch.cat([avg_pool, max_pool], dim=1)
        return self.fc(feat)
