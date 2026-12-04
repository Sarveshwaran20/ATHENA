"""Vocabulary and security-aware tokenizer for ATHENA Bastion Email Analysis."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
from typing import Iterable


_TOKEN_RE = re.compile(
    r"\[[A-Z_]+\]"
    r"|FLAG_[A-Z0-9_]+"
    r"|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+"
    r"|[A-Za-z0-9_]+"
    r"|[^\s]"
)


class EmailVocab:
    """Word/domain/symbol vocabulary built strictly from the training split."""

    PAD_TOKEN = "<PAD>"
    UNK_TOKEN = "<UNK>"

    def __init__(self, max_tokens: int = 10000) -> None:
        if max_tokens < 3:
            raise ValueError("max_tokens must be at least 3 to hold <PAD>, <UNK>, and tokens.")
        self.max_tokens = max_tokens
        self.token_to_id: dict[str, int] = {
            self.PAD_TOKEN: 0,
            self.UNK_TOKEN: 1,
        }
        self.id_to_token: list[str] = [self.PAD_TOKEN, self.UNK_TOKEN]

    @property
    def pad_id(self) -> int:
        return 0

    @property
    def unk_id(self) -> int:
        return 1

    def __len__(self) -> int:
        return len(self.id_to_token)

    @staticmethod
    def tokenize(text: str) -> list[str]:
        """Tokenize email text while preserving domains, email symbols, and punctuation."""
        if not text:
            return []
        tokens: list[str] = []
        for tok in _TOKEN_RE.findall(text):
            if tok.startswith("FLAG_") or (tok.startswith("[") and tok.endswith("]")):
                tokens.append(tok)
            else:
                tokens.append(tok.lower())
        return tokens

    def fit(self, train_texts: Iterable[str]) -> "EmailVocab":
        """Fit vocabulary strictly on training split texts."""
        counter: Counter[str] = Counter()
        for text in train_texts:
            counter.update(self.tokenize(text))

        self.token_to_id = {
            self.PAD_TOKEN: 0,
            self.UNK_TOKEN: 1,
        }
        self.id_to_token = [self.PAD_TOKEN, self.UNK_TOKEN]

        capacity = self.max_tokens - 2
        for token, _ in counter.most_common(capacity):
            if token in self.token_to_id:
                continue
            self.token_to_id[token] = len(self.id_to_token)
            self.id_to_token.append(token)
        return self

    def encode(self, text: str, max_len: int = 256) -> list[int]:
        """Encode a single email string into fixed-length token IDs."""
        tokens = self.tokenize(text)[:max_len]
        ids = [self.token_to_id.get(tok, self.unk_id) for tok in tokens]
        if len(ids) < max_len:
            ids.extend([self.pad_id] * (max_len - len(ids)))
        return ids

    def encode_batch(self, texts: Iterable[str], max_len: int = 256) -> list[list[int]]:
        """Encode a batch of email strings into fixed-length token ID lists."""
        return [self.encode(t, max_len=max_len) for t in texts]

    def save(self, path: str | Path) -> None:
        """Persist vocabulary state to JSON."""
        payload = {
            "max_tokens": self.max_tokens,
            "id_to_token": self.id_to_token,
        }
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "EmailVocab":
        """Load vocabulary state from JSON."""
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        vocab = cls(max_tokens=int(payload["max_tokens"]))
        vocab.id_to_token = list(payload["id_to_token"])
        vocab.token_to_id = {tok: idx for idx, tok in enumerate(vocab.id_to_token)}
        return vocab
