"""Vocabulary and word+symbol tokenization built strictly on the training split."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Sequence

TOKEN_PATTERN = re.compile(
    r"\[[A-Z0-9_]+\]|[a-zA-Z0-9_]+(?:['’-][a-zA-Z0-9_]+)*|[^\s\w]"
)
STRUCTURAL_TOKEN_RE = re.compile(r"^\[[A-Z0-9_]+\]$")


class WebVocab:
    """Word + symbol vocabulary for webpage text and structural HTML cues."""

    PAD_TOKEN = "<PAD>"
    UNK_TOKEN = "<UNK>"

    def __init__(self, token_to_id: dict[str, int], max_len: int = 448) -> None:
        self.token_to_id = dict(token_to_id)
        if self.PAD_TOKEN not in self.token_to_id:
            self.token_to_id[self.PAD_TOKEN] = 0
        if self.UNK_TOKEN not in self.token_to_id:
            self.token_to_id[self.UNK_TOKEN] = 1
        self.id_to_token = {idx: tok for tok, idx in self.token_to_id.items()}
        self.pad_id = self.token_to_id[self.PAD_TOKEN]
        self.unk_id = self.token_to_id[self.UNK_TOKEN]
        self.max_len = max_len

    @staticmethod
    def tokenize(text: str) -> list[str]:
        """Tokenize text into structural markers, words, and individual symbols."""
        if not text:
            return []
        raw_tokens = TOKEN_PATTERN.findall(text)
        tokens: list[str] = []
        prev_sym: str | None = None
        sym_run = 0
        for tok in raw_tokens:
            if STRUCTURAL_TOKEN_RE.match(tok):
                norm = tok
                prev_sym = None
                sym_run = 0
            elif tok.isalnum() or "_" in tok or len(tok) > 1:
                norm = tok.lower()
                prev_sym = None
                sym_run = 0
            else:
                norm = tok.lower()
                if norm == prev_sym:
                    sym_run += 1
                    if sym_run >= 3:
                        continue
                else:
                    prev_sym = norm
                    sym_run = 1
            tokens.append(norm)
        return tokens

    @classmethod
    def build(
        cls,
        train_texts: Sequence[str],
        max_vocab: int = 20000,
        min_freq: int = 2,
        max_len: int = 448,
    ) -> "WebVocab":
        """Construct vocabulary strictly from training texts."""
        counts: Counter[str] = Counter()
        for text in train_texts:
            counts.update(cls.tokenize(text))

        token_to_id: dict[str, int] = {
            cls.PAD_TOKEN: 0,
            cls.UNK_TOKEN: 1,
        }
        for tok, freq in counts.most_common():
            if freq < min_freq and not STRUCTURAL_TOKEN_RE.match(tok):
                continue
            if tok in token_to_id:
                continue
            token_to_id[tok] = len(token_to_id)
            if len(token_to_id) >= max_vocab:
                break
        return cls(token_to_id=token_to_id, max_len=max_len)

    def encode(self, text: str, max_len: int | None = None, pad: bool = True) -> list[int]:
        """Encode text to token IDs with optional truncation and padding."""
        limit = self.max_len if max_len is None else max_len
        tokens = self.tokenize(text)
        if len(tokens) > limit:
            # Keep structural cues at the front and tail context at the end
            head = int(limit * 0.72)
            tail = limit - head
            tokens = tokens[:head] + (tokens[-tail:] if tail > 0 else [])

        ids = [self.token_to_id.get(tok, self.unk_id) for tok in tokens]
        if pad and len(ids) < limit:
            ids.extend([self.pad_id] * (limit - len(ids)))
        return ids

    def encode_batch(self, texts: Sequence[str], max_len: int | None = None) -> list[list[int]]:
        """Encode a batch of texts to fixed-length ID sequences."""
        limit = self.max_len if max_len is None else max_len
        return [self.encode(t, max_len=limit, pad=True) for t in texts]

    def save(self, path: str | Path) -> None:
        payload = {
            "pad_token": self.PAD_TOKEN,
            "unk_token": self.UNK_TOKEN,
            "max_len": self.max_len,
            "token_to_id": self.token_to_id,
        }
        Path(path).write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "WebVocab":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            token_to_id=payload["token_to_id"],
            max_len=int(payload.get("max_len", 448)),
        )

    def __len__(self) -> int:
        return len(self.token_to_id)
