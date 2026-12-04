import re
from collections import Counter

TOKEN_PATTERN = re.compile(r"[a-z0-9_]+|[^\s]")
DEFAULT_MAX_LEN = 160


class FileVocab:
    """Word and punctuation vocabulary with head+tail truncation for long files."""

    def __init__(self, max_tokens: int = 20000, min_freq: int = 2):
        self.pad_id = 0
        self.unk_id = 1
        self.max_tokens = max_tokens
        self.min_freq = min_freq
        self.token2id = {"<PAD>": self.pad_id, "<UNK>": self.unk_id}

    def fit(self, texts: list[str]):
        counts = Counter(
            tok for text in texts for tok in TOKEN_PATTERN.findall(text.lower())
        )
        effective_min = self.min_freq if len(counts) > (self.max_tokens - 2) else 1
        for tok, freq in counts.most_common():
            if len(self.token2id) >= self.max_tokens:
                break
            if freq < effective_min:
                break
            if tok not in self.token2id:
                self.token2id[tok] = len(self.token2id)

    def encode(self, text: str, max_len: int = DEFAULT_MAX_LEN) -> list[int]:
        tokens = TOKEN_PATTERN.findall(text.lower())
        if len(tokens) > max_len:
            head = max_len // 2
            tail = max_len - head
            tokens = tokens[:head] + tokens[-tail:]
        ids = [self.token2id.get(tok, self.unk_id) for tok in tokens]
        return ids + [self.pad_id] * (max_len - len(ids))
