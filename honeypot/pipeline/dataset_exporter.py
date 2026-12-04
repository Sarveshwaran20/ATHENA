"""Deduplicated JSONL dataset exporter for ATHENA Autoencoder + REINFORCE retraining.

Labeling rules:
  - canary_triggered OR exploit-signature match OR gateway_risk >= min_risk (default 0.85)
    -> label=1 (malicious supervised sample)
  - ae_min_risk (0.35) <= gateway_risk < min_risk
    -> unlabeled text for Stage 1 autoencoder pretraining
  - below ae_min_risk (without canary or exploit signature)
    -> discarded (not promoted as training labels)

Channel max_len defaults: file=192, web=128, email=160.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Literal

if __package__ in (None, ""):
    _parent = str(Path(__file__).resolve().parents[2])
    if _parent not in sys.path:
        sys.path.insert(0, _parent)

from pydantic import BaseModel, Field

from honeypot.pipeline.sanitizer import sanitize_text, sha256_text
from honeypot.pipeline.telemetry import has_exploit_signature

ChannelType = Literal["file", "web", "email"]

DEFAULT_CHANNEL_MAX_LEN: dict[ChannelType, int] = {
    "file": 192,
    "web": 128,
    "email": 160,
}

# Only content-bearing events should enter model training splits
_EXPORTABLE_EVENT_TYPES = frozenset(
    {
        "command_exec",
        "http_request",
        "email_capture",
        "file_drop",
        "canary_trigger",
    }
)


class LabeledSample(BaseModel):
    """Schema for supervised REINFORCE / classifier fine-tuning samples."""

    channel: ChannelType
    text: str = Field(min_length=1)
    label: Literal[0, 1]
    sha256: str = Field(min_length=64, max_length=64)
    source: str = "athena_honeypot"
    mitre_id: str | None = None
    gateway_risk: float | None = None


class UnlabeledSample(BaseModel):
    """Schema for Stage 1 unsupervised sequence autoencoder pretraining."""

    channel: ChannelType
    text: str = Field(min_length=1)
    sha256: str = Field(min_length=64, max_length=64)
    source: str = "athena_honeypot"
    gateway_risk: float | None = None


class ExportReport(BaseModel):
    """Summary statistics produced by dataset_exporter."""

    events_read: int = 0
    deduplicated_skipped: int = 0
    discarded_low_risk: int = 0
    labeled_count: int = 0
    unlabeled_ae_count: int = 0
    train_count: int = 0
    val_count: int = 0
    replay_blended_count: int = 0
    train_path: str
    val_path: str
    autoencoder_path: str


def _is_val_split(digest: str, val_ratio: float) -> bool:
    """Deterministic split using SHA-256 prefix so repeated exports are reproducible."""
    if val_ratio <= 0.0:
        return False
    if val_ratio >= 1.0:
        return True
    bucket = int(digest[:8], 16) / 0xFFFFFFFF
    return bucket < val_ratio


def _load_replay_buffer(
    replay_path: Path, channel_max_len: dict[ChannelType, int]
) -> list[LabeledSample]:
    """Load validated replay-buffer samples for anti-forgetting blending."""
    samples: list[LabeledSample] = []
    if not replay_path.exists():
        return samples
    for raw_line in replay_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        obj = json.loads(raw_line)
        chan = obj.get("channel", "web")
        if chan not in DEFAULT_CHANNEL_MAX_LEN:
            continue
        text = sanitize_text(str(obj.get("text", "")), max_chars=channel_max_len[chan]).strip()
        if not text:
            continue
        label_val = 1 if int(obj.get("label", 0)) == 1 else 0
        digest = str(obj.get("sha256") or sha256_text(text))
        samples.append(
            LabeledSample(
                channel=chan,
                text=text,
                label=label_val,  # type: ignore[arg-type]
                sha256=digest,
                source=str(obj.get("source", "replay_buffer")),
                mitre_id=obj.get("mitre_id"),
                gateway_risk=obj.get("gateway_risk"),
            )
        )
    return samples


def _blend_with_replay(
    new_samples: list[LabeledSample],
    replay_samples: list[LabeledSample],
    target_new_ratio: float = 0.20,
    seed: int = 42,
) -> list[LabeledSample]:
    """Blend new malicious samples at 15-25% with stratified replay buffer samples."""
    if not new_samples or not replay_samples:
        return list(new_samples)

    clamped_ratio = max(0.15, min(0.25, target_new_ratio))
    desired_replay = int(round(len(new_samples) * ((1.0 - clamped_ratio) / clamped_ratio)))
    rng = random.Random(seed)

    benign = [s for s in replay_samples if s.label == 0]
    malicious = [s for s in replay_samples if s.label == 1]

    selected_replay: list[LabeledSample] = []
    if benign and malicious:
        half = max(1, desired_replay // 2)
        selected_replay.extend(rng.sample(benign, min(half, len(benign))))
        selected_replay.extend(rng.sample(malicious, min(desired_replay - len(selected_replay), len(malicious))))
    else:
        selected_replay.extend(
            rng.sample(replay_samples, min(desired_replay, len(replay_samples)))
        )

    combined = list(new_samples) + selected_replay
    rng.shuffle(combined)
    return combined


def export_dataset(
    *,
    events_path: Path,
    out_dir: Path,
    min_risk: float = 0.85,
    ae_min_risk: float = 0.35,
    val_ratio: float = 0.20,
    channel_max_len: dict[ChannelType, int] | None = None,
    replay_buffer_path: Path | None = None,
    replay_new_ratio: float = 0.20,
) -> ExportReport:
    """Export deduplicated labeled (train/val) and autoencoder-unlabeled JSONL datasets."""
    max_lens = dict(channel_max_len or DEFAULT_CHANNEL_MAX_LEN)
    out_dir.mkdir(parents=True, exist_ok=True)

    train_path = out_dir / "supervised_train.jsonl"
    val_path = out_dir / "supervised_val.jsonl"
    ae_path = out_dir / "autoencoder_unlabeled.jsonl"

    seen_hashes: set[str] = set()
    labeled: list[LabeledSample] = []
    unlabeled: list[UnlabeledSample] = []
    events_read = 0
    dedup_skipped = 0
    discarded = 0

    if events_path.exists():
        for raw_line in events_path.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            events_read += 1
            record = json.loads(raw_line)
            if record.get("event_type") not in _EXPORTABLE_EVENT_TYPES:
                continue

            channel = record.get("channel")
            if channel not in max_lens:
                continue

            raw_text = str(record.get("payload_preview", ""))
            capped_text = sanitize_text(raw_text, max_chars=max_lens[channel]).strip()
            if not capped_text:
                continue

            digest = str(record.get("sha256") or "")
            if len(digest) != 64:
                digest = hashlib.sha256(capped_text.encode("utf-8")).hexdigest()

            if digest in seen_hashes:
                dedup_skipped += 1
                continue
            seen_hashes.add(digest)

            canary_hit = bool(record.get("canary_triggered", False))
            risk_raw = record.get("gateway_risk")
            risk: float | None = float(risk_raw) if isinstance(risk_raw, (int, float)) else None
            exploit_hit = has_exploit_signature(capped_text)

            if canary_hit or exploit_hit or (risk is not None and risk >= min_risk):
                labeled.append(
                    LabeledSample(
                        channel=channel,
                        text=capped_text,
                        label=1,
                        sha256=digest,
                        mitre_id=record.get("mitre_id"),
                        gateway_risk=risk,
                    )
                )
            elif risk is not None and ae_min_risk <= risk < min_risk:
                unlabeled.append(
                    UnlabeledSample(
                        channel=channel,
                        text=capped_text,
                        sha256=digest,
                        gateway_risk=risk,
                    )
                )
            else:
                discarded += 1

    train_samples: list[LabeledSample] = []
    val_samples: list[LabeledSample] = []
    for sample in labeled:
        if _is_val_split(sample.sha256, val_ratio):
            val_samples.append(sample)
        else:
            train_samples.append(sample)

    replay_blended_count = 0
    if replay_buffer_path is not None:
        replay = _load_replay_buffer(replay_buffer_path, max_lens)
        if replay and train_samples:
            before = len(train_samples)
            train_samples = _blend_with_replay(
                train_samples, replay, target_new_ratio=replay_new_ratio
            )
            replay_blended_count = len(train_samples) - before

    train_path.write_text(
        "".join(s.model_dump_json() + "\n" for s in train_samples), encoding="utf-8"
    )
    val_path.write_text(
        "".join(s.model_dump_json() + "\n" for s in val_samples), encoding="utf-8"
    )
    ae_path.write_text(
        "".join(s.model_dump_json() + "\n" for s in unlabeled), encoding="utf-8"
    )

    return ExportReport(
        events_read=events_read,
        deduplicated_skipped=dedup_skipped,
        discarded_low_risk=discarded,
        labeled_count=len(labeled),
        unlabeled_ae_count=len(unlabeled),
        train_count=len(train_samples),
        val_count=len(val_samples),
        replay_blended_count=replay_blended_count,
        train_path=str(train_path),
        val_path=str(val_path),
        autoencoder_path=str(ae_path),
    )


def main() -> None:
    """CLI entrypoint for exporting deduplicated ATHENA training datasets."""
    parser = argparse.ArgumentParser(
        description="Export deduplicated ATHENA CNN/Autoencoder JSONL datasets from honeypot logs."
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=Path("quarantine/events.jsonl"),
        help="Input JSONL event log path",
    )
    parser.add_argument(
        "--min-risk",
        type=float,
        default=0.85,
        help="Minimum gateway risk score for automatic label=1 (default: 0.85)",
    )
    parser.add_argument(
        "--ae-min-risk",
        type=float,
        default=0.35,
        help="Minimum gateway risk score for unlabeled autoencoder pretraining (default: 0.35)",
    )
    parser.add_argument(
        "--val-ratio",
        type=float,
        default=0.20,
        help="Validation split fraction for supervised samples (default: 0.20)",
    )
    parser.add_argument(
        "--replay-buffer",
        type=Path,
        default=None,
        help="Optional existing JSONL replay buffer for 15-25%% anti-forgetting blending",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("quarantine/exports"),
        help="Output directory for JSONL splits (default: quarantine/exports)",
    )
    args = parser.parse_args()

    report = export_dataset(
        events_path=args.events,
        out_dir=args.out_dir,
        min_risk=args.min_risk,
        ae_min_risk=args.ae_min_risk,
        val_ratio=args.val_ratio,
        replay_buffer_path=args.replay_buffer,
    )
    print(report.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
