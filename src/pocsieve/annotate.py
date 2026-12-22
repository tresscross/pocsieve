"""Build the human annotation sheet from features."""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path
from typing import Any

from .config import DATA_DIR
from .store import read_jsonl

SHEET_PATH = DATA_DIR / "annotation_sheet.csv"

SHEET_COLUMNS = [
    "sample_id",
    "cve",
    "full_name",
    "url",
    "stars",
    "stratum",
    "heuristic_tier",
    "flags",
    "description",
    "readme_chars",
    "tree_files_count",
    "primary_label",
    "extra_flags",
    "confidence",
    "notes",
    "reviewer",
    "reviewed_at",
]


def build_sheet(force: bool = False) -> Path:
    if SHEET_PATH.exists() and not force:
        return SHEET_PATH
    features = read_jsonl(DATA_DIR / "features.jsonl")
    if not features:
        raise SystemExit("No features found. Run `enrich` first.")
    tier_rank = {"high": 0, "medium": 1, "low": 2}
    features = sorted(
        features,
        key=lambda f: (tier_rank.get(f.get("heuristic_tier") or "low", 3), -int(f.get("stars") or 0), f["full_name"].lower()),
    )
    with SHEET_PATH.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=SHEET_COLUMNS)
        writer.writeheader()
        for f in features:
            writer.writerow(
                {
                    "sample_id": f["sample_id"],
                    "cve": f["cve"],
                    "full_name": f["full_name"],
                    "url": f.get("url") or f"https://github.com/{f['full_name']}",
                    "stars": f.get("stars", ""),
                    "stratum": f.get("stratum", ""),
                    "heuristic_tier": f.get("heuristic_tier", ""),
                    "flags": ";".join(f.get("flags") or []),
                    "description": (f.get("description") or "").replace("\n", " "),
                    "readme_chars": f.get("readme_chars", ""),
                    "tree_files_count": f.get("tree_files_count", ""),
                    "primary_label": "",
                    "extra_flags": "",
                    "confidence": "",
                    "notes": "",
                    "reviewer": "",
                    "reviewed_at": "",
                }
            )
    return SHEET_PATH


def sheet_stats(features: list[dict[str, Any]]) -> dict[str, Any]:
    tiers = Counter(f.get("heuristic_tier") or "low" for f in features)
    flags: Counter[str] = Counter()
    for f in features:
        flags.update(f.get("flags") or [])
    return {"tiers": dict(tiers), "flags": dict(flags.most_common())}
