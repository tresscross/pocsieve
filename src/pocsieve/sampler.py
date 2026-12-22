"""Deterministic stratified sampling: top-starred + seeded random per CVE."""

from __future__ import annotations

import random
from collections import Counter
from typing import Any

from .config import CVES, DATA_DIR, SEED
from .store import safe_name, write_jsonl

SAMPLE_PATH = DATA_DIR / "sample.jsonl"


def sample_repos(
    rows: list[dict[str, Any]],
    *,
    top_n: int = 3,
    random_n: int = 12,
    seed: int = SEED,
    owner_cap: int = 2,
) -> list[dict[str, Any]]:
    """Stratified sample with a global per-owner cap (top-starred then seeded random)."""
    by_cve: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_cve.setdefault(r["cve"], []).append(r)

    owner_counts: Counter[str] = Counter()
    selected: list[dict[str, Any]] = []

    for spec in CVES:
        items = sorted(by_cve.get(spec.cve, []), key=lambda r: (-int(r.get("stars") or 0), r["full_name"].lower()))
        if not items:
            continue
        rank = {r["full_name"]: i + 1 for i, r in enumerate(items)}
        picked: list[tuple[dict[str, Any], str]] = []
        picked_names: set[str] = set()

        for r in items[:top_n]:
            owner = r["owner"]
            if owner_counts[owner] >= owner_cap:
                continue
            picked.append((r, "top_stars"))
            picked_names.add(r["full_name"])
            owner_counts[owner] += 1

        pool = [r for r in items if r["full_name"] not in picked_names]
        rng = random.Random(f"{seed}:{spec.cve}")
        rng.shuffle(pool)
        added = 0
        for r in pool:
            if added >= random_n:
                break
            owner = r["owner"]
            if owner_counts[owner] >= owner_cap:
                continue
            picked.append((r, "random"))
            picked_names.add(r["full_name"])
            owner_counts[owner] += 1
            added += 1

        for r, stratum in picked:
            out = dict(r)
            out["sample_id"] = f"{spec.cve}__{safe_name(r['full_name'])}"
            out["stratum"] = stratum
            out["stars_rank_in_cve"] = rank[r["full_name"]]
            out["sample_seed"] = seed
            selected.append(out)

    order = {spec.cve: i for i, spec in enumerate(CVES)}
    selected.sort(key=lambda r: (order.get(r["cve"], 99), 0 if r["stratum"] == "top_stars" else 1, r["stars_rank_in_cve"]))
    return selected


def run_sample(
    rows: list[dict[str, Any]],
    *,
    top_n: int = 3,
    random_n: int = 12,
    seed: int = SEED,
    owner_cap: int = 2,
) -> list[dict[str, Any]]:
    sample = sample_repos(rows, top_n=top_n, random_n=random_n, seed=seed, owner_cap=owner_cap)
    write_jsonl(SAMPLE_PATH, sample)
    return sample
