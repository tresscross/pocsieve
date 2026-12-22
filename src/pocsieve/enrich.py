"""Enrich sampled repos with pinned README text, deterministic signals, and optional trees."""

from __future__ import annotations

import json
import os
import random
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DATA_DIR, SEED
from .signals import extract_signals, summarize_tree
from .store import TREE_CACHE, ensure_dirs, fetch_readme, git_head_sha, github_api_get, read_jsonl, write_jsonl

FEATURES_PATH = DATA_DIR / "features.jsonl"
READMES_DIR = DATA_DIR / "readmes"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tree_cache_path(sample_id: str) -> Path:
    return TREE_CACHE / f"{sample_id}.json"


def load_tree_files(sample_id: str) -> list[dict[str, Any]] | None:
    p = _tree_cache_path(sample_id)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else None
        except ValueError:
            return None
    return None


def git_tree_files(full_name: str) -> list[dict[str, Any]] | None:
    """Paths from the tree-only git fetch cache (`pocsieve scan`); sizes unknown (None)."""
    from .scan import FULL_TREE_CACHE
    from .store import safe_name

    p = FULL_TREE_CACHE / f"{safe_name(full_name)}.json"
    if not p.exists():
        return None
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return None
    files = d.get("files")
    if not isinstance(files, list):
        return None
    return [{"path": str(f.get("path", "")), "size": None} for f in files]


def best_tree(feat: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, str | None]:
    """API tree (with sizes) if cached, else the git tree-only listing (no sizes)."""
    t = load_tree_files(feat["sample_id"])
    if t is not None:
        return t, "api"
    t = git_tree_files(feat.get("full_name") or "")
    return (t, "git") if t is not None else (None, None)


def tree_unavailable(sample_id: str) -> bool:
    p = _tree_cache_path(sample_id)
    if not p.exists():
        return False
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return False
    return isinstance(data, dict) and "unavailable" in data


def _base_row(sample_row: dict[str, Any]) -> dict[str, Any]:
    return {
        "sample_id": sample_row["sample_id"],
        "cve": sample_row["cve"],
        "full_name": sample_row["full_name"],
        "owner": sample_row["owner"],
        "url": sample_row["html_url"],
        "description": sample_row.get("description") or "",
        "topics": sample_row.get("topics") or [],
        "stars": sample_row.get("stars", 0),
        "forks": sample_row.get("forks", 0),
        "created_at": sample_row.get("created_at"),
        "pushed_at": sample_row.get("pushed_at"),
        "first_repo_created_in_cve": sample_row.get("first_repo_created_in_cve"),
        "owner_cve_count": sample_row.get("owner_cve_count", 1),
        "owner_repo_count": sample_row.get("owner_repo_count", 1),
        "stratum": sample_row.get("stratum"),
        "stars_rank_in_cve": sample_row.get("stars_rank_in_cve"),
        "seed": sample_row.get("sample_seed"),
    }


def _fetch_one(sample_row: dict[str, Any]) -> dict[str, Any]:
    full = sample_row["full_name"]
    sid = sample_row["sample_id"]
    head_sha = git_head_sha(full)
    rec = {
        "sample_id": sid,
        "full_name": full,
        "head_sha": head_sha,
        "fetched_at": _now(),
        "readme_name": None,
        "readme": "",
        "readme_error": None,
    }
    if not head_sha:
        rec["readme_error"] = "repo_missing_or_unreachable"
        return rec
    name, text, err = fetch_readme(full, head_sha)
    if text is not None:
        rec["readme_name"] = name
        rec["readme"] = text
    else:
        rec["readme_error"] = err
    return rec


def _signals_for(base: dict[str, Any], readme: str, tree_files: list[dict[str, Any]] | None) -> dict[str, Any]:
    return extract_signals(
        cve=base["cve"],
        description=base.get("description", ""),
        readme=readme,
        topics=base.get("topics") or [],
        owner_cve_count=int(base.get("owner_cve_count") or 1),
        tree_files=tree_files,
    )


def enrich(workers: int = 8, limit: int | None = None) -> list[dict[str, Any]]:
    """Resolve HEAD SHAs, fetch READMEs at the pinned SHA, and compute signals."""
    ensure_dirs()
    READMES_DIR.mkdir(parents=True, exist_ok=True)
    sample = read_jsonl(DATA_DIR / "sample.jsonl")
    if limit:
        sample = sample[:limit]
    if not sample:
        raise SystemExit("No sample found. Run `collect` and `sample` first.")

    fetched: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(_fetch_one, row): row["sample_id"] for row in sample}
        done = 0
        for fut in as_completed(futs):
            sid = futs[fut]
            try:
                fetched[sid] = fut.result()
            except Exception as exc:  # noqa: BLE001 - keep the batch running
                fetched[sid] = {
                    "sample_id": sid,
                    "full_name": "",
                    "head_sha": None,
                    "fetched_at": _now(),
                    "readme_name": None,
                    "readme": "",
                    "readme_error": f"exception:{type(exc).__name__}",
                }
            done += 1
            if done % 25 == 0 or done == len(sample):
                print(f"[enrich] fetched {done}/{len(sample)}")

    features: list[dict[str, Any]] = []
    for row in sample:
        base = _base_row(row)
        f = fetched.get(row["sample_id"], {})
        readme = f.get("readme") or ""
        if readme:
            (READMES_DIR / f"{row['sample_id']}.md").write_text(readme, encoding="utf-8")
        tree_files = load_tree_files(row["sample_id"])
        sig = _signals_for(base, readme, tree_files)
        flags = set(sig["flags"])
        if not f.get("head_sha") and f.get("readme_error") == "repo_missing_or_unreachable":
            flags.add("repo_missing_or_unreachable")
        sig["flags"] = sorted(flags)
        base.update(
            {
                "head_sha": f.get("head_sha"),
                "fetched_at": f.get("fetched_at") or _now(),
                "readme_found": bool(readme),
                "readme_name": f.get("readme_name"),
                "readme_error": f.get("readme_error"),
                "readme_file": f"data/readmes/{row['sample_id']}.md" if readme else None,
            }
        )
        base.update(sig)
        features.append(base)

    write_jsonl(FEATURES_PATH, features)
    return features


def _refresh_with_tree(feat: dict[str, Any], tree_files: list[dict[str, Any]]) -> dict[str, Any]:
    readme_file = feat.get("readme_file")
    readme = ""
    if readme_file:
        p = Path(readme_file)
        if not p.is_absolute():
            p = (DATA_DIR.parent / readme_file)
        if p.exists():
            readme = p.read_text(encoding="utf-8", errors="replace")
    sig = _signals_for(feat, readme, tree_files)
    flags = set(sig["flags"])
    if "repo_missing_or_unreachable" in (feat.get("flags") or []):
        flags.add("repo_missing_or_unreachable")
    sig["flags"] = sorted(flags)
    out = dict(feat)
    out.update(sig)
    out["tree_checked_at"] = _now()
    return out


def enrich_trees(limit: int = 60) -> dict[str, Any]:
    """Fetch recursive git trees via the GitHub REST API (60 req/hr unauthenticated)."""
    ensure_dirs()
    features = read_jsonl(FEATURES_PATH)
    if not features:
        raise SystemExit("No features found. Run `enrich` first.")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    # Seeded random order (NOT by heuristic tier): partial coverage must not be confounded with the
    # signals it is used to measure (bundled_binary, readme_only_tree only exist where a tree exists).
    rng = random.Random(f"{SEED}:trees")
    order = list(range(len(features)))
    rng.shuffle(order)
    touched = 0
    failures = 0
    remaining: int | None = None
    stopped_reason = "limit"
    for idx in order:
        if touched >= limit:
            stopped_reason = "limit"
            break
        feat = features[idx]
        if load_tree_files(feat["sample_id"]) is not None or tree_unavailable(feat["sample_id"]):
            continue
        if not feat.get("head_sha"):
            continue
        url = f"https://api.github.com/repos/{feat['full_name']}/git/trees/{feat['head_sha']}?recursive=1"
        status, data, headers = github_api_get(url, token=token)
        h_lower = {k.lower(): v for k, v in headers.items()}
        if "x-ratelimit-remaining" in h_lower:
            try:
                remaining = int(h_lower["x-ratelimit-remaining"])
            except ValueError:
                pass
        if status == 200 and isinstance(data, dict):
            tree = data.get("tree") or []
            if data.get("truncated"):
                print(f"[trees] WARNING truncated tree listing for {feat['full_name']}")
            compact = [
                {"path": str(x.get("path", "")), "size": int(x.get("size") or 0)}
                for x in tree
                if x.get("type") == "blob"
            ]
            _tree_cache_path(feat["sample_id"]).write_text(json.dumps(compact), encoding="utf-8")
            features[idx] = _refresh_with_tree(feat, compact)
            features[idx]["tree_truncated"] = bool(data.get("truncated"))
            touched += 1
            print(f"[trees] {touched}/{limit} {feat['full_name']} files={len(compact)} remaining={remaining}")
        elif status in (403, 429):
            stopped_reason = f"rate_limited_{status}"
            break
        elif status in (404, 409, 451):
            # Per-repo failure (deleted, empty, blocked): record it and keep going.
            _tree_cache_path(feat["sample_id"]).write_text(json.dumps({"unavailable": status}), encoding="utf-8")
            failures += 1
            continue
        else:
            failures += 1
            if failures >= 5:
                stopped_reason = f"too_many_errors_last_{status}"
                break
            continue
        if remaining is not None and remaining <= 1:
            stopped_reason = "rate_limit_exhausted"
            break
        if not token and touched >= limit:
            break
    write_jsonl(FEATURES_PATH, features)
    return {"touched": touched, "failures": failures, "remaining": remaining, "stopped_reason": stopped_reason, "token": bool(token)}


def resignal() -> list[dict[str, Any]]:
    """Recompute deterministic signals offline from cached READMEs + trees (no network)."""
    features = read_jsonl(FEATURES_PATH)
    if not features:
        raise SystemExit("No features found. Run `enrich` first.")
    out = []
    for feat in features:
        tree, source = best_tree(feat)
        row = _refresh_with_tree(feat, tree) if tree is not None else _refresh_readme_only(feat)
        row["tree_source"] = source
        out.append(row)
    write_jsonl(FEATURES_PATH, out)
    return out


def _refresh_readme_only(feat: dict[str, Any]) -> dict[str, Any]:
    readme_file = feat.get("readme_file")
    readme = ""
    if readme_file:
        p = Path(readme_file)
        if not p.is_absolute():
            p = DATA_DIR.parent / readme_file
        if p.exists():
            readme = p.read_text(encoding="utf-8", errors="replace")
    sig = _signals_for(feat, readme, None)
    flags = set(sig["flags"])
    if "repo_missing_or_unreachable" in (feat.get("flags") or []):
        flags.add("repo_missing_or_unreachable")
    sig["flags"] = sorted(flags)
    out = dict(feat)
    out.update(sig)
    return out


def tree_summary_for(sample_id: str) -> dict[str, Any]:
    return summarize_tree(load_tree_files(sample_id))
