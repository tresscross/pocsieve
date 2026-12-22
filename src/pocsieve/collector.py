"""Collect repo metadata for the CVE panel from nomi-sec/PoC-in-GitHub."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from .config import CVES, DATA_DIR, NOMI_BASE, SNAPSHOT_DATE
from .store import ensure_dirs, http_get_text, write_jsonl

SNAPSHOT_PATH = DATA_DIR / "snapshot.jsonl"


def _normalize(cve: str, raw: dict[str, Any]) -> dict[str, Any]:
    owner = raw.get("owner") or {}
    return {
        "snapshot_date": SNAPSHOT_DATE,
        "cve": cve,
        "repo_id": raw.get("id"),
        "name": raw.get("name") or "",
        "full_name": raw.get("full_name") or "",
        "owner": owner.get("login") or "",
        "owner_type": owner.get("type") or "",
        "html_url": raw.get("html_url") or "",
        "description": (raw.get("description") or "").strip(),
        "fork": bool(raw.get("fork", False)),
        "created_at": raw.get("created_at"),
        "updated_at": raw.get("updated_at"),
        "pushed_at": raw.get("pushed_at"),
        "stars": int(raw.get("stargazers_count") or 0),
        "forks": int(raw.get("forks_count") or 0),
        "watchers": int(raw.get("watchers_count") or 0),
        "topics": raw.get("topics") or [],
        "source": "nomi-sec/PoC-in-GitHub",
    }


def collect() -> list[dict[str, Any]]:
    """Fetch all CVE JSON files for the panel and write data/snapshot.jsonl."""
    ensure_dirs()
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    missing: list[tuple[str, int]] = []

    for spec in CVES:
        year = spec.cve.split("-")[1]
        url = f"{NOMI_BASE}/{year}/{spec.cve}.json"
        status, text = http_get_text(url)
        if status != 200:
            missing.append((spec.cve, status))
            continue
        try:
            payload = json.loads(text)
        except ValueError:
            missing.append((spec.cve, -1))
            continue
        if isinstance(payload, dict):
            payload = [payload]
        for raw in payload:
            if not isinstance(raw, dict) or not raw.get("full_name"):
                continue
            key = (spec.cve, raw["full_name"].lower())
            if key in seen:
                continue
            seen.add(key)
            rows.append(_normalize(spec.cve, raw))

    # owner -> distinct CVEs in this snapshot (template-farm feature)
    owner_cves: dict[str, set[str]] = defaultdict(set)
    owner_repos: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        owner_cves[r["owner"]].add(r["cve"])
        owner_repos[r["owner"]].add(r["full_name"].lower())
    for r in rows:
        r["owner_cve_count"] = len(owner_cves[r["owner"]])
        r["owner_repo_count"] = len(owner_repos[r["owner"]])

    # earliest repo creation per CVE, for relative timing
    first_seen: dict[str, str] = {}
    for r in rows:
        c = r["created_at"] or ""
        if c and (r["cve"] not in first_seen or c < first_seen[r["cve"]]):
            first_seen[r["cve"]] = c
    for r in rows:
        r["first_repo_created_in_cve"] = first_seen.get(r["cve"])

    rows.sort(key=lambda r: (r["cve"], -r["stars"], r["full_name"].lower()))
    write_jsonl(SNAPSHOT_PATH, rows)
    if missing:
        print(f"[collect] missing/failed CVEs: {missing}")
    return rows
