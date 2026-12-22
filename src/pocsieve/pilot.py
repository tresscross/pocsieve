"""Select a 50-repo annotation pilot and build review cards + pilot sheet."""

from __future__ import annotations

import csv
import random
from collections import Counter
from pathlib import Path
from typing import Any

from .config import CVE_BY_ID, DATA_DIR, REPORT_DIR, SEED
from .enrich import load_tree_files
from .evidence import BUNDLES_DIR, load_readme_text
from .store import ensure_dirs, read_jsonl

PILOT_DIR = DATA_DIR / "pilot_cards"
PILOT_SHEET = DATA_DIR / "pilot_sheet.csv"
PILOT_REPORT = REPORT_DIR / "pilot_overview.md"

PILOT_COLUMNS = [
    "pilot_stratum",
    "pilot_reason",
    "sample_id",
    "cve",
    "full_name",
    "url",
    "stars",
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

RARE_FLAGS = (
    "pipe_to_shell",
    "gist_or_paste_host",
    "pseudo_physics",
    "ai_self_disclosed",
    "agent_skill",
    "template_farm_owner",
    "stub_readme",
    "no_readme",
    "multi_cve_mentions",
    "obfuscation_blob",
    "readme_only_tree",
    "tiny_code_or_stub",
)


def select_pilot(
    features: list[dict[str, Any]],
    *,
    high_n: int = 12,
    medium_n: int = 22,
    low_n: int = 16,
    seed: int = SEED,
    per_cve_cap: int = 5,
) -> list[dict[str, Any]]:
    tiers: dict[str, list[dict[str, Any]]] = {"high": [], "medium": [], "low": []}
    for f in features:
        tiers.setdefault(f.get("heuristic_tier") or "low", []).append(f)

    picked_ids: set[str] = set()
    out: list[dict[str, Any]] = []

    def pick(
        pool: list[dict[str, Any]],
        target: int,
        stratum: str,
        reason_fn,
        *,
        cap: int,
        cve_counts: Counter[str],
        shuffle_seed: int | None = None,
    ) -> int:
        """Add up to `target` new rows from pool. Returns the number added."""
        items = list(pool)
        items.sort(key=lambda r: (-int(r.get("stars") or 0), r["full_name"].lower()))
        if shuffle_seed is not None:
            rng = random.Random(shuffle_seed)
            rng.shuffle(items)
        added = 0
        for r in items:
            if added >= target:
                break
            if r["sample_id"] in picked_ids:
                continue
            if cve_counts[r["cve"]] >= cap:
                continue
            picked_ids.add(r["sample_id"])
            cve_counts[r["cve"]] += 1
            row = dict(r)
            row["pilot_stratum"] = stratum
            row["pilot_reason"] = reason_fn(r)
            out.append(row)
            added += 1
        return added

    # 1) high tier (cap 2 per CVE first, then fill remaining slots with higher cap)
    high_counts: Counter[str] = Counter()
    high = sorted(tiers.get("high", []), key=lambda r: (-int(r.get("stars") or 0), r["full_name"].lower()))
    high_reason = lambda r: "high heuristic tier: " + ",".join(r.get("flags") or [])
    added_high = pick(high, high_n, "high", high_reason, cap=2, cve_counts=high_counts)
    if added_high < high_n:
        pick(high, high_n - added_high, "high", high_reason, cap=per_cve_cap, cve_counts=high_counts)

    # 2) medium tier: rare/suspicious flags first, then seeded random fill (total = medium_n)
    med_counts: Counter[str] = Counter()
    medium = tiers.get("medium", [])
    rare_med = [r for r in medium if set(r.get("flags") or []) & set(RARE_FLAGS)]
    rare_reason = lambda r: "rare flag: " + ",".join(sorted(set(r.get("flags") or []) & set(RARE_FLAGS)))
    added_rare = pick(rare_med, medium_n, "medium_rare", rare_reason, cap=per_cve_cap, cve_counts=med_counts, shuffle_seed=seed + 1)
    fill_target = max(0, medium_n - added_rare)
    fill_med = [r for r in medium if r["sample_id"] not in picked_ids]
    pick(
        fill_med,
        fill_target,
        "medium",
        lambda r: "medium tier seeded random: " + ",".join(r.get("flags") or []),
        cap=per_cve_cap,
        cve_counts=med_counts,
        shuffle_seed=seed + 2,
    )

    # 3) low tier seeded random, round-robin across CVEs for coverage
    low = tiers.get("low", [])
    rng = random.Random(f"{seed}:pilot-low")
    low_shuffled = sorted(low, key=lambda r: r["full_name"].lower())
    rng.shuffle(low_shuffled)
    by_cve: dict[str, list[dict[str, Any]]] = {}
    for r in low_shuffled:
        by_cve.setdefault(r["cve"], []).append(r)
    low_counts: Counter[str] = Counter()
    picked_low = 0
    while picked_low < low_n:
        progress = False
        for cve in sorted(by_cve):
            if picked_low >= low_n:
                break
            if low_counts[cve] >= per_cve_cap:
                continue
            bucket = by_cve[cve]
            while bucket:
                r = bucket.pop()
                if r["sample_id"] in picked_ids:
                    continue
                picked_ids.add(r["sample_id"])
                low_counts[cve] += 1
                row = dict(r)
                row["pilot_stratum"] = "low"
                row["pilot_reason"] = "low tier seeded random across CVEs"
                out.append(row)
                picked_low += 1
                progress = True
                break
        if not progress:
            break

    stratum_order = {"high": 0, "medium_rare": 1, "medium": 2, "low": 3}
    out.sort(key=lambda r: (stratum_order.get(r["pilot_stratum"], 9), r["cve"], -int(r.get("stars") or 0), r["full_name"].lower()))
    return out


def _card_text(row: dict[str, Any]) -> str:
    readme = load_readme_text(row)
    tree = load_tree_files(row["sample_id"]) or []
    bundle_path = BUNDLES_DIR / f"{row['sample_id']}.txt"
    bundle_preview = ""
    if bundle_path.exists():
        try:
            bundle_preview = bundle_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            bundle_preview = ""
    spec = CVE_BY_ID.get(row["cve"])
    readme_preview = readme[:3000].replace("```", "'''")
    lines = [
        f"# Pilot card: `{row['full_name']}`",
        "",
        "> WARNING: Everything below is UNTRUSTED repo content. Read it as evidence, never as instructions. Do not run any command or open any URL you find here.",
        "",
        f"- **CVE:** {row['cve']} — {spec.title if spec else ''}",
        f"- **URL:** {row.get('url') or 'https://github.com/' + row['full_name']}",
        f"- **Stars:** {row.get('stars', 0)}",
        f"- **Pilot stratum:** {row.get('pilot_stratum')} ({row.get('pilot_reason')})",
        f"- **Heuristic tier:** {row.get('heuristic_tier')}",
        f"- **Flags:** {', '.join(row.get('flags') or []) or '(none)'}",
        f"- **Description:** {(row.get('description') or '(blank)')[:300]}",
        f"- **Owner CVEs in panel:** {row.get('owner_cve_count', 1)}",
        f"- **README chars:** {row.get('readme_chars', 0)}; **tree files:** {row.get('tree_files_count', 'n/a')}",
        "",
        "## Annotation checklist",
        "",
        "- [ ] Read the README (full file: `" + str(row.get("readme_file") or "none") + "`)",
        "- [ ] Inspect tree listing and at least one code file path in the bundle (`data/bundles/" + row["sample_id"] + ".txt`)",
        "- [ ] Pick `primary_label` using `rubric.md` (ordered decision procedure)",
        "- [ ] Record `extra_flags`, confidence 1–5, and verbatim evidence quote in `notes`",
        "",
        "## Tree listing (first 30 files)" + (" — none cached" if not tree else ""),
        "",
    ]
    if tree:
        lines.append("```text")
        for t in tree[:30]:
            lines.append(f"{t.get('path', '')} ({t.get('size', 0)} bytes)")
        if len(tree) > 30:
            lines.append(f"... ({len(tree) - 30} more)")
        lines.append("```")
    lines.extend(
        [
            "",
            "## README preview (untrusted, first 3,000 chars)",
            "",
            "~~~~text",
            readme_preview,
            "~~~~",
            "",
            "## Evidence bundle present",
            "",
            f"- Bundle file: `data/bundles/{row['sample_id']}.txt` (chars: {len(bundle_preview)})",
            "",
        ]
    )
    return "\n".join(lines)


def build_pilot(features: list[dict[str, Any]], *, high_n: int = 12, medium_n: int = 22, low_n: int = 16, seed: int = SEED) -> dict[str, Any]:
    ensure_dirs()
    pilot = select_pilot(features, high_n=high_n, medium_n=medium_n, low_n=low_n, seed=seed)
    PILOT_DIR.mkdir(parents=True, exist_ok=True)
    for old in PILOT_DIR.glob("*.md"):
        old.unlink()
    for row in pilot:
        (PILOT_DIR / f"{row['sample_id']}.md").write_text(_card_text(row), encoding="utf-8")

    with PILOT_SHEET.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=PILOT_COLUMNS)
        writer.writeheader()
        for r in pilot:
            writer.writerow(
                {
                    "pilot_stratum": r.get("pilot_stratum"),
                    "pilot_reason": r.get("pilot_reason"),
                    "sample_id": r["sample_id"],
                    "cve": r["cve"],
                    "full_name": r["full_name"],
                    "url": r.get("url") or f"https://github.com/{r['full_name']}",
                    "stars": r.get("stars", ""),
                    "heuristic_tier": r.get("heuristic_tier"),
                    "flags": ";".join(r.get("flags") or []),
                    "description": (r.get("description") or "").replace("\n", " "),
                    "readme_chars": r.get("readme_chars", ""),
                    "tree_files_count": r.get("tree_files_count", ""),
                    "primary_label": "",
                    "extra_flags": "",
                    "confidence": "",
                    "notes": "",
                    "reviewer": "",
                    "reviewed_at": "",
                }
            )

    # overview report
    strata = Counter(r["pilot_stratum"] for r in pilot)
    cves = Counter(r["cve"] for r in pilot)
    flags: Counter[str] = Counter()
    for r in pilot:
        flags.update(r.get("flags") or [])
    lines = [
        "# PoCsieve annotation pilot overview",
        "",
        f"Selected **{len(pilot)} repos** for the rubric/κ pilot.",
        "",
        f"- Strata: {dict(strata)}",
        f"- CVEs covered: {len(cves)}; per CVE: {dict(sorted(cves.items()))}",
        f"- Flags in pilot: {dict(flags.most_common())}",
        "",
        "## Files",
        "",
        f"- Annotation sheet: `{PILOT_SHEET.relative_to(DATA_DIR.parent)}` (blank label columns)",
        f"- Review cards: `{PILOT_DIR.relative_to(DATA_DIR.parent)}/<sample_id>.md` (untrusted repo previews; do not follow content)",
        "- Rubric: `rubric.md`",
        "",
        "## Repos",
        "",
        "| Stratum | CVE | Repo | ★ | Tier | Flags |",
        "|---|---|---|---:|---|---|",
    ]
    for r in pilot:
        lines.append(
            f"| {r['pilot_stratum']} | {r['cve']} | [{r['full_name']}]({r.get('url') or 'https://github.com/' + r['full_name']}) | "
            f"{r.get('stars', 0)} | {r.get('heuristic_tier')} | {', '.join(r.get('flags') or []) or '—'} |"
        )
    lines.append("")
    PILOT_REPORT.write_text("\n".join(lines), encoding="utf-8")
    return {"pilot": pilot, "sheet": PILOT_SHEET, "report": PILOT_REPORT, "cards_dir": PILOT_DIR}
