"""Markdown summaries for the snapshot and enriched sample."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from .config import CVE_BY_ID, CVES, DATA_DIR, REPORT_DIR, SNAPSHOT_DATE
from .store import read_jsonl


def snapshot_summary() -> str:
    snap = read_jsonl(DATA_DIR / "snapshot.jsonl")
    feats = read_jsonl(DATA_DIR / "features.jsonl")
    lines: list[str] = []
    lines.append(f"# PoCsieve snapshot summary ({SNAPSHOT_DATE})")
    lines.append("")
    lines.append(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    lines.append("")
    if not snap:
        lines.append("_No snapshot found. Run `pocsieve collect`._")
        return "\n".join(lines) + "\n"

    unique_repos = {r["full_name"].lower() for r in snap}
    owners = {r["owner"] for r in snap}
    owner_cves: dict[str, set[str]] = defaultdict(set)
    for r in snap:
        owner_cves[r["owner"]].add(r["cve"])
    farmers = {o: sorted(s) for o, s in owner_cves.items() if len(s) >= 4}
    zero_star = sum(1 for r in snap if int(r.get("stars") or 0) == 0)
    blank_desc = sum(1 for r in snap if not (r.get("description") or "").strip())

    lines.append("## Headline")
    lines.append("")
    lines.append(f"- **Rows (CVE × repo):** {len(snap):,}")
    lines.append(f"- **Unique repositories:** {len(unique_repos):,}")
    lines.append(f"- **Unique owners:** {len(owners):,}")
    lines.append(f"- **Owners spanning ≥4 CVEs in panel:** {len(farmers)}")
    lines.append(f"- **Zero-star rows:** {zero_star:,} ({100*zero_star/len(snap):.1f}%)")
    lines.append(f"- **Blank description rows:** {blank_desc:,} ({100*blank_desc/len(snap):.1f}%)")
    lines.append("")

    lines.append("## Repos per CVE")
    lines.append("")
    lines.append("| CVE | Tier | Repos | Top ★ | 0★ % | Median ★ | KEV | EPSS | Product |")
    lines.append("|---|---|---:|---:|---:|---:|---|---:|---|")
    by_cve: dict[str, list[dict]] = defaultdict(list)
    for r in snap:
        by_cve[r["cve"]].append(r)
    for spec in CVES:
        items = by_cve.get(spec.cve, [])
        if not items:
            continue
        stars = sorted(int(x.get("stars") or 0) for x in items)
        med = stars[len(stars) // 2]
        pct0 = 100 * sum(1 for x in stars if x == 0) / len(items)
        epss = f"{spec.epss:.2f}" if spec.epss is not None else "—"
        lines.append(
            f"| {spec.cve} | {spec.tier} | {len(items)} | {max(stars)} | {pct0:.0f}% | {med} | "
            f"{'yes' if spec.kev else 'no'} | {epss} | {spec.product} |"
        )
    lines.append("")

    if farmers:
        lines.append("## Owners across ≥4 CVEs (template-farm signal)")
        lines.append("")
        for owner, cves in sorted(farmers.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:15]:
            lines.append(f"- `{owner}` — {len(cves)} CVEs: {', '.join(cves)}")
        lines.append("")

    if feats:
        tier_counts = Counter(f.get("heuristic_tier") or "low" for f in feats)
        flag_counts: Counter[str] = Counter()
        for f in feats:
            flag_counts.update(f.get("flags") or [])
        lines.append("## Sample enrichment")
        lines.append("")
        lines.append(f"- **Sampled repos:** {len(feats)}")
        lines.append(f"- **README found:** {sum(1 for f in feats if f.get('readme_found'))} / {len(feats)}")
        lines.append(
            "- **Heuristic tier:** "
            + ", ".join(f"{k}={v}" for k, v in sorted(tier_counts.items(), key=lambda kv: str(kv[0])))
        )
        lines.append(f"- **Tree data fetched:** {sum(1 for f in feats if f.get('tree_files_count') is not None)} / {len(feats)}")
        lines.append("")
        lines.append("| Signal flag | Count |")
        lines.append("|---|---:|")
        for flag, count in flag_counts.most_common(30):
            lines.append(f"| `{flag}` | {count} |")
        lines.append("")

    out = "\n".join(lines) + "\n"
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "snapshot_summary.md").write_text(out, encoding="utf-8")
    return out
