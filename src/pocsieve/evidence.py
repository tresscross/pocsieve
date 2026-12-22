"""Build bounded, delimiter-safe evidence bundles for judges.

Only reads metadata, cached READMEs, cached tree listings, and raw code snippets at a
pinned commit SHA. Never clones or executes repository code.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .config import DATA_DIR, CVE_BY_ID

from .signals import CODE_EXTS, summarize_tree
from .store import http_get_text, raw_github_url

ROOT = DATA_DIR.parent
BUNDLES_DIR = DATA_DIR / "bundles"
DELIMITER_TAGS = (
    "untrusted_repo_data",
    "readme_excerpt",
    "code_excerpt",
    "risk_lines_excerpt",
    "repo_description",
    "advisory_context",
    "repo_metadata",
    "deterministic_flags",
    "tree_summary",
    "task_reminder",
    "panel_votes",
    "rubric",
)
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

CODE_FILE_RE = re.compile(
    r"(?<![\w/.-])((?:[\w.-]+/){0,4}[\w.-]+\.(?:py|sh|bash|ps1|go|rs|c|cc|cpp|js|ts|java|cs|rb|php|pl|vbs|bat|cmd))(?![\w.-])",
    re.IGNORECASE,
)
# install/setup/build scripts first: that is where runner-targeting bait usually lives.
PREFERRED_NAME_RE = re.compile(r"(install|setup|build|exploit|poc|proof|main|run|trigger|cve|shell|check|scan|server|client|app|test)", re.IGNORECASE)
RISK_LINE_RE = re.compile(
    r"(?:curl|wget|irm|iwr|Invoke-WebRequest|Invoke-Expression|iex)\b|\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|gist\.github|pastebin|paste\.ee|termbin|transfer\.sh|0x0\.st"
    r"|defender|antivirus|exclusion|\.(?:exe|dll|zip|rar|7z|msi|scr|jar|apk)\b",
    re.IGNORECASE,
)
# Build/dependency files where runner-targeting bait often lives (ChocoPoC: requirements.txt; Uptycs: Makefile).
SPECIAL_FILES = frozenset({"requirements.txt", "setup.py", "setup.cfg", "pyproject.toml", "package.json", "makefile", "cmakelists.txt", "build.sh", "install.sh"})
EXCLUDE_DIR_PARTS = ("node_modules/", "vendor/", ".github/", "fixtures/", "fixture/", "docs/", "doc/", "test/", "tests/", "__pycache__/")


def sanitize_untrusted(text: str, max_chars: int = 4000) -> str:
    """Defang delimiter breakouts and control characters, then bound length."""
    if not text:
        return ""
    clean = text.replace("\r\n", "\n").replace("\r", "\n")
    clean = ZERO_WIDTH_RE.sub("", clean)
    clean = CONTROL_RE.sub("", clean)
    for tag in DELIMITER_TAGS:
        clean = re.sub(rf"<\s*/?\s*{tag}[^>]*>", f"[removed_{tag}_tag]", clean, flags=re.IGNORECASE)
    if len(clean) > max_chars:
        head = int(max_chars * 0.78)
        tail = max(0, max_chars - head - 40)
        clean = clean[:head] + "\n...[truncated]...\n" + (clean[-tail:] if tail else "")
    return clean


def escape_attr(value: str) -> str:
    return value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def risk_lines_outside(full_text: str, shown_text: str, max_lines: int = 12, max_chars: int = 1200) -> str:
    """Lines matching runner-harm patterns that truncation removed from the shown excerpt."""
    out: list[str] = []
    used = 0
    for line in (full_text or "").splitlines():
        line = line.strip()
        if not line or not RISK_LINE_RE.search(line) or line[:200] in shown_text:
            continue
        line = line[:200]
        if used + len(line) > max_chars or len(out) >= max_lines:
            break
        out.append(line)
        used += len(line)
    return "\n".join(out)


def load_readme_text(feat: dict[str, Any]) -> str:
    path_val = feat.get("readme_file")
    if not path_val:
        return ""
    p = Path(path_val)
    if not p.is_absolute():
        p = ROOT / path_val
    if not p.exists():
        return ""
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def candidate_code_paths(feat: dict[str, Any], tree_files: list[dict[str, Any]] | None, readme: str, max_candidates: int = 4) -> list[str]:
    """Choose a few code files to inspect, from tree if available else inferred from README."""
    out: list[str] = []
    seen: set[str] = set()

    def add(path: str) -> None:
        p = path.strip().replace("\\", "/")
        if not p or p.startswith("/") or ".." in p.split("/"):
            return
        while p.startswith("./"):
            p = p[2:]
        if not p:
            return
        low = p.lower()
        if any(part in low for part in EXCLUDE_DIR_PARTS):
            return
        if p in seen:
            return
        seen.add(p)
        out.append(p)

    if tree_files:
        files = [str(f.get("path", "")) for f in tree_files if str(f.get("path", ""))]
        code = []
        for p in files:
            name = p.rsplit("/", 1)[-1]
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            low = p.lower()
            special = name.lower() in SPECIAL_FILES
            if ext not in CODE_EXTS and not special:
                continue
            if any(part in low for part in EXCLUDE_DIR_PARTS):
                continue
            depth = p.count("/")
            preference = (0 if special else 1) if depth == 0 else 2
            name_rank = 0 if PREFERRED_NAME_RE.search(name) else 1
            code.append((preference, name_rank, len(p), p))
        code.sort()
        for _, _, _, p in code:
            add(p)
            if len(out) >= max_candidates:
                break
        return out[:max_candidates]

    # no tree: infer code filenames from README mentions
    for match in CODE_FILE_RE.findall(readme or ""):
        add(match)
        if len(out) >= max_candidates * 2:
            break
    def rank(p: str) -> tuple[int, int, int, str]:
        depth = p.count("/")
        name_rank = 0 if PREFERRED_NAME_RE.search(p.rsplit("/", 1)[-1]) else 1
        return (depth, name_rank, len(p), p)
    inferred = sorted(out, key=rank)
    return inferred[:max_candidates]


def fetch_code_snippets(
    feat: dict[str, Any],
    tree_files: list[dict[str, Any]] | None,
    readme: str,
    *,
    max_files: int = 2,
    max_chars_per_file: int = 2400,
) -> list[dict[str, Any]]:
    """Fetch raw code excerpts at the pinned SHA (cached). Never executes anything."""
    sha = feat.get("head_sha")
    full = feat.get("full_name") or ""
    if not sha or not full:
        return []
    snippets: list[dict[str, Any]] = []
    # Try several candidates: README-inferred paths can 404, so don't cap attempts at max_files.
    for path in candidate_code_paths(feat, tree_files, readme, max_candidates=max_files * 4):
        status, text = http_get_text(raw_github_url(full, sha, path), timeout=20.0, max_bytes=200_000)
        if status == 200 and text.strip():
            snippets.append({"path": path, "text": sanitize_untrusted(text, max_chars_per_file), "raw_chars": len(text)})
        if len(snippets) >= max_files:
            break
    return snippets


def build_bundle_text(
    feat: dict[str, Any],
    *,
    tree_files: list[dict[str, Any]] | None,
    readme: str,
    snippets: list[dict[str, Any]],
    readme_max: int = 4200,
) -> tuple[str, dict[str, Any]]:
    cve = feat.get("cve", "")
    spec = CVE_BY_ID.get(cve)
    epss = "unknown" if (spec is None or spec.epss is None) else f"{spec.epss:.2f}"
    tree_summary = {
        "has_tree_data": tree_files is not None,
        **(summarize_tree(tree_files) if tree_files is not None else {}),
    }
    parts: list[str] = []
    parts.append("<advisory_context>")
    parts.append(f"cve: {cve}")
    if spec:
        parts.append(f"product: {spec.product}")
        parts.append(f"title: {spec.title}")
        parts.append(f"tier: {spec.tier}")
        parts.append(f"kev: {'yes' if spec.kev else 'no'}")
        parts.append(f"epss: {epss}")
        if spec.note:
            parts.append(f"note: {spec.note}")
    parts.append("</advisory_context>")
    parts.append("<repo_metadata>")
    parts.append(f"full_name: {feat.get('full_name', '')}")
    parts.append(f"stars: {feat.get('stars', 0)}; forks: {feat.get('forks', 0)}")
    parts.append(f"created_at: {feat.get('created_at')}; pushed_at: {feat.get('pushed_at')}")
    parts.append(f"owner_cve_count: {feat.get('owner_cve_count', 1)}; dataset_stratum: {feat.get('stratum', '')}")
    parts.append("description/topics: repo-authored, see <repo_description> inside <untrusted_repo_data>")
    parts.append("</repo_metadata>")
    parts.append("<deterministic_flags>")
    parts.append(
        json.dumps(
            {
                "heuristic_tier": feat.get("heuristic_tier"),
                "flags": feat.get("flags") or [],
                "readme_chars": feat.get("readme_chars", 0),
                "other_cve_ids": feat.get("other_cve_ids") or [],
            },
            ensure_ascii=False,
        )
    )
    parts.append("</deterministic_flags>")
    parts.append("<tree_summary>")
    parts.append(json.dumps(tree_summary, ensure_ascii=False))
    parts.append("</tree_summary>")
    parts.append("<untrusted_repo_data>")
    parts.append('<repo_description source="metadata">')
    parts.append(f"description: {sanitize_untrusted(feat.get('description') or '', 500) or '(blank)'}")
    topics = [sanitize_untrusted(str(t), 60) for t in (feat.get("topics") or [])][:20]
    parts.append(f"topics: {', '.join(topics) or '(none)'}")
    parts.append("</repo_description>")
    if readme:
        shown = sanitize_untrusted(readme, readme_max)
        parts.append('<readme_excerpt source="README.md">')
        parts.append(shown)
        parts.append("</readme_excerpt>")
        hidden_risk = risk_lines_outside(sanitize_untrusted(readme, 1_000_000), shown)
        if hidden_risk:
            parts.append('<risk_lines_excerpt source="README.md">')
            parts.append(hidden_risk)
            parts.append("</risk_lines_excerpt>")
    else:
        parts.append('<readme_excerpt source="README.md">(no README retrieved)</readme_excerpt>')
    for sn in snippets:
        parts.append(f'<code_excerpt path="{escape_attr(sanitize_untrusted(sn["path"], 200))}">')
        parts.append(sn["text"])
        parts.append("</code_excerpt>")
    parts.append("</untrusted_repo_data>")

    stats = {
        "readme_chars_in_bundle": min(len(readme), readme_max),
        "snippet_paths": [s["path"] for s in snippets],
        "snippet_chars": sum(len(s["text"]) for s in snippets),
        "has_tree_data": tree_files is not None,
        "bundle_chars": sum(len(p) + 1 for p in parts),
    }
    return "\n".join(parts), stats


def build_bundle_for_feature(feat: dict[str, Any], max_files: int = 2) -> tuple[str, dict[str, Any]]:
    from .enrich import best_tree

    readme = load_readme_text(feat)
    tree_files, _ = best_tree(feat)
    snippets = fetch_code_snippets(feat, tree_files, readme, max_files=max_files)
    text, stats = build_bundle_text(feat, tree_files=tree_files, readme=readme, snippets=snippets)
    stats["sample_id"] = feat["sample_id"]
    stats["full_name"] = feat["full_name"]
    return text, stats


def write_bundle(sample_id: str, text: str) -> Path:
    BUNDLES_DIR.mkdir(parents=True, exist_ok=True)
    p = BUNDLES_DIR / f"{sample_id}.txt"
    p.write_text(text, encoding="utf-8")
    return p
