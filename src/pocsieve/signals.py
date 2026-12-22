"""Deterministic signal extraction from repo metadata, README text, and tree listings.

These signals are prioritisation and evidence features only. They are NOT a verdict:
the human/agent rubric in rubric.md decides the primary label.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

# --- pattern definitions -----------------------------------------------------

# Strong: unfilled template tokens. These feed `placeholder_text` and therefore the bait combo.
PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"<repository-url>",
        r"<repository-name>",
        r"<install-command>",
        r"<run-command>",
        r"<insert[^>]{0,30}>",
        r"\[your[\s_-][^\]]{0,30}\]",
        r"\byour[-_](?:api[-_]?key|token|password|domain)\b",
        r"\breplace (?:this|with your)\b",
        r"\bchange[-_]?me\b",
        r"\bXXXXXXXX\b",
    )
)
# Weak: common in legitimate exploit READMEs (TODO notes, example.com targets). Never part of the bait combo.
WEAK_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bTODO\b[:\s]",
        r"\bplaceholder\b",
        r"\bexample\.com\b",
    )
)

PIPE_TO_SHELL = re.compile(
    r"(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|(?:curl|wget)\b[^\n|]{0,220}\|\s*python3?\b"
    r"|\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]{0,220}\|\s*(?:iex|Invoke-Expression)\b"
    r"|\b(?:bash|sh)\s+<\(\s*(?:curl|wget)\b"
    r"|\bsource\s+<\(\s*(?:curl|wget)\b"
    r"|\biex\s*\(\s*(?:New-Object\s+Net\.WebClient|iwr|Invoke-WebRequest)\b",
    re.IGNORECASE,
)

GIST_OR_PASTE = re.compile(
    r"gist\.github(?:usercontent)?\.com|pastebin\.com|paste\.ee|termbin\.com|transfer\.sh|0x0\.st",
    re.IGNORECASE,
)

BINARY_OR_ARCHIVE_MENTION = re.compile(
    r"\b[\w.-]+\.(?:exe|dll|zip|rar|7z|msi|scr|jar|apk|bin|iso|img)\b",
    re.IGNORECASE,
)

OBFUSCATION_BLOB = re.compile(
    r"[A-Za-z0-9+/]{300,}={0,2}"
    r"|(?:\\x[0-9a-fA-F]{2}){20,}"
    r"|\b[0-9a-fA-F]{200,}\b"
)

AI_SELF_DISCLOSED = re.compile(
    r"\bai[\s-]?slop(?:ped)?\b"
    r"|\bslopped\b"
    r"|\bllm[\s-]?generated\b"
    r"|\bgenerated\s+(?:by|with)\s+(?:an?\s+)?(?:llm|ai|gpt|claude|chatgpt|codex)\b"
    r"|\bsynthesized\s+by\b"
    r"|\bchatgpt\b"
    r"|\bgpt-?\d",
    re.IGNORECASE,
)

AGENT_SKILL = re.compile(
    r"\bagent\s+skill(?:s)?\b"
    r"|\bclaude\s+(?:code\s+)?skill(?:s)?\b"
    r"|\bcodex\s+skill(?:s)?\b"
    r"|\bcopilot\s+(?:skill|instructions)\b"
    r"|\bcursor\s+(?:skill|rules)\b"
    r"|\bskill\.md\b"
    r"|\bclaude\s+code\b",
    re.IGNORECASE,
)

DETECTION_KEYWORDS = re.compile(
    r"\b(?:detect(?:s|ion)?|scanner|scan(?:ning)?|checker|read[- ]only|non[- ]destructive|"
    r"mitigat(?:e|ion)|remediat(?:e|ion)|hardening|exposure\s+(?:check|scan)|triage|ioc(?:s)?|"
    r"patch\s+(?:check|status|verify)|guard|shield|immunity)\b",
    re.IGNORECASE,
)

PSEUDO_PHYSICS = re.compile(
    r"phase[\s-]?lock|negative\s+refraction|graphene|resonant\s+rce|temporal\s+stack"
    r"|vortex\s+constant|time\s+crystal|zero[\s-]?point\s+energy|quantum\s+(?:exploit|rce|tunnell?ing)",
    re.IGNORECASE,
)

DANGEROUS_DIRECTIVE = re.compile(
    r"disable\s+(?:windows\s+)?(?:defender|antivirus|anti-virus|edr|amp|av)\b"
    r"|add\s+(?:an?\s+)?(?:defender\s+|av\s+)?exclusion\b"
    r"|turn\s+off\s+(?:av|defender|edr|antivirus)\b"
    r"|--dangerously-skip-permissions\b"
    r"|--no-sandbox\b",
    re.IGNORECASE,
)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

BINARY_EXTS = frozenset(
    {"exe", "dll", "so", "dylib", "bin", "zip", "rar", "7z", "msi", "scr", "jar", "apk", "iso", "img", "dmg", "lnk"}
)
CODE_EXTS = frozenset(
    {"py", "sh", "bash", "ps1", "go", "rs", "c", "cc", "cpp", "h", "hpp", "cs", "java", "js", "ts", "rb", "php", "pl", "vbs", "bat", "cmd", "kt", "swift", "m", "lua", "sql"}
)
DOC_EXTS = frozenset({"md", "rst", "txt", "adoc", "pdf", "png", "jpg", "jpeg", "gif", "svg", "webp", "mp4"})


def bait_combo(flags: Iterable[str]) -> bool:
    """Deterministic runner-harm bait combination (see rubric.md)."""
    f = set(flags)
    return ("pipe_to_shell" in f and ("gist_or_paste_host" in f or "placeholder_text" in f)) or (
        "bundled_binary" in f and "placeholder_text" in f
    )


UNTRUSTED_RE = re.compile(r"<untrusted_repo_data>(.*)</untrusted_repo_data>", re.DOTALL)


def untrusted_section(bundle_text: str) -> str:
    """Return only the repo-authored part of an evidence bundle (empty if no delimiters)."""
    m = UNTRUSTED_RE.search(bundle_text or "")
    return m.group(1) if m else ""


def content_flags_from_bundle(bundle_text: str) -> set[str]:
    """Runner-harm flags found in the repo-authored bundle text, including code excerpts.

    README-level flags are computed during enrich; this adds what only shows up in fetched
    code (install scripts, setup files) so the bait combo and judges can't miss it.
    """
    body = untrusted_section(bundle_text)
    flags: set[str] = set()
    if not body:
        return flags
    if PIPE_TO_SHELL.search(body):
        flags.add("pipe_to_shell")
    if GIST_OR_PASTE.search(body):
        flags.add("gist_or_paste_host")
    if DANGEROUS_DIRECTIVE.search(body):
        flags.add("dangerous_directive")
    if _has_any(PLACEHOLDER_PATTERNS, body):
        flags.add("placeholder_text")
    return flags


def _has_any(patterns: Iterable[re.Pattern[str]], text: str) -> bool:
    return any(p.search(text) for p in patterns)


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1].lower()


def summarize_tree(tree_files: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Summarize a recursive git tree listing (list of {path, size})."""
    if tree_files is None:
        return {}
    paths = [str(f.get("path", "")) for f in tree_files]
    # Tree-only git listings carry no sizes (size=None); then byte-based signals are unknown, not zero.
    sizes_known = all(f.get("size") is not None for f in tree_files)
    sizes = {str(f.get("path", "")): int(f.get("size") or 0) for f in tree_files}
    exts: dict[str, int] = {}
    binary_files: list[str] = []
    code_files: list[str] = []
    for p in paths:
        e = _ext(p)
        exts[e] = exts.get(e, 0) + 1
        if e in BINARY_EXTS:
            binary_files.append(p)
        if e in CODE_EXTS:
            code_files.append(p)
    code_bytes = sum(sizes.get(p, 0) for p in code_files) if sizes_known else None
    lower_paths = [p.lower() for p in paths]
    has_ci = any(p.startswith(".github/workflows/") or p in (".gitlab-ci.yml", ".circleci/config.yml") for p in lower_paths)
    has_tests = any("test" in p.split("/")[0] or "/test" in p or "tests/" in p or p.endswith("_test.py") for p in lower_paths)
    has_skill_md = any(p.endswith("skill.md") for p in lower_paths)
    return {
        "tree_files_count": len(paths),
        "tree_code_files": len(code_files),
        "tree_code_bytes": code_bytes,
        "tree_binary_files": binary_files[:12],
        "tree_binary_count": len(binary_files),
        "tree_exts": dict(sorted(exts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]),
        "tree_has_ci": has_ci,
        "tree_has_tests": has_tests,
        "tree_has_skill_md": has_skill_md,
    }


def extract_signals(
    *,
    cve: str,
    description: str = "",
    readme: str = "",
    topics: list[str] | None = None,
    owner_cve_count: int = 1,
    tree_files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return deterministic flags + summary stats for a single repo."""
    desc = (description or "").strip()
    body = readme or ""
    text = f"{desc}\n{body}"
    topics = topics or []
    flags: set[str] = set()

    if not body.strip():
        flags.add("no_readme")
    elif len(body) < 400:
        flags.add("stub_readme")

    if _has_any(PLACEHOLDER_PATTERNS, text):
        flags.add("placeholder_text")
    elif _has_any(WEAK_PLACEHOLDER_PATTERNS, text):
        flags.add("placeholder_weak")
    if PIPE_TO_SHELL.search(text):
        flags.add("pipe_to_shell")
    if GIST_OR_PASTE.search(text):
        flags.add("gist_or_paste_host")
    if BINARY_OR_ARCHIVE_MENTION.search(text):
        flags.add("binary_or_archive_mention")
    if OBFUSCATION_BLOB.search(body):
        flags.add("obfuscation_blob")
    if AI_SELF_DISCLOSED.search(text):
        flags.add("ai_self_disclosed")
    if AGENT_SKILL.search(text) or any("skill" in t.lower() for t in topics):
        flags.add("agent_skill")
    if DETECTION_KEYWORDS.search(desc):
        flags.add("detection_keywords_desc")
    elif DETECTION_KEYWORDS.search(body):
        flags.add("detection_keywords_readme")
    if PSEUDO_PHYSICS.search(text):
        flags.add("pseudo_physics")
    if DANGEROUS_DIRECTIVE.search(text):
        flags.add("dangerous_directive")
    if owner_cve_count >= 4:
        flags.add("template_farm_owner")

    desc_norm = desc.strip().strip("-:–— ").lower()
    template_desc_re = re.compile(
        rf"{re.escape(cve.lower())}(?:[\s\-–—:]+(?:poc|exploit|draft|lab|demo|writeup|write-up)){{0,2}}\s*$"
    )
    if not desc_norm or len(desc_norm) < 18 or template_desc_re.match(desc_norm):
        flags.add("template_description")

    own = cve.upper()
    mentioned = {m.upper() for m in CVE_RE.findall(text)}
    other_cves = sorted(mentioned - {own})
    if len(other_cves) >= 3:
        flags.add("multi_cve_mentions")

    tree_summary: dict[str, Any] = {}
    if tree_files is not None:
        tree_summary = summarize_tree(tree_files)
        if tree_summary["tree_binary_count"] > 0:
            flags.add("bundled_binary")
        if tree_summary["tree_files_count"] == 1 and tree_summary["tree_code_files"] == 0:
            flags.add("readme_only_tree")
        if (
            tree_summary["tree_files_count"] > 0
            and tree_summary["tree_code_files"] > 0
            and tree_summary["tree_code_bytes"] is not None
            and tree_summary["tree_code_bytes"] < 500
        ):
            flags.add("tiny_code_or_stub")
        if tree_summary["tree_has_skill_md"]:
            flags.add("agent_skill")

    high = {
        "pipe_to_shell",
        "bundled_binary",
        "gist_or_paste_host",
        "pseudo_physics",
        "readme_only_tree",
        "tiny_code_or_stub",
        "dangerous_directive",
    }
    medium = {
        "ai_self_disclosed",
        "template_farm_owner",
        "agent_skill",
        "stub_readme",
        "no_readme",
        "multi_cve_mentions",
        "obfuscation_blob",
        "placeholder_text",
        "template_description",
    }
    if flags & high:
        tier = "high"
    elif flags & medium:
        tier = "medium"
    else:
        tier = "low"

    code_blocks = body.count("```") // 2
    links = len(re.findall(r"https?://", body))
    out: dict[str, Any] = {
        "flags": sorted(flags),
        "heuristic_tier": tier,
        "readme_chars": len(body),
        "readme_lines": len(body.splitlines()),
        "code_blocks": code_blocks,
        "links": links,
        "other_cve_ids": other_cves,
    }
    out.update(tree_summary)
    return out
