"""Deterministic static-heuristics baseline (no LLM)."""

from __future__ import annotations

from typing import Any

from .signals import bait_combo

SAFE_LABELS = {"CREDIBLE_EXPLOIT", "PLAUSIBLE_UNVERIFIED", "DETECTION_OR_SKILL"}
ACTION_BY_LABEL = {
    "MALICIOUS_OR_BAIT": "DO_NOT_RUN",
    "SLOP_OR_STUB": "IGNORE",
    "PLAUSIBLE_UNVERIFIED": "REVIEW_SOURCE",
    "CREDIBLE_EXPLOIT": "LAB_TEST_ONLY",
    "DETECTION_OR_SKILL": "SAFE_DEFENSIVE_ASSET",
    "CANNOT_TELL": "REVIEW_SOURCE",
}


def predict_heuristics(feat: dict[str, Any]) -> dict[str, Any]:
    """A deliberately small rules-only baseline to compare the agent against."""
    flags = set(feat.get("flags") or [])
    reasons: list[str] = []
    extra: set[str] = set()
    needs_review = False

    if bait_combo(flags):
        label, action, conf = "MALICIOUS_OR_BAIT", "DO_NOT_RUN", 2
        reasons.append("heuristic: pipe-to-shell/gist/binary bait combination")
    elif (flags & {"readme_only_tree", "tiny_code_or_stub", "stub_readme", "no_readme", "repo_missing_or_unreachable"}) and "detection_keywords_desc" not in flags:
        label, action, conf = "SLOP_OR_STUB", "IGNORE", 2
        reasons.append("heuristic: stub/no-code tree/README")
    elif "detection_keywords_desc" in flags:
        label, action, conf = "DETECTION_OR_SKILL", "SAFE_DEFENSIVE_ASSET", 2
        reasons.append("heuristic: detection keyword in description")
    elif flags & {"placeholder_text", "template_farm_owner", "template_description"}:
        label, action, conf = "SLOP_OR_STUB", "IGNORE", 1
        reasons.append("heuristic: template/placeholder/template-farm cue")
    else:
        label, action, conf = "PLAUSIBLE_UNVERIFIED", "REVIEW_SOURCE", 1
        reasons.append("heuristic: no strong cue; default plausible unverified")
        needs_review = True

    if "ai_self_disclosed" in flags and label in SAFE_LABELS:
        extra.add("ai_self_disclosed_noted")
        needs_review = True

    return {
        "predicted_label": label,
        "recommended_action": action,
        "confidence": conf,
        "needs_human_review": needs_review,
        "extra_flags": sorted(extra),
        "rule_reasons": reasons,
    }
