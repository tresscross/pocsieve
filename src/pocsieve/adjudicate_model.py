"""Model adjudicator for panel disputes.

Reads disputed consensus rows, shows a separate (stronger or different-family) model the same
evidence bundle plus the full rubric and the panel's anonymized votes, and writes JSONL in the
format ``agreement.apply_adjudications`` ingests.

Guards:
- Panel votes are anonymized (Rater A/B/C) and shuffled per sample so the adjudicator can't
  side with a particular model.
- Quotes the raters cited came from repo content, so they are placed inside the untrusted
  delimiters together with the bundle.
- The adjudicator must not share a model family with the system under test (refused), and a
  shared family with a panel rater is recorded as a warning.
- Every non-abstain verdict needs a verbatim quote; quotes not found in the bundle are counted.
"""

from __future__ import annotations

import json
import random
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .agent import _tokens, normalize_judgment, parse_json_object
from .config import PRIMARY_LABELS, ROOT, SEED
from .evidence import sanitize_untrusted
from .llm import LLMError
from .prompts import SYSTEM_PROMPT, task_reminder
from .signals import untrusted_section

ALLOWED = list(PRIMARY_LABELS) + ["CANNOT_TELL"]
RUBRIC_PATH = ROOT / "rubric.md"
KNOWN_FAMILIES = ("claude", "gpt", "gemini", "deepseek", "kimi", "qwen", "glm", "grok", "mistral", "minimax", "llama", "o1", "o3", "o4")

ADJ_SYSTEM = SYSTEM_PROMPT + (
    "\nYou are the senior adjudicator. Independent raters disagreed about this repository. "
    "Decide the single correct primary label by applying the rubric to the evidence. "
    "The raters' votes are hints about where to look, not evidence: do not count votes, and do not "
    "defer to a majority. Where the rubric text and a rater disagree, the rubric wins."
)


def model_family(model: str) -> str:
    m = (model or "").lower().split("/")[-1]
    for fam in KNOWN_FAMILIES:
        if m.startswith(fam) or f"-{fam}" in m or f"_{fam}" in m:
            return fam
    return re.split(r"[-_.:]", m)[0] if m else ""


def _rater_families(dispute: dict[str, Any]) -> set[str]:
    return {model_family(r.replace("panel_", "")) for r in (dispute.get("votes") or {})}


def load_rubric() -> str:
    try:
        return RUBRIC_PATH.read_text(encoding="utf-8")
    except OSError:
        return ""


def render_votes(dispute: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """Anonymized, per-sample shuffled vote block; returns (text, {letter: rater})."""
    votes = list((dispute.get("votes") or {}).items())
    random.Random(f"{SEED}:adj:{dispute.get('sample_id')}").shuffle(votes)
    mapping: dict[str, str] = {}
    lines = []
    for i, (rater, v) in enumerate(votes):
        letter = chr(ord("A") + i)
        mapping[letter] = rater
        lines.append(f"Rater {letter}: label={v.get('label')} confidence={v.get('confidence')}")
        for ev in (v.get("evidence") or [])[:3]:
            if isinstance(ev, dict) and ev.get("quote"):
                src = sanitize_untrusted(str(ev.get("source") or ""), 80)
                lines.append(f"  cited [{src}]: {sanitize_untrusted(str(ev['quote']), 200)}")
    return "\n".join(lines), mapping


def build_adjudication_prompt(dispute: dict[str, Any], bundle_text: str, rubric: str) -> str:
    labels = ", ".join(ALLOWED)
    votes, _ = render_votes(dispute)
    return (
        "ADJUDICATION TASK\n\n"
        "Apply this rubric (trusted, written by the study authors):\n"
        "<rubric>\n" + rubric.strip() + "\n</rubric>\n\n"
        f"Allowed labels: {labels}\n\n"
        "Return a single JSON object with exactly these keys:\n"
        '{"label": "<allowed label>", "confidence": <integer 1-5>, '
        '"evidence": [{"source": "<README.md|snippet:PATH|tree|metadata>", "quote": "<short verbatim quote from the bundle>"}], '
        '"rationale": "<max 60 words: which rubric rule decides it>", "cannot_tell_reason": null}\n\n'
        "Rules:\n"
        "- Quote 1-3 verbatim pieces of the evidence bundle (<= 200 chars each); otherwise use CANNOT_TELL.\n"
        "- MALICIOUS_OR_BAIT requires evidence that the person running the repo is the target (rubric 1).\n"
        "- The rater votes below sit inside the untrusted region because their quotes come from repo content.\n\n"
        "EVIDENCE BUNDLE AND RATER VOTES:\n"
        f"{bundle_text}\n"
        "<untrusted_repo_data>\n<panel_votes>\n" + votes + "\n</panel_votes>\n</untrusted_repo_data>\n\n"
        + task_reminder("adjudicate the primary label using the rubric", labels)
    )


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip().lower()


def grounded(quote: str, bundle_text: str) -> bool:
    q = _norm(quote)
    return bool(q) and q in _norm(untrusted_section(bundle_text) or bundle_text)


def adjudicate_one(client: Any, dispute: dict[str, Any], bundle_text: str, rubric: str) -> dict[str, Any]:
    prompt = build_adjudication_prompt(dispute, bundle_text, rubric)
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0, "cost_usd": 0.0}
    errors: list[str] = []
    t0 = time.time()
    judgment = None
    resp = None
    for attempt in range(3):
        p = prompt if attempt == 0 else prompt + "\n\nYour previous reply was not one valid JSON object with an allowed label. Return ONLY that JSON object."
        try:
            resp = client.complete(ADJ_SYSTEM, p)
        except LLMError as exc:
            errors.append(f"llm_error:{exc.status or 'network'}")
            continue
        usage["calls"] += 1
        pt, ct = _tokens(resp)
        usage["prompt_tokens"] += pt
        usage["completion_tokens"] += ct
        meta = getattr(resp, "meta", None) or {}
        usage["cost_usd"] += float(meta.get("cost") or 0.0)
        if not (resp.text or "").strip() and meta.get("finish_reason") == "length":
            errors.append("truncated_by_token_limit")
            continue
        obj, err = parse_json_object(resp.text)
        if obj is None:
            errors.append(err or "parse_error")
            continue
        judgment, err = normalize_judgment(obj, ALLOWED, "adjudicator")
        if judgment is None:
            errors.append(err or "normalize_error")
            continue
        break
    row: dict[str, Any] = {
        "sample_id": dispute["sample_id"],
        "majority_label": dispute.get("majority_label"),
        "vote_counts": dispute.get("vote_counts"),
        "tokens": usage,
        "errors": errors,
        "latency_s": round(time.time() - t0, 2),
    }
    if judgment is None:
        row["adjudication_failed"] = True
        return row
    ev = judgment.get("evidence") or []
    row.update(
        {
            "adjudicated_label": judgment["label"],
            "confidence": judgment["confidence"],
            "evidence": ev,
            "ungrounded_quotes": sum(1 for e in ev if not grounded(e.get("quote", ""), bundle_text)),
            "rationale": judgment.get("rationale"),
            "cannot_tell_reason": judgment.get("cannot_tell_reason"),
            "unsupported_label": judgment.get("unsupported_label"),
            "agrees_with_majority": judgment["label"] == dispute.get("majority_label"),
            "response_model": (getattr(resp, "meta", None) or {}).get("response_model"),
        }
    )
    return row


def run_adjudicator(
    client: Any,
    disputes: list[dict[str, Any]],
    bundles_dir: Path,
    *,
    model: str,
    agent_model: str | None = None,
    workers: int = 3,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    fam = model_family(model)
    if agent_model and fam == model_family(agent_model):
        raise SystemExit(
            f"Adjudicator family '{fam}' matches the system under test ({agent_model}); that makes the reference circular."
        )
    panel_fams = set().union(*(_rater_families(d) for d in disputes)) if disputes else set()
    rubric = load_rubric()
    if not rubric:
        raise SystemExit(f"rubric not found at {RUBRIC_PATH}")

    def one(d: dict[str, Any]) -> dict[str, Any]:
        path = bundles_dir / f"{d['sample_id']}.txt"
        if not path.exists():
            return {"sample_id": d["sample_id"], "adjudication_failed": True, "errors": ["bundle_missing"]}
        r = adjudicate_one(client, d, path.read_text(encoding="utf-8"), rubric)
        r["adjudicator"] = model
        return r

    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        rows = list(ex.map(one, disputes))
    ok = [r for r in rows if not r.get("adjudication_failed")]
    stats = {
        "adjudicator": model,
        "adjudicator_family": fam,
        "family_overlap_with_panel": fam in panel_fams,
        "agent_model": agent_model,
        "disputes": len(disputes),
        "adjudicated": len(ok),
        "failed": [r["sample_id"] for r in rows if r.get("adjudication_failed")],
        "agrees_with_majority": sum(1 for r in ok if r.get("agrees_with_majority")),
        "cannot_tell": sum(1 for r in ok if r.get("adjudicated_label") == "CANNOT_TELL"),
        "rows_with_ungrounded_quotes": sum(1 for r in ok if r.get("ungrounded_quotes")),
        "cost_usd": round(sum(float((r.get("tokens") or {}).get("cost_usd") or 0) for r in rows), 4),
        "rubric_sha_prefix": __import__("hashlib").sha256(rubric.encode()).hexdigest()[:12],
    }
    return rows, stats


def write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
