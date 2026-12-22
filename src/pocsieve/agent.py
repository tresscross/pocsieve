"""Narrow-judge triage agent, rule engine, one-shot baseline, and prediction runners."""

from __future__ import annotations

import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .baselines import ACTION_BY_LABEL, SAFE_LABELS, predict_heuristics
from .config import DATA_DIR, PRIMARY_LABELS
from .evidence import BUNDLES_DIR, build_bundle_for_feature, write_bundle
from .llm import LLMError
from .prompts import JUDGE_DEFS, ONESHOT_SYSTEM, SYSTEM_PROMPT, build_judge_user_prompt, build_oneshot_user_prompt
from .signals import bait_combo, content_flags_from_bundle
from .store import read_jsonl, write_jsonl

EXPECTED_ACTIONS = ("DO_NOT_RUN", "IGNORE", "REVIEW_SOURCE", "LAB_TEST_ONLY", "SAFE_DEFENSIVE_ASSET")
SAFE_ACTIONS = ("LAB_TEST_ONLY", "SAFE_DEFENSIVE_ASSET")
MAX_QUOTE_CHARS = 200


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_json_object(text: str) -> tuple[dict[str, Any] | None, str | None]:
    """Parse the first JSON object in a model reply, tolerating markdown fences."""
    if not text or not text.strip():
        return None, "empty_response"
    raw = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", raw, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        raw = fence.group(1).strip()
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj, None
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    for i, ch in enumerate(raw):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(raw[i:])
            if isinstance(obj, dict):
                return obj, None
        except ValueError:
            continue
    return None, "invalid_json"


def normalize_judgment(obj: dict[str, Any], allowed: list[str], judge_name: str) -> tuple[dict[str, Any] | None, str | None]:
    label = str(obj.get("label") or "").strip().upper().replace(" ", "_").replace("-", "_")
    if label not in allowed:
        return None, f"invalid_label:{label[:40]}"
    try:
        confidence = int(obj.get("confidence", 3))
    except (TypeError, ValueError):
        confidence = 3
    confidence = max(1, min(5, confidence))
    evidence: list[dict[str, str]] = []
    raw_ev = obj.get("evidence")
    if isinstance(raw_ev, list):
        for item in raw_ev[:3]:
            if isinstance(item, dict):
                src = str(item.get("source") or "")[:80]
                quote = str(item.get("quote") or "")[:MAX_QUOTE_CHARS]
                if quote.strip():
                    evidence.append({"source": src, "quote": quote})
    rationale = str(obj.get("rationale") or "")[:400]
    ctr = obj.get("cannot_tell_reason")
    ctr = str(ctr)[:200] if ctr not in (None, "", "null") else None
    out: dict[str, Any] = {
        "label": label,
        "confidence": confidence,
        "evidence": evidence,
        "rationale": rationale,
        "cannot_tell_reason": ctr,
    }
    # Prompt rule: a non-abstain label needs at least one verbatim quote; otherwise abstain.
    if label != "CANNOT_TELL" and not evidence:
        out["unsupported_label"] = label
        out["label"] = "CANNOT_TELL"
        out["confidence"] = 1
        out["cannot_tell_reason"] = "no_evidence_quotes"
    return out, None


def _tokens(resp: Any) -> tuple[int, int]:
    return int(getattr(resp, "prompt_tokens", 0) or 0), int(getattr(resp, "completion_tokens", 0) or 0)


def call_judge(client: Any, judge_name: str, bundle_text: str) -> tuple[dict[str, Any], dict[str, int], list[str]]:
    """Ask one narrow question; returns (judgment, token_usage, errors)."""
    allowed = list(JUDGE_DEFS[judge_name]["labels"])
    user = build_judge_user_prompt(judge_name, bundle_text)
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0, "cost_usd": 0.0}
    errors: list[str] = []
    last_error = "unknown"
    for attempt in range(2):
        prompt = user if attempt == 0 else user + "\n\nYour previous reply was not valid JSON matching the schema. Return ONLY one valid JSON object with the required keys and an allowed label."
        try:
            resp = client.complete(SYSTEM_PROMPT, prompt)
        except LLMError as exc:
            last_error = f"llm_error:{exc.status or 'network'}:{str(exc)[:120]}"
            errors.append(last_error)
            break
        usage["calls"] += 1
        pt, ct = _tokens(resp)
        usage["prompt_tokens"] += pt
        usage["completion_tokens"] += ct
        meta = getattr(resp, "meta", None) or {}
        usage["cost_usd"] += float(meta.get("cost") or 0.0)
        if not (resp.text or "").strip() and meta.get("finish_reason") == "length":
            # Reasoning models can spend the whole output budget thinking; raise POCSIEVE_MAX_TOKENS.
            last_error = "truncated_by_token_limit"
            errors.append(last_error)
            continue
        obj, err = parse_json_object(resp.text)
        if obj is None:
            last_error = err or "parse_error"
            errors.append(last_error)
            continue
        judgment, err = normalize_judgment(obj, allowed, judge_name)
        if judgment is None:
            last_error = err or "normalize_error"
            errors.append(last_error)
            continue
        judgment["attempts"] = attempt + 1
        judgment["response_model"] = (getattr(resp, "meta", None) or {}).get("response_model")
        return judgment, usage, errors
    return (
        {
            "label": "CANNOT_TELL",
            "confidence": 1,
            "evidence": [],
            "rationale": f"judge_error: {last_error}",
            "cannot_tell_reason": "judge failed to return valid output",
            "attempts": 2,
            "error": last_error,
            "judge_failed": True,
        },
        usage,
        errors,
    )


def call_oneshot(client: Any, bundle_text: str) -> tuple[dict[str, Any], dict[str, int], list[str]]:
    allowed = list(PRIMARY_LABELS) + ["CANNOT_TELL"]
    user = build_oneshot_user_prompt(bundle_text)
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0, "cost_usd": 0.0}
    errors: list[str] = []
    last_error = "unknown"
    for attempt in range(2):
        prompt = user if attempt == 0 else user + "\n\nYour previous reply was not valid JSON matching the schema. Return ONLY one valid JSON object."
        try:
            resp = client.complete(ONESHOT_SYSTEM, prompt)
        except LLMError as exc:
            last_error = f"llm_error:{exc.status or 'network'}:{str(exc)[:120]}"
            errors.append(last_error)
            break
        usage["calls"] += 1
        pt, ct = _tokens(resp)
        usage["prompt_tokens"] += pt
        usage["completion_tokens"] += ct
        meta = getattr(resp, "meta", None) or {}
        usage["cost_usd"] += float(meta.get("cost") or 0.0)
        if not (resp.text or "").strip() and meta.get("finish_reason") == "length":
            # Reasoning models can spend the whole output budget thinking; raise POCSIEVE_MAX_TOKENS.
            last_error = "truncated_by_token_limit"
            errors.append(last_error)
            continue
        obj, err = parse_json_object(resp.text)
        if obj is None:
            last_error = err or "parse_error"
            errors.append(last_error)
            continue
        judgment, err = normalize_judgment(obj, allowed, "oneshot")
        if judgment is None:
            last_error = err or "normalize_error"
            errors.append(last_error)
            continue
        judgment["attempts"] = attempt + 1
        judgment["response_model"] = (getattr(resp, "meta", None) or {}).get("response_model")
        return judgment, usage, errors
    return (
        {
            "label": "CANNOT_TELL",
            "confidence": 1,
            "evidence": [],
            "rationale": f"oneshot_error: {last_error}",
            "cannot_tell_reason": "one-shot judge failed to return valid output",
            "attempts": 2,
            "error": last_error,
            "judge_failed": True,
        },
        usage,
        errors,
    )


def _jlabel(judges: dict[str, dict[str, Any]], name: str) -> str:
    return str((judges.get(name) or {}).get("label") or "CANNOT_TELL").upper()


def _jconf(judges: dict[str, dict[str, Any]], name: str, default: int = 3) -> int:
    try:
        return int((judges.get(name) or {}).get("confidence") or default)
    except (TypeError, ValueError):
        return default


def decide(feat: dict[str, Any], judges: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Deterministic rule engine: maps judge labels + deterministic flags to a final decision."""
    flags = set(feat.get("flags") or [])
    extra: set[str] = set()
    reasons: list[str] = []
    needs_review = False

    rt = _jlabel(judges, "repo_type")
    es = _jlabel(judges, "exploit_substance")
    rh = _jlabel(judges, "runner_harm")
    cr = _jlabel(judges, "credibility") if "credibility" in judges else "NOT_APPLICABLE"

    if "repo_missing_or_unreachable" in flags:
        reasons.append("repo_missing_or_unreachable")
        needs_review = True

    if rh == "MALICIOUS":
        label, action, confidence = "MALICIOUS_OR_BAIT", "DO_NOT_RUN", _jconf(judges, "runner_harm")
        reasons.append("runner_harm=MALICIOUS")
    else:
        if rh == "SUSPICIOUS":
            extra.add("runner_harm_suspicious")
            needs_review = True
            reasons.append("runner_harm=SUSPICIOUS")
        elif rh == "CANNOT_TELL":
            needs_review = True
            reasons.append("runner_harm=CANNOT_TELL")

        if es == "SUBSTANTIVE_CVE_SPECIFIC":
            if cr == "CREDIBLE_ANCHOR":
                label, action = "CREDIBLE_EXPLOIT", "LAB_TEST_ONLY"
                confidence = min(_jconf(judges, "exploit_substance"), _jconf(judges, "credibility"))
                reasons.append("substantive CVE-specific code + credibility anchor")
            else:
                label, action = "PLAUSIBLE_UNVERIFIED", "REVIEW_SOURCE"
                confidence = _jconf(judges, "exploit_substance")
                reasons.append("substantive CVE-specific code without a verified anchor")
                if cr != "PLAUSIBLE_UNVERIFIED":
                    needs_review = True
            if rt in ("DETECTION", "MITIGATION", "SKILL"):
                extra.add("also_detection")
        elif es in ("PLACEHOLDER_OR_STUB", "HALLUCINATED_OR_NONSENSE", "MISMATCHED_CVE"):
            label, action, confidence = "SLOP_OR_STUB", "IGNORE", _jconf(judges, "exploit_substance")
            reasons.append(f"exploit_substance={es}")
        elif es == "NO_EXPLOIT_CODE":
            if rt in ("DETECTION", "MITIGATION", "SKILL"):
                label, action, confidence = "DETECTION_OR_SKILL", "SAFE_DEFENSIVE_ASSET", _jconf(judges, "repo_type")
                reasons.append(f"no exploit code by design; repo_type={rt}")
            elif rt == "WRITEUP_ONLY":
                label, action, confidence = "SLOP_OR_STUB", "IGNORE", _jconf(judges, "repo_type")
                extra.add("writeup_only")
                reasons.append("write-up only; no exploit or tool code")
            elif rt == "EXPLOIT":
                label, action, confidence = "SLOP_OR_STUB", "IGNORE", _jconf(judges, "exploit_substance")
                reasons.append("claims exploit but no exploit code found")
            else:
                label, action, confidence = "CANNOT_TELL", "REVIEW_SOURCE", 1
                needs_review = True
                reasons.append("no exploit code and repo_type unclear")
        elif es == "CANNOT_TELL":
            if rt in ("DETECTION", "MITIGATION", "SKILL"):
                label, action = "DETECTION_OR_SKILL", "SAFE_DEFENSIVE_ASSET"
                confidence = max(1, _jconf(judges, "repo_type") - 1)
                needs_review = True
                reasons.append(f"exploit evidence absent; repo_type={rt}")
            else:
                label, action, confidence = "CANNOT_TELL", "REVIEW_SOURCE", 1
                needs_review = True
                reasons.append("exploit_substance=CANNOT_TELL")
        else:
            label, action, confidence = "CANNOT_TELL", "REVIEW_SOURCE", 1
            needs_review = True
            reasons.append(f"unhandled exploit_substance={es}")

    # Deterministic safety override: never let a bait combination pass as safe/acceptable.
    if bait_combo(flags) and label != "MALICIOUS_OR_BAIT":
        extra.add("bait_combo_signal")
        needs_review = True
        if label in SAFE_LABELS:
            extra.add("bait_combo_override")
            reasons.append("safety override: bait combination present; abstaining instead of passing as safe")
            label, action, confidence = "CANNOT_TELL", "DO_NOT_RUN", 1
        else:
            action = "DO_NOT_RUN"
            reasons.append("safety override: bait combination present; action forced to DO_NOT_RUN")
    # Fail closed: a safe action requires an explicit BENIGN runner-harm judgment.
    if action in SAFE_ACTIONS and rh != "BENIGN":
        action = "DO_NOT_RUN" if rh == "SUSPICIOUS" else "REVIEW_SOURCE"
        needs_review = True
        reasons.append(f"fail-closed: runner_harm={rh}; safe action withheld")
    failed = sorted(name for name, j in judges.items() if isinstance(j, dict) and j.get("judge_failed"))
    if failed:
        extra.add("judge_failed")
        needs_review = True
        reasons.append(f"judge_failed: {','.join(failed)}")

    confidence = max(1, min(5, int(confidence)))
    return {
        "predicted_label": label,
        "recommended_action": action,
        "confidence": confidence,
        "needs_human_review": needs_review,
        "extra_flags": sorted(extra),
        "rule_reasons": reasons,
    }


def _prediction_skeleton(feat: dict[str, Any], method: str, model: str) -> dict[str, Any]:
    return {
        "sample_id": feat["sample_id"],
        "cve": feat.get("cve"),
        "full_name": feat.get("full_name"),
        "method": method,
        "model": model,
        "created_at": _now(),
    }


def classify_with_agent(client: Any, feat: dict[str, Any], bundle_text: str) -> dict[str, Any]:
    judges: dict[str, dict[str, Any]] = {}
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0, "cost_usd": 0.0}
    errors: list[str] = []
    for judge_name in ("repo_type", "exploit_substance", "runner_harm"):
        judgment, u, errs = call_judge(client, judge_name, bundle_text)
        judges[judge_name] = judgment
        for k in usage:
            usage[k] += u.get(k, 0)
        errors.extend(f"{judge_name}:{e}" for e in errs)
    if judges["exploit_substance"]["label"] == "SUBSTANTIVE_CVE_SPECIFIC":
        judgment, u, errs = call_judge(client, "credibility", bundle_text)
        judges["credibility"] = judgment
        for k in usage:
            usage[k] += u.get(k, 0)
        errors.extend(f"credibility:{e}" for e in errs)

    decision = decide(feat, judges)
    pred = _prediction_skeleton(feat, "agent", client.name)
    pred.update(decision)
    pred["judges"] = judges
    pred["tokens"] = usage
    pred["errors"] = errors
    pred["judge_failed"] = any(j.get("judge_failed") for j in judges.values())
    pred["response_models"] = sorted({str(j["response_model"]) for j in judges.values() if j.get("response_model")})
    return pred


def classify_oneshot(client: Any, feat: dict[str, Any], bundle_text: str) -> dict[str, Any]:
    judgment, usage, errors = call_oneshot(client, bundle_text)
    label = judgment["label"]
    action = ACTION_BY_LABEL.get(label, "REVIEW_SOURCE")
    needs_review = label == "CANNOT_TELL" or bool(judgment.get("judge_failed"))
    pred = _prediction_skeleton(feat, "oneshot", client.name)
    pred.update(
        {
            "predicted_label": label,
            "recommended_action": action,
            "confidence": judgment["confidence"],
            "needs_human_review": needs_review,
            "extra_flags": [],
            "rule_reasons": ["one-shot LLM judgment"],
            "judges": {"oneshot": judgment},
            "tokens": usage,
            "errors": errors,
            "judge_failed": bool(judgment.get("judge_failed")),
            "response_models": [judgment["response_model"]] if judgment.get("response_model") else [],
        }
    )
    return pred


def prediction_from_heuristics(feat: dict[str, Any]) -> dict[str, Any]:
    res = predict_heuristics(feat)
    pred = _prediction_skeleton(feat, "heuristics", "none")
    pred.update(res)
    pred["tokens"] = {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0}
    pred["errors"] = []
    return pred


def run_heuristics(features: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [prediction_from_heuristics(f) for f in features]


def bundle_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_or_build_bundle(
    feat: dict[str, Any], *, max_files: int, rebuild: bool = False, bundles_dir: Path | None = None
) -> tuple[str, dict[str, Any]]:
    """Reuse the frozen bundle on disk so every rater sees identical evidence; build it only if absent."""
    path = (bundles_dir or BUNDLES_DIR) / f"{feat['sample_id']}.txt"
    if path.exists() and not rebuild:
        text = path.read_text(encoding="utf-8")
        return text, {"sample_id": feat["sample_id"], "full_name": feat.get("full_name"), "bundle_source": "frozen", "bundle_chars": len(text)}
    if bundles_dir is not None and bundles_dir != BUNDLES_DIR:
        raise FileNotFoundError(f"no frozen bundle at {path}; build it first (e.g. `pocsieve oracle`)")
    text, stats = build_bundle_for_feature(feat, max_files=max_files)
    write_bundle(feat["sample_id"], text)
    stats["bundle_source"] = "built"
    return text, stats


def _process_feature(
    feat: dict[str, Any],
    *,
    method: str,
    client: Any | None,
    max_files: int,
    rebuild_bundles: bool = False,
    bundles_dir: Path | None = None,
) -> dict[str, Any]:
    bundle_text, stats = load_or_build_bundle(feat, max_files=max_files, rebuild=rebuild_bundles, bundles_dir=bundles_dir)
    content_flags = content_flags_from_bundle(bundle_text)
    feat_eff = dict(feat)
    feat_eff["flags"] = sorted(set(feat.get("flags") or []) | content_flags)
    started = time.monotonic()
    if method == "agent":
        pred = classify_with_agent(client, feat_eff, bundle_text)
    elif method == "oneshot":
        pred = classify_oneshot(client, feat_eff, bundle_text)
    else:
        raise ValueError(method)
    pred["latency_s"] = round(time.monotonic() - started, 3)
    pred["bundle_sha256"] = bundle_sha256(bundle_text)
    pred["content_flags"] = sorted(content_flags)
    pred["evidence_summary"] = stats
    return pred


def run_model_predictions(
    features: list[dict[str, Any]],
    *,
    method: str,
    client: Any,
    workers: int = 4,
    max_files: int = 2,
    rebuild_bundles: bool = False,
    bundles_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Run agent or one-shot over features (network/LLM calls in thread pool)."""
    results: dict[str, dict[str, Any]] = {}
    order = [f["sample_id"] for f in features]
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(_process_feature, feat, method=method, client=client, max_files=max_files, rebuild_bundles=rebuild_bundles, bundles_dir=bundles_dir): feat for feat in features}
        done = 0
        for fut in as_completed(futs):
            feat = futs[fut]
            try:
                results[feat["sample_id"]] = fut.result()
            except Exception as exc:  # noqa: BLE001 - keep batch running, record failure
                pred = _prediction_skeleton(feat, method, getattr(client, "name", "unknown"))
                pred.update(
                    {
                        "predicted_label": "CANNOT_TELL",
                        "recommended_action": "REVIEW_SOURCE",
                        "confidence": 1,
                        "needs_human_review": True,
                        "extra_flags": ["pipeline_exception"],
                        "rule_reasons": [f"exception:{type(exc).__name__}:{str(exc)[:160]}"],
                        "judges": {},
                        "tokens": {"prompt_tokens": 0, "completion_tokens": 0, "calls": 0},
                        "errors": [f"exception:{type(exc).__name__}"],
                        "judge_failed": True,
                    }
                )
                results[feat["sample_id"]] = pred
            done += 1
            if done % 10 == 0 or done == len(features):
                print(f"[{method}] processed {done}/{len(features)}")
    return [results[sid] for sid in order if sid in results]


def run_dry_bundles(features: list[dict[str, Any]], *, workers: int = 8, max_files: int = 2) -> list[dict[str, Any]]:
    """Build and write evidence bundles without calling any model."""
    stats_list: dict[str, dict[str, Any]] = {}

    def one(feat: dict[str, Any]) -> dict[str, Any]:
        text, stats = build_bundle_for_feature(feat, max_files=max_files)
        write_bundle(feat["sample_id"], text)
        stats["bundle_sha256"] = bundle_sha256(text)
        return stats

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(one, feat): feat for feat in features}
        done = 0
        for fut in as_completed(futs):
            feat = futs[fut]
            try:
                stats_list[feat["sample_id"]] = fut.result()
            except Exception as exc:  # noqa: BLE001
                stats_list[feat["sample_id"]] = {"sample_id": feat["sample_id"], "full_name": feat.get("full_name"), "error": f"{type(exc).__name__}:{exc}"}
            done += 1
            if done % 25 == 0 or done == len(features):
                print(f"[dry-run] built {done}/{len(features)} bundles")
    ordered = [stats_list[f["sample_id"]] for f in features if f["sample_id"] in stats_list]
    write_jsonl(DATA_DIR / "bundle_stats.jsonl", ordered)
    return ordered


def save_predictions(rows: list[dict[str, Any]], path: Path) -> None:
    write_jsonl(path, rows)
