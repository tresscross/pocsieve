"""Multi-rater agreement, consensus labels, and dispute collection (no human labels required)."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

from .config import PRIMARY_LABELS
from .metrics import cohen_kappa


def _norm_label(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip().upper()
    return s or None


def is_failed_prediction(row: dict[str, Any]) -> bool:
    """A prediction whose CANNOT_TELL came from an API/parse/pipeline failure, not from judgment."""
    if row.get("judge_failed"):
        return True
    return "pipeline_exception" in (row.get("extra_flags") or [])


def _vote(row: dict[str, Any] | None) -> str | None:
    if not row or is_failed_prediction(row):
        return None  # missing, not a CANNOT_TELL vote
    return _norm_label(row.get("predicted_label"))


def ratings_from_predictions(prediction_sets: dict[str, list[dict[str, Any]]]) -> tuple[list[str], dict[str, dict[str, str | None]]]:
    """Build {sample_id: {rater: label}} over the union of sample IDs."""
    rows_by_rater: dict[str, dict[str, dict[str, Any]]] = {}
    units: set[str] = set()
    for rater, rows in prediction_sets.items():
        m = {r["sample_id"]: r for r in rows if r.get("sample_id")}
        rows_by_rater[rater] = m
        units.update(m.keys())
    ratings: dict[str, dict[str, str | None]] = {}
    for unit in sorted(units):
        ratings[unit] = {rater: _vote(rows_by_rater[rater].get(unit)) for rater in prediction_sets}
    return sorted(units), ratings


def krippendorff_alpha_nominal(matrix: list[list[str | None]]) -> float:
    """Krippendorff's alpha for nominal ratings, tolerating missing values (None)."""
    usable = [[v for v in row if v] for row in matrix]
    usable = [u for u in usable if len(u) >= 2]
    if not usable:
        return float("nan")
    total = sum(len(u) for u in usable)
    if total < 2:
        return float("nan")
    freq: Counter[str] = Counter(v for u in usable for v in u)
    # Observed disagreement: (1/n) * sum_u (n_u^2 - sum_c o_uc^2) / (n_u - 1)
    do_num = 0.0
    for u in usable:
        cu = Counter(u)
        nu = len(u)
        do_num += (nu * nu - sum(v * v for v in cu.values())) / (nu - 1)
    do = do_num / total
    # Expected disagreement: (N^2 - sum_c n_c^2) / (N(N-1))
    expected_num = total * total - sum(v * v for v in freq.values())
    de = expected_num / (total * (total - 1))
    if abs(de) < 1e-12:
        return 1.0 if abs(do) < 1e-12 else 0.0
    return 1.0 - do / de


def summarize_agreement(prediction_sets: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    raters = sorted(prediction_sets)
    units, ratings = ratings_from_predictions(prediction_sets)
    matrix = [[ratings[u].get(r) for r in raters] for u in units]
    alpha = krippendorff_alpha_nominal(matrix)
    complete = [row for row in matrix if all(v for v in row)]
    unanimity: list[bool] = []
    support: list[float] = []
    for row in matrix:
        present = [v for v in row if v]
        if len(present) < 2:
            continue
        counts = Counter(present)
        unanimity.append(len(counts) == 1)
        support.append(max(counts.values()) / len(present))
    pairwise: dict[str, float] = {}
    for i, a in enumerate(raters):
        for b in raters[i + 1 :]:
            common = [(ratings[u][a], ratings[u][b]) for u in units if ratings[u].get(a) and ratings[u].get(b)]
            if common:
                pairwise[f"{a}__vs__{b}"] = cohen_kappa([x for x, _ in common], [y for _, y in common])
    per_rater = {r: dict(Counter(v for v in (ratings[u].get(r) for u in units) if v)) for r in raters}
    return {
        "raters": raters,
        "n_raters": len(raters),
        "n_units": len(units),
        "n_complete_units": len(complete),
        "krippendorff_alpha": alpha,
        "unanimous_units": sum(unanimity),
        "unanimous_rate": (sum(unanimity) / len(unanimity)) if unanimity else float("nan"),
        "mean_majority_support": (sum(support) / len(support)) if support else float("nan"),
        "pairwise_cohen_kappa": pairwise,
        "per_rater_label_counts": per_rater,
        "per_rater_failed": {
            r: sum(1 for row in prediction_sets[r] if is_failed_prediction(row)) for r in raters
        },
    }


def build_consensus(prediction_sets: dict[str, list[dict[str, Any]]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (consensus_rows, dispute_rows) over the union of sample IDs."""
    raters = sorted(prediction_sets)
    units, ratings = ratings_from_predictions(prediction_sets)
    rows_by_rater: dict[str, dict[str, dict[str, Any]]] = {
        r: {row["sample_id"]: row for row in rows} for r, rows in prediction_sets.items()
    }
    consensus: list[dict[str, Any]] = []
    disputes: list[dict[str, Any]] = []
    for unit in units:
        votes = ratings[unit]
        present = {r: l for r, l in votes.items() if l}
        counts = Counter(present.values())
        ordered = counts.most_common()
        if not ordered:
            continue
        unanimous = len(counts) == 1 and len(present) == len(raters)
        if len(ordered) == 1 or ordered[0][1] > ordered[1][1]:
            majority = ordered[0][0]
        else:
            majority = "DISPUTED_TIE"
        sample_pred = next((rows_by_rater[r][unit] for r in raters if unit in rows_by_rater[r]), {})
        row = {
            "sample_id": unit,
            "cve": sample_pred.get("cve"),
            "full_name": sample_pred.get("full_name"),
            "primary_label": majority,
            "majority_label": majority,
            "disputed": not unanimous,
            "reference_source": "unanimous" if unanimous else ("tie" if majority == "DISPUTED_TIE" else "majority"),
            "unanimous": unanimous,
            "n_raters": len(raters),
            "n_present": len(present),
            "support": ordered[0][1] / len(present) if present else 0.0,
            "vote_counts": dict(counts),
            "votes": votes,
        }
        consensus.append(row)
        if not unanimous:
            detail_votes: dict[str, Any] = {}
            for r in raters:
                p = rows_by_rater[r].get(unit)
                if not p or is_failed_prediction(p):
                    detail_votes[r] = {"label": None, "confidence": None, "rationale": ["missing_or_failed"], "evidence": []}
                    continue
                judges = p.get("judges") or {}
                evidence: list[dict[str, Any]] = []
                for j in judges.values():
                    if isinstance(j, dict):
                        evidence.extend(j.get("evidence") or [])
                detail_votes[r] = {
                    "label": p.get("predicted_label"),
                    "confidence": p.get("confidence"),
                    "recommended_action": p.get("recommended_action"),
                    "rationale": (p.get("rule_reasons") or [])[:3],
                    "evidence": evidence[:4],
                }
            disputes.append(
                {
                    "sample_id": unit,
                    "cve": row["cve"],
                    "full_name": row["full_name"],
                    "majority_label": majority,
                    "votes": detail_votes,
                    "vote_counts": dict(counts),
                }
            )
    return consensus, disputes


def apply_adjudications(consensus: list[dict[str, Any]], adjudications: list[dict[str, Any]], adjudicator: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Merge adjudicator JSONL into the consensus to form the resolved reference.

    Each adjudication row: {sample_id, adjudicated_label, confidence?, rationale?, evidence?}.
    Adjudicated rows get primary_label=adjudicated_label and reference_source="adjudicated";
    the panel majority is kept in majority_label for audit.
    """
    allowed = set(PRIMARY_LABELS) | {"CANNOT_TELL"}
    by_id = {str(a.get("sample_id")): a for a in adjudications if a.get("sample_id")}
    out: list[dict[str, Any]] = []
    applied, invalid, agrees = 0, [], 0
    for row in consensus:
        a = by_id.get(row["sample_id"])
        new = dict(row)
        if a is not None:
            label = _norm_label(a.get("adjudicated_label"))
            if label not in allowed:
                invalid.append(row["sample_id"])
            else:
                new["primary_label"] = label
                new["reference_source"] = "adjudicated"
                new["adjudicator"] = adjudicator
                new["adjudicator_confidence"] = a.get("confidence")
                new["agrees_with_majority"] = label == row.get("majority_label")
                agrees += int(new["agrees_with_majority"])
                applied += 1
        out.append(new)
    unknown = sorted(set(by_id) - {r["sample_id"] for r in consensus})
    stats = {
        "adjudicator": adjudicator,
        "applied": applied,
        "agrees_with_majority": agrees,
        "invalid_label_ids": invalid,
        "unknown_sample_ids": unknown,
        "unresolved_disputes": sum(1 for r in out if r.get("disputed") and r.get("reference_source") != "adjudicated"),
    }
    return out, stats
