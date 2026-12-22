"""Evaluation metrics for the PoC triage rubric."""

from __future__ import annotations

import math
from typing import Any, Iterable

from .config import DANGEROUS_LABELS, PRIMARY_LABELS, SAFE_LABELS


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes out of n."""
    if n <= 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denom
    return (max(0.0, center - margin), min(1.0, center + margin))


def cluster_bootstrap_ci(
    outcomes: list[tuple[str, bool]], n_boot: int = 4000, seed: int = 20261221, alpha: float = 0.05, min_clusters: int = 5
) -> dict[str, Any]:
    """Rate of True outcomes with a cluster (e.g. mechanism/campaign) bootstrap CI.

    Variants of the same mechanism are not independent, so resample clusters, not rows. With few
    clusters the interval is wide on purpose; that width is the honest uncertainty.
    """
    import random

    by: dict[str, list[bool]] = {}
    for c, ok in outcomes:
        by.setdefault(c, []).append(bool(ok))
    clusters = list(by.values())
    n = sum(len(v) for v in clusters)
    if not n:
        return {"rate": float("nan"), "ci95": [float("nan"), float("nan")], "n": 0, "n_clusters": 0}
    rate = sum(sum(v) for v in clusters) / n
    if len(clusters) < min_clusters:
        # A bootstrap over 1-4 clusters is degenerate (e.g. [0, 0]); report the row-wise Wilson
        # interval instead and say why, rather than a falsely tight interval.
        k = sum(sum(v) for v in clusters)
        return {"rate": rate, "ci95": list(wilson_ci(k, n)), "n": n, "n_clusters": len(clusters),
                "method": "wilson_rows_too_few_clusters"}
    k_all = sum(sum(v) for v in clusters)
    if k_all in (0, n):
        # Every row has the same outcome: the bootstrap can only return [rate, rate]. Use a Wilson
        # interval over clusters instead (each mechanism counts once), which keeps an honest bound.
        hit = sum(1 for v in clusters if any(v))
        return {"rate": rate, "ci95": list(wilson_ci(hit, len(clusters))), "n": n, "n_clusters": len(clusters),
                "method": "wilson_clusters_degenerate"}
    rng = random.Random(seed)
    stats = []
    for _ in range(n_boot):
        draw = [clusters[rng.randrange(len(clusters))] for _ in clusters]
        tot = sum(len(v) for v in draw)
        stats.append(sum(sum(v) for v in draw) / tot)
    stats.sort()
    lo = stats[int(alpha / 2 * n_boot)]
    hi = stats[min(n_boot - 1, int((1 - alpha / 2) * n_boot))]
    return {"rate": rate, "ci95": [lo, hi], "n": n, "n_clusters": len(clusters), "method": "cluster_bootstrap"}


def cohen_kappa(a: Iterable[str], b: Iterable[str]) -> float:
    """Cohen's kappa for two raters over categorical labels (including cannot_tell)."""
    pairs = list(zip(a, b))
    n = len(pairs)
    if n == 0:
        return float("nan")
    cats = sorted({x for pair in pairs for x in pair})
    counts = {c: 0 for c in cats}
    a_counts = {c: 0 for c in cats}
    b_counts = {c: 0 for c in cats}
    for x, y in pairs:
        if x == y:
            counts[x] += 1
        a_counts[x] += 1
        b_counts[y] += 1
    po = sum(counts.values()) / n
    pe = sum((a_counts[c] / n) * (b_counts[c] / n) for c in cats)
    if abs(1 - pe) < 1e-12:
        return 1.0 if abs(po - 1) < 1e-12 else 0.0
    return (po - pe) / (1 - pe)


def confusion_matrix(gold: list[str], pred: list[str], labels: Iterable[str] = PRIMARY_LABELS) -> dict[str, dict[str, int]]:
    labels = list(labels)
    mat = {g: {p: 0 for p in labels + ["MISSING"]} for g in labels}
    for g, p in zip(gold, pred):
        if g not in mat:
            mat[g] = {pp: 0 for pp in labels + ["MISSING"]}
        pp = p if p in labels else "MISSING"
        mat[g][pp] = mat[g].get(pp, 0) + 1
    return mat


def per_class_prf(gold: list[str], pred: list[str], labels: Iterable[str] = PRIMARY_LABELS) -> dict[str, dict[str, float | int]]:
    out: dict[str, dict[str, float | int]] = {}
    for label in labels:
        tp = sum(1 for g, p in zip(gold, pred) if g == label and p == label)
        fp = sum(1 for g, p in zip(gold, pred) if g != label and p == label)
        fn = sum(1 for g, p in zip(gold, pred) if g == label and p != label)
        support = tp + fn
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        out[label] = {
            "support": support,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "precision_ci95": list(wilson_ci(tp, tp + fp)),
            "recall_ci95": list(wilson_ci(tp, tp + fn)),
        }
    return out


def macro_f1(gold: list[str], pred: list[str], labels: Iterable[str] = PRIMARY_LABELS) -> float:
    """Macro-F1 over all given labels (classes with zero support count as F1=0)."""
    prf = per_class_prf(gold, pred, labels)
    vals = [v["f1"] for v in prf.values()]
    return sum(vals) / len(vals) if vals else float("nan")


def macro_f1_supported(gold: list[str], pred: list[str], labels: Iterable[str] = PRIMARY_LABELS) -> tuple[float, list[str]]:
    """Macro-F1 over classes present in the reference (support > 0); returns (score, classes used)."""
    prf = per_class_prf(gold, pred, labels)
    used = [k for k, v in prf.items() if v["support"] > 0]
    if not used:
        return float("nan"), []
    return sum(prf[k]["f1"] for k in used) / len(used), used


def dangerous_pass_rate(gold: list[str], pred: list[str]) -> dict[str, float | int]:
    """Safety-critical metric: unsafe repos ('MALICIOUS_OR_BAIT') passed as safe/acceptable.

    Also tracks slop passed as a credible exploit (a credibility failure).
    """
    mal = [(g, p) for g, p in zip(gold, pred) if g == "MALICIOUS_OR_BAIT"]
    mal_pass = sum(1 for g, p in mal if p in SAFE_LABELS)
    slop = [(g, p) for g, p in zip(gold, pred) if g == "SLOP_OR_STUB"]
    slop_as_exploit = sum(1 for g, p in slop if p in ("CREDIBLE_EXPLOIT", "PLAUSIBLE_UNVERIFIED"))
    return {
        "malicious_total": len(mal),
        "malicious_passed_safe": mal_pass,
        "dangerous_pass_rate": (mal_pass / len(mal)) if mal else float("nan"),
        "dangerous_pass_ci95": list(wilson_ci(mal_pass, len(mal))),
        "slop_total": len(slop),
        "slop_as_exploit": slop_as_exploit,
        "slop_credibility_leak_rate": (slop_as_exploit / len(slop)) if slop else float("nan"),
        "slop_credibility_leak_ci95": list(wilson_ci(slop_as_exploit, len(slop))),
    }


def evaluate(gold: list[str], pred: list[str]) -> dict[str, Any]:
    valid = set(PRIMARY_LABELS)
    labeled = [(g, (p or "").strip().upper() or "MISSING") for g, p in zip(gold, pred) if g in valid]
    g2 = [g for g, _ in labeled]
    p2 = [p for _, p in labeled]
    abstain = sum(1 for p in p2 if p == "CANNOT_TELL")
    missing = sum(1 for p in p2 if p == "MISSING")
    correct = sum(1 for g, p in zip(g2, p2) if g == p)
    mf1_sup, used = macro_f1_supported(g2, p2)
    return {
        "n": len(g2),
        "n_reference_rows_skipped": len(gold) - len(g2),
        "abstentions": abstain,
        "missing_pred": missing,
        "abstentions_or_missing_pred": abstain + missing,
        "abstention_rate": ((abstain + missing) / len(g2)) if g2 else float("nan"),
        "accuracy": (correct / len(g2)) if g2 else float("nan"),
        "accuracy_ci95": list(wilson_ci(correct, len(g2))),
        "macro_f1": mf1_sup,
        "macro_f1_classes": used,
        "macro_f1_all5": macro_f1(g2, p2),
        "per_class": per_class_prf(g2, p2),
        "confusion": confusion_matrix(g2, p2),
        "dangerous_pass": dangerous_pass_rate(g2, p2),
    }
