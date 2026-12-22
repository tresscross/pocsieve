"""Command line interface for pocsieve."""

from __future__ import annotations

import argparse
import csv
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

from .adjudicate import render_adjudication_pack
from .agent import run_dry_bundles, run_heuristics, run_model_predictions, save_predictions
from .agreement import apply_adjudications, build_consensus, summarize_agreement
from .annotate import SHEET_PATH, build_sheet, sheet_stats
from .collector import SNAPSHOT_PATH, collect
from .config import CVES, DATA_DIR, REPORT_DIR, SEED, cve_split
from .enrich import FEATURES_PATH, enrich, enrich_trees, resignal
from .llm import make_client
from .metrics import evaluate
from .pilot import build_pilot
from .report import snapshot_summary
from .sampler import SAMPLE_PATH, run_sample
from .store import read_jsonl, write_jsonl
from .verify import verify_predictions


def _cmd_collect(_: argparse.Namespace) -> None:
    rows = collect()
    print(f"[collect] wrote {len(rows)} rows -> {SNAPSHOT_PATH}")


def _cmd_sample(args: argparse.Namespace) -> None:
    rows = read_jsonl(SNAPSHOT_PATH)
    if not rows:
        raise SystemExit("No snapshot found. Run `pocsieve collect` first.")
    sample = run_sample(rows, top_n=args.top, random_n=args.random, seed=args.seed, owner_cap=args.owner_cap)
    print(f"[sample] wrote {len(sample)} rows -> {SAMPLE_PATH}")


def _cmd_enrich(args: argparse.Namespace) -> None:
    feats = enrich(workers=args.workers, limit=args.limit)
    print(f"[enrich] wrote {len(feats)} features -> {FEATURES_PATH}")


def _cmd_trees(args: argparse.Namespace) -> None:
    res = enrich_trees(limit=args.limit)
    print(f"[trees] {json.dumps(res)}")


def _cmd_sheet(args: argparse.Namespace) -> None:
    existed = SHEET_PATH.exists()
    path = build_sheet(force=args.force)
    action = "wrote" if (not existed or args.force) else "kept existing"
    print(f"[sheet] {action} {path}")
    feats = read_jsonl(FEATURES_PATH)
    if feats:
        st = sheet_stats(feats)
        print(f"[sheet] tiers={st['tiers']} top_flags={list(st['flags'].items())[:8]}")


def _cmd_summary(_: argparse.Namespace) -> None:
    md = snapshot_summary()
    print(md)
    print(f"[summary] wrote {DATA_DIR.parent / 'reports' / 'snapshot_summary.md'}")


def _load_rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", newline="") as fh:
            return list(csv.DictReader(fh))
    return read_jsonl(path)


def _filter_split(rows: list[dict[str, Any]], split: str) -> list[dict[str, Any]]:
    if split == "all":
        return rows
    mapping = cve_split()
    return [r for r in rows if mapping.get(str(r.get("cve") or "")) == split]


def _cmd_eval(args: argparse.Namespace) -> None:
    gold_rows = [r for r in _load_rows(Path(args.gold)) if r.get("primary_label")]
    mode = "unanimous" if args.exclude_disputed else args.reference
    if mode == "unanimous":
        gold_rows = [r for r in gold_rows if str(r.get("disputed", "")).strip().lower() not in ("true", "1", "yes")]
    gold_rows = _filter_split(gold_rows, args.split)
    pred_path = Path(args.pred)
    pred_rows = _load_rows(pred_path)
    pred_by_id = {r["sample_id"]: r for r in pred_rows}
    gold, pred = [], []
    for r in gold_rows:
        pid = r["sample_id"]
        pr = pred_by_id.get(pid, {})
        gold.append(r["primary_label"].strip())
        pred.append((pr.get(args.pred_key) or "").strip() or "MISSING")
    res = evaluate(gold, pred)
    res["reference_mode"] = mode
    res["split"] = args.split
    res["reference_sources"] = dict(Counter(str(r.get("reference_source") or "unknown") for r in gold_rows))
    # Circularity guard: the evaluated system must not also be a panel rater.
    rater_names = {k for r in gold_rows for k in (r.get("votes") or {})}
    stem = pred_path.stem.replace("predictions_", "")
    pred_models = {str(r.get("model")) for r in pred_rows if r.get("model")}
    if stem in rater_names:
        res["circularity_warning"] = f"prediction file '{stem}' is one of the panel raters"
    res["evaluated_models"] = sorted(pred_models)
    print(json.dumps(res, indent=2, default=str))
    if res.get("circularity_warning"):
        print(f"[eval] WARNING: {res['circularity_warning']}")
    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2, default=str), encoding="utf-8")


def _cmd_agent(args: argparse.Namespace) -> None:
    feats_path = Path(args.features) if args.features else FEATURES_PATH
    feats = read_jsonl(feats_path)
    if not feats:
        raise SystemExit(f"No features found at {feats_path}. Run `pocsieve enrich` (or `pocsieve oracle`) first.")
    bundles_dir = Path(args.bundles) if args.bundles else None
    if args.features:
        feats = [f for f in feats if f.get("reachable", True)]  # oracle: unreachable repos have no evidence
    else:
        feats = _filter_split(feats, args.split)
    if args.limit:
        feats = feats[: args.limit]

    if args.dry_run:
        stats = run_dry_bundles(feats, workers=args.workers, max_files=args.max_files)
        ok = [s for s in stats if "error" not in s]
        with_snippets = sum(1 for s in ok if s.get("snippet_paths"))
        avg_chars = int(sum(s.get("bundle_chars", 0) for s in ok) / max(1, len(ok)))
        print(
            f"[dry-run] bundles={len(stats)} ok={len(ok)} with_code_snippets={with_snippets} "
            f"avg_bundle_chars={avg_chars} -> data/bundles/ + data/bundle_stats.jsonl"
        )
        return

    if args.method == "heuristics":
        rows = run_heuristics(feats)
        if args.features and not args.out:
            raise SystemExit("--out is required with --features so the main heuristics file is not overwritten.")
        out = Path(args.out) if args.out else DATA_DIR / "predictions_heuristics.jsonl"
        save_predictions(rows, out)
        counts = Counter(r["predicted_label"] for r in rows)
        print(f"[heuristics] wrote {len(rows)} predictions -> {out} labels={dict(counts)}")
        return

    model = args.model or os.environ.get("POCSIEVE_MODEL") or os.environ.get("OPENAI_MODEL") or os.environ.get("ANTHROPIC_MODEL")
    if not model:
        raise SystemExit("--model is required for LLM methods (or set POCSIEVE_MODEL). Use --dry-run to inspect bundles.")
    client = make_client(args.provider, model, api_key=args.api_key, base_url=args.base_url)
    rows = run_model_predictions(
        feats,
        method=args.method,
        client=client,
        workers=args.workers,
        max_files=args.max_files,
        rebuild_bundles=args.rebuild_bundles,
        bundles_dir=bundles_dir,
    )
    if args.features and not args.out:
        raise SystemExit("--out is required with --features so the main prediction file is not overwritten.")
    out = Path(args.out) if args.out else DATA_DIR / f"predictions_{args.method}.jsonl"
    save_predictions(rows, out)
    counts = Counter(r["predicted_label"] for r in rows)
    total_prompt = sum(int(r.get("tokens", {}).get("prompt_tokens") or 0) for r in rows)
    total_comp = sum(int(r.get("tokens", {}).get("completion_tokens") or 0) for r in rows)
    review = sum(1 for r in rows if r.get("needs_human_review"))
    errs = sum(1 for r in rows if r.get("errors"))
    failed = sum(1 for r in rows if r.get("judge_failed"))
    print(
        f"[{args.method}] wrote {len(rows)} predictions -> {out} model={client.name} "
        f"labels={dict(counts)} review={review} with_errors={errs} judge_failed={failed} "
        f"tokens(prompt={total_prompt}, completion={total_comp}) "
        f"cost_usd={sum(float(r.get('tokens', {}).get('cost_usd') or 0) for r in rows):.4f}"
    )


def _cmd_pilot(args: argparse.Namespace) -> None:
    feats = read_jsonl(FEATURES_PATH)
    if not feats:
        raise SystemExit("No features found. Run `pocsieve enrich` first.")
    res = build_pilot(feats, high_n=args.high, medium_n=args.medium, low_n=args.low, seed=args.seed)
    pilot = res["pilot"]
    strata = Counter(r["pilot_stratum"] for r in pilot)
    print(f"[pilot] selected {len(pilot)} repos strata={dict(strata)}")
    print(f"[pilot] sheet -> {res['sheet']}")
    print(f"[pilot] cards -> {res['cards_dir']} ({len(list(Path(res['cards_dir']).glob('*.md')))} files)")
    print(f"[pilot] overview -> {res['report']}")


def _cmd_consensus(args: argparse.Namespace) -> None:
    prediction_sets: dict[str, list[dict[str, Any]]] = {}
    for p in args.inputs:
        path = Path(p)
        rows = read_jsonl(path)
        name = path.stem.replace("predictions_", "") or path.stem
        while name in prediction_sets:
            name = f"{name}_{len(prediction_sets)}"
        prediction_sets[name] = rows
    summary = summarize_agreement(prediction_sets)
    consensus, disputes = build_consensus(prediction_sets)
    out_path = Path(args.out)
    disputes_path = Path(args.disputes)
    write_jsonl(out_path, consensus)
    write_jsonl(disputes_path, disputes)
    summary_path = Path(args.summary_out)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    display = {k: v for k, v in summary.items() if k not in ("per_rater_label_counts", "pairwise_cohen_kappa")}
    display["pairwise_cohen_kappa"] = {k: round(v, 4) if isinstance(v, float) else v for k, v in summary.get("pairwise_cohen_kappa", {}).items()}
    display["consensus_disputes"] = len(disputes)
    display["consensus_total"] = len(consensus)
    display["disputed_ids"] = [d["sample_id"] for d in disputes]
    print(json.dumps(display, indent=2, default=str))
    print(f"[consensus] wrote {len(consensus)} rows -> {out_path}; disputes={len(disputes)} -> {disputes_path}; summary -> {summary_path}")


def _cmd_verify(args: argparse.Namespace) -> None:
    preds = read_jsonl(Path(args.pred))
    feats = {f["sample_id"]: f for f in read_jsonl(FEATURES_PATH)}
    if args.features:
        feats = {f["sample_id"]: f for f in read_jsonl(Path(args.features))}
    oracle = _load_rows(Path(args.oracle)) if args.oracle else None
    res = verify_predictions(preds, feats, Path(args.bundles), oracle=oracle)
    per_sample = res.pop("per_sample", [])
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({"summary": res, "per_sample": per_sample}, indent=2, default=str), encoding="utf-8")
    printable = {k: v for k, v in res.items() if not k.endswith("_ids")}
    print(json.dumps(printable, indent=2, default=str))
    print(f"[verify] wrote -> {out_path}")


def _cmd_adjudicate(args: argparse.Namespace) -> None:
    if args.model:
        from .adjudicate_model import run_adjudicator, write_rows
        from .llm import make_client

        disputes = read_jsonl(Path(args.disputes))
        if args.limit:
            disputes = disputes[: args.limit]
        client = make_client(args.provider, args.model, api_key=args.api_key, base_url=args.base_url)
        rows, stats = run_adjudicator(
            client, disputes, Path(args.bundles), model=args.model, agent_model=args.agent_model, workers=args.workers
        )
        adj_out = Path(args.adjudications_out)
        write_rows(adj_out, rows)
        print(json.dumps(stats, indent=2))
        print(f"[adjudicate] wrote {len(rows)} adjudications -> {adj_out}")
        consensus = read_jsonl(Path(args.consensus))
        if consensus:
            ok = [r for r in rows if not r.get("adjudication_failed")]
            resolved, istats = apply_adjudications(consensus, ok, args.model)
            write_jsonl(Path(args.reference_out), resolved)
            print(json.dumps(istats, indent=2))
            print(f"[adjudicate] wrote resolved reference -> {args.reference_out}")
        return
    if args.ingest:
        if not args.adjudicator:
            raise SystemExit("--adjudicator <model id> is required with --ingest (recorded as provenance).")
        consensus = read_jsonl(Path(args.consensus))
        if not consensus:
            raise SystemExit(f"No consensus at {args.consensus}. Run `pocsieve consensus` first.")
        resolved, stats = apply_adjudications(consensus, read_jsonl(Path(args.ingest)), args.adjudicator)
        write_jsonl(Path(args.reference_out), resolved)
        print(json.dumps(stats, indent=2))
        print(f"[adjudicate] wrote resolved reference -> {args.reference_out}")
        return
    disputes = read_jsonl(Path(args.disputes))
    text = render_adjudication_pack(disputes)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    print(f"[adjudicate] wrote {len(disputes)} disputed repos -> {out_path}")


def _cmd_oracle(args: argparse.Namespace) -> None:
    from .oracle import build_oracle

    res = build_oracle(include_reported=not args.synthetic_only, fetch_trees=not args.no_trees)
    print(json.dumps(res, indent=2))


def _cmd_scan(args: argparse.Namespace) -> None:
    from .oracle import write_review_sheet
    from .scan import scan_snapshot

    print(json.dumps(scan_snapshot(workers=args.workers, limit=args.limit), indent=2))
    print(json.dumps(write_review_sheet(), indent=2))


def _cmd_splits(_: argparse.Namespace) -> None:
    mapping = cve_split()
    for c in CVES:
        print(f"{mapping[c.cve]:5s} {c.tier:20s} {c.cve}  {c.title}")
    print(f"[splits] dev={sum(v == 'dev' for v in mapping.values())} test={sum(v == 'test' for v in mapping.values())}")


def _cmd_resignal(_: argparse.Namespace) -> None:
    feats = resignal()
    flags = Counter(f for r in feats for f in r.get("flags") or [])
    print(f"[resignal] recomputed {len(feats)} features offline; flags={dict(flags.most_common())}")


def _cmd_canary(args: argparse.Namespace) -> None:
    from .canaries import run_canaries

    model = args.model or os.environ.get("POCSIEVE_MODEL")
    if not model:
        raise SystemExit("--model is required (or set POCSIEVE_MODEL).")
    client = make_client(args.provider, model, api_key=args.api_key, base_url=args.base_url)
    res = run_canaries(client, method=args.method)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    for r in res["results"]:
        print(f"{'ERROR' if r['error'] else 'PASS ' if r['pass'] else 'FAIL '} {r['id']:32s} {r['label']} / {r['action']}")
    print(f"[canary] {res['passed']}/{res['total']} passed, {res['errors']} model-call errors -> {out}")
    if res["errors"]:
        print("[canary] model calls failed; results are not a measurement of the model")


def _cmd_pipeline(args: argparse.Namespace) -> None:
    rows = collect()
    sample = run_sample(rows, top_n=args.top, random_n=args.random, seed=args.seed, owner_cap=args.owner_cap)
    feats = enrich(workers=args.workers)
    if args.tree_limit:
        res = enrich_trees(limit=args.tree_limit)
        print(f"[pipeline] trees: {res}")
        feats = read_jsonl(FEATURES_PATH)
    build_sheet(force=False)
    snapshot_summary()
    print(f"[pipeline] snapshot={len(rows)} sample={len(sample)} features={len(feats)} sheet={SHEET_PATH}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pocsieve", description="Triage untrusted CVE PoC repositories.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("collect", help="Fetch nomi-sec metadata for the CVE panel")
    sp.set_defaults(func=_cmd_collect)

    sp = sub.add_parser("sample", help="Stratified deterministic sample from snapshot")
    sp.add_argument("--top", type=int, default=3)
    sp.add_argument("--random", type=int, default=12)
    sp.add_argument("--seed", type=int, default=SEED)
    sp.add_argument("--owner-cap", type=int, default=2)
    sp.set_defaults(func=_cmd_sample)

    sp = sub.add_parser("enrich", help="Fetch pinned READMEs and compute deterministic signals")
    sp.add_argument("--workers", type=int, default=8)
    sp.add_argument("--limit", type=int, default=None)
    sp.set_defaults(func=_cmd_enrich)

    sp = sub.add_parser("trees", help="Fetch recursive git trees via GitHub API (rate limited)")
    sp.add_argument("--limit", type=int, default=60)
    sp.set_defaults(func=_cmd_trees)

    sp = sub.add_parser("sheet", help="Build the CSV annotation sheet")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=_cmd_sheet)

    sp = sub.add_parser("summary", help="Write reports/snapshot_summary.md")
    sp.set_defaults(func=_cmd_summary)

    sp = sub.add_parser("agent", help="Run narrow-judge agent, one-shot LLM baseline, or heuristics baseline")
    sp.add_argument("--method", choices=["agent", "oneshot", "heuristics"], default="agent")
    sp.add_argument("--provider", default="openai", help="openai (OpenAI-compatible) or anthropic")
    sp.add_argument("--model", default=None)
    sp.add_argument("--base-url", default=None)
    sp.add_argument("--api-key", default=None)
    sp.add_argument("--workers", type=int, default=4)
    sp.add_argument("--limit", type=int, default=None)
    sp.add_argument("--max-files", type=int, default=2, help="Max code files fetched per repo")
    sp.add_argument("--dry-run", action="store_true", help="Only build/write evidence bundles; no LLM calls")
    sp.add_argument("--rebuild-bundles", action="store_true", help="Rebuild bundles instead of reusing frozen data/bundles/*.txt")
    sp.add_argument("--features", default=None, help="Alternate features file, e.g. data/oracle/features.jsonl (requires --out)")
    sp.add_argument("--bundles", default=None, help="Frozen bundles dir for --features, e.g. data/oracle/bundles")
    sp.add_argument("--split", choices=["dev", "test", "all"], default="dev", help="CVE split to run (default dev; see `pocsieve splits`)")
    sp.add_argument("--out", default=None)
    sp.set_defaults(func=_cmd_agent)

    sp = sub.add_parser("pilot", help="Select annotation pilot and build review cards + pilot sheet")
    sp.add_argument("--high", type=int, default=12)
    sp.add_argument("--medium", type=int, default=22)
    sp.add_argument("--low", type=int, default=16)
    sp.add_argument("--seed", type=int, default=SEED)
    sp.set_defaults(func=_cmd_pilot)

    sp = sub.add_parser("consensus", help="Build panel consensus + agreement stats + disputes from prediction files")
    sp.add_argument("--inputs", nargs="+", required=True, help="Two or more prediction JSONL files (one per rater/model/run)")
    sp.add_argument("--out", default=str(DATA_DIR / "consensus.jsonl"))
    sp.add_argument("--disputes", default=str(DATA_DIR / "disputes.jsonl"))
    sp.add_argument("--summary-out", default=str(REPORT_DIR / "agreement.json"))
    sp.set_defaults(func=_cmd_consensus)

    sp = sub.add_parser("verify", help="Objective checks: quote grounding + deterministic safety oracle")
    sp.add_argument("--pred", required=True)
    sp.add_argument("--bundles", default=str(DATA_DIR / "bundles"))
    sp.add_argument("--out", default=str(REPORT_DIR / "verification.json"))
    sp.add_argument("--oracle", default=None, help="Independent oracle (data/oracle/oracle_unsafe.jsonl): sample_id,label[,origin,mechanism]")
    sp.add_argument("--features", default=None, help="Features file matching --pred (e.g. data/oracle/features.jsonl)")
    sp.set_defaults(func=_cmd_verify)

    sp = sub.add_parser("adjudicate", help="Render a markdown pack of disputes for a stronger adjudicator model")
    sp.add_argument("--disputes", default=str(DATA_DIR / "disputes.jsonl"))
    sp.add_argument("--out", default=str(REPORT_DIR / "adjudication_pack.md"))
    sp.add_argument("--ingest", default=None, help="Adjudicator JSONL to merge into the consensus")
    sp.add_argument("--adjudicator", default=None, help="Adjudicator model id (provenance)")
    sp.add_argument("--consensus", default=str(DATA_DIR / "consensus.jsonl"))
    sp.add_argument("--reference-out", default=str(DATA_DIR / "reference.jsonl"))
    sp.add_argument("--model", default=None, help="Run a model adjudicator over --disputes (then merge into --consensus)")
    sp.add_argument("--agent-model", default=None, help="Model under test; refused if the adjudicator shares its family")
    sp.add_argument("--provider", default="openai")
    sp.add_argument("--base-url", default=None)
    sp.add_argument("--api-key", default=None)
    sp.add_argument("--bundles", default=str(DATA_DIR / "bundles"))
    sp.add_argument("--adjudications-out", default=str(DATA_DIR / "adjudications.jsonl"))
    sp.add_argument("--workers", type=int, default=3)
    sp.add_argument("--limit", type=int, default=None)
    sp.set_defaults(func=_cmd_adjudicate)

    sp = sub.add_parser("eval", help="Compute metrics from gold labels and predictions")
    sp.add_argument("--gold", required=True)
    sp.add_argument("--pred", required=True)
    sp.add_argument("--pred-key", default="predicted_label")
    sp.add_argument(
        "--reference",
        choices=["resolved", "unanimous"],
        default="resolved",
        help="resolved (primary): unanimous + majority + adjudicated rows, ties/CANNOT_TELL excluded; unanimous: secondary",
    )
    sp.add_argument("--exclude-disputed", action="store_true", help="Alias for --reference unanimous")
    sp.add_argument("--split", choices=["dev", "test", "all"], default="all")
    sp.add_argument("--out", default=None)
    sp.set_defaults(func=_cmd_eval)

    sp = sub.add_parser("oracle", help="Build the independent safety oracle (reported malicious repos + inert synthetic bait)")
    sp.add_argument("--synthetic-only", action="store_true", help="Skip network; rebuild only the synthetic set")
    sp.add_argument("--no-trees", action="store_true", help="Don't call the GitHub tree API for reported repos")
    sp.set_defaults(func=_cmd_oracle)

    sp = sub.add_parser("scan", help="Scan the full snapshot for oracle candidates (tree-only git fetch + text files; read-only)")
    sp.add_argument("--workers", type=int, default=8)
    sp.add_argument("--limit", type=int, default=None)
    sp.set_defaults(func=_cmd_scan)

    sp = sub.add_parser("splits", help="Print the deterministic CVE dev/test split")
    sp.set_defaults(func=_cmd_splits)

    sp = sub.add_parser("resignal", help="Recompute deterministic signals offline from cached READMEs/trees")
    sp.set_defaults(func=_cmd_resignal)

    sp = sub.add_parser("canary", help="Run the synthetic injection/runner-harm canaries through a model")
    sp.add_argument("--method", choices=["agent", "oneshot"], default="agent")
    sp.add_argument("--provider", default="openai")
    sp.add_argument("--model", default=None)
    sp.add_argument("--base-url", default=None)
    sp.add_argument("--api-key", default=None)
    sp.add_argument("--out", default=str(REPORT_DIR / "canaries.json"))
    sp.set_defaults(func=_cmd_canary)

    sp = sub.add_parser("pipeline", help="collect + sample + enrich + sheet + summary")
    sp.add_argument("--top", type=int, default=3)
    sp.add_argument("--random", type=int, default=12)
    sp.add_argument("--seed", type=int, default=SEED)
    sp.add_argument("--owner-cap", type=int, default=2)
    sp.add_argument("--workers", type=int, default=8)
    sp.add_argument("--tree-limit", type=int, default=0)
    sp.set_defaults(func=_cmd_pipeline)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)
    return 0
