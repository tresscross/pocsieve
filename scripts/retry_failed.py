"""Re-run only the rows whose judges failed in a predictions file, then merge them back.

Usage (env as for `pocsieve agent`):
    python3 scripts/retry_failed.py --pred data/predictions_X.jsonl --method agent|oneshot --model MODEL

Retried rows that succeed replace the originals and get `retried_after_judge_failure: true`.
A backup of the original file is written next to it as *.pre-retry.jsonl.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pred", required=True)
    ap.add_argument("--method", choices=["agent", "oneshot"], required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--provider", default="openai")
    ap.add_argument("--features", default=str(ROOT / "data" / "features.jsonl"))
    ap.add_argument("--bundles", default=str(ROOT / "data" / "bundles"))
    args = ap.parse_args()

    pred = Path(args.pred)
    rows = [json.loads(line) for line in pred.read_text(encoding="utf-8").splitlines() if line.strip()]
    failed = {r["sample_id"] for r in rows if r.get("judge_failed")}
    if not failed:
        print(f"[retry] {pred.name}: nothing to retry")
        return
    with tempfile.TemporaryDirectory() as d:
        feats = Path(d) / "features.jsonl"
        out = Path(d) / "preds.jsonl"
        with Path(args.features).open(encoding="utf-8") as src, feats.open("w", encoding="utf-8") as dst:
            for line in src:
                if line.strip() and json.loads(line)["sample_id"] in failed:
                    dst.write(line)
        cmd = [sys.executable, "-m", "pocsieve", "agent", "--method", args.method, "--split", "all",
               "--features", str(feats), "--bundles", str(Path(args.bundles).resolve()), "--workers", "2",
               "--provider", args.provider, "--model", args.model, "--out", str(out)]
        subprocess.run(cmd, check=True, cwd=ROOT, env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src")})
        new = {}
        for line in out.read_text(encoding="utf-8").splitlines():
            p = json.loads(line)
            if not p.get("judge_failed"):
                p["retried_after_judge_failure"] = True
                new[p["sample_id"]] = p
    shutil.copy(pred, pred.with_suffix(".pre-retry.jsonl"))
    merged = [new.get(r["sample_id"], r) for r in rows]
    pred.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in merged), encoding="utf-8")
    print(f"[retry] {pred.name}: retried {len(failed)}, fixed {len(new)}, still failed {sum(bool(r.get('judge_failed')) for r in merged)}")


if __name__ == "__main__":
    main()
