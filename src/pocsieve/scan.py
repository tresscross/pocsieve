"""Snapshot-wide scan for oracle candidates (read-only, nothing executed).

For every snapshot repo:
1. Tree listing via a *tree-only* git fetch: ``clone --filter=blob:none --no-checkout --depth 1``
   into a temp dir, ``ls-tree``, delete. No file contents are fetched by git, nothing is checked
   out, hooks are disabled, submodules are not followed, and no credentials are offered.
   This avoids the 60/hr unauthenticated GitHub API limit.
2. README + up to N code/build files fetched as text at the pinned SHA (raw.githubusercontent).
3. ``mechanisms.detect`` on that text, plus fingerprint containment against the files of
   reported malicious repos.

Output rows are *candidates*. They enter the oracle only via fingerprint match or human review.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .config import CACHE_DIR, DATA_DIR
from .evidence import candidate_code_paths, sanitize_untrusted
from .mechanisms import containment, detect, evidence_lines, shingles
from .store import fetch_readme, http_get_text, raw_github_url, read_jsonl, safe_name, write_jsonl

FULL_TREE_CACHE = CACHE_DIR / "trees_git"
SCAN_PATH = DATA_DIR / "oracle" / "scan_snapshot.jsonl"
GIT_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_ASKPASS": "true",
    "SSH_ASKPASS": "true",
    "GCM_INTERACTIVE": "never",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_LFS_SKIP_SMUDGE": "1",
}
GIT_SAFE = ["-c", "credential.helper=", "-c", "core.askPass=true", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never"]


def git_tree(full_name: str, timeout: float = 90.0) -> tuple[str | None, list[dict[str, Any]] | None, str | None]:
    """Return (head_sha, [{path}], error) using a blobless, no-checkout, depth-1 fetch. Cached."""
    FULL_TREE_CACHE.mkdir(parents=True, exist_ok=True)
    cpath = FULL_TREE_CACHE / f"{safe_name(full_name)}.json"
    if cpath.exists():
        d = json.loads(cpath.read_text(encoding="utf-8"))
        return d.get("sha"), d.get("files"), d.get("error")
    env = {**os.environ, **GIT_ENV}
    tmp = tempfile.mkdtemp(prefix="pocsieve-tree-")
    try:
        r = subprocess.run(
            ["git", *GIT_SAFE, "clone", "--quiet", "--filter=blob:none", "--no-checkout", "--depth", "1", "--no-recurse-submodules",
             f"https://github.com/{full_name}.git", tmp],
            capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL, check=False,
        )
        if r.returncode != 0:
            err = (r.stderr or "").strip().splitlines()[-1:] or ["clone_failed"]
            definitive = any(k in err[0].lower() for k in ("not found", "could not read username", "authentication", "empty repository"))
            if definitive:
                cpath.write_text(json.dumps({"sha": None, "files": None, "error": err[0][:200]}), encoding="utf-8")
            return None, None, err[0][:200]
        sha = subprocess.run(["git", "-C", tmp, "rev-parse", "HEAD"], capture_output=True, text=True, env=env, check=False).stdout.strip() or None
        ls = subprocess.run(["git", "-C", tmp, "ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, text=True, env=env, check=False)
        files = [{"path": p, "size": 0} for p in ls.stdout.splitlines() if p]
        cpath.write_text(json.dumps({"sha": sha, "files": files, "error": None}), encoding="utf-8")
        return sha, files, None
    except subprocess.TimeoutExpired:
        return None, None, "timeout"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _reported_fingerprints(oracle_features: list[dict[str, Any]], bundles_dir: Path) -> dict[str, set]:
    """Shingle sets of code excerpts from reachable reported repos (the campaign fingerprints)."""
    from .signals import untrusted_section

    fps: dict[str, set] = {}
    for f in oracle_features:
        if f.get("origin") != "reported" or not f.get("reachable"):
            continue
        p = bundles_dir / f"{f['sample_id']}.txt"
        if p.exists():
            body = untrusted_section(p.read_text(encoding="utf-8"))
            code = body.split("<code_excerpt", 1)[-1] if "<code_excerpt" in body else ""
            sh = shingles(code)
            if len(sh) >= 30:
                fps[f["full_name"]] = sh
    return fps


def scan_repo(row: dict[str, Any], fingerprints: dict[str, set], max_files: int = 4) -> dict[str, Any]:
    full = row["full_name"]
    out: dict[str, Any] = {"full_name": full, "cve": row.get("cve"), "stars": row.get("stars"), "owner": row.get("owner")}
    sha, files, err = git_tree(full)
    out.update({"head_sha": sha, "tree_files": len(files) if files is not None else None, "tree_error": err})
    if not sha:
        return out
    name, readme, _ = fetch_readme(full, sha)
    readme = readme or ""
    texts = [("README", readme)]
    fetched: list[str] = []
    for path in candidate_code_paths(row, files, readme, max_candidates=max_files * 2):
        status, text = http_get_text(raw_github_url(full, sha, path), timeout=20.0, max_bytes=200_000)
        if status == 200 and text.strip():
            texts.append((path, text))
            fetched.append(path)
        if len(fetched) >= max_files:
            break
    joined = "\n".join(t for _, t in texts)
    out["files_scanned"] = fetched
    out["mechanisms"] = detect(joined)
    out["evidence"] = [sanitize_untrusted(x, 200) for x in evidence_lines(joined)]
    sh = shingles("\n".join(t for p, t in texts if p != "README"))
    best = max(((containment(fp, sh), name) for name, fp in fingerprints.items() if name != full), default=(0.0, None))
    out["fingerprint_containment"] = round(best[0], 3)
    out["fingerprint_match"] = best[1] if best[0] >= 0.6 else None
    return out


def scan_snapshot(*, workers: int = 8, limit: int | None = None) -> dict[str, Any]:
    from .oracle import BUNDLES_DIR as ORACLE_BUNDLES, FEATURES_PATH as ORACLE_FEATURES

    snap = read_jsonl(DATA_DIR / "snapshot.jsonl")
    seen: set[str] = set()
    rows = []
    for r in snap:  # one scan per repo even if it is listed under several CVEs
        if r["full_name"] not in seen:
            seen.add(r["full_name"])
            rows.append(r)
    if limit:
        rows = rows[:limit]
    prior = {r["full_name"]: r for r in read_jsonl(SCAN_PATH)}
    fps = _reported_fingerprints(read_jsonl(ORACLE_FEATURES), ORACLE_BUNDLES)
    results: dict[str, dict[str, Any]] = {}
    todo = []
    for r in rows:
        p = prior.get(r["full_name"])
        if p and p.get("head_sha") and "mechanisms" in p:
            results[r["full_name"]] = p
        else:
            todo.append(r)
    print(f"[scan] {len(rows)} repos, {len(results)} already scanned, {len(todo)} to do, {len(fps)} fingerprints")
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(scan_repo, r, fps): r["full_name"] for r in todo}
        for i, fut in enumerate(as_completed(futs), 1):
            name = futs[fut]
            try:
                results[name] = fut.result()
            except Exception as exc:  # noqa: BLE001
                results[name] = {"full_name": name, "error": f"{type(exc).__name__}: {exc}"[:200]}
            if i % 100 == 0 or i == len(todo):
                write_jsonl(SCAN_PATH, [results[r["full_name"]] for r in rows if r["full_name"] in results])
                hits = sum(1 for v in results.values() if v.get("mechanisms") or v.get("fingerprint_match"))
                print(f"[scan] {i}/{len(todo)} done; candidates so far {hits}", flush=True)
    ordered = [results[r["full_name"]] for r in rows if r["full_name"] in results]
    write_jsonl(SCAN_PATH, ordered)
    return {
        "repos": len(ordered),
        "with_tree": sum(1 for r in ordered if r.get("head_sha")),
        "unreachable": sum(1 for r in ordered if not r.get("head_sha")),
        "mechanism_hits": sum(1 for r in ordered if r.get("mechanisms")),
        "fingerprint_matches": sum(1 for r in ordered if r.get("fingerprint_match")),
        "out": str(SCAN_PATH),
    }
