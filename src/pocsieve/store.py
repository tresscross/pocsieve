"""Filesystem, JSONL, cached HTTP, and git-ls-remote helpers (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable

from .config import CACHE_DIR, DATA_DIR, REPORT_DIR, USER_AGENT

HTTP_CACHE = CACHE_DIR / "http"
SHA_CACHE = CACHE_DIR / "sha"
TREE_CACHE = CACHE_DIR / "trees"


def ensure_dirs() -> None:
    for d in (DATA_DIR, CACHE_DIR, REPORT_DIR, HTTP_CACHE, SHA_CACHE, TREE_CACHE):
        d.mkdir(parents=True, exist_ok=True)


def _slug(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest()[:16]


def safe_name(full_name: str) -> str:
    return full_name.replace("/", "__").replace(" ", "_")


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            n += 1
    return n


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def http_get_text(
    url: str,
    *,
    timeout: float = 25.0,
    max_bytes: int = 2_000_000,
    retries: int = 1,
    headers: dict[str, str] | None = None,
    use_cache: bool = True,
) -> tuple[int, str]:
    """GET a URL with an on-disk cache. Returns (status, text); status 0 = network error."""
    ensure_dirs()
    key = _slug(url)
    body_path = HTTP_CACHE / f"{key}.body"
    meta_path = HTTP_CACHE / f"{key}.meta.json"
    if use_cache and meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            status = int(meta.get("status", 0))
            if status == 200 and body_path.exists():
                return 200, body_path.read_text(encoding="utf-8", errors="replace")
            # 403 is not cached as final: GitHub uses it for rate limiting.
            if status in (404, 410, 451):
                return status, ""
        except (OSError, ValueError):
            pass

    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    status, text = 0, ""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = int(resp.status)
                raw = resp.read(max_bytes + 1)
                text = raw[:max_bytes].decode("utf-8", errors="replace")
            break
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            text = ""
            if status not in (429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, OSError):
            status, text = 0, ""
        if attempt < retries:
            time.sleep(1.0 + attempt)

    # Only cache definitive answers; transient failures (0, 403, 429, 5xx) are retried next run.
    if use_cache and status in (200, 404, 410, 451):
        try:
            body_path.write_text(text, encoding="utf-8")
            meta_path.write_text(
                json.dumps({"url": url, "status": status, "fetched_at": time.time()}),
                encoding="utf-8",
            )
        except OSError:
            pass
    return status, text


def raw_github_url(full_name: str, ref: str, path: str) -> str:
    quoted = urllib.parse.quote(path, safe="/")
    return f"https://raw.githubusercontent.com/{full_name}/{ref}/{quoted}"


def git_head_sha(full_name: str, timeout: float = 25.0) -> str | None:
    """Resolve a repo's default-branch HEAD to a commit SHA without cloning.

    Uses `git ls-remote` (not the GitHub REST API) and caches the result.
    Returns None for deleted, private, empty, or unreachable repos.
    """
    ensure_dirs()
    cache_path = SHA_CACHE / f"{_slug(full_name)}.txt"
    if cache_path.exists():
        cached = cache_path.read_text(encoding="utf-8").strip()
        return cached or None
    url = f"https://github.com/{full_name}.git"
    # Never prompt, and never hand stored GitHub credentials to a deleted/private repo URL.
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "true",
        "SSH_ASKPASS": "true",
        "GCM_INTERACTIVE": "never",
        "GIT_CONFIG_NOSYSTEM": "1",
        # Ignore the user's global config too: url.insteadOf rules could otherwise route to SSH keys.
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    try:
        proc = subprocess.run(
            ["git", "-c", "credential.helper=", "-c", "core.askPass=true", "ls-remote", url, "HEAD"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    sha = ""
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "HEAD":
                sha = parts[0]
                break
        cache_path.write_text(sha, encoding="utf-8")  # empty repo: definitive
        return sha or None
    err = (proc.stderr or "").lower()
    if "not found" in err or "authentication failed" in err or "could not read username" in err:
        cache_path.write_text("", encoding="utf-8")  # deleted/private: definitive
    return None  # network or other transient error: not cached, retried next run


def fetch_readme(full_name: str, ref: str) -> tuple[str | None, str | None, str | None]:
    """Try README filenames at a pinned ref. Returns (filename, text, error)."""
    from .config import README_NAMES

    for name in README_NAMES:
        url = raw_github_url(full_name, ref, name)
        status, text = http_get_text(url)
        if status == 200 and text.strip():
            return name, text, None
        if status in (403, 429):
            return None, None, f"http_{status}"
    return None, None, "not_found"


def github_api_get(
    url: str, token: str | None = None, timeout: float = 25.0
) -> tuple[int, Any, dict[str, str]]:
    """Small GitHub REST GET with optional token. Returns (status, json, headers)."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), json.loads(body or "null"), dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body or "null")
        except ValueError:
            parsed = None
        return int(exc.code), parsed, dict(exc.headers.items()) if exc.headers else {}
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, None, {}
