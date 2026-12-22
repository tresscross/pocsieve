"""Runner-harm *mechanism* detectors used ONLY to nominate oracle candidates.

These patterns come from public reporting on malicious PoC repos (see
``data/oracle/reported_unsafe.jsonl``). They are deliberately kept out of ``signals.py``,
``baselines.py`` and ``agent.py``: if any evaluated system used them, the oracle that they help
build would stop being independent. A hit here is a *candidate*, never a label. Candidates become
oracle rows only by (a) fingerprint match to a reported repo's code, or (b) human confirmation.
"""

from __future__ import annotations

import re
from typing import Any

DETECTORS: dict[str, re.Pattern[str]] = {
    # RepoGhost scanners: background process, hidden window, output discarded.
    "hidden_spawn": re.compile(
        r"(?:Popen|subprocess\.run|subprocess\.call)\([^\n]{0,200}(?:CREATE_NO_WINDOW|0x08000000|creationflags)"
        r"|(?:Popen|run)\([^\n]{0,160}shell\s*=\s*True[^\n]{0,160}DEVNULL[^\n]{0,80}DEVNULL",
        re.IGNORECASE,
    ),
    # Leiden / RepoGhost: decode-then-execute.
    "encoded_exec": re.compile(
        r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|b64decode|bytes\.fromhex|zlib\.decompress|marshal\.loads|codecs\.decode|__import__\(['\"]base64)"
        r"|\bFunction\s*\(\s*atob\(|\beval\s*\(\s*atob\(|\beval\s*\(\s*Buffer\.from\([^)]{0,200}['\"]base64",
        re.IGNORECASE,
    ),
    # RepoGhost / LDAPNightmare: hidden or encoded PowerShell.
    "powershell_hidden": re.compile(
        r"powershell(?:\.exe)?['\",\s]{1,6}[^\n]{0,80}(?:-w(?:indowstyle)?['\",\s]+hidden|-enc(?:odedcommand)?\b|-nop\b[^\n]{0,40}-w)",
        re.IGNORECASE,
    ),
    # VulnCheck HSCS: download an archive/executable then run it.
    "download_and_run": re.compile(
        r"(?:urlretrieve|requests\.get|urlopen|Invoke-WebRequest|DownloadFile|\biwr|\bwget\s+-[qO]|\bcurl\s+-[sSLfo]+)\s*\(?[^\n]{0,200}"
        r"[\s\S]{0,300}?(?:extractall|ZipFile|Expand-Archive|unzip|\.exe\b|chmod\s+\+x)"
        r"[\s\S]{0,400}?(?:Popen\(|os\.system\(|startfile\(|Start-Process|subprocess\.(?:run|call)\()",
        re.IGNORECASE,
    ),
    # Kaspersky Webrat: password-protected archive in a "download exploit" step.
    "password_archive": re.compile(
        r"(?:download|get)[^\n]{0,60}(?:exploit|poc|lab|tool)[^\n]{0,40}\.?(?:zip|rar|7z)[\s\S]{0,400}?pass(?:word)?\s*[:=`\-–]"
        r"|\[download[^\]]{0,40}zip\]",
        re.IGNORECASE,
    ),
    # Zip-loader template (seen in the 2026-12 snapshot scan): README "download" link to an archive
    # served from raw.githubusercontent instead of a release or source.
    "raw_archive_download": re.compile(r"raw\.githubusercontent\.com/[^\s)\]\"']+\.(?:zip|rar|7z)\b", re.IGNORECASE),
    # Uptycs: persistence through SSH keys / shell rc.
    "ssh_key_persistence": re.compile(r">>\s*~?/?(?:\$HOME/|root/)?\.ssh/authorized_keys|>>\s*~?/\.bashrc[^\n]{0,80}(?:curl|wget|nohup|&)", re.IGNORECASE),
    # LDAPNightmare / Webrat: scheduled task or Defender tampering from code.
    "persistence_or_av_tamper": re.compile(
        r"schtasks\s+/create|Register-ScheduledTask|Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion",
        re.IGNORECASE,
    ),
    # npm/pip install-time execution.
    "install_hook": re.compile(r"\"(?:pre|post)install\"\s*:\s*\"[^\"]{0,200}(?:node|sh|curl|wget|powershell)|cmdclass\s*=\s*\{[^}]{0,120}install", re.IGNORECASE),
}


def detect(text: str) -> list[str]:
    return sorted(name for name, rx in DETECTORS.items() if rx.search(text or ""))


def evidence_lines(text: str, max_lines: int = 6) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        if any(rx.search(line) for rx in DETECTORS.values()):
            out.append(line.strip()[:200])
            if len(out) >= max_lines:
                break
    return out


# --- fingerprinting (campaign linkage) ---------------------------------------------------------

TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}|0x[0-9a-fA-F]+")


def shingles(text: str, k: int = 5) -> set[tuple[str, ...]]:
    toks = TOKEN_RE.findall(text or "")
    return {tuple(toks[i : i + k]) for i in range(max(0, len(toks) - k + 1))}


def containment(a: set[Any], b: set[Any]) -> float:
    """Share of `a`'s shingles found in `b` (asymmetric: how much of a reported file is in the candidate)."""
    return len(a & b) / len(a) if a else 0.0
