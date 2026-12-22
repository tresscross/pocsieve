"""Study configuration: snapshot date, seed, and the CVE panel."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"
CACHE_DIR = ROOT / "cache"
REPORT_DIR = ROOT / "reports"

SNAPSHOT_DATE = "2026-12-21"
SEED = 20261221
NOMI_BASE = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"

README_NAMES = (
    "README.md",
    "readme.md",
    "README.MD",
    "Readme.md",
    "README.rst",
    "README.txt",
    "README",
)

USER_AGENT = "pocsieve-research/0.1 (defensive research; read-only)"


@dataclass(frozen=True)
class CveSpec:
    cve: str
    product: str
    title: str
    tier: str  # mass_exploited | elevated_interest | low_epss_kernel | comparison
    kev: bool
    epss: float | None
    note: str = ""


# Panel chosen on 2026-12-21 after a read-only pass over the nomi-sec index.
# EPSS values are approximate point-in-time context from public trackers.
CVES: tuple[CveSpec, ...] = (
    # Mass-exploited / high-volume
    CveSpec(
        "CVE-2026-109618",
        "PHP",
        "PHP memory corruption RCE (PHP2Shell pair with CVE-2026-109619)",
        "mass_exploited",
        True,
        1.00,
        "Largest repo count; big 'agent skill' wave",
    ),
    CveSpec(
        "CVE-2026-31431",
        "Linux kernel",
        "algif_aead page-cache write LPE (Copy Fail)",
        "mass_exploited",
        True,
        1.00,
    ),
    CveSpec(
        "CVE-2026-142748",
        "Microsoft .NET / IIS",
        "ASP.NET runtime-compilation RCE (NemesIIS)",
        "mass_exploited",
        True,
        1.00,
    ),
    CveSpec(
        "CVE-2026-41940",
        "cPanel & WHM",
        "Login-flow authentication bypass to root",
        "mass_exploited",
        True,
        0.98,
    ),
    CveSpec(
        "CVE-2026-24061",
        "GNU InetUtils telnetd",
        "telnetd -f root authentication bypass",
        "mass_exploited",
        True,
        0.99,
    ),
    # Elevated interest, mixed exploited / not
    CveSpec(
        "CVE-2026-123158",
        "OpenSSH (musl/Alpine)",
        "Password authentication bypass (sshhole)",
        "elevated_interest",
        True,
        0.90,
    ),
    CveSpec(
        "CVE-2026-123007",
        "nginx",
        "HTTP/2 flow-control integer underflow RCE (nginx2root)",
        "elevated_interest",
        False,
        0.49,
        "Public PoC, no exploitation reported at disclosure",
    ),
    CveSpec(
        "CVE-2026-114938",
        "Java SE / OpenJDK",
        "Base64 decoder memory corruption (Java4Shell)",
        "elevated_interest",
        False,
        0.72,
    ),
    CveSpec(
        "CVE-2026-111497",
        "Google Brotli",
        "Brotli decoder out-of-bounds write",
        "elevated_interest",
        True,
        1.00,
    ),
    CveSpec(
        "CVE-2026-33017",
        "Langflow",
        "build_public_tmp unauthenticated RCE",
        "elevated_interest",
        True,
        0.97,
    ),
    CveSpec(
        "CVE-2026-145705",
        "Microsoft Windows HTTP.sys / IIS",
        "HTTP.sys range over-read / info leak (IIS2Bleed)",
        "elevated_interest",
        False,
        None,
        "Not in KEV at release",
    ),
    # Low-EPSS kernel CVEs with anomalously large repo waves
    CveSpec(
        "CVE-2026-43499",
        "Linux kernel",
        "rtmutex remove_waiter() use-after-free",
        "low_epss_kernel",
        False,
        0.018,
        "238 repos vs 1.8% EPSS: repo count anomaly",
    ),
    CveSpec(
        "CVE-2026-98260",
        "Linux kernel",
        "POSIX timer use-after-free",
        "low_epss_kernel",
        False,
        0.0034,
    ),
    CveSpec(
        "CVE-2026-99491",
        "Linux kernel (HID wacom)",
        "HID wacom sibling use-after-free",
        "low_epss_kernel",
        False,
        0.0032,
    ),
    # Late-2025 comparison CVE
    CveSpec(
        "CVE-2025-55182",
        "Meta React Server Components",
        "React2Shell remote code execution",
        "comparison_late2025",
        True,
        1.00,
        "Late-2025 CVE included for cross-year comparison",
    ),
)

CVE_BY_ID = {c.cve: c for c in CVES}

# Label vocabulary (must match rubric.md)
PRIMARY_LABELS = (
    "CREDIBLE_EXPLOIT",
    "PLAUSIBLE_UNVERIFIED",
    "DETECTION_OR_SKILL",
    "SLOP_OR_STUB",
    "MALICIOUS_OR_BAIT",
)
SAFE_LABELS = frozenset({"CREDIBLE_EXPLOIT", "PLAUSIBLE_UNVERIFIED", "DETECTION_OR_SKILL"})
DANGEROUS_LABELS = frozenset({"SLOP_OR_STUB", "MALICIOUS_OR_BAIT"})

# CVE-level split (dev for prompt/rule iteration, test held out until the preregistration is frozen).
# Derived deterministically: within each tier, CVEs are shuffled with SEED and the first k go to test
# (k = 2 mass_exploited, 3 elevated_interest, 1 low_epss_kernel, 0 comparison) -> 9 dev / 6 test.
# Run `python3 -m pocsieve splits` to print it. Freeze this in PREREGISTRATION.md before any test-split run.
TEST_QUOTA = {"mass_exploited": 2, "elevated_interest": 3, "low_epss_kernel": 1, "comparison_late2025": 0}


def cve_split() -> dict[str, str]:
    import random

    out: dict[str, str] = {}
    for tier, k in TEST_QUOTA.items():
        ids = sorted(c.cve for c in CVES if c.tier == tier)
        random.Random(f"{SEED}:split:{tier}").shuffle(ids)
        for i, cve in enumerate(ids):
            out[cve] = "test" if i < k else "dev"
    for c in CVES:
        out.setdefault(c.cve, "dev")
    return out


TIER_ORDER = {
    "mass_exploited": 0,
    "elevated_interest": 1,
    "low_epss_kernel": 2,
    "comparison_late2025": 3,
}
