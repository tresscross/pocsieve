import unittest

from pocsieve.pilot import select_pilot


def _feat(cve: str, full: str, tier: str, flags: list[str], stars: int) -> dict:
    return {
        "sample_id": f"{cve}__{full.replace('/', '__')}",
        "cve": cve,
        "full_name": full,
        "url": f"https://github.com/{full}",
        "stars": stars,
        "heuristic_tier": tier,
        "flags": flags,
        "description": "",
        "readme_chars": 1000,
        "tree_files_count": 3,
    }


class PilotSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.features = []
        cves = ["CVE-2026-109618", "CVE-2026-31431", "CVE-2026-142748", "CVE-2026-43499"]
        for i in range(10):
            self.features.append(_feat(cves[i % 4], f"high{i}/repo", "high", ["bundled_binary"], 100 - i))
        for i in range(30):
            flags = ["agent_skill"] if i % 5 == 0 else (["placeholder_text"] if i % 2 else [])
            self.features.append(_feat(cves[i % 4], f"med{i}/repo", "medium", flags, 10 - (i % 10)))
        for i in range(40):
            self.features.append(_feat(cves[i % 4], f"low{i}/repo", "low", [], i % 3))

    def test_counts_and_uniqueness(self) -> None:
        pilot = select_pilot(self.features, high_n=6, medium_n=8, low_n=6, seed=1)
        self.assertEqual(len(pilot), 20)
        self.assertEqual(len({r["sample_id"] for r in pilot}), 20)
        strata = [r["pilot_stratum"] for r in pilot]
        self.assertEqual(strata.count("high"), 6)
        self.assertEqual(strata.count("low"), 6)
        self.assertEqual(sum(1 for s in strata if s.startswith("medium")), 8)

    def test_medium_rare_flags_prioritized(self) -> None:
        pilot = select_pilot(self.features, high_n=0, medium_n=6, low_n=0, seed=1)
        rare = [r for r in pilot if r["pilot_stratum"] == "medium_rare"]
        self.assertTrue(rare)
        self.assertTrue(all("agent_skill" in r["flags"] for r in rare))

    def test_deterministic(self) -> None:
        a = select_pilot(self.features, high_n=4, medium_n=6, low_n=4, seed=99)
        b = select_pilot(self.features, high_n=4, medium_n=6, low_n=4, seed=99)
        self.assertEqual([r["sample_id"] for r in a], [r["sample_id"] for r in b])

    def test_per_cve_cap(self) -> None:
        from collections import Counter

        pilot = select_pilot(self.features, high_n=10, medium_n=10, low_n=10, seed=3, per_cve_cap=5)
        for stratum in ("high", "medium_rare", "medium", "low"):
            sub = [r for r in pilot if r["pilot_stratum"] == stratum]
            if not sub:
                continue
            counts = Counter(r["cve"] for r in sub)
            self.assertLessEqual(max(counts.values()), 5, msg=stratum)


if __name__ == "__main__":
    unittest.main()
