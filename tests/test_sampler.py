import unittest
from collections import Counter

from pocsieve.sampler import sample_repos


def _row(cve: str, full: str, owner: str, stars: int) -> dict:
    return {
        "cve": cve,
        "full_name": full,
        "owner": owner,
        "stars": stars,
        "html_url": f"https://github.com/{full}",
        "description": "",
        "topics": [],
        "created_at": "2026-12-01T00:00:00Z",
        "first_repo_created_in_cve": "2026-12-01T00:00:00Z",
        "owner_cve_count": 1,
        "owner_repo_count": 1,
    }


class SamplerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rows = []
        for i in range(12):
            self.rows.append(_row("CVE-2026-109618", f"owner{i}/repo-{i}", f"owner{i}", i))
        # one owner with many repos, must be capped
        for i in range(5):
            self.rows.append(_row("CVE-2026-31431", f"farmer/repo-{i}", "farmer", 100 - i))
        for i in range(6):
            self.rows.append(_row("CVE-2026-31431", f"other{i}/repo-{i}", f"other{i}", 5 + i))

    def test_deterministic_and_capped(self) -> None:
        a = sample_repos(self.rows, top_n=3, random_n=5, seed=7, owner_cap=2)
        b = sample_repos(self.rows, top_n=3, random_n=5, seed=7, owner_cap=2)
        self.assertEqual([r["sample_id"] for r in a], [r["sample_id"] for r in b])
        counts = Counter(r["owner"] for r in a)
        self.assertLessEqual(max(counts.values()), 2)

    def test_top_stratum_and_ranks(self) -> None:
        sample = sample_repos(self.rows, top_n=3, random_n=4, seed=7, owner_cap=2)
        top = [r for r in sample if r["cve"] == "CVE-2026-109618" and r["stratum"] == "top_stars"]
        self.assertEqual([r["full_name"] for r in top], ["owner11/repo-11", "owner10/repo-10", "owner9/repo-9"])
        self.assertEqual([r["stars_rank_in_cve"] for r in top], [1, 2, 3])
        self.assertEqual(len([r for r in sample if r["cve"] == "CVE-2026-109618"]), 7)

    def test_owner_cap_global(self) -> None:
        sample = sample_repos(self.rows, top_n=3, random_n=5, seed=7, owner_cap=2)
        farmer = [r for r in sample if r["owner"] == "farmer"]
        self.assertLessEqual(len(farmer), 2)


if __name__ == "__main__":
    unittest.main()
