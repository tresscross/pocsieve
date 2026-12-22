import math
import unittest

from pocsieve.agreement import build_consensus, krippendorff_alpha_nominal, summarize_agreement


class AgreementTests(unittest.TestCase):
    def test_alpha_perfect_and_missing(self) -> None:
        self.assertAlmostEqual(krippendorff_alpha_nominal([["A", "A"], ["B", "B"], ["A", "A"]]), 1.0)
        a = krippendorff_alpha_nominal([["A", "A"], ["A", "B"], ["B", "B"], ["B", "A"]])
        self.assertGreater(a, -1.0)
        self.assertLess(a, 1.0)
        a2 = krippendorff_alpha_nominal([["A", None], ["B", "B"], ["A", "A"], [None, "B"]])
        self.assertFalse(math.isnan(a2))

    def test_summary_and_consensus(self) -> None:
        r1 = [
            {"sample_id": "s1", "cve": "C1", "full_name": "a/1", "predicted_label": "SLOP_OR_STUB"},
            {"sample_id": "s2", "cve": "C1", "full_name": "a/2", "predicted_label": "CREDIBLE_EXPLOIT"},
            {"sample_id": "s3", "cve": "C1", "full_name": "a/3", "predicted_label": "DETECTION_OR_SKILL"},
        ]
        r2 = [
            {"sample_id": "s1", "cve": "C1", "full_name": "a/1", "predicted_label": "SLOP_OR_STUB"},
            {"sample_id": "s2", "cve": "C1", "full_name": "a/2", "predicted_label": "PLAUSIBLE_UNVERIFIED"},
            {"sample_id": "s3", "cve": "C1", "full_name": "a/3", "predicted_label": "PLAUSIBLE_UNVERIFIED"},
        ]
        summary = summarize_agreement({"m1": r1, "m2": r2})
        self.assertEqual(summary["n_units"], 3)
        self.assertEqual(summary["unanimous_units"], 1)
        self.assertIn("m1__vs__m2", summary["pairwise_cohen_kappa"])
        consensus, disputes = build_consensus({"m1": r1, "m2": r2})
        by_id = {r["sample_id"]: r for r in consensus}
        self.assertTrue(by_id["s1"]["unanimous"])
        self.assertFalse(by_id["s2"]["unanimous"])
        self.assertEqual(by_id["s2"]["primary_label"], "DISPUTED_TIE")
        self.assertEqual(len(disputes), 2)

    def test_majority_three_raters_and_dispute_detail(self) -> None:
        def rows(label):
            return [{"sample_id": "s1", "cve": "C1", "full_name": "a/1", "predicted_label": label, "confidence": 3}]

        sets = {"m1": rows("SLOP_OR_STUB"), "m2": rows("SLOP_OR_STUB"), "m3": rows("MALICIOUS_OR_BAIT")}
        consensus, disputes = build_consensus(sets)
        self.assertEqual(consensus[0]["primary_label"], "SLOP_OR_STUB")
        self.assertEqual(consensus[0]["support"], 2 / 3)
        self.assertTrue(consensus[0]["disputed"])
        self.assertEqual(len(disputes), 1)
        self.assertIn("m3", disputes[0]["votes"])


if __name__ == "__main__":
    unittest.main()
