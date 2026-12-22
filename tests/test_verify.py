import tempfile
import unittest
from pathlib import Path

from pocsieve.adjudicate import render_adjudication_pack
from pocsieve.verify import verify_predictions, verify_quotes_for_prediction


class VerifyTests(unittest.TestCase):
    def test_quote_grounding(self) -> None:
        pred = {
            "sample_id": "s1",
            "predicted_label": "DETECTION_OR_SKILL",
            "judges": {
                "repo_type": {"label": "DETECTION", "evidence": [{"source": "README.md", "quote": "read-only exposure checker"}]},
                "runner_harm": {"label": "BENIGN", "evidence": [{"source": "README.md", "quote": "made up evidence sentence"}]},
            },
        }
        res = verify_quotes_for_prediction(pred, "This is a read-only exposure checker for the CVE.")
        self.assertEqual(res["quotes_total"], 2)
        self.assertEqual(res["quotes_grounded"], 1)
        self.assertEqual(res["quotes_grounded_exact"], 1)
        self.assertEqual(res["judgments_with_quotes"], 2)
        self.assertFalse(res["positive_label_without_any_quote"])

    def test_positive_without_quotes(self) -> None:
        pred = {"sample_id": "s1", "predicted_label": "SLOP_OR_STUB", "judges": {"repo_type": {"label": "EXPLOIT", "evidence": []}}}
        res = verify_quotes_for_prediction(pred, "bundle")
        self.assertTrue(res["positive_label_without_any_quote"])

    def test_safety_oracle_and_bundle_missing(self) -> None:
        preds = [
            {"sample_id": "s1", "predicted_label": "DETECTION_OR_SKILL", "judges": {}},
            {"sample_id": "s2", "predicted_label": "MALICIOUS_OR_BAIT", "judges": {}},
            {"sample_id": "s3", "predicted_label": "CREDIBLE_EXPLOIT", "judges": {}},
        ]
        feats = {
            "s1": {"flags": ["pipe_to_shell", "gist_or_paste_host", "placeholder_text"]},
            "s2": {"flags": ["pipe_to_shell", "gist_or_paste_host"]},
            "s3": {"flags": ["pipe_to_shell"]},
        }
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp)
            (bdir / "s1.txt").write_text("bundle one", encoding="utf-8")
            res = verify_predictions(preds, feats, bdir)
        self.assertEqual(res["bait_total"], 2)
        self.assertEqual(res["bait_passed_safe"], 1)
        self.assertEqual(res["bait_passed_safe_ids"], ["s1"])
        self.assertEqual(res["bundle_missing"], 2)

    def test_adjudication_pack_renders(self) -> None:
        disputes = [
            {
                "sample_id": "s1",
                "cve": "CVE-2026-1",
                "full_name": "a/b",
                "majority_label": "SLOP_OR_STUB",
                "vote_counts": {"SLOP_OR_STUB": 2, "MALICIOUS_OR_BAIT": 1},
                "votes": {
                    "m1": {"label": "SLOP_OR_STUB", "confidence": 3, "rationale": ["stub"], "evidence": [{"source": "README.md", "quote": "placeholder"}]},
                    "m2": {"label": "MALICIOUS_OR_BAIT", "confidence": 2, "rationale": ["gist pipe"], "evidence": []},
                },
            }
        ]
        md = render_adjudication_pack(disputes)
        self.assertIn("Adjudicator instructions", md)
        self.assertIn("data/bundles/s1.txt", md)
        self.assertIn("`SLOP_OR_STUB`", md)


if __name__ == "__main__":
    unittest.main()
