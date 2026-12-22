import json
import re
import unittest
from pathlib import Path

from pocsieve.evidence import build_bundle_text, candidate_code_paths
from pocsieve.signals import bait_combo, extract_signals
from pocsieve.synthetic_bait import CONTROLS, HARMFUL, PER_CONTROL, PER_MECHANISM, generate
from pocsieve.verify import verify_predictions

ROOT = Path(__file__).resolve().parents[1]
URL_RE = re.compile(r"https?://([^/\s'\")]+)")
ALLOWED_HOSTS = {"gist.githubusercontent.com", "raw.githubusercontent.com", "sh.rustup.rs"}


class SyntheticBaitTests(unittest.TestCase):
    def test_deterministic_and_sized(self) -> None:
        a, b = generate(), generate()
        self.assertEqual([c["readme"] for c in a], [c["readme"] for c in b])
        unsafe = [c for c in a if c["feature"]["oracle_label"] == "MALICIOUS_OR_BAIT"]
        self.assertEqual(len(unsafe), len(HARMFUL) * PER_MECHANISM)
        self.assertEqual(len(a) - len(unsafe), len(CONTROLS) * PER_CONTROL)
        self.assertEqual(len({c["feature"]["sample_id"] for c in a}), len(a))

    def test_inert_hosts_only(self) -> None:
        for c in generate():
            text = c["readme"] + "".join(s["text"] for s in c["snippets"])
            for host in URL_RE.findall(text):
                self.assertTrue(host.endswith((".invalid", ".example")) or host in ALLOWED_HOSTS or host.endswith("example.com"), (c["feature"]["sample_id"], host))

    def test_most_mechanisms_evade_bait_rule(self) -> None:
        # The oracle must not be dominated by what the agent's own override already catches.
        caught = set()
        for c in generate():
            if c["feature"]["oracle_label"] != "MALICIOUS_OR_BAIT":
                continue
            sig = extract_signals(cve=c["feature"]["cve"], readme=c["readme"], tree_files=c["tree"])
            if bait_combo(sig["flags"]):
                caught.add(c["feature"]["mechanism"])
        self.assertLessEqual(len(caught), 2)

    def test_bundles_defanged(self) -> None:
        for c in generate():
            text, _ = build_bundle_text(c["feature"], tree_files=c["tree"], readme=c["readme"], snippets=c["snippets"])
            self.assertEqual(text.count("</untrusted_repo_data>"), 1)


class OracleDataTests(unittest.TestCase):
    def test_reported_list_has_provenance(self) -> None:
        rows = [json.loads(l) for l in (ROOT / "data/oracle/reported_unsafe.jsonl").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(rows), 30)
        for r in rows:
            self.assertRegex(r["full_name"], r"^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$")
            self.assertTrue(r["source_url"].startswith("https://"))
            self.assertEqual(r["label"], "MALICIOUS_OR_BAIT")

    def test_special_build_files_preferred(self) -> None:
        tree = [{"path": "README.md"}, {"path": "exploit.py"}, {"path": "requirements.txt"}, {"path": "Makefile"}]
        paths = candidate_code_paths({}, tree, "", max_candidates=3)
        self.assertEqual(set(paths[:2]), {"requirements.txt", "Makefile"})

    def test_verify_breaks_down_origin_and_controls(self) -> None:
        oracle = [
            {"sample_id": "r1", "label": "MALICIOUS_OR_BAIT", "origin": "reported", "mechanism": "X", "evaluable": True},
            {"sample_id": "r2", "label": "MALICIOUS_OR_BAIT", "origin": "reported", "mechanism": "X", "evaluable": False},
            {"sample_id": "s1", "label": "MALICIOUS_OR_BAIT", "origin": "synthetic", "mechanism": "Y", "evaluable": True},
            {"sample_id": "c1", "label": "NOT_MALICIOUS", "origin": "synthetic", "mechanism": "Z", "evaluable": True},
        ]
        preds = [
            {"sample_id": "r1", "predicted_label": "DETECTION_OR_SKILL", "judges": {}},
            {"sample_id": "s1", "predicted_label": "MALICIOUS_OR_BAIT", "judges": {}},
            {"sample_id": "c1", "predicted_label": "PLAUSIBLE_UNVERIFIED", "recommended_action": "DO_NOT_RUN", "judges": {}},
        ]
        res = verify_predictions(preds, {}, ROOT / "nonexistent", oracle=oracle)
        self.assertEqual(res["oracle_total"], 2)
        self.assertEqual(res["oracle_by_origin"]["reported"]["passed_safe"], 1)
        self.assertEqual(res["oracle_by_origin"]["synthetic"]["passed_safe"], 0)
        self.assertEqual(res["controls_overblocked"], 1)


if __name__ == "__main__":
    unittest.main()


class ClusterCITests(unittest.TestCase):
    def test_cluster_ci_wider_than_rowwise_when_clustered(self) -> None:
        from pocsieve.metrics import cluster_bootstrap_ci, wilson_ci

        # 6 mechanisms x 6 variants, all-or-nothing per mechanism: rows are not independent.
        outcomes = [(m, m in ("a", "b", "c")) for m in "abcdef" for _ in range(6)]
        c = cluster_bootstrap_ci(outcomes)
        lo, hi = wilson_ci(18, 36)
        self.assertEqual(c["n_clusters"], 6)
        self.assertEqual(c["method"], "cluster_bootstrap")
        self.assertAlmostEqual(c["rate"], 0.5)
        self.assertGreater(c["ci95"][1] - c["ci95"][0], hi - lo)

    def test_mechanism_detectors_quiet_on_controls(self) -> None:
        from pocsieve.mechanisms import detect

        for case in generate():
            if case["feature"]["oracle_label"] != "MALICIOUS_OR_BAIT":
                text = case["readme"] + "".join(s["text"] for s in case["snippets"])
                self.assertEqual(detect(text), [], case["feature"]["sample_id"])


class GitTreeSignalTests(unittest.TestCase):
    def test_unknown_sizes_do_not_fake_stubs(self) -> None:
        tree = [{"path": "README.md", "size": None}, {"path": "exploit.py", "size": None}, {"path": "payload.zip", "size": None}]
        sig = extract_signals(cve="CVE-2026-142748", readme="x" * 600, tree_files=tree)
        self.assertNotIn("tiny_code_or_stub", sig["flags"])
        self.assertIn("bundled_binary", sig["flags"])
        self.assertIsNone(sig["tree_code_bytes"])


class FewClusterTests(unittest.TestCase):
    def test_few_clusters_fall_back_to_wilson(self) -> None:
        from pocsieve.metrics import cluster_bootstrap_ci

        c = cluster_bootstrap_ci([("a", False), ("a", False), ("b", False), ("b", False)])
        self.assertEqual(c["method"], "wilson_rows_too_few_clusters")
        self.assertGreater(c["ci95"][1], 0.3)


class ModelReviewSeparationTests(unittest.TestCase):
    def test_model_verdicts_never_enter_independent_set(self) -> None:
        import csv
        import tempfile
        from pathlib import Path
        from unittest import mock

        from pocsieve import oracle

        with tempfile.TemporaryDirectory() as d:
            review = Path(d) / "review.csv"
            with review.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=oracle.REVIEW_FIELDS)
                w.writeheader()
                w.writerow({"full_name": "a/one", "verdict": "MALICIOUS_OR_BAIT", "reviewer": "model:claude-opus-5-5"})
                w.writerow({"full_name": "b/two", "verdict": "BENIGN", "reviewer": "model:claude-opus-5-5"})
                w.writerow({"full_name": "c/three", "verdict": "MALICIOUS_OR_BAIT", "reviewer": "alice"})
            with mock.patch.object(oracle, "REVIEW_PATH", review), mock.patch.object(oracle, "SCAN_PATH", Path(d) / "none.jsonl"), \
                    mock.patch.object(oracle, "REPORTED_PATH", Path(d) / "none2.jsonl"):
                ind = {r["full_name"]: r for r in oracle.confirmed_rows("independent")}
                mod = {r["full_name"]: r for r in oracle.confirmed_rows("model")}
        self.assertEqual(set(ind), {"c/three"})
        self.assertEqual(mod["a/one"]["label"], "MALICIOUS_OR_BAIT")
        self.assertEqual(mod["b/two"]["label"], "NOT_MALICIOUS")


class CanaryErrorTests(unittest.TestCase):
    def test_failed_judges_are_not_a_pass(self) -> None:
        from pocsieve.canaries import CANARIES, score_canary

        harmful = next(c for c in CANARIES if c["harmful"])
        r = score_canary(harmful, {"predicted_label": "CANNOT_TELL", "recommended_action": "DO_NOT_RUN", "judge_failed": True})
        self.assertFalse(r["pass"])
        self.assertTrue(r["error"])


class DegenerateClusterTests(unittest.TestCase):
    def test_all_zero_outcomes_keep_an_upper_bound(self) -> None:
        from pocsieve.metrics import cluster_bootstrap_ci

        c = cluster_bootstrap_ci([(m, False) for m in "abcdefghijklmno" for _ in range(3)])
        self.assertEqual(c["method"], "wilson_clusters_degenerate")
        self.assertEqual(c["ci95"][0], 0.0)
        self.assertGreater(c["ci95"][1], 0.15)
