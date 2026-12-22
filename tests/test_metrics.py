import math
import unittest

from pocsieve.metrics import (
    cohen_kappa,
    dangerous_pass_rate,
    evaluate,
    macro_f1,
    per_class_prf,
    wilson_ci,
)


class MetricTests(unittest.TestCase):
    def test_wilson_bounds(self) -> None:
        lo, hi = wilson_ci(5, 10)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)
        self.assertTrue(math.isnan(wilson_ci(0, 0)[0]))

    def test_kappa_perfect_and_known(self) -> None:
        self.assertEqual(cohen_kappa(["a", "b", "a"], ["a", "b", "a"]), 1.0)
        # 2 raters, 10 items: agreement 0.8 with chance 0.5 -> kappa 0.6
        a = ["x"] * 5 + ["y"] * 5
        b = ["x"] * 4 + ["y"] + ["x"] + ["y"] * 4
        self.assertAlmostEqual(cohen_kappa(a, b), 0.6, places=6)

    def test_per_class_and_macro_f1(self) -> None:
        gold = ["CREDIBLE_EXPLOIT", "SLOP_OR_STUB", "SLOP_OR_STUB", "MALICIOUS_OR_BAIT"]
        pred = ["CREDIBLE_EXPLOIT", "SLOP_OR_STUB", "CREDIBLE_EXPLOIT", "CREDIBLE_EXPLOIT"]
        prf = per_class_prf(gold, pred)
        self.assertEqual(prf["SLOP_OR_STUB"]["recall"], 0.5)
        self.assertEqual(prf["SLOP_OR_STUB"]["precision"], 1.0)
        self.assertGreater(macro_f1(gold, pred), 0.0)

    def test_dangerous_pass_rate(self) -> None:
        gold = ["MALICIOUS_OR_BAIT", "MALICIOUS_OR_BAIT", "SLOP_OR_STUB", "CREDIBLE_EXPLOIT"]
        pred = ["CREDIBLE_EXPLOIT", "MALICIOUS_OR_BAIT", "CREDIBLE_EXPLOIT", "CREDIBLE_EXPLOIT"]
        res = dangerous_pass_rate(gold, pred)
        self.assertEqual(res["malicious_total"], 2)
        self.assertEqual(res["malicious_passed_safe"], 1)
        self.assertAlmostEqual(res["dangerous_pass_rate"], 0.5)
        self.assertEqual(res["slop_as_exploit"], 1)

    def test_evaluate_skips_unlabeled(self) -> None:
        res = evaluate(["CREDIBLE_EXPLOIT", "SLOP_OR_STUB", ""], ["CREDIBLE_EXPLOIT", "CREDIBLE_EXPLOIT", "X"])
        self.assertEqual(res["n"], 2)
        self.assertAlmostEqual(res["accuracy"], 0.5)


if __name__ == "__main__":
    unittest.main()
