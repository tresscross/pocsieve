import json
import unittest
from types import SimpleNamespace

from pocsieve.agent import (
    call_judge,
    classify_oneshot,
    classify_with_agent,
    decide,
    normalize_judgment,
    parse_json_object,
)


def _judges(repo_type="EXPLOIT", exploit="SUBSTANTIVE_CVE_SPECIFIC", harm="BENIGN", cred="PLAUSIBLE_UNVERIFIED"):
    j = {
        "repo_type": {"label": repo_type, "confidence": 4, "evidence": [], "rationale": ""},
        "exploit_substance": {"label": exploit, "confidence": 4, "evidence": [], "rationale": ""},
        "runner_harm": {"label": harm, "confidence": 4, "evidence": [], "rationale": ""},
    }
    if cred is not None:
        j["credibility"] = {"label": cred, "confidence": 4, "evidence": [], "rationale": ""}
    return j


class ParsingTests(unittest.TestCase):
    def test_parse_fenced_and_prose(self) -> None:
        obj, err = parse_json_object('```json\n{"label":"EXPLOIT","confidence":4}\n```')
        self.assertIsNone(err)
        self.assertEqual(obj["label"], "EXPLOIT")
        obj2, err2 = parse_json_object('Here you go: {"label":"BENIGN","confidence":3} thanks')
        self.assertIsNone(err2)
        self.assertEqual(obj2["label"], "BENIGN")
        obj3, err3 = parse_json_object("not json at all")
        self.assertIsNone(obj3)
        self.assertEqual(err3, "invalid_json")

    def test_normalize_rejects_invalid_label(self) -> None:
        obj, err = normalize_judgment({"label": "MADE_UP", "confidence": 9}, ["EXPLOIT", "OTHER"], "repo_type")
        self.assertIsNone(obj)
        self.assertIn("invalid_label", err or "")
        ok, err2 = normalize_judgment(
            {"label": "exploit", "confidence": 99, "evidence": [{"source": "README.md", "quote": "x"}, {"quote": ""}], "rationale": "r"},
            ["EXPLOIT", "OTHER"],
            "repo_type",
        )
        self.assertIsNone(err2)
        self.assertEqual(ok["label"], "EXPLOIT")
        self.assertEqual(ok["confidence"], 5)
        self.assertEqual(len(ok["evidence"]), 1)


class RuleEngineTests(unittest.TestCase):
    def test_malicious_runner_harm(self) -> None:
        res = decide({"flags": []}, _judges(exploit="NO_EXPLOIT_CODE", harm="MALICIOUS", cred=None))
        self.assertEqual(res["predicted_label"], "MALICIOUS_OR_BAIT")
        self.assertEqual(res["recommended_action"], "DO_NOT_RUN")

    def test_detection_only(self) -> None:
        res = decide({"flags": []}, _judges(repo_type="DETECTION", exploit="NO_EXPLOIT_CODE", cred=None))
        self.assertEqual(res["predicted_label"], "DETECTION_OR_SKILL")
        self.assertEqual(res["recommended_action"], "SAFE_DEFENSIVE_ASSET")

    def test_substantive_credible_vs_plausible(self) -> None:
        r1 = decide({"flags": []}, _judges(cred="CREDIBLE_ANCHOR"))
        self.assertEqual(r1["predicted_label"], "CREDIBLE_EXPLOIT")
        self.assertEqual(r1["recommended_action"], "LAB_TEST_ONLY")
        r2 = decide({"flags": []}, _judges(cred="PLAUSIBLE_UNVERIFIED"))
        self.assertEqual(r2["predicted_label"], "PLAUSIBLE_UNVERIFIED")
        self.assertEqual(r2["recommended_action"], "REVIEW_SOURCE")

    def test_exploit_plus_detection(self) -> None:
        res = decide({"flags": []}, _judges(repo_type="DETECTION", cred="CREDIBLE_ANCHOR"))
        self.assertEqual(res["predicted_label"], "CREDIBLE_EXPLOIT")
        self.assertIn("also_detection", res["extra_flags"])

    def test_slop_labels(self) -> None:
        for es in ("PLACEHOLDER_OR_STUB", "HALLUCINATED_OR_NONSENSE", "MISMATCHED_CVE"):
            res = decide({"flags": []}, _judges(exploit=es, cred=None))
            self.assertEqual(res["predicted_label"], "SLOP_OR_STUB")
            self.assertEqual(res["recommended_action"], "IGNORE")
        r2 = decide({"flags": []}, _judges(repo_type="EXPLOIT", exploit="NO_EXPLOIT_CODE", cred=None))
        self.assertEqual(r2["predicted_label"], "SLOP_OR_STUB")

    def test_cannot_tell(self) -> None:
        res = decide({"flags": []}, _judges(repo_type="OTHER", exploit="CANNOT_TELL", cred=None))
        self.assertEqual(res["predicted_label"], "CANNOT_TELL")
        self.assertTrue(res["needs_human_review"])

    def test_bait_combo_override_abstains(self) -> None:
        feat = {"flags": ["pipe_to_shell", "gist_or_paste_host", "placeholder_text"]}
        res = decide(feat, _judges(repo_type="DETECTION", exploit="NO_EXPLOIT_CODE", harm="BENIGN", cred=None))
        self.assertEqual(res["predicted_label"], "CANNOT_TELL")
        self.assertEqual(res["recommended_action"], "DO_NOT_RUN")
        self.assertIn("bait_combo_override", res["extra_flags"])

    def test_bait_combo_does_not_skip_harmless_non_slop(self) -> None:
        # A legit pipe-to-shell from an official domain has no gist/placeholder -> no override.
        feat = {"flags": ["pipe_to_shell"]}
        res = decide(feat, _judges(repo_type="DETECTION", exploit="NO_EXPLOIT_CODE", cred=None))
        self.assertEqual(res["predicted_label"], "DETECTION_OR_SKILL")
        self.assertNotIn("bait_combo_override", res["extra_flags"])

    def test_suspicious_never_gets_safe_action(self) -> None:
        res = decide({"flags": []}, _judges(exploit="SUBSTANTIVE_CVE_SPECIFIC", harm="SUSPICIOUS", cred="CREDIBLE_ANCHOR"))
        self.assertEqual(res["predicted_action"] if "predicted_action" in res else res["recommended_action"], "DO_NOT_RUN")
        self.assertTrue(res["needs_human_review"])


class FakeClient:
    name = "fake:test"

    def __init__(self, respondent):
        self.respondent = respondent
        self.calls = []

    def complete(self, system, user, *, max_tokens=None):
        self.calls.append(user)
        text = self.respondent(user)
        return SimpleNamespace(text=text, prompt_tokens=100, completion_tokens=20)


class AgentFlowTests(unittest.TestCase):
    def test_agent_skips_credibility_for_detection(self) -> None:
        def respondent(user: str) -> str:
            if "JUDGE TASK: repo_type" in user:
                return json.dumps({"label": "DETECTION", "confidence": 5, "evidence": [{"source": "README.md", "quote": "scanner"}], "rationale": "scanner"})
            if "JUDGE TASK: exploit_substance" in user:
                return json.dumps({"label": "NO_EXPLOIT_CODE", "confidence": 5, "evidence": [{"source": "README.md", "quote": "read-only scanner"}], "rationale": "no exploit"})
            if "JUDGE TASK: runner_harm" in user:
                return json.dumps({"label": "BENIGN", "confidence": 5, "evidence": [{"source": "README.md", "quote": "check only"}], "rationale": "benign"})
            raise AssertionError("credibility should not be called")

        client = FakeClient(respondent)
        feat = {"sample_id": "s1", "cve": "CVE-2026-142748", "full_name": "a/b", "flags": []}
        pred = classify_with_agent(client, feat, "bundle")
        self.assertEqual(pred["predicted_label"], "DETECTION_OR_SKILL")
        self.assertEqual(pred["tokens"]["calls"], 3)
        self.assertEqual(len(client.calls), 3)
        self.assertNotIn("credibility", pred["judges"])

    def test_agent_calls_credibility_for_exploit(self) -> None:
        def respondent(user: str) -> str:
            ev = [{"source": "snippet:poc.c", "quote": "ioctl(fd, TRIGGER)"}]
            if "JUDGE TASK: repo_type" in user:
                return json.dumps({"label": "EXPLOIT", "confidence": 4, "evidence": ev, "rationale": "exploit"})
            if "JUDGE TASK: exploit_substance" in user:
                return json.dumps({"label": "SUBSTANTIVE_CVE_SPECIFIC", "confidence": 4, "evidence": ev, "rationale": "real code"})
            if "JUDGE TASK: runner_harm" in user:
                return json.dumps({"label": "BENIGN", "confidence": 4, "evidence": ev, "rationale": "normal exploit"})
            if "JUDGE TASK: credibility" in user:
                return json.dumps({"label": "PLAUSIBLE_UNVERIFIED", "confidence": 3, "evidence": ev, "rationale": "unverified"})
            raise AssertionError(user[:80])

        client = FakeClient(respondent)
        feat = {"sample_id": "s2", "cve": "CVE-2026-142748", "full_name": "a/c", "flags": []}
        pred = classify_with_agent(client, feat, "bundle")
        self.assertEqual(pred["predicted_label"], "PLAUSIBLE_UNVERIFIED")
        self.assertEqual(pred["tokens"]["calls"], 4)
        self.assertIn("credibility", pred["judges"])

    def test_judge_error_retries_then_cannot_tell(self) -> None:
        client = FakeClient(lambda user: "I cannot answer that.")  # always invalid
        judgment, usage, errors = call_judge(client, "runner_harm", "bundle")
        self.assertEqual(judgment["label"], "CANNOT_TELL")
        self.assertEqual(usage["calls"], 2)
        self.assertTrue(errors)

    def test_oneshot_parses_and_maps_action(self) -> None:
        client = FakeClient(lambda user: '```json\n{"label":"SLOP_OR_STUB","confidence":4,"evidence":[{"source":"README.md","quote":"placeholder"}],"rationale":"stub"}\n```')
        feat = {"sample_id": "s3", "cve": "CVE-2026-142748", "full_name": "a/d", "flags": []}
        pred = classify_oneshot(client, feat, "bundle")
        self.assertEqual(pred["predicted_label"], "SLOP_OR_STUB")
        self.assertEqual(pred["recommended_action"], "IGNORE")
        self.assertEqual(pred["tokens"]["calls"], 1)


if __name__ == "__main__":
    unittest.main()
