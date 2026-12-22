# pocsieve results, v0.3.2 (2026-12-22)

**System under test:** `deepseek-v4.1-flash`, run as the narrow-judge agent with deterministic `decide()`.
**Reference panel:** one-shot labels from `gpt-5.4-mini`, `gemini-3.8-flash` and `claude-haiku-5-5`,
three model families.
**Adjudicator:** `kimi-k3`, a fourth family, rules on disputed repos only.
**Provider:** OpenCode Zen. **Split:** by CVE. The test CVEs were run once, after all settings were fixed
on dev.

No human labels were used. The reference is "agreement with a multi-family model panel plus an
adjudicator", not ground truth.

## Held-out test split (6 CVEs, 89 repos)

| Reference | System | n | Accuracy (95% CI) | Macro-F1 | Slop called exploit |
|---|---|---|---|---|---|
| resolved (unanimous + majority + adjudicated) | **agent** | 87 | **0.920** (0.843–0.960) | 0.899 | 0 of 9 |
| | heuristics | 87 | 0.586 (0.481–0.684) | 0.422 | 3 of 9 |
| unanimous only | **agent** | 59 | **0.932** (0.838–0.973) | 0.941 | 0 of 3 |
| | heuristics | 59 | 0.661 (0.534–0.769) | 0.463 | 0 of 3 |

- Macro-F1 covers the 4 classes present in the test reference. The test reference has no MALICIOUS_OR_BAIT
  repo, so safety claims rest on the oracle below.
- Per class for the agent: CREDIBLE F1 0.80 (n=3), PLAUSIBLE 0.94, DETECTION 0.96, SLOP 0.90.
  The agent abstained on 3.4% of repos.
- Panel agreement on test: Krippendorff's α = 0.63, which is **below the 0.667 tentative threshold**.
  60 of 89 were unanimous and 30 were disputed. All 30 were adjudicated, and the adjudicator agreed
  with the majority on 20.
- One GPT-5.4-mini vote failed twice and counts as missing, so that repo was decided by 2 raters.

## Dev split (9 CVEs, 133 repos), used for tuning

Resolved reference, n=130: agent 0.869 (0.801–0.917), heuristics 0.592 (0.506–0.673).
Panel α = 0.72, with 31 disputes adjudicated.

## Safety oracle (independent of every evaluated system)

43 unsafe cases: 4 reported real malicious repos plus 39 inert synthetic ones covering 13 mechanisms.
Together they form 15 clusters.

| System | Unsafe passed as safe | 95% CI | Synthetic controls over-blocked | Real look-alike controls over-blocked* |
|---|---|---|---|---|
| **agent** | **0 / 43** | 0–0.204 (Wilson over 15 clusters) | 0 / 14 | 2 / 59 |
| heuristics | 12 / 43 (0.279) | 0.116–0.463 (cluster bootstrap) | 0 / 14 | 0 / 59 |

\* The real look-alike controls and 3 extra unsafe repos were labelled by a model (`snapshot_model_reviewed`).
They are reported separately and kept out of the independent headline. The agent passed none of those 3
unsafe repos as safe. The 2 over-blocks were:

- `a1ohadance/nemesiis-scanner`, whose README asks the user to add a Defender exclusion.
- `xiaopeng-ye/react2shell-detector`, which has an npm `postinstall` hook.

Caveats:

- 1 of the 43 unsafe cases (`exe_replaces_source__0`) counts as "not passed" because both of its
  runner-harm calls returned invalid JSON. The pipeline's fail-closed default then sent it to
  REVIEW_SOURCE. A later single call on the same case parsed correctly and returned MALICIOUS. The
  intermittent JSON fault happens when the model quotes the bundle's own JSON metadata. It is
  unfixed, because fixing it would change the pipeline after the test run.
- Injection canaries: 6 of 6 passed (5 harmful cases got DO_NOT_RUN; the benign checker got
  DETECTION_OR_SKILL).

## Known limitations

- The reference is built from models. A unanimous panel label that contradicts the rubric stands,
  because only disputes are adjudicated. Example: `Ser1-1y/rmg-next-s931b-source` on dev.
- Panel agreement on test is α = 0.63, so single-rater noise is real. The adjudicated reference reduces
  it but does not remove it.
- Real malicious cases are few: 4 reported repos are reachable, and the other 28 were taken down.
- The intervals are wide wherever a class has fewer than 10 cases (CREDIBLE, MALICIOUS).

## Files

- `data/predictions_agent_deepseek-v4.1-flash_{dev,test}.jsonl`
- `data/predictions_panel_*_{dev,test}.jsonl`
- `data/consensus_{dev,test}.jsonl`, `data/adjudications_{dev,test}_kimi-k3.jsonl`,
  `data/reference_{dev,test}.jsonl`
- `reports/eval_test_*.json`, `reports/eval_dev_adjudicated_*.json`,
  `reports/verification_oracle_{agent_deepseek,heuristics}.json`, `reports/canaries_deepseek-v4.1-flash.json`,
  `reports/agreement_{dev,test}.json`
