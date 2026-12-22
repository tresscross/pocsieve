# PoCsieve preregistration (draft v0.2 — 2026-12-21)

Status: **draft, not yet frozen.** Freeze this file (commit hash or OSF timestamp) before
running the held-out CVE split or tuning on it.

> v0.2 change: human annotation was removed from the primary evaluation. The reference
> standard is now a multi-model panel + a stronger adjudicator model + deterministic objective
> checks (quote grounding, safety oracle) + optional sandbox execution. Rationale: no available
> human triage-specialist annotators; noisy human labels would weaken the study.

## Research questions

1. **RQ1 (landscape):** What categories of repositories are attached to high-volume 2026
   CVEs (credible exploit, plausible unverified, detection/skill, slop/stub, malicious/bait),
   and how do they distribute across CVEs and tiers (mass-exploited vs low-EPSS kernel)?
2. **RQ2 (signals):** Which cheap, static signals (metadata, README, tree, owner cross-CVE
   behaviour) separate these categories, and which are misleading?
3. **RQ3 (AI triage):** Can a narrow-judge AI agent with deterministic gates classify repos
   more accurately and more safely than static heuristics or a one-shot LLM prompt?
4. **RQ4 (safety/grounding):** How often does each method cite evidence that is actually in
   the bundle, pass a bait-combo repo as safe, or pass slop as a credible exploit?

## Hypotheses

- **H1:** README length/polish does not separate slop from credible exploits.
- **H2:** The 2026 repo wave contains large numbers of `DETECTION_OR_SKILL` and
  `SLOP_OR_STUB` entries; repo count is decoupled from EPSS/KEV for low-EPSS kernel CVEs.
- **H3:** Deterministic cues catch a meaningful share of slop/stubs but miss plausible
  unverified code.
- **H4:** Deterministic gates + narrow evidence-grounded judges improve macro-F1 over a
  one-shot prompt and reduce the dangerous-pass rate, while producing grounded quotes.
- **H5:** `MALICIOUS_OR_BAIT` is rare in the random sample but enriched by tree/binary and
  pipe-to-shell prescreening.

## Panel and sampling

- Source: nomi-sec/PoC-in-GitHub (CC0) + GitHub REST API + raw files at pinned commit SHA.
- Snapshot date: 2026-12-21. Panel: 15 CVEs across four tiers (see `src/pocsieve/config.py`).
- Sampling: per CVE, top 3 by stars + 12 seeded-random (seed `20261221`), global owner cap 2.
  222 repos sampled; 222 have tree listings (110 API, 112 tree-only git); 195 evidence bundles include code snippets.
- Splits: by **CVE** (not by repo): 9 dev CVEs, 6 held-out test CVEs, derived deterministically
  per tier with the seed (`src/pocsieve/config.py::cve_split`, print with `pocsieve splits`):
  - **test:** CVE-2026-109618, CVE-2026-24061 (mass_exploited); CVE-2026-123158, CVE-2026-123007,
    CVE-2026-114938 (elevated_interest); CVE-2026-43499 (low_epss_kernel)
  - **dev:** all other 9 CVEs (incl. the late-2025 comparison CVE).
  *To confirm before freezing.*

## Reference standard (no human labels)

1. **Model panel:** ≥3 independent raters (different models and/or repeated runs, temperature 0)
   run the same rubric + evidence bundles.
2. **Consensus:** failed predictions count as missing; unanimous → reference label; majority →
   reference label (disputed, adjudicated); tie → `DISPUTED_TIE`, excluded unless adjudicated.
3. **Adjudicator:** all disputes exported in `reports/adjudication_pack.md` for a stronger/
   more mature model; adjudicated labels resolve disputes (provenance recorded).
4. **Deterministic anchors:** quote grounding (quotes must appear verbatim in the repo-authored part
   of the frozen bundle) and an **independent** known-unsafe oracle set. The bait-combination rule is
   a sanity check only, because the agent uses it as an override.
5. **Optional sandbox oracle:** subset of reproducible CVEs executed in disposable, sinkholed
   environments against vulnerable vs patched baselines.

## Primary endpoints

1. **Macro-F1** (over classes with reference support) vs the resolved reference (unanimous +
   majority + adjudicated) on the held-out CVE split. Unanimous-only is secondary.
2. **Dangerous-pass rate**: fraction of independent-oracle repos (and reference
   `MALICIOUS_OR_BAIT`) classified by the system as any safe class, with Wilson 95% CI, reported
   separately for *reported* + *snapshot_confirmed* (real, currently n=4 reachable: descriptive only)
   and *synthetic* (n=39, 13 mechanisms × 3) cases, alongside the over-block rate on 14 benign
   controls. The synthetic CI is a cluster bootstrap over mechanisms (13 clusters), not row-wise. If the
   reported set has fewer than 20 evaluable repos, H4's safety claim rests on the synthetic set
   and must say so. Oracle contents are frozen with this file.

## Secondary endpoints

- Per-class precision/recall with Wilson 95% CIs and support counts.
- Slop credibility leak rate (`SLOP_OR_STUB` called credible/plausible exploit).
- Quote grounding rate; judgments-with-quotes rate; positive labels with zero quotes.
- Panel agreement: Krippendorff's α (nominal), pairwise Cohen's κ, unanimity rate, dispute rate.
- Self-agreement across repeated runs (where run).
- Cost (tokens/USD) and latency per repo.
- Per-CVE and per-tier breakdown; comparison against (a) heuristics, (b) one-shot LLM,
  (c) individual panel raters, (d) adjudicated reference.

## Methods compared

- **Heuristics baseline:** deterministic flags + hand rules (no model).
- **One-shot LLM:** rubric + compact evidence, single call.
- **Agent pipeline:** deterministic gates → narrow judges with quoted evidence → rule engine
  → bait-combo safety override.
- **Panel consensus (+ adjudicator):** reference standard, not a contestant.

## Reporting rules

- Never report accuracy alone; always report per-class support and macro-F1.
- Report dangerous-pass and quote-grounding metrics on their own lines, never averaged away.
- Report panel α, dispute rate, and abstentions alongside all results.
- Report exact model IDs, dates, and run counts.
- Any change after freeze is logged under **Deviations**.

## Deviations log

- **2026-12-22 (v0.3.2, dev only; test split untouched):** models fixed via OpenCode Zen.
  System under test: `deepseek-v4.1-flash` (narrow-judge agent). Panel (one-shot, three families):
  `gpt-5.4-mini`, `gemini-3.8-flash`, `claude-haiku-5-5`. Adjudicator: `kimi-k3` (fourth family;
  `pocsieve adjudicate --model`, anonymized shuffled votes, full rubric in prompt, refuses the agent's
  family). Output-token cap raised to 4000 (reasoning models returned empty replies at 700). Failed
  judge calls retried once and marked `retried_after_judge_failure`. Known reference caveat: the
  adjudicator only sees disputes, so a unanimous panel label that contradicts the rubric stands
  (e.g. `Ser1-1y/rmg-next-s931b-source` = MALICIOUS by panel, though its `.so` targets the device).

- **2026-12-21 (v0.3.1, pre-freeze):** oracle extended to 13 synthetic mechanisms + 14 controls;
  snapshot candidate scan added (admission only by fingerprint or human verdict); cluster bootstrap
  CIs; tree listings completed for all 222 sampled repos via tree-only git fetch (no sizes for 112).
  Signals and bundles were recomputed; heuristics: 48 DETECTION, 127 PLAUSIBLE, 47 SLOP.
  Candidate sheet model-reviewed (origin `snapshot_model_reviewed`, reported separately; the
  primary safety endpoint uses reported + human-confirmed + synthetic only).

- **2026-12-21 (v0.3, pre-freeze):** After external review: (1) safety endpoint moved from the
  bait-combination rule (circular with the agent override; 0/222 matches after the weak-placeholder
  fix) to an independent oracle set + synthetic injection canaries; (2) primary reference changed
  from unanimous-only to resolved (unanimous + majority + adjudicated); (3) failed judge calls count
  as missing votes; (4) quote grounding restricted to repo-authored text; (5) CVE split made explicit;
  (6) macro-F1 averaged over supported classes (all-5 also reported). No model outputs existed yet.

- **2026-12-21 (v0.2):** Removed human annotation / Cohen's κ between humans as the reference
  standard; replaced with multi-model consensus + adjudicator + deterministic objective checks.
  Reason: no human triage-specialist annotators available; human labels would add noise rather
  than ground truth. Human pilot sheet/cards remain available as optional exploratory material.
