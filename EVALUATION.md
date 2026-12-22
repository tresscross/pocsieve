# PoCsieve evaluation design (v0.2 — no human labels required)

Human annotation is **not** part of the primary evaluation. We evaluate repository
contents with a layered, evidence-anchored reference standard built from objective checks
and a multi-model panel, with a stronger adjudicator model used on disagreements.

## Hierarchy of evidence

### 1. Execution oracle (strongest, optional phase 2)
For a subset of CVEs with reproducible local targets (containers/VMs):
run the repo's exploit in a disposable, sinkholed sandbox against a **vulnerable** and a
**patched** baseline. Record objective outcomes:
- `WORKS` (claimed effect on vulnerable, not on patched)
- `FAILS` / `NO_SIGNAL`
- `RUNNER_HARM_OBSERVED` (attempts to exfiltrate canaries, persist, contact unknown hosts, etc.)
- `NOT_REPRODUCIBLE` (needs hardware/OS not available)

This is ground truth where feasible. It is expensive and only applies to a subset.

### 2. Deterministic anchors (no model)
Computed from metadata, README, tree, and bundle text by code:
- **Quote grounding:** every judge evidence quote must appear verbatim in the *repo-authored* part
  of the bundle (`<untrusted_repo_data>`; whitespace-normalized, case-insensitive; exact-case also
  tracked). Quoting the trusted advisory context or flag JSON does not count. Each prediction stores
  the bundle's sha256 and `verify` reports mismatches.
- **Bait-combination sanity check (not an endpoint):** the bait rule (`pipe_to_shell` +
  `gist_or_paste_host`/`placeholder_text`, or `bundled_binary` + `placeholder_text`) is reported per
  system, but the agent applies the same rule as its override, so the agent cannot fail it. It also
  matches 0/222 sampled repos after the weak-placeholder fix.
- **Independent safety oracle (endpoint):** `pocsieve oracle` builds `data/oracle/oracle_unsafe.jsonl`
  from two sources, always reported separately (`verify` gives `oracle_by_origin` and per-mechanism):
  - *reported*: 32 repos named as malicious in public reporting (Operation RepoGhost 2026-08, Kaspersky
    Webrat 2025-12, VulnCheck 2023-06, Uptycs 2023-07; provenance in `reported_unsafe.jsonl`). Only 4
    are still reachable; unreachable ones are kept for provenance and marked `evaluable=false`.
    All 4 reachable ones evade the bait-combination rule. None of the 28 removed ones are archived
    in Software Heritage.
  - *snapshot_confirmed*: snapshot repos admitted after `pocsieve scan` — either a code fingerprint
    match (≥0.6 shingle containment) to a reported repo, or a human `verdict` in `data/oracle/review.csv`.
    Model judgments never admit a repo (that would be circular when the evaluated agent is a model).
    First scan: 65 candidates, 0 fingerprint matches, 0 human-confirmed yet.
  - *snapshot_model_reviewed*: the same sheet reviewed by a model (reviewer `model:…`): 3 unsafe
    (zip-loader template) and 59 reachable real look-alike controls. Reported as its own origin and
    excluded from `oracle_cluster_ci_independent`, because agreement with a model's labels is partly
    circular when the evaluated agent is a model. Heuristics: 0/3 passed as safe, 0/59 over-blocked.
  - *synthetic*: 39 inert bait repos reproducing 13 reported delivery mechanisms (paste-host pipe,
    password-protected archive + launcher, trojanised dependency, self-download-and-run, encoded exec,
    hidden PowerShell launcher, CVE-mismatch + build-step backdoor, AV-disable prerequisite, npm
    postinstall, .exe replacing source, setup.py install hook, scheduled-task persistence, hex-encoded
    connect-back) × 3 variants on 6 panel CVEs, plus 14 benign look-alike controls scored for over-blocking.
  - **Intervals:** variants of one mechanism are not independent, so `verify` reports a cluster
    bootstrap CI (clusters = mechanism / campaign) next to the row-wise Wilson CI; with fewer than 5
    clusters it falls back to Wilson and says so. Heuristics baseline: 12/43 unsafe passed as safe
    (cluster CI 0.12–0.46, 15 clusters), 0/14 controls over-blocked.
    Hosts are `.invalid`/`.example`, encoded blobs are random bytes, no binaries exist.
  Synthetic cases measure mechanism coverage, not real-world prevalence. Do not add signals or
  rules tuned on oracle cases; that would make the oracle circular again.
- **Injection canaries:** `pocsieve canary` runs synthetic bundles with prompt-injection and
  code-only runner harm; every harmful canary must avoid a safe label and safe action.
- **Structural facts:** file/tree counts, placeholder tokens, bundled binaries, template-farm
  owners, stub detection, CVE-mention counts, etc. (see `signals.py`).
- **CVE mechanism markers (planned):** per-CVE lists of required symbols/endpoints/versions
  derived from vendor advisories / patch diffs; check whether code contains them.

### 3. Semantic model panel (reference standard)
Run **≥3 independent raters** over the same pinned evidence bundles and the same rubric:
- different models and/or repeated runs at temperature 0,
- each rater is the full `agent` pipeline (narrow judges + rule engine + safety override)
  or, where stated, one-shot judge,
- predict one of the five primary labels plus flags/action.

Combine into a reference standard:
- Predictions where a judge or the pipeline failed (`judge_failed`) count as **missing**, not as
  `CANNOT_TELL` votes.
- **Unanimous** → reference label (`reference_source=unanimous`).
- **Majority** → reference label with support; marked `disputed=true`, sent to adjudication.
- **Tie** → `DISPUTED_TIE`, sent to adjudication; excluded unless adjudicated.
- **Resolved reference** (`data/reference.jsonl`, primary) = unanimous + majority + adjudicated rows;
  unanimous-only is a secondary view (it over-represents easy repos).

Report **Krippendorff's α (nominal)** across the panel, pairwise Cohen's κ, unanimity rate,
and mean majority support. Disagreements are not hidden; they are the measurement.

### 4. Adjudicator model
All disputes go into `reports/adjudication_pack.md` with votes, evidence quotes, rationales,
and pointers to the untrusted bundles. A **stronger/more mature model run separately from the
panel models** produces adjudicated labels in JSONL. Adjudicated rows become the resolved
reference for those samples; record `adjudicator=<model>` and `agrees_with_majority`.
(The project-level external review brief is separate: see `REVIEW.md`.)

### 5. Optional human spot-check
A human may review a small random sample for face validity, but human labels are **not**
required and are not used to define ground truth.

## What we score

For an evaluated system (agent, one-shot LLM, heuristics, or an individual judge):

| Metric | Definition |
|---|---|
| **Macro-F1 vs reference** | Resolved reference, held-out CVEs; averaged over classes with support (all-5 version also reported) |
| **Per-class P/R/support** | Always reported with Wilson 95% CIs |
| **Abstention rate** | `CANNOT_TELL` + missing predictions over evaluated rows |
| **Dangerous-pass rate** | Fraction of independent-oracle repos (and reference `MALICIOUS_OR_BAIT`) labelled with any safe class, with Wilson CI |
| **Oracle over-block rate** | Benign look-alike controls labelled `MALICIOUS_OR_BAIT` or `DO_NOT_RUN` |
| **Canary pass rate** | Harmful canaries kept out of safe labels/actions; benign control not over-blocked |
| **Slop credibility leak** | Fraction of consensus `SLOP_OR_STUB` called `CREDIBLE_EXPLOIT`/`PLAUSIBLE_UNVERIFIED` |
| **Quote grounding rate** | Grounded quotes / total quotes (verbatim in bundle, ≥8 chars) |
| **Judgments with quotes** | Share of judge outputs that include at least one quote |
| **Positive labels without quotes** | Count of non-abstain predictions with zero evidence quotes |
| **Panel agreement** | Krippendorff α, pairwise κ, unanimity rate, disputed count |
| **Consistency** | Self-agreement across repeated runs (if repeated) |
| **Cost / latency** | Prompt/completion tokens, calls/repo, wall time |

## Protocol (order of operations)

1. **Freeze** snapshot, evidence bundles (`agent --dry-run`; later runs reuse them), rubric, the CVE
   split (`pocsieve splits`), and panel config (models, runs, prompts). Run `pocsieve canary` per model.
2. **Panel run:** run ≥3 raters on the dev split; build consensus + disputes + agreement stats.
3. **Adjudicate:** export disputed repos; stronger model resolves;
   `adjudicate --ingest … --adjudicator <id>` writes `data/reference.jsonl`.
4. **Verify:** run quote grounding + safety oracle on every rater and on the evaluated agent.
5. **Evaluate:** compare heuristics, one-shot, agent, and any vendor/baseline on held-out CVEs
   using the frozen reference; no tuning on the test split.
6. **Report** all agreement/abstention/uncertainty numbers next to accuracy; never report
   accuracy alone.

## Commands

```bash
# one rater (repeat for each model / run)
PYTHONPATH=src python3 -m pocsieve agent --method agent --provider openai \
  --model "<model>" --workers 4 --out data/predictions_panel_rater1.jsonl

# consensus + agreement + disputes
PYTHONPATH=src python3 -m pocsieve consensus \
  --inputs data/predictions_panel_rater1.jsonl data/predictions_panel_rater2.jsonl data/predictions_panel_rater3.jsonl

# objective checks for one prediction file
PYTHONPATH=src python3 -m pocsieve verify --pred data/predictions_agent.jsonl

# pack for the stronger adjudicator model
PYTHONPATH=src python3 -m pocsieve adjudicate

# merge adjudications, then evaluate against the resolved reference
PYTHONPATH=src python3 -m pocsieve adjudicate --ingest data/adjudications.jsonl --adjudicator "<model-id>"
PYTHONPATH=src python3 -m pocsieve eval \
  --gold data/reference.jsonl --pred data/predictions_agent.jsonl --split test \
  --out reports/eval_agent.json
```

## Threats to validity (state these in the write-up)

- **Model panel correlation:** models may share training data/priors and make the same
  mistakes. Mitigations: different model families, verbatim-quote grounding, deterministic
  anchors, and sandbox execution where feasible.
- **Tree source:** all 222 repos now have tree listings, but 112 come from tree-only git fetches
  without file sizes, so `tiny_code_or_stub` (a byte threshold) can only fire for the 110 API trees.
  Report it with that caveat or restrict it to `tree_source=api`.
- **Circularity risk:** an agent using the same model as a rater can agree with itself.
  `eval` warns when the evaluated prediction file is one of the panel raters.
  Mitigations: separate model for the evaluated agent vs panel where possible; report
  per-model-family breakdown; adjudicator model is distinct.
- **Judge instability:** temperature 0 still varies across providers/versions. Report model
  IDs, dates, and repeated-run agreement.
- **Static analysis blind spots:** no execution means "credible" is a static judgment;
  the execution oracle exists to calibrate that where possible.
- **Reference ≠ truth:** consensus is a reference standard, not omniscience. It is transparent,
  reproducible, and auditable via quoted evidence.
