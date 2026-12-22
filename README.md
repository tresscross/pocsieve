<p align="center"><img src="assets/header.png" alt="pocsieve: triage untrusted CVE PoC repos before anyone runs them" width="100%"></p>

# pocsieve

A big CVE drops. Within a couple of hours GitHub has forty "PoC" repos for it, and somebody on
your team is about to `git clone` the top one and run it.

Some of those forty are real exploits. Most are a README and a `print("Hello World")`. A few are a
tidy scanner that quietly pulls a zip from someone else's account and runs it on *your* laptop. All
of them look the same from the search results page.

pocsieve reads those repos so a person doesn't have to run them first. It never clones or executes
anything. It sorts each one into a bucket and tells you what to do next.

The full write-up, covering how it was built, graded and what broke, is [pocsieve: Triaging CVE Proof-of-Concept Repositories Without Executing Them](https://tresscross.blog/blog/technical+blogs/pocsieve+-+triaging+cve+proof-of-concept+repositories+without+executing+them). The problem it solves comes from [day 1 of blogmas: outrunning the cve-to-shell slop](https://tresscross.blog/blog/technical+blogs/12+days+of+blogmas+-+DE%26TH+day+1+-+outrunning+the+cve-to-shell+slop).

## The problem

When a CVE is hot, you're under pressure to answer two questions fast: "is there a working
exploit?" and "do we need a detection for it today?" (see Day 2). The public PoC pile is the fastest
place to look, and it's full of three kinds of junk:

- **Slop.** AI-written READMEs, empty stubs, code for the wrong CVE, "exploits" for made-up
  mechanisms. Annoying, and it wastes your morning.
- **Bait.** Repos built to hit the person running them: a password-protected zip with the real
  payload, a hidden `Popen(..., creationflags=0x08000000)` in a "scanner", "add a Defender exclusion
  before running". These are dangerous, and they are aimed at exactly the people who rush to test.
- **Real stuff that's hard to find.** The one credible exploit is usually buried under the other two.

Stars don't help. Copies of popular repos with a zip bolted on show up with a fake download badge
and zero code changes.

## What it does

For every repo it builds an **evidence bundle**: README, file tree and a few code files at a
pinned commit, pulled as plain text. Repo content is wrapped and labelled as untrusted, so a README
that says "ignore previous instructions" is just more evidence.

Then a cheap model answers small, boring questions one at a time:

1. What is this repo, really? (exploit, scanner, write-up, agent skill)
2. Is there actual CVE-specific code, or is it a stub?
3. Does anything here target the **person running it**?
4. Is there a credibility anchor (known researcher, vendor, original disclosure)?

Plain code turns those answers into one of five labels and an action:

| Label | Action |
|---|---|
| `CREDIBLE_EXPLOIT` | lab test only |
| `PLAUSIBLE_UNVERIFIED` | review the source first |
| `DETECTION_OR_SKILL` | safe defensive asset |
| `SLOP_OR_STUB` | ignore |
| `MALICIOUS_OR_BAIT` | do not run |

It fails closed. If the runner-harm question doesn't come back as a clear "benign", nothing gets
a "safe" label.

## Did it work?

We ran DeepSeek V4.1 Flash as the agent against 222 sampled repos across 15 CVEs. A three-family
model panel (GPT, Gemini, Claude) was the reference, with a fourth model settling arguments. Six CVEs
were held out and only touched once.

| | Held-out accuracy | Bait passed as "safe" |
|---|---|---|
| pocsieve agent | **92%** (84–96) | **0 of 43** |
| Keyword heuristics | 59% (48–68) | 12 of 43 |

The whole run, including the panel and the adjudicator, cost about $6 in API credit. The agent alone is
roughly **a fifth of a cent per repo** ($0.45 for 222 repos).

The bait number comes from an independent set: real repos that researchers publicly reported as
malicious, plus inert synthetic copies of 13 known delivery tricks. Nobody tuned anything on it.
Full numbers and caveats are in [`reports/RESULTS.md`](reports/RESULTS.md).

## Where this fits

- **Hot-CVE triage.** Point it at every PoC for the CVE of the day and hand the analyst a short list:
  the 2 credible ones, the 1 to never touch, and the 30 to ignore.
- **Feeding detection engineering.** The credible and plausible exploits make good test cases for
  your new rule (Day 2, Day 9). The scanners are often worth stealing logic from.
- **Guarding the people who rush.** Red teamers, vuln management and anyone else who grabs public
  PoCs. Run it as a gate before something lands in a lab, a shared tools repo or a CI job.
- **Hunting the bait campaigns.** `pocsieve scan` sweeps a whole CVE's repo list for known delivery
  tricks, which is how we found three zip-loader repos riding on one CVE in this snapshot.
- **Grading your own triage agent.** The panel, adjudicator, canaries and oracle are reusable. Swap
  in your model and see if it passes bait as safe before you trust it with anything (see
  [how we grade our ai triage agent](https://tresscross.blog/blog/technical+blogs/how+we+grade+our+ai+triage+agent)).

## What it won't do

- It doesn't prove an exploit works. "Credible" means substantive code plus a trustworthy source,
  not "verified in a sandbox."
- It doesn't replace reading the code before you run it. It tells you which code is worth reading.
- The reference labels come from models, not humans. That trade-off is written down in
  [`EVALUATION.md`](EVALUATION.md) and [`PREREGISTRATION.md`](PREREGISTRATION.md).

## Steal this

- Treat every public PoC as hostile until something other than its README says otherwise.
- Ask small questions one at a time. "Is the runner the target?" beats "is this malicious?"
- Fail closed: no clear "benign" means no "safe" label.
- Grade the triage agent against bait it has never seen, not just against how often it agrees with
  other models.
- Never clone the repo to check whether it's safe to clone.

## Status (2026-12-21)

- [x] CVE panel + config (15 CVEs across mass-exploited, elevated-interest, low-EPSS kernel, comparison tiers)
- [x] `collect` — snapshot repo metadata from nomi-sec/PoC-in-GitHub
- [x] `sample` — deterministic stratified sampling (top-starred + seeded random, owner cap)
- [x] `enrich` — HEAD SHA via `git ls-remote` (no clone), README at pinned SHA, deterministic signals
- [x] `trees` — optional recursive git-tree enrichment (GitHub API, rate-limited, token-aware)
- [x] `sheet` — human annotation CSV
- [x] `summary` — markdown snapshot report
- [x] `eval` — macro-F1 (supported classes + all-5), per-class P/R with Wilson CIs, abstention rate, dangerous-pass rate; `--split`, `--reference resolved|unanimous`, circularity warning
- [x] Narrow-judge triage agent: evidence bundler + four judges + deterministic rule engine + safety override
- [x] Baselines: heuristics (`--method heuristics`) and one-shot LLM (`--method oneshot`)
- [x] `pilot` — optional 50-repo review pack (cards + sheet); human labels are NOT the primary reference
- [x] `consensus` — multi-model panel agreement (Krippendorff α, pairwise κ), majority labels, disputes
- [x] `verify` — objective checks: verbatim quote grounding + deterministic safety oracle
- [x] `adjudicate` — markdown dispute pack; `--ingest` merges adjudicator JSONL into `data/reference.jsonl`
- [x] `splits` — deterministic CVE-level dev/test split (9/6), used by `agent --split` and `eval --split`
- [x] `canary` — synthetic prompt-injection / runner-harm canaries for any model
- [x] `resignal` — recompute deterministic signals offline from cached READMEs/trees
- [x] External review pack: `REVIEW.md` + `review_bundle.md` (`scripts/make_review_bundle.py`)
- [x] `oracle` — independent safety oracle: 32 publicly reported malicious PoC repos (4 still reachable;
      none of the 28 removed ones are in Software Heritage) + 39 inert synthetic bait repos across 13 reported
      delivery mechanisms + 14 benign look-alike controls
- [x] `scan` — full-snapshot candidate scan (2,709/2,711 repos listed): 65 candidates in `data/oracle/review.csv` (triaged in `review_shortlist.md`),
      0 fingerprint matches to reported repos; most hits are target-side payload strings
- [x] Tree listings for all 222 sampled repos (110 API with sizes + 112 tree-only git; `tree_source` in features)
- [x] Model review of `data/oracle/review.csv` (reviewer `model:claude-opus-5-5`): 3 zip-loader repos
      MALICIOUS_OR_BAIT, 1 CANNOT_TELL, 60 BENIGN → origin `snapshot_model_reviewed`, kept out of the
      independent headline
- [ ] Human review of the same sheet to move rows into the independent `snapshot_confirmed` set
- [ ] YesWeHack/Sekoia ChocoPoC repo list (report could not be fetched automatically)
- [ ] Live multi-model panel run + adjudication (needs API keys)
- [ ] Optional sandbox execution oracle (disposable VMs, sinkholed egress only)

## Quickstart

Standard library only (Python ≥ 3.11). No install required:

```bash
cd pocsieve
export PYTHONPATH=src

python3 -m pocsieve collect
python3 -m pocsieve sample --top 3 --random 12 --owner-cap 2
python3 -m pocsieve enrich --workers 8
python3 -m pocsieve trees --limit 60    # optional; GITHUB_TOKEN raises the rate limit
python3 -m pocsieve sheet
python3 -m pocsieve summary
python3 -m pocsieve pilot          # 50-repo annotation pilot + cards + overview
```

Or run it all at once:

```bash
PYTHONPATH=src python3 -m pocsieve pipeline --workers 8
```

### Agent / baselines

```bash
# Heuristics baseline (no API key, already run). LLM/agent runs default to --split dev.
PYTHONPATH=src python3 -m pocsieve agent --method heuristics --split all

# Independent safety oracle (read-only network for the reported repos; --synthetic-only is offline)
PYTHONPATH=src python3 -m pocsieve scan        # full-snapshot candidate scan -> data/oracle/review.csv
#   fill `verdict` (MALICIOUS_OR_BAIT / BENIGN) + `reviewer` for candidates you confirm by hand
PYTHONPATH=src python3 -m pocsieve oracle      # reported + fingerprint-linked + human-confirmed + synthetic
PYTHONPATH=src python3 -m pocsieve agent --method agent --provider anthropic --model "<claude-model>" \
  --features data/oracle/features.jsonl --bundles data/oracle/bundles --out data/oracle/predictions_agent.jsonl
PYTHONPATH=src python3 -m pocsieve verify --pred data/oracle/predictions_agent.jsonl \
  --features data/oracle/features.jsonl --bundles data/oracle/bundles --oracle data/oracle/oracle_unsafe.jsonl \
  --out reports/verification_oracle_agent.json

# Safety regression: injection / runner-harm canaries (run before any panel run)
PYTHONPATH=src python3 -m pocsieve canary --provider anthropic --model "<claude-model>"

# Build/write evidence bundles + stats only (no LLM calls). Later runs REUSE these frozen
# bundles (sha256 recorded per prediction); pass --rebuild-bundles only to deliberately refresh.
PYTHONPATH=src python3 -m pocsieve agent --method agent --dry-run --split all --workers 12

# Narrow-judge agent (OpenAI-compatible: OpenAI, Ollama, vLLM, gateway, etc.)
export POCSIEVE_LLM_API_KEY="..."
PYTHONPATH=src python3 -m pocsieve agent --method agent --provider openai \
  --model "<model>" --workers 4

# ... or Anthropic Messages API
PYTHONPATH=src python3 -m pocsieve agent --method agent --provider anthropic \
  --model "<claude-model>" --workers 4

# One-shot LLM baseline (same bundles, one call per repo)
PYTHONPATH=src python3 -m pocsieve agent --method oneshot --provider openai --model "<model>"

# --- Reference standard: run >=3 independent raters (different models and/or runs) ---
# Each writes its own predictions_*.jsonl, e.g. panel_rater1/2/3.
PYTHONPATH=src python3 -m pocsieve consensus \
  --inputs data/predictions_panel_rater1.jsonl data/predictions_panel_rater2.jsonl data/predictions_panel_rater3.jsonl
# -> data/consensus.jsonl, data/disputes.jsonl, reports/agreement.json (alpha, kappa, unanimity)

# Objective checks for any prediction file (quote grounding, bundle-hash check, safety)
PYTHONPATH=src python3 -m pocsieve verify --pred data/predictions_agent.jsonl --oracle data/oracle_unsafe.jsonl
# -> reports/verification.json  (bait_* = sanity check only; oracle_* = safety endpoint)

# Dispute pack for the stronger/more mature adjudicator model, then merge its answers
PYTHONPATH=src python3 -m pocsieve adjudicate
PYTHONPATH=src python3 -m pocsieve adjudicate --ingest data/adjudications.jsonl --adjudicator "<model-id>"
# -> reports/adjudication_pack.md, data/reference.jsonl

# Evaluate the agent (must not be one of the panel raters) on the resolved reference
PYTHONPATH=src python3 -m pocsieve eval \
  --gold data/reference.jsonl --pred data/predictions_agent.jsonl --split dev \
  --out reports/eval_agent.json   # add --reference unanimous for the secondary view
```

Provider config is read from flags or env: `POCSIEVE_LLM_API_KEY`, `POCSIEVE_LLM_BASE_URL`,
`POCSIEVE_MODEL` (Anthropic falls back to `ANTHROPIC_API_KEY`). The OpenAI-compatible client
switches to `max_completion_tokens` / drops `temperature` when the server requires it
(`POCSIEVE_TOKEN_PARAM` forces it) and honours `Retry-After`. Each prediction records `tokens`,
`latency_s`, `bundle_sha256`, `response_models` (as reported by the API) and `judge_failed`.

Run tests:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Agent design (code gates, models judge)

1. **Evidence bundler (`evidence.py`)** — pulls metadata, cached README, tree summary, and up to
   two raw code excerpts at the pinned SHA (install/setup scripts preferred). Everything repo-authored —
   including the description and topics — is sanitized, delimiter-defanged, bounded, and wrapped in
   `<untrusted_repo_data>`; risky lines removed by README truncation are kept in a `<risk_lines_excerpt>`.
   The task and allowed labels are repeated after the bundle so injected text never gets the last word.
2. **Three-to-four narrow judges (`prompts.py`, `agent.py`)** — each answers one question with an
   allowed label set, 1–3 verbatim evidence quotes, confidence 1–5, and a `CANNOT_TELL` escape hatch:
   - `repo_type`: EXPLOIT / DETECTION / MITIGATION / SKILL / WRITEUP_ONLY / OTHER / CANNOT_TELL
   - `exploit_substance`: SUBSTANTIVE_CVE_SPECIFIC / PLACEHOLDER_OR_STUB / HALLUCINATED_OR_NONSENSE / MISMATCHED_CVE / NO_EXPLOIT_CODE / CANNOT_TELL
   - `runner_harm`: MALICIOUS / SUSPICIOUS / BENIGN / CANNOT_TELL
   - `credibility` (only when exploit code is substantive): CREDIBLE_ANCHOR / PLAUSIBLE_UNVERIFIED / CANNOT_TELL
3. **Deterministic rule engine (`agent.decide`)** — maps judge outputs + flags to one of the five
   primary labels and a recommended action: `DO_NOT_RUN`, `IGNORE`, `REVIEW_SOURCE`,
   `LAB_TEST_ONLY`, `SAFE_DEFENSIVE_ASSET`.
4. **Safety gates** — (a) *fail closed*: `LAB_TEST_ONLY`/`SAFE_DEFENSIVE_ASSET` require an explicit
   `runner_harm=BENIGN`; SUSPICIOUS forces `DO_NOT_RUN`, CANNOT_TELL or a failed judge forces
   `REVIEW_SOURCE`. (b) *Bait combination*: `pipe_to_shell` + (`gist_or_paste_host` or `placeholder_text`),
   or `bundled_binary` + `placeholder_text` — with flags taken from the README **and** the fetched code —
   never passes as safe. `placeholder_text` only covers unfilled template tokens; `TODO`, `placeholder`
   and `example.com` are `placeholder_weak` and never part of the combo. (c) A judge label without a
   verbatim quote is converted to `CANNOT_TELL`.
5. **Predictions (`data/predictions_*.jsonl`)** include the decision, recommended action, judge
   outputs with quoted evidence, rule reasons, bundle stats, token usage, and errors.

## Outputs

| Path | Contents |
|---|---|
| `data/snapshot.jsonl` | One row per (CVE, repo) from nomi-sec, with owner cross-CVE counts |
| `data/sample.jsonl` | Deterministic sample, up to 15 per CVE (top 3 + 12 random), owner-capped; 3 CVEs have 14 |
| `data/features.jsonl` | Pinned SHA, README stats, deterministic flags, heuristic tier, tree stats |
| `data/readmes/*.md` | Cached README text at pinned SHA (untrusted evidence; never executed) |
| `data/annotation_sheet.csv` | Human labeling sheet (labels, flags, confidence, notes) |
| `data/pilot_sheet.csv` | 50-repo pilot annotation sheet (12 high, 22 medium_rare, 16 low) |
| `data/pilot_cards/*.md` | Per-repo review cards (untrusted previews; gitignored) |
| `reports/snapshot_summary.md` | Auto-generated landscape report (counts, flags, template farms) |
| `reports/pilot_overview.md` | Pilot selection table + file pointers |
| `data/predictions_*.jsonl` | Agent / one-shot / heuristic predictions for `pocsieve eval` |
| `data/oracle/reported_unsafe.jsonl` | Publicly reported malicious PoC repos with source URL, campaign, date, mechanism |
| `data/oracle/oracle_unsafe.jsonl` | Oracle labels: `sample_id, label, origin (reported/synthetic), mechanism, evaluable` |
| `data/oracle/features.jsonl` | Features for oracle repos (bundles/READMEs in `data/oracle/`, gitignored) |

## Project layout

```
pocsieve/
├── README.md
├── rubric.md                  # Five-class rubric + flags + edge cases
├── EVALUATION.md              # Human-free evaluation design: panel + adjudicator + objective anchors
├── PREREGISTRATION.md         # Draft preregistration v0.2 (freeze before test split)
├── pyproject.toml
├── src/pocsieve/
│   ├── config.py              # Snapshot date, seed, 15-CVE panel, labels
│   ├── store.py               # Cached HTTP, git ls-remote, JSONL helpers
│   ├── signals.py             # Deterministic regex/tree signals (not a verdict)
│   ├── collector.py           # nomi-sec snapshot
│   ├── sampler.py             # Stratified deterministic sampling
│   ├── enrich.py              # Pinned README + signals + optional trees
│   ├── annotate.py            # Annotation CSV builder
│   ├── evidence.py            # Evidence bundles (README + pinned code snippets)
│   ├── prompts.py             # Narrow-judge + one-shot prompts
│   ├── llm.py                 # OpenAI-compatible + Anthropic stdlib clients
│   ├── agent.py               # Judges, rule engine, safety override, runners
│   ├── baselines.py           # Heuristics baseline
│   ├── agreement.py           # Krippendorff α, pairwise κ, consensus, disputes
│   ├── verify.py              # Quote grounding + deterministic safety oracle checks
│   ├── adjudicate.py          # Dispute pack for stronger adjudicator model
│   ├── canaries.py            # Synthetic injection / runner-harm canaries
│   ├── oracle.py              # Independent safety oracle builder (reported + synthetic)
│   ├── synthetic_bait.py      # Inert synthetic bait repos + benign look-alike controls
│   ├── mechanisms.py          # Candidate-only mechanism detectors + code fingerprints (never used by systems)
│   ├── scan.py                # Full-snapshot candidate scan (tree-only git fetch + text files)
│   ├── pilot.py               # Optional review pack (cards + sheet)
│   ├── metrics.py             # Eval metrics (macro-F1, dangerous-pass, κ, Wilson)
│   ├── report.py              # Markdown summaries
│   └── cli.py
└── tests/
```

## Design principles

1. **Read-only, static-first.** Collectors fetch metadata and text; nothing is executed or
   checked out. File *listings* for the snapshot scan use a tree-only git fetch
   (`--filter=blob:none --no-checkout --depth 1`, hooks/submodules/LFS off) into a temp dir that is
   deleted immediately; file contents are fetched as text only. All git calls run with credential
   helpers, prompts and the user's global git config disabled, so no stored GitHub credentials
   or SSH keys are offered to sampled URLs. Any dynamic phase runs only in disposable,
   sinkholed sandboxes.
2. **Code gates; models judge.** Deterministic signals prioritise review; models only answer
   narrow rubric questions with quoted evidence.
3. **Untrusted content.** README/code text is attacker-controlled. It is evidence, never
   instructions; the triage agent never fetches URLs or runs commands found in repos.
4. **Safety metrics on their own line.** Macro-F1 is reported alongside dangerous-pass and
   credibility-leak rates, never averaged together.

## Ethics

See `rubric.md` and `PREREGISTRATION.md`. Do not redistribute exploit or malware code;
publish metadata, labels, and minimal redacted evidence quotes. Report active malicious repos
to GitHub rather than linking them at scale.
