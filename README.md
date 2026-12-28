# Sec-Review-Harness

**An LLM security-review agent, built from scratch — and a custom benchmark that measures how good it actually is.**

This project answers a simple question with real numbers: *can a large language model act as an automated web-app security reviewer, and how reliably?* Instead of wiring an LLM to a prompt and eyeballing the output, it treats the agent as a system to be **measured** — scored on precision, recall, hallucination rate, cost, and latency against apps with a known set of planted bugs.

> **Result:** on an app it was never tuned on (OWASP NodeGoat, 18 known bugs), the final version found **13, 15 and 15 bugs** in three trials, with 9, 8 and 10 false positives. See the [final test](#final-test-an-app-it-had-never-seen) and the one-page [analysis](ANALYSIS.md).
>
> **Status:** Level 1 is still open. A cheaper version, V5F, has passed on the practice apps and still needs a [new unseen test](#after-the-final-test-v5-and-v6).

---

## Table of contents
- [Why this exists](#why-this-exists)
- [How it works](#how-it-works)
- [The evaluation harness](#the-evaluation-harness)
- [Results so far](#results-so-far)
- [Tech stack](#tech-stack)
- [Repository layout](#repository-layout)
- [Quickstart](#quickstart)
- [Roadmap](#roadmap)
- [Design decisions](#design-decisions)
- [Safety & scope](#safety--scope)

---

## Why this exists

Most "LLM finds bugs" demos are unmeasured: a model emits a list of issues and nobody checks how many are real, how many it missed, or how many it invented. This project builds the missing half — a **ground-truth benchmark and scorer** — so the agent's performance can be stated honestly:

> "It finds *X%* of known bugs, invents *Y%* false ones, at *$Z* and *N* seconds per review."

It is deliberately built **without an agent framework** (no LangChain / CrewAI / AutoGPT). Every part of the loop is hand-written so its behavior is fully understood and explainable.

---

## How it works

The agent is a **multi-step loop** with tool use (function calling). The model is given read-only tools to explore a codebase, and must finish by calling a `submit_findings` function that returns bugs in a strict JSON schema.

```mermaid
flowchart TD
    A[Task: target app + scope] --> B[Sandbox<br/>locks tools to one folder]
    B --> C{Agent loop}
    C -->|list_files / read_file<br/>grep_code / check_dependencies| D[Tool results fed back]
    D --> C
    C -->|submit_findings| E[Citation verifier]
    E -->|evidence matches source?| F{Valid?}
    F -->|yes| G[Keep finding]
    F -->|no| H[One retry, then drop + count as fabricated]
    G --> I[Scorer vs. ground truth]
    H --> I
    I --> J[Metrics: precision, recall,<br/>fabrication rate, cost, latency]

    C -.stops on.-> K[step limit / token budget /<br/>no-progress loop]
```

**Reliability & cost guards**
- **Step limit** — guarantees every run *terminates* (an agent can loop forever without concluding).
- **Token budget** — caps cost per run. At 75% of the budget the agent is asked once for a final answer, so its work isn't lost to a cut-off.
- **No-progress detection** — stops the agent when it keeps re-reading the same code instead of progressing (detected by overlapping already-read line ranges, not just identical tool calls).

**Hallucination defense (the citation verifier)**
Every reported bug is checked against the real file: does the cited file exist? Is the line range valid? Does the quoted evidence actually appear there? Quotes are matched line by line and in order: gaps are allowed, but invented or shuffled lines fail. A finding that fails gets **one retry, then is dropped and counted** — producing a measurable **fabrication rate**. The source on disk is ground truth the model cannot fake.

**Sandbox (evaluation integrity)**
The tools are locked to a single app folder, so the agent cannot read the "fixed" reference copy or the answer key and cheat its way to a perfect score.

**Multi-provider LLM client**
One interface over **Gemini** (commercial, via the Google Gen AI SDK) and **Groq `gpt-oss-120b`** (open-weight, via an OpenAI-compatible API), with a **disk response cache kept separately for each trial** (repeat trials are real new runs, and a stopped batch resumes without paying again) and **retries that wait as long as the provider asks**. Every call tracks tokens, latency, and estimated cost. Swapping models is a single command-line flag. Gemini thought signatures are sent back on every tool call, which its multi-step tool use requires.

**Traceability**
Every run writes a step-by-step **JSONL trace** (model text, tool calls, tool results, tokens, latency) for debugging and analysis.

---

## The evaluation harness

This is the centerpiece.

- **Ground-truth benchmark:** deliberately-vulnerable practice apps (an Express/SQLite ordering app and a FastAPI/SQLite notes app, with 12 planted bugs each), each bug labeled with its class, file, and line range.
- **14 vulnerability classes:** SQL injection, broken access control / IDOR, XSS, path traversal, hardcoded secrets, client-trusted values, missing auth, insecure session/JWT, open redirect, missing rate limit, vulnerable dependency, and more.
- **Scorer with a defined match rule:** a finding matches a bug when the vuln class is the same, the file is the same, and the lines overlap within a tolerance. Matching is **1-to-1** (closest-by-line wins), so two nearby bugs can't both be "found" by one vague finding.
- **Honest metrics:** precision, recall, fabrication rate, near-miss, duplicates, and step-limit hit rate, plus latency and cost. Batch results are reported as **mean and min-max over at least 3 trials**, because LLMs are non-deterministic: with identical settings, one model found 1 of 3 bugs on a task in one trial and 3 of 3 in the next.
- **Resumable batch runner:** runs tasks x models x trials, writes one CSV row per run with the git commit it came from, skips finished runs, and stops cleanly at a provider's daily limit.
- **Pooled scoring:** every bug counts equally. The whole-app task is reported separately because it repeats the same 12 bugs as the smaller tasks.
- **Dev vs. held-out split:** the harness is tuned on "dev" apps, and the final numbers come from an **unseen "held-out" app** that was run once — a deliberate guard against overfitting the tool to its own test set.
- **Baselines:** a raw single prompt (V0), a raw prompt per file (V0S) and **Semgrep**, a standard static analyzer, all scored by the same scorer.
- **Clean-app tests:** tasks D10 and D20 have no planted bugs, so every finding is a false positive. They get their own tables and never touch recall.

---

## Results so far

### Final test: an app it had never seen

The reviewer was frozen, the answer key was committed, and only then was the test run, once. The app is [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) with its comments, tutorials and other hints removed. It has 18 bugs in the [answer key](docs/heldout_ground_truth.md). Gemini 3.5 Flash-Lite, 3 trials.

| Variant | Recall, mean (min-max) | Bugs found per trial, of 18 | False positives per run | Tokens per run |
| --- | --- | --- | --- | --- |
| V0: whole app in one prompt | 0.278 (0.222-0.389) | 7, 4, 4 | 0, 0, 0 | 33,086 |
| V0S: one prompt per file | 0.648 (0.611-0.667) | 11, 12, 12 | 1, 2, 3 | 52,550 |
| V4B: V0S + package lookup + second search | 0.796 (0.722-0.833) | 13, 15, 15 | 9, 8, 11 | 119,168 |
| **V4D (final version at that time)**: V4B + checker + second opinion | **0.796** (0.722-0.833) | **13, 15, 15** | 9, 8, 10 | 275,549 |

- **What held:** splitting by file and the second search each found more bugs, and the ranges don't overlap.
- **What didn't:** V4D found no more than V4B, had almost the same false positives, and cost 2.3 times the tokens. Its checker ran out of budget in every trial and looked at fewer than half of the findings.
- **The 27 false positives of V4D, read by hand:** 11 describe a bug in the key at a place the key doesn't list, 4 are unclear and 12 are mistakes. The score is not changed.
- **Limits:** one app, one model, and an app that is famous enough to be in the model's training data.

[`ANALYSIS.md`](ANALYSIS.md) explains why, in one page.

### After the final test: V5 and V6

V4D's checker sent the same files again for every finding and ran out of budget. V5 fixes that. The rule for keeping it was written in [`DECISIONS.md`](DECISIONS.md) before its first score. These are **practice results**, 12 runs per version: two apps with planted bugs and their two clean copies, 3 trials each.

| Variant | Bugs found, all runs | False positives, all runs | Tokens per run | Compared with V4B |
| --- | --- | --- | --- | --- |
| V4B | 63 | 5 | 69,317 | 1.00x |
| V4D | 63 | 3 | 125,632 | 1.81x |
| **V5F**: groups of findings + app map + asking again for missing verdicts | **63** | **2** | **96,702** | **1.40x** |

- **What is shown:** V5F finds the same bugs as V4D for 23% fewer tokens, and its checker judged all 73 findings.
- **What is not shown:** that it raises fewer false alarms. One fewer is too small a difference.
- **App map:** plain code lists every route and the login checks that run before it, so the checker can see protection in other files.
- **Still open:** V5E (V5F without the map) is only half scored, so it isn't known yet if the map helps.
- **V6** adds one request that merges reports of the same bug. It is built and tested with a fake model, but **not scored yet**.

NodeGoat is now a practice app. Its final-test score above stays as it is. The next unseen test is a different app.

### Practice results

The rest of this section shows **development results on two practice apps with one main model** (Gemini 3.5 Flash-Lite, 3 trials). Both apps were used to improve the reviewer, so these are not the final numbers.

### First app: CaterCart (Express)

The first four LLM variants:
- **V0**: one plain prompt with all the files in it. No tools.
- **V2**: the agent. It explores with tools, and a verifier checks every quote.
- **V3**: the agent and verifier again, but with a fresh, short review for each file.
- **V0S**: one plain prompt per file. No tools and no verifier. This is the control for V3.

| Variant | Small tasks (D01-D08): recall, mean (min-max) | False positives, 3 trials | Tokens per task | Whole app (D09): recall, mean (min-max) | Bugs found per trial, of 12 | False positives, 3 trials | Tokens per run |
| --- | --- | --- | --- | --- | --- | --- | --- |
| V0 | **0.944** (0.917-1.000) | 0 | 2,782 | 0.250 (0.167-0.333) | 3, 4, 2 | 0 | 24,804 |
| V2 | 0.667 (0.500-0.833) | 0 | 11,008 | 0.083 (0.083-0.083) | 1, 1, 1 | 0 | 60,992 |
| V3 | 0.778 (0.750-0.833) | 1 | 14,317 | 0.833 (0.750-1.000) | 9, 9, 12 | 1 | 136,350 |
| V0S | 0.889 (0.833-0.917) | 0 | 3,277 | **0.889** (0.833-0.917) | 11, 10, 11 | 0 | 31,433 |

D01-D08 together contain the same 12 bugs as D09. The difference is that each small task points at one area of the app.

**Main lesson: splitting the app by file gives the gain.** With the whole app in one message, V0 finds 2 to 4 of the 12 bugs. One file at a time, with the same instructions, it finds 10 or 11. V0S does about as well as V3 for roughly a quarter of the tokens, so the tools and the verifier have not shown a benefit on this app.

V0S loses one bug in every whole-app trial partly because of a scoring rule. Two planted price bugs sit three lines apart, and V0S describes both in one finding. One finding can match only one bug.

### False alarms on the clean CaterCart copy

Task D10 reviews a clean copy of the app, so every finding is a false alarm. Each reviewer ran 3 times, except Semgrep, which gives the same answer every time.

| Reviewer | False alarms per run | Tokens per run |
| --- | --- | --- |
| V0S | 0, 0, 0 | 29,592 |
| V3 | 0, 0, 0 | 117,257 |
| Semgrep | 3 | none |

In one V3 run, the review of `routes/orders.js` ran out of tokens, so that zero is weaker than the others. This is also a single, carefully written app. It does not prove that the reviewers never raise false alarms.

V0 and V2 are not in this test. Their prompt includes the folder name `catercart-fixed`, which would tell the model that the app is clean.

### Second app: notes (FastAPI)

Does the lesson hold on another app, in another language? The notes app has 31 files to review and 12 planted bugs, and five of them need two files to understand. V0, V0S and V3 ran on it unchanged. V3L is V3 with a limit of 300,000 tokens instead of 150,000, agreed before its run, because V3 hit its limit in every trial.

| Variant | Recall, mean (min-max) | Bugs found per trial, of 12 | False positives, 3 trials | Tokens per run | False alarms on the clean copy, per run |
| --- | --- | --- | --- | --- | --- |
| V0 | 0.250 (0.250-0.250) | 3, 3, 3 | 1 | 16,859 | 0, 0, 0 |
| V0S | 0.667 (0.667-0.667) | 8, 8, 8 | 1 | 30,147 | 1, 0, 1 |
| V3 | 0.583 (0.500-0.667) | 7, 6, 8 | 3 | 152,660 | 0, 0, 0 |
| V3L | 0.667 (0.583-0.750) | 8, 7, 9 | 3 | 179,978 | not run |

**It holds.** Splitting by file takes recall from 25% to 67%, and the ranges don't overlap. The full agent with six times the tokens of V0S does no better on average.

Some notes on V3's numbers. Its 3 false positives all describe a real planted bug, but in a second file that the scorer doesn't accept. And its dependency tool reads a small local list that contains the planted package versions, so its credit for that bug is not fair evidence for tools.

V3 also hit its token limit in 2 of its 3 runs on the clean copy, so those zeros are weaker than the others.

### Building on the split: V4

V0S and V3 missed different bugs, so V4 adds one part at a time to V0S:
- **V4A**: V0S, plus plain code that looks up every exactly pinned package in the public [OSV](https://osv.dev) database. No extra model calls.
- **V4B**: V4A, plus a second prompt per file that makes the model go through all 14 bug classes one by one before it answers.
- **V4C**: V4B, plus a checker agent with read-only tools that tries to disprove each finding. It may delete one only if its quoted proof exists in the code.
- **V4D**: V4C, but a deletion also needs a second opinion that names the step where the quoted code stops the attack. Final version. Its gain here did not repeat on the [final test](#final-test-an-app-it-had-never-seen).

| Variant | Notes app: bugs found, of 12 | False positives, 3 trials | Tokens per run | False alarms on the clean notes app, per run | CaterCart: bugs found, of 12 |
| --- | --- | --- | --- | --- | --- |
| V0S | 8, 8, 8 | 1 | 30,147 | 1, 0, 1 | 11, 10, 11 |
| V4A | 9, 9, 9 | 1 | 30,147 | 0, 0, 1 | 11, 10, 11 |
| V4B | 10, 10, 10 | 3 | 71,030 | 1, 0, 1 | 11, 11, 11 |
| V4C | 8, 10, 10 | 2 | 165,735 | 0, 0, 0 | 11, 11, 11 |
| **V4D (final)** | **10, 10, 10** | 2 | 167,749 | 1, 0, 0 | **11, 11, 11** |

None of the V4 variants raised a false alarm on the clean CaterCart copy. V4B's and V4D's first trial on both notes copies is marked `partial`, because at least one second-pass reply was not valid JSON.

- **The second prompt helped where more context didn't.** V4B finds the server-side request forgery bug in every trial. V0S had already been shown that file and reported nothing.
- **A real quote is not proof.** V4C deleted 5 findings. Three were real mistakes, and two were real bugs. In both bad cases the quoted code existed, so the quote check passed, but it didn't stop the attack. V4D fixes this: it kept both of those bugs.
- **Two bugs are still missed by every V4 run with Gemini so far**: unlimited guesses for a password reset code, and an admin check that lets logged-out visitors through.
- **Known limit:** V4A checks only exact versions. CaterCart has 9 packages with version ranges, and those are skipped, not proven safe.

The rule for V4D was set before its first run, V4D passed it, and it became the version used in the final test. Total false alarms on the two notes copies fell from 5 (V4B) to 3 (V4D). That is not proven, because the ranges overlap, and it costs about 2.4 times V4B's tokens. The second opinion also wrongly kept one false alarm that the checker had disproved.

### Compared with Semgrep

Semgrep Community Edition 1.190.0, with the `p/default` and `p/owasp-top-ten` rules on the CaterCart files, found **3 of the 12 bugs** with 3 false positives. It caught the unsafe JWT decode, the XSS and the path traversal. Results that fit none of the 14 classes count as false positives; there was one, a CSRF reminder.

### A second model

The same V0S review with Groq `gpt-oss-120b` on the whole CaterCart app, 3 trials:

| Model | Recall, mean (min-max) | Bugs found per trial, of 12 | False positives, 3 trials | Findings that failed the quote check | Tokens per run |
| --- | --- | --- | --- | --- | --- |
| Gemini 3.5 Flash-Lite | 0.889 (0.833-0.917) | 11, 10, 11 | 0 | 2.8% | 31,433 |
| gpt-oss-120b | 0.694 (0.667-0.750) | 8, 8, 9 | 0 | 27.4% | 33,513 |

A failed quote check means that the quoted code or line numbers don't match the file. The bug itself can still be real. V0S has no verifier, so these findings are kept and scored. Only V0S has been run on this model, so there is no test yet of whether splitting helps it too.

### A harness bug that looked like a bad model

The first whole-app runs scored 0 out of 12, but they were not a fair test. `node_modules` filled the 300-file list, so the agent was never shown `routes/` or `views/`. Those scores are invalid. They are the D09 rows in `results/results.csv` and all of `results/d09_final_answer.csv`. The V2 numbers above come from the fixed re-run in `results/d09_fair.csv`. V2 still found only 1 of 12 there, and every run hit the token budget.

The lesson: before blaming the model for a zero, check what it was allowed to see.

### Harness fixes found by reading traces

Each row is from development runs on a single task (D01):

| Problem | Fix | Observed effect |
| --- | --- | --- |
| Agent looped, dodging the repeat check by shifting line ranges | Detect overlapping already-read ranges | 14 steps -> 6 steps; **tokens 60,708 -> 17,680 (~71% less)** |
| Agent read buggy code but never reported | Prompt requires a `submit_findings` call | Began producing real findings |
| A verified finding was discarded on an unrelated stop | Keep verified findings across every exit path | First true positive (an IDOR bug) retained |
| A real bug was rejected because its quote skipped a closing brace | Match quoted lines in order and allow gaps | 1/3 -> 2/3 bugs found on the same saved model answers |

---

## Tech stack

- **Python 3.14**, `pydantic` (schemas), `PyYAML` (task files), `pytest` (235 passing tests), **Streamlit** (dashboard, planned).
- **LLMs:** Gemini + Groq `gpt-oss-120b` behind a unified, cached, retrying client.
- **Target apps under review:** Node/Express + SQLite + EJS, and FastAPI + SQLite + Jinja2.
- **Baseline tool:** Semgrep Community Edition, in its own virtual environment.

---

## Repository layout

```
agent/
  schema.py      # Finding / Task / vuln-class schemas (pydantic)
  tools.py       # read-only code tools + Sandbox (scope enforcement)
  llm.py         # multi-provider client: cache, retries, cost/latency
  prompts.py     # system prompt + submit_findings spec
  loop.py        # the agent loop + guards + JSONL traces
  split.py       # V3: a fresh agent review for each file, then merge
  verify.py      # citation verifier (anti-hallucination)
  deps.py        # V4A-V6 runner + dependency check against OSV
  check.py       # V4C/V4D: checker agent and second opinion
  group_check.py # V5E/V5F: checks findings in groups
  app_map.py     # V5F: routes and the checks that protect them
  merge.py       # V6: merges reports of the same bug
evals/
  score.py       # scorer + match rule + metrics
  run.py         # resumable batch runner + summary tables
  baselines.py   # V0 and V0S: plain prompts, no tools
  semgrep_baseline.py  # runs and scores Semgrep
  semgrep_map.yaml     # Semgrep rules/CWEs -> the 14 classes
scripts/
  review.py      # review any app folder and write a report
  run_one.py     # run a single task against one model
  compare.py     # compare two variants from saved results
  prepare_heldout.py   # downloads and cleans the held-out app
  check_notes_app.py   # exercises the clean notes app
  check_notes_bugs.py  # proves the 12 planted bugs on 127.0.0.1
  loop.py        # optional build-and-eval automation (not needed to run anything)
tasks/
  dev/           # dev tasks (YAML): D01-D08 small, D09 whole app, D10 clean app (CaterCart);
                 # D11-D18 small, D19 whole app, D20 clean app (notes)
  heldout/       # H01: the final test, run once
targets/
  catercart/         # deliberately-vulnerable practice app (12 bugs)
  catercart-fixed/   # clean copy, used only for the false alarm test (D10)
  notes-a/           # second practice app, FastAPI, 12 planted bugs
  notes-b/           # the same app without the planted bugs (D20)
  retirement/        # held-out app, built locally by prepare_heldout.py, not committed
data/
  known_vulns.json   # small local list, used by the V1-V3 dependency tool
  osv_snapshot.json  # saved OSV replies with their lookup date, used by V4
dashboard/
  app.py         # Streamlit dashboard (placeholder)
docs/
  SCORING.md             # vuln classes, finding schema, match rule, metrics
  catercart_ground_truth.md
  notes_ground_truth.md
  heldout_ground_truth.md  # answer key for the final test
  heldout_versions.md      # source, commit and what was removed
results/
  v0_repaired.csv, v3.csv, v0s.csv   # results per variant, one row per run
  results.csv    # first batch: V2 on D01-D08 (its D09 rows are invalid)
  d09_fair.csv   # V2 on the whole app, after the node_modules fix
  clean.csv      # false alarms on the clean app
  groq_v0s.csv   # second model
  semgrep.csv    # Semgrep baseline
  notes.csv      # V0, V0S, V3 and V3L on the notes app
  v4.csv         # V4A-V4D on both practice apps
  v5.csv         # V5 versions on both practice apps
  heldout.csv    # V0, V0S, V4B and V4D on the final test
  reviews/       # reports from review.py (generated locally, not committed)
  traces/        # per-run JSONL traces (generated locally, not committed)
  cache/         # LLM response cache
tests/           # unit tests
ANALYSIS.md      # one page: what the final test showed and why
DECISIONS.md     # engineering decisions + reasoning
PROGRESS.md      # progress log
```

---

## Quickstart

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\activate        # Windows
# source .venv/bin/activate     # macOS/Linux

# 2. Install dependencies
pip install -r requirements.txt

# 3. Copy .env.example to .env and add API keys (never commit .env)
#    GEMINI_API_KEY=...
#    GROQ_API_KEY=...

# 4. Run the test suite
python -m pytest

# 5. Review your own app. It is only read, never changed.
#    Its code is sent to the model's provider. .env files are left out.
python scripts/review.py path/to/your/app

# 6. Run the agent on one task
python scripts/run_one.py --task D01 --model groq

# 7. Run a batch: every dev task, 3 trials (re-run the same command to resume)
python -m evals.run --split dev --models gemini-lite --trials 3 --variant V0S --out results/my_run.csv

# 8. Optional: the Semgrep baseline, in its own environment (Windows paths)
python -m venv .venv-semgrep
.\.venv-semgrep\Scripts\python.exe -m pip install semgrep
python -m evals.semgrep_baseline --out results/my_semgrep.csv

# 9. Compare two variants from saved results (no model calls)
python scripts/compare.py --csv results/v0_repaired.csv results/v0s.csv --model gemini-3.5-flash-lite --a V0 --b V0S --tasks D09
```

---

## Roadmap

- [x] Project scaffold, schemas, scorer, tools + sandbox
- [x] Multi-provider LLM client (cache, retries, cost/latency)
- [x] Agent loop with guards + citation verifier
- [x] Vulnerable target app with 12 labeled bugs + first live runs
- [x] Batch eval runner (tasks x models x trials)
- [x] First 3-trial practice batch (Gemini 3.5 Flash-Lite)
- [x] Baselines: raw prompt (V0), raw prompt per file (V0S), Semgrep
- [x] File-by-file review (V3) and its control (V0S)
- [x] False alarm test on a clean app
- [x] Second practice app: the lesson holds beyond CaterCart
- [x] Dependency check (V4A), second prompt (V4B) and checker agent (V4C)
- [x] Second opinion before a deletion (V4D)
- [x] Final test on a held-out app (OWASP NodeGoat)
- [x] Final analysis write-up
- [x] Checker that works in groups, with an app map (V5F), scored on the practice apps
- [x] Review any folder with one command, using your own API key

**Left before Level 1 is complete** (details in [`PROGRESS.md`](PROGRESS.md))
- [ ] Score V6 and finish V5E, then freeze the reviewer
- [ ] One test on a new unseen app, with a second AI model too
- [ ] Final report and analysis

**Level 2**
- [ ] Support for local models
- [ ] One settings file for models, instructions and budgets
- [ ] Dashboard: live progress, findings and settings
- [ ] Open-source release: license, setup guide and example
- [ ] Full ablation study, including V1 (agent without the verifier)

---

## Design decisions

Key engineering choices are recorded in [`DECISIONS.md`](DECISIONS.md) — what was chosen, why, and what was rejected. A few examples:
- **Step limit + token budget:** guarantee termination and cap cost; both double as failure signals.
- **Sandbox:** keeps the benchmark honest by preventing the agent from reading the fixed copy.
- **Retry-once-then-drop** on failed citations: forgive a slip, but never trust an unverifiable finding.
- **Separate saved answers per trial:** otherwise three trials would be the same run copied three times.

---

## Safety & scope

The apps under `targets/` are **intentionally insecure** and exist only as test fixtures for this benchmark. **Do not deploy them, expose them to a network, or reuse their code.** This project is for authorized security research and education on applications the author owns.
