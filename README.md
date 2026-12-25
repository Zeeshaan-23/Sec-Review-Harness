# Sec-Review-Harness

**An LLM security-review agent, built from scratch — and a custom benchmark that measures how good it actually is.**

This project answers a simple question with real numbers: *can a large language model act as an automated web-app security reviewer, and how reliably?* Instead of wiring an LLM to a prompt and eyeballing the output, it treats the agent as a system to be **measured** — scored on precision, recall, hallucination rate, cost, and latency against apps with a known set of planted bugs.

> **Status:** active work-in-progress. The agent, four LLM review variants, a Semgrep baseline and a clean-app test all run on one practice app. A second app, held-out apps and the dashboard come next. See the [Roadmap](#roadmap).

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

- **Ground-truth benchmark:** deliberately-vulnerable practice apps (an Express/SQLite ordering app with 12 planted bugs; more planned), each bug labeled with its class, file, and line range.
- **14 vulnerability classes:** SQL injection, broken access control / IDOR, XSS, path traversal, hardcoded secrets, client-trusted values, missing auth, insecure session/JWT, open redirect, missing rate limit, vulnerable dependency, and more.
- **Scorer with a defined match rule:** a finding matches a bug when the vuln class is the same, the file is the same, and the lines overlap within a tolerance. Matching is **1-to-1** (closest-by-line wins), so two nearby bugs can't both be "found" by one vague finding.
- **Honest metrics:** precision, recall, fabrication rate, near-miss, duplicates, and step-limit hit rate, plus latency and cost. Batch results are reported as **mean and min-max over at least 3 trials**, because LLMs are non-deterministic: with identical settings, one model found 1 of 3 bugs on a task in one trial and 3 of 3 in the next.
- **Resumable batch runner:** runs tasks x models x trials, writes one CSV row per run with the git commit it came from, skips finished runs, and stops cleanly at a provider's daily limit.
- **Pooled scoring:** every bug counts equally. The whole-app task is reported separately because it repeats the same 12 bugs as the smaller tasks.
- **Dev vs. held-out split:** the harness is tuned on "dev" apps, and final numbers will be reported on **unseen "held-out" apps** (planned) — a deliberate guard against overfitting the tool to its own test set.
- **Baselines:** a raw single prompt (V0), a raw prompt per file (V0S) and **Semgrep**, a standard static analyzer, all scored by the same scorer.
- **Clean-app test:** task D10 has no planted bugs, so every finding is a false positive. It gets its own table and never touches recall.

---

## Results so far

These are **development results on one practice app with one main model** (Gemini 3.5 Flash-Lite, 3 trials). They are not a final benchmark.

The four LLM variants:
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

### False alarms on a clean app

Task D10 reviews a clean copy of the app, so every finding is a false alarm. Each reviewer ran 3 times, except Semgrep, which gives the same answer every time.

| Reviewer | False alarms per run | Tokens per run |
| --- | --- | --- |
| V0S | 0, 0, 0 | 29,592 |
| V3 | 0, 0, 0 | 117,257 |
| Semgrep | 3 | none |

In one V3 run, the review of `routes/orders.js` ran out of tokens, so that zero is weaker than the others. This is also a single, carefully written app. It does not prove that the reviewers never raise false alarms.

V0 and V2 are not in this test. Their prompt includes the folder name `catercart-fixed`, which would tell the model that the app is clean.

### Compared with Semgrep

Semgrep Community Edition 1.190.0, with the `p/default` and `p/owasp-top-ten` rules on the same files, found **3 of the 12 bugs** with 3 false positives. It caught the unsafe JWT decode, the XSS and the path traversal. Results that fit none of the 14 classes count as false positives; there was one, a CSRF reminder.

### A second model

The same V0S review with Groq `gpt-oss-120b` on the whole app, 3 trials:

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

- **Python 3.14**, `pydantic` (schemas), `PyYAML` (task files), `pytest` (139 passing tests), **Streamlit** (dashboard, planned).
- **LLMs:** Gemini + Groq `gpt-oss-120b` behind a unified, cached, retrying client.
- **Target app under review:** Node/Express + SQLite + EJS.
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
evals/
  score.py       # scorer + match rule + metrics
  run.py         # resumable batch runner + summary tables
  baselines.py   # V0 and V0S: plain prompts, no tools
  semgrep_baseline.py  # runs and scores Semgrep
  semgrep_map.yaml     # Semgrep rules/CWEs -> the 14 classes
scripts/
  run_one.py     # run a single task against one model
  compare.py     # compare two variants from saved results
  check_notes_app.py   # exercises the clean notes app
  check_notes_bugs.py  # proves the 12 planted bugs on 127.0.0.1
tasks/
  dev/           # dev tasks (YAML): D01-D08 small, D09 whole app, D10 clean app (CaterCart);
                 # D11-D18 small, D19 whole app, D20 clean app (notes)
targets/
  catercart/         # deliberately-vulnerable practice app (12 bugs)
  catercart-fixed/   # clean copy, used only for the false alarm test (D10)
  notes-a/           # second practice app, FastAPI, 12 planted bugs (no results yet)
  notes-b/           # the same app without the planted bugs (D20)
data/
  known_vulns.json   # known-vulnerable package versions
dashboard/
  app.py         # Streamlit dashboard (placeholder)
docs/
  SCORING.md             # vuln classes, finding schema, match rule, metrics
  catercart_ground_truth.md
  notes_ground_truth.md
results/
  v0_repaired.csv, v3.csv, v0s.csv   # results per variant, one row per run
  results.csv    # first batch: V2 on D01-D08 (its D09 rows are invalid)
  d09_fair.csv   # V2 on the whole app, after the node_modules fix
  clean.csv      # false alarms on the clean app
  groq_v0s.csv   # second model
  semgrep.csv    # Semgrep baseline
  traces/        # per-run JSONL traces (generated locally, not committed)
  cache/         # LLM response cache
tests/           # unit tests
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

# 5. Run the agent on one task
python scripts/run_one.py --task D01 --model groq

# 6. Run a batch: every dev task, 3 trials (re-run the same command to resume)
python -m evals.run --split dev --models gemini-lite --trials 3 --variant V0S --out results/my_run.csv

# 7. Optional: the Semgrep baseline, in its own environment (Windows paths)
python -m venv .venv-semgrep
.\.venv-semgrep\Scripts\python.exe -m pip install semgrep
python -m evals.semgrep_baseline --out results/my_semgrep.csv

# 8. Compare two variants from saved results (no model calls)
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
- [ ] Second practice app, to check that the lesson holds beyond CaterCart (next)
- [ ] Full ablation study, including V1 (agent without the verifier)
- [ ] Held-out apps (e.g. OWASP Juice Shop)
- [ ] Streamlit results dashboard
- [ ] Final analysis write-up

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
