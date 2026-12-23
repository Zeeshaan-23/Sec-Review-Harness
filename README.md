# Sec-Review-Harness

**An LLM security-review agent, built from scratch — and a custom benchmark that measures how good it actually is.**

This project answers a simple question with real numbers: *can a large language model act as an automated web-app security reviewer, and how reliably?* Instead of wiring an LLM to a prompt and eyeballing the output, it treats the agent as a system to be **measured** — scored on precision, recall, hallucination rate, cost, and latency against apps with a known set of planted bugs.

> **Status:** active work-in-progress (~40% complete). The full agent engine is built and running; the large-scale evaluation, baselines, and dashboard are in progress. See the [Roadmap](#roadmap).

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
- **Token budget** — caps cost per run.
- **No-progress detection** — stops the agent when it keeps re-reading the same code instead of progressing (detected by overlapping already-read line ranges, not just identical tool calls).

**Hallucination defense (the citation verifier)**
Every reported bug is checked against the real file: does the cited file exist? Is the line range valid? Does the quoted evidence actually appear there? A finding that fails gets **one retry, then is dropped and counted** — producing a measurable **fabrication rate**. The source on disk is ground truth the model cannot fake.

**Sandbox (evaluation integrity)**
The tools are locked to a single app folder, so the agent cannot read the "fixed" reference copy or the answer key and cheat its way to a perfect score.

**Multi-provider LLM client**
One interface over **Gemini** (commercial, via the Google Gen AI SDK) and **Groq `gpt-oss-120b`** (open-weight, via an OpenAI-compatible API), with a **disk response cache** (protects free-tier quota) and **exponential-backoff retries**. Every call tracks tokens, latency, and estimated cost. Swapping models is a single command-line flag.

**Traceability**
Every run writes a step-by-step **JSONL trace** (model text, tool calls, tool results, tokens, latency) for debugging and analysis.

---

## The evaluation harness

This is the centerpiece.

- **Ground-truth benchmark:** deliberately-vulnerable practice apps (an Express/SQLite ordering app with 12 planted bugs; more planned), each bug labeled with its class, file, and line range.
- **14 vulnerability classes:** SQL injection, broken access control / IDOR, XSS, path traversal, hardcoded secrets, client-trusted values, missing auth, insecure session/JWT, open redirect, missing rate limit, vulnerable dependency, and more.
- **Scorer with a defined match rule:** a finding matches a bug when the vuln class is the same, the file is the same, and the lines overlap within a tolerance. Matching is **1-to-1** (closest-by-line wins), so two nearby bugs can't both be "found" by one vague finding.
- **Honest metrics:** precision, recall, fabrication rate, near-miss, duplicates, and step-limit hit rate, plus latency and cost. Once the batch runner lands, every number will be reported as **mean + range over at least 3 trials**, because LLMs are non-deterministic.
- **Dev vs. held-out split:** the harness is tuned on "dev" apps, and final numbers will be reported on **unseen "held-out" apps** (planned) — a deliberate guard against overfitting the tool to its own test set.
- **Planned baselines & ablations:** a raw single-prompt model ("V0", no agent loop) and **Semgrep** (a standard static analyzer) as comparison points, plus measured before/after for each harness improvement.

---

## Results so far

Early live runs against the ordering app already demonstrate the harness doing its job — surfacing real agent failure modes, each **diagnosed from traces and fixed**. These are single development runs on one task (D01), not benchmark scores:

| Change | Problem | Fix | Observed effect |
| --- | --- | --- | --- |
| Loop guard | Agent looped, dodging the repeat check by shifting line ranges | Detect overlapping already-read ranges | 14 steps -> 6 steps; **tokens 60,708 -> 17,680 (~71% less waste)** |
| Prompt | Agent read buggy code but never reported | Force a `submit_findings` call | Began producing real findings |
| Result handling | A verified-good finding was discarded on an unrelated stop | Keep best findings across every exit path | First true positive (an IDOR bug) correctly retained |

A current, honest limitation (documented, not hidden): the strict citation check can reject a *real* bug when the model's quote leaves out a line of code, even just a closing brace — a false negative under study. Debugging the eval itself is part of the work.

---

## Tech stack

- **Python 3.14**, `pydantic` (schemas), `PyYAML` (task files), `pytest` (70 passing tests), **Streamlit** (dashboard, planned).
- **LLMs:** Gemini + Groq `gpt-oss-120b` behind a unified, cached, retrying client.
- **Target app under review:** Node/Express + SQLite + EJS.
- **Baseline tool:** Semgrep (planned).

---

## Repository layout

```
agent/
  schema.py      # Finding / Task / vuln-class schemas (pydantic)
  tools.py       # read-only code tools + Sandbox (scope enforcement)
  llm.py         # multi-provider client: cache, retries, cost/latency
  prompts.py     # system prompt + submit_findings spec
  loop.py        # the agent loop + guards + JSONL traces
  verify.py      # citation verifier (anti-hallucination)
evals/
  score.py       # scorer + match rule + metrics
  run.py         # batch eval runner (placeholder)
  baselines.py   # baseline comparisons (placeholder)
scripts/
  run_one.py     # run a single task against one model
tasks/
  dev/           # dev-split task files (YAML)
targets/
  catercart/         # deliberately-vulnerable practice app (12 bugs)
  catercart-fixed/   # clean reference copy (never exposed to the agent)
data/
  known_vulns.json   # known-vulnerable package versions
dashboard/
  app.py         # Streamlit dashboard (placeholder)
docs/
  SCORING.md             # vuln classes, finding schema, match rule, metrics
  catercart_ground_truth.md
results/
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
```

---

## Roadmap

- [x] Project scaffold, schemas, scorer, tools + sandbox
- [x] Multi-provider LLM client (cache, retries, cost/latency)
- [x] Agent loop with guards + citation verifier (70 tests)
- [x] Vulnerable target app with 12 labeled bugs + first live runs
- [ ] Batch eval runner (tasks x models x trials)
- [ ] Baselines: raw single-prompt model + Semgrep
- [ ] Ablation study (measure each harness improvement)
- [ ] Second target app + held-out apps (e.g. OWASP Juice Shop)
- [ ] Streamlit results dashboard
- [ ] Final analysis write-up

---

## Design decisions

Key engineering choices are recorded in [`DECISIONS.md`](DECISIONS.md) — what was chosen, why, and what was rejected. A few examples:
- **Step limit + token budget:** guarantee termination and cap cost; both double as failure signals.
- **Sandbox:** keeps the benchmark honest by preventing the agent from reading the fixed copy.
- **Retry-once-then-drop** on failed citations: forgive a slip, but never trust an unverifiable finding.

---

## Safety & scope

The apps under `targets/` are **intentionally insecure** and exist only as test fixtures for this benchmark. **Do not deploy them, expose them to a network, or reuse their code.** This project is for authorized security research and education on applications the author owns.
