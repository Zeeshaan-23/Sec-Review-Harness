# Progress log

## 2026-12-19
### Done
- Phase 0: project skeleton, venv, keys in .env (Gemini + Groq), first commit.
- Decided: no Ollama, no Cerebras, no OpenRouter. Models = Gemini, Gemini Flash-Lite, Groq gpt-oss-120b.
- Phase 1a started: Antigravity refused to plant bugs, so it built a safe CaterCart app. I will plant the 12 bugs by hand.

### Problems fixed
- npm install failed: better-sqlite3 had no prebuilt binary for Node 24. Fix: npm install better-sqlite3@latest.
- Forms broke over http: helmet's upgrade-insecure-requests sent forms to https. Fix: turned it off for local dev only.
- Login gave 403 "Invalid request origin": helmet's Referrer-Policy no-referrer makes the browser send Origin: null, and checkSameOrigin rejects null. Fix: referrerPolicy "same-origin".
- Admin password unknown: seed password was blank. Fix: set SEED_ADMIN_PASSWORD and JWT_SECRET in targets/catercart/.env and deleted catercart.db.

### Next
- Check login works as admin and as a customer.
- Freeze the safe app as targets/catercart-fixed.
- Plant bugs CC1 to CC12 in targets/catercart, one commit each.

## 2026-12-20
### Done
- Planted bugs CC1 to CC12 in `targets/catercart` (one commit each) and recorded ground truth for all 12.
- Built `agent/schema.py` (Pydantic schemas for findings/tasks, YAML task loader, and JSON output parser) + `tests/test_schema.py`.
- Built `evals/score.py` (precision/recall/match scoring engine per `docs/SCORING.md`) + `tests/test_score.py`.
- Built `agent/tools.py` (sandboxed read-only tools: `list_files`, `read_file`, `grep_code`, `check_dependencies`) + `tests/test_tools.py`.
- Built `agent/llm.py` (Gemini + Groq client with disk caching, exponential backoff retries, and cost estimation) + `tests/test_llm.py`.
- Built `agent/prompts.py` and `agent/loop.py` (execution loop with step/token budgets, repeat detection, bad-JSON retry, and JSONL tracing) + `tests/test_loop.py`.
- Built `agent/verify.py` (citation verifier checking `file_exists`, `line_range`, and whitespace-normalized `evidence_match` within ±3 lines) and wired one-shot retry-then-drop plus `fabricated_count`/`fabrication_rate` into `agent/loop.py` + `tests/test_verify.py`.
- All 66 pytest tests passing.

### Next
- Wire `evals/run.py` and `evals/baselines.py` to run end-to-end evals on CaterCart.
- Run baseline comparisons across configured models and inspect traces/scores.