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

## 2026-12-22
### Done
- Added the CaterCart dev tasks.
- The loop now catches repeated reads by overlapping line ranges, and the prompt requires `submit_findings`.
- Verified findings are kept no matter how a run ends.

## 2026-12-23
### Done
- Wrote the README.
- The verifier matches quoted evidence line by line and allows gaps.
- Saved answers are kept per trial. Added rate-limit handling and Gemini tool loops.
- Built the resumable batch runner (`evals/run.py`) and ran the first full dev batch.
- The agent is asked for a final answer near the token budget.

## 2026-12-24
### Done
- Added V0, the single-prompt baseline.
- Repaired invalid JSON escapes in model replies and re-scored V0.
- Added V3, which reviews one file at a time, and saved its results.

### Problems fixed
- `node_modules` filled the 300-file list, so the agent never saw `routes/` or `views/`. Dependencies, secrets and databases are now hidden. Earlier D09 scores are invalid; the fair re-run is `results/d09_fair.csv`.

## 2026-12-25
### Done
- Added V0S, the control for V3. It found 11, 10, 11 of 12 bugs on the whole app for about a quarter of V3's tokens.
- Added D10, a clean app, with its own false alarm table. V0S and V3 raised 0 false alarms in 3 trials each.
- Ran V0S on a second model, Groq gpt-oss-120b: 8, 8, 9 of 12 bugs.
- Added the Semgrep baseline: 3 of 12 bugs, 3 false positives.
- Rewrote the README results and removed the invalid D09 numbers.
- Added `scripts/compare.py`. On the whole app, V0S beats V0; V3 vs V0S is not proven because their recall ranges overlap.
- All 118 pytest tests passing.
- Added `targets/notes-b`, the base version of a second practice app (FastAPI notes), and `scripts/check_notes_app.py`, which exercises its main routes.
- Added `targets/notes-a`: the notes app with 12 planted bugs (NV1-NV12), one commit each. `scripts/check_notes_bugs.py` shows that each one works there and is refused on `notes-b`.
- Added tasks D11-D18 (small), D19 (whole app) and D20 (clean app), and the answer key in `docs/notes_ground_truth.md`. A test checks every line range against the code.
- The runner allows V0, V1 and V2 on `notes-b`, and prints a separate table for each app. `scripts/compare.py` has `notes-scoped` and `D19` groups.
- All 139 pytest tests passing. No model has run on the notes app yet.

### Found
- V0, V1 and V2 put the target folder name in the prompt, so they can't be used on `catercart-fixed`.
- CC1 and CC12 are three lines apart. A reviewer that reports both in one finding gets credit for one.
- V3 stops at 150,000 tokens per run. It used about 136,000 on CaterCart's 20 files, and the notes app has 31, so V3 may stop before it reads `services/` and `templates/`. A run that did says `partial` and lists the files under `unreviewed_files` in its trace summary. Check that list before trusting a V3 score there.

### Next
- Review the DECISIONS entries marked "(to review)".
- Study the 12 bugs in `docs/notes_ground_truth.md`.
- Run V0, V0S and V3 on D19 and D20, unchanged, and check whether splitting by file still wins.
- Run V0 and V3 on Groq, to see whether splitting and the verifier help that model.

## 2026-12-26
### Done
- Ran V0, V0S, V3 and V3L on the notes app. V0S beats V0 again (8 of 12 bugs against 3), and V3L matches V0S on average for six times the tokens.
- Added V4A (OSV lookup), V4B (second search with a checklist) and V4C (checker agent). V4B is the best so far: 10 of 12 bugs in every trial on the notes app.
- Added V4D (second opinion before a deletion). Tested with a fake model only, not scored yet.
- Built `scripts/loop.py` to automate builds and evals, tried it, and went back to copy and paste. It stays in the repo as an option.
- Tried V0S, V4A and V4B on Groq gpt-oss-120b, one trial only: 8, 9 and 11 of 12 bugs with 6, 6 and 14 false positives. One trial is not enough to report as a result.
- All 191 pytest tests passing.

### Found
- V4C deleted 2 real bugs, both with a quote that exists but proves nothing.
- `data/known_vulns.json` contains the planted package versions, so V3's credit for that bug is not fair evidence for tools.
- NV8 (unlimited reset codes) and NV9 (admin check for logged-out visitors) are still missed by every V4 run with Gemini. In the one Groq trial, V4B found NV8.

### Next
- After the Gemini quota resets: finish V4C trial 3 on D09 and D10, then run V4D on D19, D20, D09 and D10.
- Apply the V4D rule, then stop adding features.
- Review the DECISIONS entries marked "(to review)".
- Prepare the held-out apps and run the final version on them once.

## 2026-12-28
### Done
- Finished V4C trial 3 on CaterCart (11, 11, 11).
- Ran V4D on both apps: notes app 10, 10, 10 (2 false positives, 167,749 tokens per run), clean notes app 1, 0, 0, CaterCart 11, 11, 11.
- Applied the V4D rule set before the first run: V4D passed and is the final version. Froze the reviewer until the held-out test is done.
- Updated `README.md`, `DECISIONS.md` and `PROGRESS.md`.

### Found
- V4D kept both real bugs that V4C had deleted.
- Total false alarms on the two notes copies fell from 5 (V4B) to 3 (V4D); not proven because the ranges overlap.
- V4D costs about 2.4 times V4B's tokens, and its second opinion wrongly kept one false alarm that the checker had disproved.
- V4D's first trial on both notes copies is marked `partial`, like V4B's.

### Final test, same day
- Prepared NodeGoat with hints removed, let one bug list several valid places, and committed the answer key before the run.
- Ran V4D, V4B, V0S and V0 once, 3 trials each. V4D: 13, 15, 15 of 18 bugs, with 9, 8, 10 false positives. My guess before the run was 15 or fewer.
- The checker ran out of budget in all 3 trials, so V4D did no better than V4B.
- Checked V4D's 27 false positives by hand: 11 describe a bug in the key at an unlisted place, 4 are unclear, 12 are mistakes.
- Wrote `ANALYSIS.md` and updated `README.md` and `DECISIONS.md`.

### Level 1 reopened, same day
- Decided that Level 1 is not complete yet. The reviewer should cost less, raise fewer false alarms and pass a second unseen test.
- Built and scored V5 on the practice apps. V5F passed the rule: 63 bugs like V4D, 2 false alarms against 3, 23% fewer tokens, and all 73 findings checked.
- Two harness bugs on the way: the model left out finding ids, and then left out verdicts. Named answers and one more request fixed both.
- Built V6, which merges reports of the same bug. Not scored yet, because the daily Gemini limit ran out.
- Added `scripts/review.py`, one command that reviews any folder. It works on the notes app with saved answers. It has not reviewed a new app yet.
- All 235 pytest tests passing.

## Level 1 finish line
Level 1 is complete when every box is ticked.

- [x] A version that finds at least as many bugs as V4D, with no more false alarms, for at most 1.5 times V4B's tokens on the practice apps (V5F)
- [x] One command that reviews any folder
- [ ] V6 scored on the practice apps and on NodeGoat, V5E finished, and one version chosen by the rules in `DECISIONS.md`
- [ ] Reviewer frozen, answer key locked, then one test on a new unseen app (RESTaurant API)
- [ ] The same unseen test with a second AI model
- [ ] README, `ANALYSIS.md` and the Level 1 report updated with the new results
- [ ] I can explain the main decisions without notes

A bad score on the unseen test does not block Level 1. It gets reported as it is, like the first one.

After that comes Level 2: let other people run the reviewer on their own code, with their own API key or a local model.
