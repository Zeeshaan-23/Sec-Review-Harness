---
title: V4C, a checker agent that tries to disprove each finding
commit_message: Add V4C checker agent
files:
  - agent/check.py
  - agent/deps.py
  - agent/prompts.py
  - evals/run.py
  - tests/test_check.py
  - tests/test_deps.py
evals:
  - ["--split", "dev", "--models", "gemini-lite", "--trials", "3", "--variant", "V4C", "--tasks", "D19,D20", "--out", "results/v4.csv"]
  - ["--split", "dev", "--models", "gemini-lite", "--trials", "3", "--variant", "V4C", "--tasks", "D09,D10", "--out", "results/v4.csv"]
compare:
  - ["--csv", "results/v4.csv", "--model", "gemini-3.5-flash-lite", "--a", "V4B", "--b", "V4C", "--tasks", "D19"]
  - ["--csv", "results/v4.csv", "--model", "gemini-3.5-flash-lite", "--a", "V4B", "--b", "V4C", "--tasks", "D09"]
---
Read agent/deps.py, agent/loop.py, agent/verify.py, agent/tools.py, agent/prompts.py and evals/run.py first.

Add variant V4C: exactly V4B, then a checker agent that tries to disprove each finding.

1. Run V4B first with unchanged requests, so its cached answers are reused. Do not check findings that came from the OSV lookup. Keep those as they are.
2. In agent/prompts.py add CHECKER_SYSTEM_PROMPT with exactly this text:

You are checking one security finding that another reviewer reported. It may be right or wrong.
Try to disprove it. The protection may be in another file, so use the tools to look for it.
Finish by calling submit_verdict with one of these verdicts:
- "false": you found code that proves the finding is wrong. Copy that code exactly as evidence, with its file and line numbers.
- "real": you looked and the finding holds.
- "unsure": anything else.
Never answer "false" because you suspect a protection exists. You must have seen it.

3. In a new file agent/check.py, check each finding in its own conversation. The user message has the finding as JSON, then the numbered file it points to (reuse build_file_user_prompt). Do not include the task id or the target folder name.
4. Tools: list_files, read_file, grep_code and submit_verdict (verdict, reason, file, line_start, line_end, evidence). Do not offer check_dependencies. Reuse the existing tool code in agent/loop.py.
5. Allow at most 5 model requests per finding. On the 5th, offer only submit_verdict.
6. Drop a finding only if the verdict is "false" AND the quoted evidence passes the existing verify() check. In every other case keep it: real, unsure, missing or bad quote, bad reply, or no verdict. Never change a kept finding.
7. Stop checking after 150000 checker tokens in one run. Keep all unchecked findings and mark the run "partial".
8. Let DailyLimitError and other API errors propagate, as in V4B.
9. Add the checker's steps, tokens, latency and cost to the totals. Save checks.json in the trace folder with each finding, verdict, reason, evidence and whether it was kept or dropped.
10. Share code instead of copying it. Do not change the requests or results of any other variant.

Register V4C in evals/run.py. In tests/test_check.py use a fake client, with no internet, to test: false with a valid quote drops the finding; false with an invalid quote keeps it; unsure keeps it; a bad reply keeps it; the 5th request offers only submit_verdict; OSV findings are not checked; the token limit keeps the rest and marks the run partial; totals include the checker; V4B requests are unchanged.
