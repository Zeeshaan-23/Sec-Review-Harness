# Decisions

## Step limit (20) and token budget
**Q1:** Why do we need a hard step limit (20) and a token budget? Why not let it run until finished?
**A:** It guarantees the run terminates. Sometimes the agent can keep running without stopping, so this limit gives it an end, and the budget caps the inference cost. Both also become signals to track the step-limit hit rate.

## Tool sandboxing
**Q2:** On the tools: the four tools are locked to one app folder, and the agent can't read anything outside it. Why did we bother? What specifically goes wrong if the agent could read any folder on disk?
**A:** Because `targets/catercart` is the one with the bugs and `targets/catercart-fixed` is the clean version. If the agent could read any folder on disk, it could inspect the fixed version (or ground truth), figure out the answers, and report them directly—which would defeat the purpose of the benchmark.

## Fabricated findings: retry once, then drop
- **Decision:** When a finding cites a file or line that doesn't exist, send it back to the agent once to fix; if it's still wrong, drop it and count it.
- **Why:** One bad citation might just be a slip, so a single retry is fair; but I can't keep trusting it forever. Dropping keeps the score honest.
- **Rejected:** Dropping immediately (too harsh, loses real bugs with a typo'd line) and unlimited retries (wastes quota, can loop).
- **Metric:** `fabrication_rate = fabricated_count / total_findings`. Shows the verifier's value.

## Catch loops by information, not by exact arguments
- Decision: track which line ranges of each file the agent has already read; a new read that overlaps an already-read range by more than half counts as no-progress. Stop after a few in a row.
- Why: the old check only caught identical tool arguments, so the agent looped by shifting start/end a few lines each time and slipped through.
- Result: on D01 this cut a 14-step loop to 6 steps and tokens from 60,708 to 17,680.

## Force the agent to conclude
- Decision: the system prompt now tells the agent to read each in-scope file once, then it MUST call submit_findings (empty list if it finds nothing).
- Why: with the old prompt the agent read the buggy code but never decided to report, so it found 0 bugs.
- Result: it started submitting real findings (found the IDOR and the client-trusted total).

## Keep verified findings no matter how the run ends
- Decision: hold a best_findings list; whenever findings pass verification, save them there, and return that list on every exit path.
- Why: a valid finding was thrown away when the agent later re-read a file and tripped the loop guard, so the run returned empty despite finding real bugs.
- Rejected: tying the returned findings to the stop reason. A good finding shouldn't depend on how the run happened to end.

## Save model answers separately for each trial
- Decision: the trial number is part of the cache key.
- Why: with one shared cache, 3 trials would be the same run copied 3 times, so the range would always look like zero.
- Rejected: turning the cache off. A batch stopped by the daily limit would have to pay for finished steps again.
- Trade-off: a replayed step takes 0 seconds, so I save and report the original time.

## Every bug counts equally in the score
- Decision: for each trial, add up found and missed bugs across all tasks, then calculate recall and precision once. Report the mean and min-max across trials.
- Why: averaging per task would make the only bug in a small task worth as much as all 3 bugs in D01.
- Rejected: averaging each task's recall.
- Trade-off: tasks with more bugs affect the score more.

## Whole-app tasks are scored separately
- Decision: D09 (the whole app) gets its own summary table.
- Why: it contains the same 12 bugs as D01-D08, so mixing them would count every bug twice.
- It also answers a different question: can the agent find bugs without being told which file to look at?

## Run every task more than once
- Decision: at least 3 trials, reported as mean and min-max.
- Why: even at temperature 0, gemini-lite found 1/3 bugs on D01 in one trial and 3/3 in the next. One run can mislead.

## Ask for a final answer before the token budget runs out
- Decision: at 75% of the budget, ask the agent once to submit what it has.
- Why: all 3 whole-app runs were cut off before submitting, so they scored 0/12. That measured the cut-off, not the agent's skill.
- Rejected for now: a bigger budget. It costs more, and a run that still hits the limit would lose everything again.
- Trade-off: files the agent hasn't read yet stay unreviewed, and the final call can go slightly over the budget.

## Show the reviewer only the app's own source files
- Decision: hide dependencies, secrets, databases and lock files. V0 and the agent see exactly the same files.
- Why: node_modules filled the 300-file list, so the agent never saw routes/ or views/. Every earlier D09 score is invalid.
- Lesson: a 0% score can be a harness bug. Check what the agent could see before blaming the model.

## Review the app one file at a time (V3)
- Decision: a fresh, short review for each file, then merge the findings.
- Why: V0 found 89% of the bugs in small tasks but 19% of the same bugs with the whole app in one message.
- Rejected: a bigger token budget (every step sends all earlier files again) and a stronger model (that wouldn't show what my harness adds).
- Trade-off: bugs that span several files are easier to miss, and clean files give more chances for false alarms.