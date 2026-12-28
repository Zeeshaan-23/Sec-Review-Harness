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

## Test the split on its own (V0S)
- Decision: add a control that sends each file in one plain call, with no tools and no verifier, then merges the findings.
- Why: V3 changed several things at once: small context, tools and the verifier. I couldn't tell which one helped.
- Result (whole app, 12 bugs, 3 trials): V0S found 11, 10, 11 with 31,433 tokens per run. V3 found 9, 9, 12 with 136,350. V0, with everything in one message, found 3, 4, 2.
- Second model (Groq gpt-oss-120b, V0S only): 8, 8, 9 bugs, no false positives, but 27.4% of findings failed the quote check. Gemini had 2.8%. The verifier may matter more for this model, and I have not tested that.
- What it means: splitting by file gives the gain. On this app, tools and the verifier have not shown a benefit yet.
- Rejected: reporting V3's gain as proof that the agent works.
- Trade-off: V0S sees one file at a time, so a bug that needs two files to understand can be missed. This app may not test that enough.

## Fix broken JSON instead of losing the whole reply (to review)
- Decision: if a reply isn't valid JSON, double the invalid backslashes inside strings and parse it once more.
- Why: code quotes contain backslashes that JSON doesn't allow. One bad character threw away every finding in the reply.
- Result: the same saved V0 answers went from 10, 10, 12 to 11, 11, 12 bugs on D01-D08, and D09 trial 3 went from 0 to 2. The V3 entry quotes 89% and 19% from before this repair; after it they are 94% and 25%.
- Rejected: scoring those replies as zero. That measures the formatting, not the review.
- Trade-off: only this one mistake is repaired. Any other broken JSON still counts as `bad_json`.

## Test on an app with no planted bugs (D10) (to review)
- Decision: D10 reviews the clean CaterCart copy. Every finding is a false positive, and the result gets its own table: false positives per run.
- Why: every other task has a bug in it, so a reviewer that always shouts "bug" would look good.
- Result: V0S and V3 both raised 0 false alarms in 3 trials each. One file in one V3 run was cut off by the token limit.
- Rejected: mixing D10 into recall or precision. Recall has no meaning when there is nothing to find.
- Trade-off: "clean" means I planted nothing. A finding could still be a real weakness, so I read each one before calling it a false alarm.

## Don't let the folder name give away the answer (to review)
- Decision: the runner skips V0, V1 and V2 on clean tasks.
- Why: their prompt contains the target folder, and `catercart-fixed` tells the model the app is clean. V3 and V0S only send file paths inside the app.
- Rejected: changing those prompts. That would make every saved V0 and V2 result out of date.
- Trade-off: there is no false alarm number for V0 or V2 until the clean app has a neutral folder name.

## Compare against a normal scanner (Semgrep) (to review)
- Decision: run Semgrep on the same files, turn its results into the same finding format, and score them with the same scorer.
- Why: if a free scanner finds the same bugs, the LLM isn't adding much.
- Result: Semgrep found 3 of the 12 bugs (the unsafe JWT decode, the XSS and the path traversal) with 3 false positives. On the clean app it raised the same 3 false positives. One of the 3 is a CSRF reminder that fits none of my classes.
- Keeping it fair: I mapped rules to my 14 classes by their general CWE meaning, and committed the map before the first scan.
- Rejected: installing it in the project's venv, where its packages could clash with mine. It has its own `.venv-semgrep`.
- Trade-off: a result that fits none of my classes counts as a false positive, even if the advice is reasonable. I report how many there were.

## Build a second practice app (notes)
- Decision: test the reviewers on a second app in another language: FastAPI and SQLite, with 12 planted bugs in `notes-a` and none in `notes-b`. I chose to have the bugs planted for me.
- Why: V0S won on one Node app. That could be luck, or something about that app.
- Neutral names (to review): `notes-a` and `notes-b` don't say which one is clean, so V0, V1 and V2 can run on the clean copy too. `catercart-fixed` is still skipped.
- Bugs that need two files (to review): NV2, NV4, NV6, NV9 and NV12 can only be confirmed by reading a second file. CaterCart may not have tested that enough, and it is where a reviewer that sees one file at a time should struggle.
- No tuning first (to review): V0, V0S and V3 run on the new app with the same prompts and settings as before. Changing them after seeing the bugs would make the result look better than it is.
- Separate results (to review): CaterCart and notes never share a table. Pooling them could hide a reviewer that is good on one app and bad on the other.
- Rejected (to review): bugs written in the comments or in names like `unsafe_search`. That tests reading, not reviewing.
- Trade-off: it is still an app made for this project, so it is weaker proof than outside code. The scorer accepts one location per bug, so a two-file bug reported in the other file gets no credit.

## Ask a real database about old packages (V4A) (to review)
- Decision: plain code looks up every exactly pinned package in the public OSV database. The replies are saved in `data/osv_snapshot.json`, so results are repeatable.
- Why: V3 got this bug from a small local list that contains the versions I planted. That is like giving it the answer.
- Result: notes app 8, 8, 8 to 9, 9, 9 bugs, for no extra tokens. One vague false alarm about FastAPI also went away.
- Rejected: letting the model judge versions from memory.
- Trade-off: version ranges such as `^4.21.2` are skipped, not proven safe. If a lookup fails, the run stops instead of calling the package safe.

## Search a second time with a checklist (V4B)
- Decision: read each file again with a prompt that goes through all 14 bug classes, and build this before the checker.
- Why: a missed bug is worse than a false alarm. V4A missed three bugs in every trial, although the main code for each was in one file the model had already read.
- Result: notes app 9, 9, 9 to 10, 10, 10 bugs, at 2.4 times the tokens. CaterCart went from 11, 10, 11 to 11, 11, 11, which is not proven.
- Keeping it fair (to review): the prompt gives no hint about the missed bugs. If I reword it after seeing scores, it gets a new variant name.

## Let a checker delete findings, but only with a quote (V4C)
- Decision: a checker agent tries to disprove each finding. If it isn't sure, the finding stays. It may delete one only if its quoted proof exists in the code.
- Why: a missed bug is worse than a false alarm, so doubt must favour keeping the finding.
- Result so far (10 of 12 runs): no false alarms on the clean notes app, but 8, 10, 10 bugs on the buggy one. It deleted 5 findings: 3 mistakes and 2 real bugs.
- Lesson: checking that a quote exists doesn't check that it proves the point.
- Rejected (to review): Groq as the checker. Its free tier allows too few requests a day.

## Ask for a second opinion before deleting (V4D)
- Decision: a fresh reviewer must describe the attack and name the step where the quoted code stops it. Anything but a clear "agree" keeps the finding.
- Why: both real bugs lost in V4C had a genuine quote and wrong reasoning.
- Rejected: only labelling doubtful findings, and removing the checker.
- Rule set before the first run: V4D stays only if it finds at least as many bugs as V4B in every trial on D19 and D09. Otherwise V4B is final.
- Result: V4D passed the rule and is the final version. Notes app 10, 10, 10 (2 false positives, 167,749 tokens per run); clean notes app 1, 0, 0; CaterCart 11, 11, 11. Total false alarms on the two notes copies fell from 5 (V4B) to 3 (V4D), which is not proven because the ranges overlap. It kept both real bugs that V4C deleted, and wrongly kept one false alarm that the checker had disproved.
- Cost and reason: it costs about 2.4 times V4B's tokens (167,749 vs 71,030). Kept anyway because a false alarm costs a person's time to check.
- Status: the reviewer is now frozen until the held-out test is done.
- Trade-off (to review): I wrote this prompt after seeing how V4C failed, so a good score on these two apps is weak proof. The held-out apps are the real test.

## Let one ground-truth bug list several valid places (`also_at`)
- Decision: allow a ground-truth bug to list additional valid file/line places in `also_at`. Matching checks the main location plus all `also_at` places, fixed before the held-out run.
- Why: I chose this before the held-out run because one root cause can show up in several files.
- Cost: a hit is slightly easier than on the dev apps.

## Run the final test once and report it unchanged
- Decision: one held-out app (NodeGoat), an answer key committed before the first scored run, 3 trials for V4D, V4B, V0S and V0, and no changes afterwards.
- Why: the practice apps were used to improve the reviewer, so only an unseen app gives a fair score.
- Result: V4D found 13, 15, 15 of 18 bugs with 9, 8, 10 false positives. V4B found the same number for less than half the tokens.
- What I accept: on this app the checker and second opinion were not worth their cost. The checker's budget ran out in every trial. V4D stays the final version, because the choice was made before the test.
- Rejected: raising the budget and running NodeGoat again. That would tune the reviewer on the exam.

## Reopen Level 1 for a cheaper checker with fewer false alarms (V5)
- Decision: Level 1 stays open until the reviewer raises fewer false alarms and uses fewer tokens. The NodeGoat result above stays as it is.
- What changes: V5A checks findings in groups, so the same files are not sent again for each finding, and its token budget grows with the number of findings. V5B is V5A plus an app map: plain code lists the routes and the login checks that run before them, and the checker can quote from it.
- What stays: a finding is crossed off only with a real quote and a second opinion that agrees.
- Rule set before any V5 score, on D09, D10, D19 and D20 with 3 trials each. V5 must (1) find at least as many bugs as V4D in every trial, (2) raise no more false alarms than V4D in total, (3) use at most 1.5 times V4B's tokens, and (4) check every finding. If both versions pass, the one with fewer false alarms wins, and a tie goes to the one with fewer tokens.
- Limit: V4D already has few false alarms on the practice apps, so they can show that V5 is cheaper and misses nothing, but not much about false alarms. That needs an app where V4D made many mistakes.
- First scores (practice apps): V5A and V5B found the same bugs as V4D for 1.3 times V4B's tokens, but both failed point 4. The model often left out the finding's id, so 27 and 43 of 73 verdicts could not be used. It also wrote "false" while explaining that a bug was real.
- Fix, tested as new variants with the same rule: V5C (no map) and V5D (with map) give every finding its own named answer (F1, F2), ask again for a missing one, and use the word "disproved" instead of "false". Older V5 versions are not kept in the code, but their scores stay in `results/v5.csv` and their code is in the commit history.
- Second scores: V5C and V5D lost far fewer verdicts (8 and 16 of 73), but still failed point 4, and V5C raised 4 false alarms against V4D's 3. Sometimes the model wrote a reason but no verdict, and once per version the second opinion came back as plain text.
- Second fix, tested as V5E (no map) and V5F (with map): an answer counts only if it has a valid verdict, and both the checker and the second opinion get one more request when an answer is missing. The main prompts and the rule are unchanged.
- Third scores: V5F passed all four points (63 bugs like V4D, 2 false alarms against 3, 1.40 times V4B's tokens, 73 of 73 findings checked). V5E is not finished, because the daily request limit ran out.

## Use NodeGoat as a practice app from now on
- Decision: I reuse NodeGoat to work on false alarms. The final-test score above stays as it is. New NodeGoat scores are practice scores in their own file.
- Why: the first two practice apps raise 0 to 2 false alarms per run, too few to show an improvement. NodeGoat raised 8 to 10.
- What I accept: NodeGoat can never be an unseen test again, and we may tune towards it.

## Merge reports of the same bug (V6)
- Decision: after checking, one request groups reports that a single code change would fix. The report shows one bug with all its places. Nothing is deleted.
- Why: 11 of V4D's 27 NodeGoat false alarms were known bugs reported at another place.
- Safety: code allows a merge only for the same class, or for overlapping lines in the same file. In scoring, a merged finding can match only one bug, so merging two real bugs loses one.
- Rule set before any V6 score: on D09, D10, D19 and D20, V6 must find at least as many bugs as the V5 version it builds on in every trial. On NodeGoat practice, it must find at least as many as V4D in every trial, raise fewer false alarms in total, and use at most 1.5 times V4B's tokens.

## Use the RESTaurant API as the last unseen test
- Decision: the last test is Damn Vulnerable RESTaurant (Python, FastAPI). The reviewer is frozen first, then the app is read and the answer key locked, then it runs once with 3 trials.
- Why: it differs from NodeGoat in language and style, so a good score is stronger evidence.
- Limit: it is a public practice app, so a model may have seen it in training. It has no web pages.
