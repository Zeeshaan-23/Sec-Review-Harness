---
title: Make the build loop easy to read
commit_message: Make the build loop easier to read
files:
  - scripts/loop.py
  - tests/test_loop_script.py
  - requirements.txt
evals: []
---
Read scripts/loop.py and tests/test_loop_script.py first.

Make the script's screen output short, clear and pleasant. Do not change what the script does to git, agy, pytest or the evals.

1. Add rich to requirements.txt and use it for output. If rich is not installed, fall back to plain text and keep working.
2. Before each stage, print one heading with its number and name, such as "Step 2 of 7: Plan".
3. Render the plan as formatted Markdown. Show file links as short names, not full file:/// addresses.
4. Do not print the whole diff. Print a small table with each changed file, lines added and lines removed, counting new files too. Under it, print the path of the saved diff file.
5. For pytest, print one line when all tests pass, such as "171 tests passed". When tests fail, print the full output.
6. Hide agy's usage text and stderr when agy succeeds, but save them in results/loop/NAME/agy.log. When agy fails, print them.
7. Make each question stand out in its own panel, and say which answers are allowed. Show the quiz answer and explanation in a separate panel.
8. For go/change/stop and yes/no questions, ignore case and spaces. Accept g, c, s, y and n. If the answer is not recognised, ask again. Never treat an unknown answer as yes, and never treat it as no.
9. During evals, print one short line per finished run, with ordinary words for found, missed and false alarms. Keep the full output in the log file. Always show errors and the daily limit wait time.
10. End with a panel that says what finished, where the report is, and the one next step.
11. Never print text from agy, tests or evals as rich markup, because square brackets in it could break the output.

Keep run_loop testable with the fake input and print functions. Update existing tests for the new output, and add tests for: an unknown yes/no answer asks again, y commits, n does not commit, the diff is not printed, a failed pytest prints its full output, and the script works without rich.
