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
## Repeat Detection failing to find bugs: shift from re-reading to seeing if same line range was already read through.
- **Decision:** We shift from just moving the start/end by a few lines on re reading to checking if the same line range was already read through and using that to decide whether to continue or not.
- **Why:** because rereading over the same space wont give us an answer because it will essentially be returning the same response and the agent might get stuck looping forever but the limit stops that part. 