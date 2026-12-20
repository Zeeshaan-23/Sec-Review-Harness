Q1: why do we need a hard step limit(20) ans a token budget? why not let it run until finished?
A: It is to guarantee the run terminates, sometimes the agent can keep running without stopping so this limit gives it an end, the budget gives a cap to the inference cost. and all these become the signals to track the step-limit hit rate.

Q2: on the tools. Your four tools are locked to one app folder, and the agent can't read anything outside it. Why did we bother? What specifically goes wrong if the agent could read any folder on disk?
A: because catercart is the one with the bugs and the catercart-fixed is the clean version. if the agent could read any folders on the disk then it would get to know the answers and report them to me directly which would defeat the purpose of all this

## Fabricated findings: retry once, then drop
- Decision: when a finding cites a file or line that doesn't exist, send it back to the agent once to fix; if it's still wrong, drop it and count it.
- Why: one bad citation might just be a slip, so a single retry is fair; but I can't keep trusting it forever. Dropping keeps the score honest.
- Rejected: dropping immediately (too harsh, loses real bugs with a typo'd line) and unlimited retries (wastes quota, can loop).
- Metric: fabrication rate = made-up findings / total findings. Shows the verifier's value.