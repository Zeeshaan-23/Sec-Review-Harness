---
title: V4B evaluations on D19, D20, D09, D10 and V3 on D20
commit_message: Run V4B evals
files: []
evals:
  - ["--split", "dev", "--models", "gemini-lite", "--trials", "3", "--variant", "V4B", "--tasks", "D19,D20,D09,D10", "--out", "results/v4.csv"]
  - ["--split", "dev", "--models", "gemini-lite", "--trials", "3", "--variant", "V3", "--tasks", "D20", "--out", "results/notes.csv"]
compare:
  - ["--csv", "results/v4.csv", "--model", "gemini-3.5-flash-lite", "--a", "V4A", "--b", "V4B", "--tasks", "D19"]
  - ["--csv", "results/v4.csv", "--model", "gemini-3.5-flash-lite", "--a", "V4A", "--b", "V4B", "--tasks", "D09"]
---
