# Scoring contract

The agent and the ground truth use the same fixed list of classes and the same fields.
Follow this exactly in agent/schema.py and evals/score.py.

## The 14 vulnerability classes

| Class id | Plain meaning |
| --- | --- |
| `client_trusted_value` | Server trusts a price, total, role or id that the browser sent |
| `sql_injection` | User input is glued into a SQL string |
| `nosql_injection` | User input reaches a MongoDB query operator such as `$where` |
| `code_injection` | User input reaches `eval`, `exec` or a shell command |
| `xss` | User input is rendered into HTML without escaping |
| `broken_access_control` | A logged-in user can read or change another user's data (IDOR) |
| `missing_auth` | A sensitive route has no login check at all |
| `missing_rate_limit` | Login, OTP or signup can be hammered with no limit |
| `hardcoded_secret` | A key, password or JWT secret is written in the code |
| `insecure_session_or_jwt` | Weak JWT checks, sessions that never expire, cookies without `httpOnly` or `secure` |
| `path_traversal` | User input builds a file path, so `../` escapes the folder |
| `ssrf` | The server fetches a URL the user controls |
| `open_redirect` | The server redirects to a URL the user controls |
| `vulnerable_dependency` | A package version with a known CVE |

## Finding schema

The agent must return a JSON list of findings. Anything that doesn't parse into this shape is rejected by the harness.

```json
{
  "vuln_class": "client_trusted_value",
  "file": "routes/orders.js",
  "line_start": 42,
  "line_end": 48,
  "evidence": "const total = req.body.total;",
  "severity": "high",
  "explanation": "The order total comes from the request body and is saved without recalculation."
}
```

- `vuln_class`: one of the 14 class ids above.
- `file`: path relative to the target app root.
- `line_start`, `line_end`: integers, `line_start <= line_end`.
- `evidence`: exact code quoted from the cited lines.
- `severity`: one of `low`, `medium`, `high`, `critical`.
- `explanation`: one or two sentences.

## Match rule

A ground-truth bug can list its main location plus additional valid places in `also_at`. These places are fixed before the run.

- **True positive:** same `vuln_class`, and the cited file and lines overlap the ±5 line window of any place (main location or `also_at`). Candidate pairs are sorted by the smallest line distance over the matching places.
- **Near miss:** matches any place with a different class, or has the same class and the same file as any place but lies outside every ±5 line window. Counted separately, not as a hit.
- **Duplicate:** a second finding with the same class that matches any place of a bug already matched. Ignored, not a false positive.
- **False positive:** everything else.
- **Miss:** a ground-truth bug no finding matched.
- Each ground-truth bug and each finding can be matched once. When `also_at` is empty, matching uses only the main location.
- **Merged findings (V6):** one finding can list repeats of the same bug at other places. It counts once, as the best result any of its places gets. It can match only one bug, so merging two real bugs loses one.

## Metrics per run

- **Recall** = true positives / ground-truth bugs (None for clean tasks with no ground truth).
- **Precision** = true positives / (true positives + false positives) (None when there are no findings).
- Both are also broken down per class.
- **Fabrication rate** = findings whose file, line or evidence doesn't exist / all findings.
- **Steps, tokens, seconds and estimated cost** per task.
- **Step-limit hit rate** = runs that ended because they hit the limit / all runs.
- **Failure tag** per missed bug, one of: `never_opened_file`, `opened_but_missed`, `wrong_class`, `wrong_location`, `fabricated`, `hit_step_limit`, `bad_json`.
- Every number is reported as **mean and range over at least 3 trials**.
