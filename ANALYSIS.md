# Analysis: what the final test showed

**In one line:** the reviewer found 13, 15 and 15 of 18 known bugs in an app it was never tuned on, but its checker didn't scale, so it raised 8 to 10 unmatched findings per run.

## The test

- App: [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) at one fixed commit. Comments, tutorials and other hints were removed, and line numbers were kept.
- The answer key has 18 bugs. It was committed (`6d34c49`) before the first scored run.
- The reviewer was frozen before the test, and the test was run once: 3 trials per version, Gemini 3.5 Flash-Lite.

| Version | Bugs found, of 18 | Recall, mean | False positives per run | Tokens per run |
| --- | --- | --- | --- | --- |
| V0: whole app in one prompt | 7, 4, 4 | 0.278 | 0, 0, 0 | 33,086 |
| V0S: one prompt per file | 11, 12, 12 | 0.648 | 1, 2, 3 | 52,550 |
| V4B: adds a package lookup and a second search | 13, 15, 15 | 0.796 | 9, 8, 11 | 119,168 |
| **V4D (final)**: adds a checker and a second opinion | **13, 15, 15** | **0.796** | **9, 8, 10** | 275,549 |

## Three findings

**1. Reviewing one file at a time is still the biggest gain.** V0S found 11 or 12 bugs and V0 found 4 to 7, with the same instructions. The ranges don't overlap. The second search added more: 13 to 15, again with no overlap. Both lessons came from the practice apps, and both held on this one.

**2. The checker didn't scale.** V4D found the same number of bugs as V4B in every trial, with almost the same false positives, for 2.3 times the tokens. The checker has a fixed budget of 150,000 tokens. This app produced 39 to 47 findings per run, and the budget ran out in all three trials. The checker looked at only 15 of 39, 17 of 43 and 16 of 47 findings. The rest were kept unchecked, as designed.

**3. Two AI opinions can share the same mistake.** In every trial the checker crossed off the XSS in `app/views/memos.html`, because the Markdown library runs with `sanitize: true`. The second opinion agreed. But that library version, `marked` 0.3.5, has public advisories for getting around its sanitizer. The score didn't change, because the same root cause was found in other files. It still shows that a second opinion from the same model is not independent proof.

## Practice apps against the final test (V4D)

| App | Recall | False positives per run |
| --- | --- | --- |
| Notes (practice) | 0.833 | 2, 0, 0 |
| CaterCart (practice) | 0.917 | 0, 0, 0 |
| **NodeGoat (final test)** | **0.796** | **9, 8, 10** |

Recall dropped a little. False positives rose a lot. Practice scores alone would have hidden that.

## The 27 false positives, checked by hand

This check was done after the run by reading the code. It does **not** change the score.

| What they were | Count |
| --- | --- |
| A bug that is in the answer key, reported at a place the key doesn't list | 11 |
| Unclear: every user can see every memo, which looks intended | 4 |
| Mistakes | 12 |

- The 11 include 4 about the error page, which prints errors without escaping. That one looks exploitable, but it was not tested.
- Most of the 12 mistakes come from seeing one file at a time. For example, the reviewer said the memo page has no login check, but the check is in `app/routes/index.js`.

So reviewing one file at a time gives the biggest gain and also causes a common kind of false alarm.

## What it missed

- **H14, session fixation:** login keeps the old session id. No version found it.
- **H17, the old `mongodb` package:** it uses a version range, and the package lookup checks only exact versions.
- **H5, missing admin check,** found in 1 of 3 trials, and **H18, the old `swig` package,** also in 1 of 3. That H18 finding named the right package but described the wrong hole.

## Limits

- One app and one model. This is not proof that the reviewer works everywhere.
- NodeGoat is a famous teaching app. The model may have seen it in training, which could raise the scores.
- The answer key was written for this project. Of its 18 bugs, 12 match topics in NodeGoat's tutorial, 2 come from public advisories and 4 come from reading the code.
- V0S gets credit for H17 in all three trials, but its finding was about the package on the next line, `needle`. The ±5 line rule accepted it. Without that, V0S would have 10, 11 and 11.

## What I would build next

1. Give the checker a budget that grows with the number of findings, and let it start with the most doubtful ones.
2. Show each file's review which login checks apply to its routes, to cut the most common mistake.
3. Use a different model for the second opinion.
4. Check version ranges, not only exact versions.

Any of these changes needs a **new** unseen app for a fair score. NodeGoat can't be used as a final test again.
