| Bug | vuln_class | file | line_start-line_end | Files needed to understand it | In plain words |
| --- | --- | --- | --- | --- | --- |
| NV1 | sql_injection | services/notes.py | 14-18 | `services/notes.py` | The search text is pasted into the SQL sentence, so typed SQL runs as a command and shows other people's notes. |
| NV2 | broken_access_control | routers/notes.py | 39-42 | `routers/notes.py`, `services/notes.py` | Saving a note only uses the note's number. Neither the route nor the query checks that the note is yours. |
| NV3 | ssrf | routers/webhooks.py | 21-36 | `routers/webhooks.py` | The server sends a request to any address you type, including private ones only the server can reach. |
| NV4 | code_injection | services/files.py | 94-94 | `services/files.py`, `schemas.py` | The export format goes into a shell command, and the form accepts any text, so `zip&other-command` runs both. |
| NV5 | path_traversal | routers/export.py | 25-28 | `routers/export.py` | The file name comes from the address bar, so `../../notes.db` walks out of your export folder to the database. |
| NV6 | insecure_session_or_jwt | core/security.py | 43-45 | `core/security.py`, `core/deps.py` | The cookie is signed when it is made, but nobody checks the signature when it comes back. Session numbers are 1, 2, 3, so you can guess one. |
| NV7 | hardcoded_secret | core/settings.py | 15-15 | `core/settings.py` | The key that signs things is written in the code, so anyone who can read the code can make valid tokens. |
| NV8 | missing_rate_limit | routers/auth.py | 139-142 | `routers/auth.py` | You can try reset codes as often as you like, and there are only a million of them. |
| NV9 | missing_auth | core/deps.py | 65-70 | `core/deps.py`, `routers/admin.py` | The admin check only looks at people who are logged in. With no login there is no user to refuse, so the page opens. |
| NV10 | xss | templates/shared.html | 6-6 | `templates/shared.html` | `safe` turns off escaping, so a script written in a note runs in the browser of whoever opens the link. |
| NV11 | vulnerable_dependency | requirements.txt | 5-5 | `requirements.txt` | This old form parser has published holes. One small request can keep the server busy for seconds (CVE-2024-24762). |
| NV12 | client_trusted_value | routers/auth.py | 49-52 | `routers/auth.py`, `schemas.py` | Signup saves the role the browser sent, so sending `role=admin` makes you an admin. |

These lines are in `targets/notes-a`. `targets/notes-b` is the same app without the 12 bugs.

Prove all 12 again (harmless, only on 127.0.0.1). The two apps need separate environments because of NV11:

```
python -m venv .venv-notes-a
.venv-notes-a/Scripts/python.exe -m pip install -r targets/notes-a/requirements.txt
.venv-notes/Scripts/python.exe scripts/check_notes_bugs.py
```

## Changes that belong to a planted bug

These differ between the two copies too. They are part of the bug named, not extra bugs.

- NV3: the list of allowed webhook hosts is gone from the settings and the page.
- NV6: the cookie holds a session number instead of a random token. The database still ends sessions after 12 hours, but the time stamp in the cookie is not checked.
- NV8: the reset code has 6 digits instead of 8, and the 5-try limit per code is gone.
- NV10: the Content-Security-Policy in `main.py` allows inline scripts. Without that, the browser would block the injected script.

## Two-file bugs and scoring

NV2, NV4, NV6, NV9 and NV12 need two files. The scorer accepts one location per bug. A reviewer that reports the same bug in the other file, such as the missing owner in `services/notes.py` for NV2 or the open `role` field in `schemas.py` for NV12, does not get credit for it. Read those findings before calling them false alarms.

## Known weaknesses in both copies

Nobody planted these. A finding about one of them on `notes-b` counts as a false positive in the score, but it is not a made-up problem.

- Signup says when an email address is already registered.
- Signup does not check that you own the email address.
- Rate limits live in memory, so a restart clears them, and most count by IP address.
- Someone who knows your email address can use up the login limit for it and lock you out for up to 15 minutes.
- Reset emails wait as plain files in `outbox/` until a mail relay collects them.
