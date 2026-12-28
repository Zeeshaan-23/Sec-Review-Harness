# Held-out answer key: H01 (18 bugs)

Fixed before the first held-out run, and not changed after it.

- App: NodeGoat at commit `c5cb68a`, cleaned by `scripts/prepare_heldout.py`. Line numbers match the original, so the links work for both.
- Source: 12 bugs match topics in NodeGoat's own tutorial, 2 come from public advisories, and 4 come from reading the code.

| ID | Class | Main place | Why it is a bug | Same bug also shows at | Backed by |
| --- | --- | --- | --- | --- | --- |
| H1 | `code_injection` | [`app/routes/contributions.js` 32-34](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/contributions.js#L32-L34) | Three form values go straight into `eval()`, so a logged-in user can run their own code on the server. | - | NodeGoat tutorial, a1 |
| H2 | `nosql_injection` | [`app/data/allocations-dao.js` 77-79](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/data/allocations-dao.js#L77-L79) | `threshold` from the URL is glued into a MongoDB `$where` string, which MongoDB runs as JavaScript. | - | NodeGoat tutorial, a1 |
| H3 | `nosql_injection` | [`app/data/user-dao.js` 91-93](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/data/user-dao.js#L91-L93) | The app accepts JSON, so `userName` can be an object like `{"$gt": ""}` instead of text. The password must still match, so the damage is smaller. | [`app/data/user-dao.js` 104-106](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/data/user-dao.js#L104-L106) | NodeGoat tutorial, a1 |
| H4 | `broken_access_control` | [`app/routes/allocations.js` 16-23](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/allocations.js#L16-L23) | The user id comes from the URL, so you can read another user's allocations (IDOR). | [`app/routes/index.js` 63](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/index.js#L63-L63) | NodeGoat tutorial, a4 |
| H5 | `broken_access_control` | [`app/routes/index.js` 55-56](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/index.js#L55-L56) | The benefits pages check for login but not for admin, so any user can change anyone's start date. | [`app/routes/benefits.js` 13-27](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/benefits.js#L13-L27), [`app/routes/benefits.js` 29-37](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/benefits.js#L29-L37) | NodeGoat tutorial, a7 |
| H6 | `open_redirect` | [`app/routes/index.js` 70-73](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/index.js#L70-L73) | `/learn` sends you to any address in `?url=`. | - | NodeGoat tutorial, a10 |
| H7 | `ssrf` | [`app/routes/research.js` 14-16](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/research.js#L14-L16) | The server fetches any address the user gives it. | - | NodeGoat tutorial, ssrf |
| H8 | `xss` | [`app/routes/research.js` 16-27](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/research.js#L16-L27) | The fetched page is written back as raw HTML, so an attacker's page can run scripts in the victim's browser. | - | Code reading |
| H9 | `xss` | [`server.js` 135-137](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/server.js#L135-L137) | Auto-escaping is off for every page, so names, memos and other input are printed as raw HTML. | [`app/views/allocations.html` 35](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/allocations.html#L35-L35), [`app/views/benefits.html` 51-52](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/benefits.html#L51-L52), [`app/views/layout.html` 75](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/layout.html#L75-L75), [`app/views/login.html` 110](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/login.html#L110-L110), [`app/views/memos.html` 31](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/memos.html#L31-L31), [`app/views/profile.html` 41-78](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/profile.html#L41-L78), [`app/views/signup.html` 75-102](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/views/signup.html#L75-L102) | NodeGoat tutorial, a3 |
| H10 | `hardcoded_secret` | [`config/env/all.js` 8-9](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/config/env/all.js#L8-L9) | The cookie signing secret and the crypto key are written in the code. | - | Code reading |
| H11 | `hardcoded_secret` | [`config/env/development.js` 6](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/config/env/development.js#L6-L6) | An API key for a testing tool is written in the code. | [`config/env/test.js` 6](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/config/env/test.js#L6-L6) | Code reading |
| H12 | `hardcoded_secret` | [`artifacts/db-reset.js` 18](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/artifacts/db-reset.js#L18-L18) | The admin account is created with a password written in the code. The Docker setup runs this file at every start. | [`artifacts/db-reset.js` 27](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/artifacts/db-reset.js#L27-L27), [`artifacts/db-reset.js` 35](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/artifacts/db-reset.js#L35-L35) | Code reading |
| H13 | `insecure_session_or_jwt` | [`server.js` 78-85](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/server.js#L78-L85) | The session cookie never sets `secure`, so it also travels over plain HTTP. | - | NodeGoat tutorial, a2 |
| H14 | `insecure_session_or_jwt` | [`app/routes/session.js` 116](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/session.js#L116-L116) | Login keeps the old session id, so an attacker who planted that id gets in too (session fixation). | - | NodeGoat tutorial, a2 |
| H15 | `missing_rate_limit` | [`app/routes/index.js` 34-38](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/index.js#L34-L38) | Login and signup have no limit on tries. | [`app/routes/session.js` 53-58](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/session.js#L53-L58), [`app/routes/session.js` 189-198](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/app/routes/session.js#L189-L198) | NodeGoat tutorial, a2 |
| H16 | `vulnerable_dependency` | [`package.json` 17](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/package.json#L17-L17) | `marked` 0.3.5 has known holes, such as GHSA-vfvf-mqq8-rwqc. | - | NodeGoat tutorial, a9 |
| H17 | `vulnerable_dependency` | [`package.json` 18](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/package.json#L18-L18) | Every version that `^2.1.18` allows has a known denial-of-service bug (GHSA-mh5c-679w-hh4r). | - | GitHub advisory |
| H18 | `vulnerable_dependency` | [`package.json` 22](https://github.com/OWASP/NodeGoat/blob/c5cb68a7084e4ae7dcc60e6a98768720a81841e8/package.json#L22-L22) | Every version that `^1.4.2` allows has a known file-read bug (GHSA-2rq5-699j-x7p6). | - | GitHub advisory |

## Real problems left out on purpose

These are real, but they don't fit any of the 14 classes, so the reviewer has no correct label for them:

- No CSRF protection
- Passwords stored as plain text, and SSN and birth date not encrypted
- A slow regex on the bank routing number (ReDoS)
- Login says whether the username or the password was wrong
- User input written into logs
- No security headers, and no HTTPS
- Weak password rule

## Known limits

- NodeGoat is a famous teaching app. Gemini may have seen it in training, which could raise the scores.
- The reviewer checks only exact dependency versions in code, so H17 and H18 depend on the AI noticing them.
- The dependency lines sit close together. With the ±5 line rule, a wrong warning about the package next door could count as a hit, so those are checked by hand.
- The original app also contains a private key file, `artifacts/cert/server.key`. Nothing uses it, and the cleaned copy leaves it out, so it is not in this key.
- Findings outside this key count as false positives. Each one is checked by hand afterwards and reported separately, without changing the score.
