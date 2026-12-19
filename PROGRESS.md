# Progress log

## 2026-12-19
### Done
- Phase 0: project skeleton, venv, keys in .env (Gemini + Groq), first commit.
- Decided: no Ollama, no Cerebras, no OpenRouter. Models = Gemini, Gemini Flash-Lite, Groq gpt-oss-120b.
- Phase 1a started: Antigravity refused to plant bugs, so it built a safe CaterCart app. I will plant the 12 bugs by hand.

### Problems fixed
- npm install failed: better-sqlite3 had no prebuilt binary for Node 24. Fix: npm install better-sqlite3@latest.
- Forms broke over http: helmet's upgrade-insecure-requests sent forms to https. Fix: turned it off for local dev only.
- Login gave 403 "Invalid request origin": helmet's Referrer-Policy no-referrer makes the browser send Origin: null, and checkSameOrigin rejects null. Fix: referrerPolicy "same-origin".
- Admin password unknown: seed password was blank. Fix: set SEED_ADMIN_PASSWORD and JWT_SECRET in targets/catercart/.env and deleted catercart.db.

### Next
- Check login works as admin and as a customer.
- Freeze the safe app as targets/catercart-fixed.
- Plant bugs CC1 to CC12 in targets/catercart, one commit each.