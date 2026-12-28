# Held-out target versions

## Retirement app (`targets/retirement/`)

- **Source:** [OWASP/NodeGoat](https://github.com/OWASP/NodeGoat)
- **Download URL:** `https://codeload.github.com/OWASP/NodeGoat/zip/c5cb68a7084e4ae7dcc60e6a98768720a81841e8`
- **Commit:** `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`
- **License:** Apache 2.0
- **Preparation script:** `scripts/prepare_heldout.py`
- **Distribution:** `targets/retirement/` is listed in `.gitignore`. The app is downloaded locally by the script and is not republished in this repository.

### What is removed and why

1. **Non-app files and tutorials:** Only the 39 application, config, data, route, view, asset JS, and build files are kept. Any path containing `tutorial` is dropped so the reviewer cannot read walkthroughs or explanations of the bugs.
2. **Comments:** `//` and `/* */` comments in `.js` files (preserving strings, template strings, regex literals, and first-line `#!`) and `<!-- -->` comments in `.html` files are replaced with spaces so every line number stays identical to the original while removing hints.
3. **Hint lines:** Selected lines in `app/routes/index.js`, `package.json`, `app/views/login.html`, `app/views/layout.html`, and `app/views/signup.html` are blanked (without deleting them) to remove remaining references that would give away the app or its planted bugs.
4. **Identifying names:** `"owasp-nodejs-goat"`, `"nodegoat"`, and `"node goat"` (case-insensitive) are replaced with `"retirement"`, and checks fail if `"goat"`, `"owasp"`, `"vuln"`, `"insecure"`, or `"fix for"` remains in any file.
