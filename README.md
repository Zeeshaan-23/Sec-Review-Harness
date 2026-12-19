# secreview-agent

A hand-built Python 3.12 security review agent that inspects vulnerable web-app source code and reports structured JSON findings, scored by an evaluation harness.

## Setup (Windows PowerShell)

1. Create and activate a virtual environment:
   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. Configure environment variables:
   ```powershell
   Copy-Item .env.example .env
   ```
   Fill in `GEMINI_API_KEY`, `GROQ_API_KEY`, and/or `OLLAMA_MODEL` in `.env`.
4. Run the smoke tests:
   ```powershell
   pytest
   ```
