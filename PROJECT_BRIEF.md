# Project brief: secreview-agent

I am building, by hand and to learn, a web-app security review agent in Python 3.12.
It reads the source code of small, intentionally vulnerable web apps and reports
security bugs as structured JSON findings. A separate eval harness scores those
findings against ground truth (precision, recall, fabrication rate, steps, cost).

Rules for you (the coding assistant):
- No agent frameworks (no LangChain, LlamaIndex, CrewAI, AutoGen). I write the loop myself.
- Keep code small and readable. Prefer the standard library. Add type hints and docstrings.
- Every module gets pytest tests in tests/.
- Before writing code, give me a short plan (max 8 bullets) and wait for my OK.
- After writing code, explain each file in plain language, as if teaching a 3rd-year student.
- Never send code to any service except the configured LLM providers.
- The agent only reads files inside targets/. It never runs, edits or network-scans targets.
- Free tiers only: Gemini API, Groq, local Ollama. Keys come from .env, never hardcoded.

The finding schema, the 14 vulnerability classes and the match rule are in
docs/SCORING.md. Follow them exactly.