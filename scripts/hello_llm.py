"""Smoke script that asks each configured provider to say hi and call one fake tool."""

from __future__ import annotations

from pathlib import Path
import sys

# Ensure project root is on sys.path when running `python scripts/hello_llm.py`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.llm import load_configured_clients  # noqa: E402

FAKE_TOOLS = [
    {
        "name": "ping_service",
        "description": "Send a greeting to a target service.",
        "parameters": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Name of the service to ping.",
                }
            },
            "required": ["target"],
        },
    }
]

MESSAGES = [
    {
        "role": "user",
        "content": "Say hi in one short sentence, and call the ping_service tool with target='scanner'.",
    }
]


def main() -> None:
    """Call every provider with a configured API key and print its response."""
    clients = load_configured_clients()
    if not clients:
        print("No providers configured. Add API keys to .env and try again.")
        return

    for name, client in clients.items():
        print(f"\n=== Provider: {name} ({client.model}) ===")
        try:
            resp = client.chat(MESSAGES, tools=FAKE_TOOLS, temperature=0.0)
        except Exception as exc:
            print(f"Error calling {name}: {exc}")
            continue

        print(f"text: {resp.text!r}")
        print(f"tool_calls: {resp.tool_calls}")
        print(
            f"tokens: in={resp.input_tokens}, out={resp.output_tokens} | "
            f"latency={resp.latency_s:.3f}s | cached={resp.cached} | cost=${resp.cost_usd:.6f}"
        )


if __name__ == "__main__":
    main()
