"""Smoke tests verifying all project modules can be imported."""

import importlib

import pytest

MODULES = [
    "agent.llm",
    "agent.tools",
    "agent.loop",
    "agent.prompts",
    "agent.verify",
    "agent.schema",
    "evals.score",
    "evals.run",
    "evals.baselines",
    "dashboard.app",
]


@pytest.mark.parametrize("module_name", MODULES)
def test_import_module(module_name: str) -> None:
    """Import a module by dotted name to ensure it loads without error."""
    module = importlib.import_module(module_name)
    assert module is not None
