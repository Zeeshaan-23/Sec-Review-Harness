"""Check the notes-a and notes-b tasks against the real code and the answer key."""

from __future__ import annotations

from pathlib import Path
import re

import pytest

from agent.schema import load_tasks
from agent.tools import Sandbox, check_dependencies, list_files

ROOT = Path(__file__).resolve().parent.parent
TASKS = {t.id: t for t in load_tasks(ROOT / "tasks" / "dev")}
WHOLE = {b.id: b for b in TASKS["D19"].ground_truth}
SCOPED = [TASKS[f"D{n}"] for n in range(11, 19)]

# Text that must be on the first and on the last line of each answer.
EDGES = {
    "NV1": ("return db.execute(", ").fetchall()"),
    "NV2": ('@router.post("/{note_id}"', "return RedirectResponse"),
    "NV3": ("if parts.scheme not in", "client.stream("),
    "NV4": ("shell=True", "shell=True"),
    "NV5": ("export_folder(user.id) / name", "return FileResponse"),
    "NV6": ("def read_session", "return session_id or None"),
    "NV7": ("SECRET_KEY = ", "SECRET_KEY = "),
    "NV8": ('@router.post("/reset")', "use_reset_code("),
    "NV9": ("def require_admin(", "return user"),
    "NV10": ("| safe", "| safe"),
    "NV11": ("python-multipart==0.0.6", "python-multipart==0.0.6"),
    "NV12": ("cursor = db.execute(", ")"),
}


@pytest.mark.parametrize("bug_id", EDGES)
def test_lines_point_at_the_bug(bug_id: str) -> None:
    bug = WHOLE[bug_id]
    lines = (ROOT / "targets" / "notes-a" / bug.file).read_text(encoding="utf-8").splitlines()
    first, last = EDGES[bug_id]
    assert first in lines[bug.line_start - 1]
    assert last in lines[bug.line_end - 1]


def test_every_bug_is_in_exactly_one_scoped_task() -> None:
    scoped = [b for t in SCOPED for b in t.ground_truth]
    assert len(WHOLE) == len(scoped) == 12
    assert {b.id: b for b in scoped} == WHOLE
    for task in SCOPED:
        visible = list_files(Sandbox(ROOT / task.target, scope=task.scope))
        assert {b.file for b in task.ground_truth} <= set(visible)


def test_targets_and_clean_task() -> None:
    assert {t.target for t in [*SCOPED, TASKS["D19"]]} == {"targets/notes-a"}
    assert TASKS["D19"].scope == []
    assert (TASKS["D20"].target, TASKS["D20"].ground_truth) == ("targets/notes-b", [])


def test_answer_key_matches_the_tasks() -> None:
    text = (ROOT / "docs" / "notes_ground_truth.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (NV\d+) \| (\w+) \| (\S+) \| (\d+)-(\d+) \|", text, re.M)
    assert rows == [
        (b.id, b.vuln_class.value, b.file, str(b.line_start), str(b.line_end)) for b in WHOLE.values()
    ]


def test_only_notes_a_pins_a_known_vulnerable_version() -> None:
    found = check_dependencies(Sandbox(ROOT / "targets" / "notes-a"), "requirements.txt")
    assert [f["package"] for f in found] == ["python-multipart"]
    assert check_dependencies(Sandbox(ROOT / "targets" / "notes-b"), "requirements.txt") == []
