"""Unit tests for agent/prompts.py and agent/loop.py using a scripted fake LLMClient."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.llm import LLMClient, LLMResponse
from agent.loop import AgentConfig, MAX_TRACE_RESULT_CHARS, run_agent
from agent.prompts import SUBMIT_FINDINGS_SPEC, SYSTEM_PROMPT
from agent.schema import Task, VulnClass


class FakeLLMClient(LLMClient):
    """Scripted LLMClient that records prompts and replays predetermined responses."""

    def __init__(self, responses: list[LLMResponse], cache_dir: Path | None = None) -> None:
        super().__init__(
            provider="fake",
            model="fake-model",
            api_key="fake-key",
            cache_dir=cache_dir,
        )
        self._responses = list(responses)
        self.recorded_messages: list[list[dict[str, Any]]] = []
        self.recorded_tools: list[list[dict[str, Any]] | None] = []

    def _send(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        temperature: float,
    ) -> LLMResponse:
        # Deep-copy message snapshots so later mutations do not alter recorded history.
        self.recorded_messages.append(json.loads(json.dumps(messages)))
        self.recorded_tools.append(tools)
        if not self._responses:
            raise AssertionError("FakeLLMClient ran out of scripted responses")
        return self._responses.pop(0)


def _make_sample_repo(tmp_path: Path) -> tuple[Path, Task]:
    target_dir = tmp_path / "targets" / "sample_app"
    target_dir.mkdir(parents=True)
    # Write > 2000 chars so trace truncation is also exercised.
    long_comment = "// " + ("x" * 2500)
    (target_dir / "app.js").write_text(
        f"{long_comment}\nconst secret = 'hardcoded-123';\n",
        encoding="utf-8",
    )
    task = Task(
        id="sample-01",
        split="dev",
        target="targets/sample_app",
        scope=["app.js"],
    )
    return tmp_path, task


def test_system_prompt_and_submit_spec() -> None:
    for vc in VulnClass:
        assert vc.value in SYSTEM_PROMPT
    assert "submit_findings" in SYSTEM_PROMPT
    assert "read_file" in SYSTEM_PROMPT
    assert SUBMIT_FINDINGS_SPEC["name"] == "submit_findings"
    assert "findings" in SUBMIT_FINDINGS_SPEC["parameters"]["properties"]


def test_run_agent_normal_finish_and_trace_truncation(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    valid_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "A hardcoded secret is stored directly in source code.",
    }
    invalid_finding = {
        "vuln_class": "not_a_real_class",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Invalid vuln class should be dropped.",
    }

    client = FakeLLMClient(
        [
            LLMResponse(
                text="Listing files.",
                tool_calls=[{"id": "c1", "name": "list_files", "args": {}}],
                input_tokens=100,
                output_tokens=20,
            ),
            LLMResponse(
                text="Reading app.js.",
                tool_calls=[{"id": "c2", "name": "read_file", "args": {"path": "app.js"}}],
                input_tokens=120,
                output_tokens=25,
            ),
            LLMResponse(
                text="Submitting findings.",
                tool_calls=[
                    {
                        "id": "c3",
                        "name": "submit_findings",
                        "args": {"findings": [valid_finding, invalid_finding]},
                    }
                ],
                input_tokens=150,
                output_tokens=40,
            ),
        ]
    )

    cfg = AgentConfig(
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="normal-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "submitted"
    assert result.steps == 3
    assert result.tokens == 455
    assert len(result.findings) == 1
    assert result.findings[0].vuln_class == VulnClass.HARDCODED_SECRET
    assert result.trace_path == tmp_path / "traces" / "normal-run.jsonl"

    trace_lines = result.trace_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(trace_lines) == 3
    step2 = json.loads(trace_lines[1])
    assert step2["step"] == 2
    assert len(step2["tool_results"][0]["result"]) <= MAX_TRACE_RESULT_CHARS
    assert step2["tool_results"][0]["result"].endswith("... [truncated]")


def test_run_agent_hits_step_limit_and_requests_final_submit(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "medium",
        "explanation": "Hardcoded secret in app.js.",
    }

    client = FakeLLMClient(
        [
            LLMResponse(
                text="Step 1",
                tool_calls=[{"id": "c1", "name": "list_files", "args": {}}],
                input_tokens=50,
                output_tokens=10,
            ),
            LLMResponse(
                text="Step 2",
                tool_calls=[{"id": "c2", "name": "read_file", "args": {"path": "app.js"}}],
                input_tokens=60,
                output_tokens=15,
            ),
            # Final forced submission call after hitting max_steps=2
            LLMResponse(
                text="Final submit",
                tool_calls=[
                    {"id": "c3", "name": "submit_findings", "args": {"findings": [finding]}}
                ],
                input_tokens=70,
                output_tokens=20,
            ),
        ]
    )

    cfg = AgentConfig(
        max_steps=2,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="step-limit-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "max_steps"
    assert result.steps == 3
    assert len(result.findings) == 1
    assert "Step limit reached" in client.recorded_messages[-1][-1]["content"]
    assert client.recorded_tools[-1] == [SUBMIT_FINDINGS_SPEC]


def test_run_agent_repeat_detection_warns_once_then_stops(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    client = FakeLLMClient(
        [
            LLMResponse(
                text="Read 1",
                tool_calls=[{"id": "c1", "name": "read_file", "args": {"path": "app.js"}}],
            ),
            LLMResponse(
                text="Read 2",
                tool_calls=[{"id": "c2", "name": "read_file", "args": {"path": " app.js "}}],
            ),
            LLMResponse(
                text="Read 3",
                tool_calls=[{"id": "c3", "name": "read_file", "args": {"path": "app.js"}}],
            ),
            LLMResponse(
                text="Read 4",
                tool_calls=[{"id": "c4", "name": "read_file", "args": {"path": "app.js"}}],
            ),
            LLMResponse(
                text="Read 5",
                tool_calls=[{"id": "c5", "name": "read_file", "args": {"path": "app.js"}}],
            ),
        ]
    )

    cfg = AgentConfig(
        max_steps=10,
        repeat_window=3,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="repeat-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "repeat_detected"
    assert result.steps == 5
    # Read 1 is progress; reads 2-4 are 3 consecutive no-progress reads, so warn before step 5.
    assert "Warning:" in client.recorded_messages[4][-1]["content"]


def test_run_agent_near_duplicate_read_loop_warns_then_stops(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    client = FakeLLMClient(
        [
            LLMResponse(
                text="Read 1-100",
                tool_calls=[
                    {"id": "c1", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 100}}
                ],
            ),
            LLMResponse(
                text="Read 5-104",
                tool_calls=[
                    {"id": "c2", "name": "read_file", "args": {"path": "app.js", "start": 5, "end": 104}}
                ],
            ),
            LLMResponse(
                text="Read 10-109",
                tool_calls=[
                    {"id": "c3", "name": "read_file", "args": {"path": "app.js", "start": 10, "end": 109}}
                ],
            ),
            LLMResponse(
                text="Read 15-114",
                tool_calls=[
                    {"id": "c4", "name": "read_file", "args": {"path": "app.js", "start": 15, "end": 114}}
                ],
            ),
            LLMResponse(
                text="Read 20-119",
                tool_calls=[
                    {"id": "c5", "name": "read_file", "args": {"path": "app.js", "start": 20, "end": 119}}
                ],
            ),
        ]
    )

    cfg = AgentConfig(
        max_steps=10,
        repeat_window=3,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="near-dup-read-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "repeat_detected"
    assert result.steps == 5
    assert "Warning:" in client.recorded_messages[4][-1]["content"]


def test_run_agent_non_overlapping_reads_do_not_trigger_repeat(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    client = FakeLLMClient(
        [
            LLMResponse(
                text="Read 1-50",
                tool_calls=[
                    {"id": "c1", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 50}}
                ],
            ),
            LLMResponse(
                text="Read 51-100",
                tool_calls=[
                    {"id": "c2", "name": "read_file", "args": {"path": "app.js", "start": 51, "end": 100}}
                ],
            ),
            LLMResponse(
                text="Read 76-150 (overlap 25/75 <= 50%)",
                tool_calls=[
                    {"id": "c3", "name": "read_file", "args": {"path": "app.js", "start": 76, "end": 150}}
                ],
            ),
            LLMResponse(
                text="Read 151-200",
                tool_calls=[
                    {"id": "c4", "name": "read_file", "args": {"path": "app.js", "start": 151, "end": 200}}
                ],
            ),
            LLMResponse(
                text="Done",
                tool_calls=[{"id": "c5", "name": "submit_findings", "args": {"findings": []}}],
            ),
        ]
    )

    cfg = AgentConfig(
        max_steps=10,
        repeat_window=3,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="non-overlap-read-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "submitted"
    assert result.steps == 5
    for msg_list in client.recorded_messages:
        assert "Warning:" not in msg_list[-1]["content"]


def test_run_agent_identical_non_read_tool_still_triggers_repeat(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    client = FakeLLMClient(
        [
            LLMResponse(
                text="Grep 1",
                tool_calls=[{"id": "c1", "name": "grep_code", "args": {"pattern": "secret"}}],
            ),
            LLMResponse(
                text="Grep 2",
                tool_calls=[{"id": "c2", "name": "grep_code", "args": {"pattern": "secret"}}],
            ),
            LLMResponse(
                text="Grep 3",
                tool_calls=[{"id": "c3", "name": "grep_code", "args": {"pattern": "secret"}}],
            ),
            LLMResponse(
                text="Grep 4",
                tool_calls=[{"id": "c4", "name": "grep_code", "args": {"pattern": "secret"}}],
            ),
        ]
    )

    cfg = AgentConfig(
        max_steps=10,
        repeat_window=3,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="grep-repeat-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "repeat_detected"
    assert result.steps == 4
    assert "Warning:" in client.recorded_messages[3][-1]["content"]


def test_run_agent_bad_json_retries_once_then_marks_bad_json(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    client = FakeLLMClient(
        [
            LLMResponse(text="Here are my findings: not valid json", tool_calls=[]),
            LLMResponse(text="Still not valid json!", tool_calls=[]),
        ]
    )

    cfg = AgentConfig(
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="bad-json-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "bad_json"
    assert result.steps == 2
    assert result.findings == []
    assert "not valid JSON" in client.recorded_messages[1][-1]["content"]


def test_run_agent_stops_when_token_budget_exceeded(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    client = FakeLLMClient(
        [
            LLMResponse(
                text="Listing",
                tool_calls=[{"id": "c1", "name": "list_files", "args": {}}],
                input_tokens=40,
                output_tokens=25,
            ),
            # One response jumped past hard limit with no submission -> gets one final request.
            LLMResponse(
                text="Final submit",
                tool_calls=[
                    {"id": "c2", "name": "submit_findings", "args": {"findings": [finding]}}
                ],
                input_tokens=10,
                output_tokens=5,
            ),
        ]
    )

    cfg = AgentConfig(
        max_tokens_total=50,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="token-limit-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "max_tokens"
    assert result.steps == 2
    assert result.tokens == 80
    assert len(result.findings) == 1
    # Prior tool call was answered with "Not executed" and final call offered only submit_findings.
    assert client.recorded_messages[1][-2]["role"] == "tool"
    assert client.recorded_messages[1][-2]["tool_call_id"] == "c1"
    assert client.recorded_messages[1][-2]["content"] == "Not executed"
    assert "Token limit reached" in client.recorded_messages[1][-1]["content"]
    assert client.recorded_tools[1] == [SUBMIT_FINDINGS_SPEC]


def test_run_agent_soft_token_limit_requests_final_submit(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    client = FakeLLMClient(
        [
            # 75 tokens reaches soft limit (0.75 * 100 = 75) without exceeding hard limit (100).
            LLMResponse(
                text="Reading",
                tool_calls=[{"id": "c1", "name": "read_file", "args": {"path": "app.js"}}],
                input_tokens=50,
                output_tokens=25,
            ),
            # Final answer call submits the finding (with only submit_findings offered).
            LLMResponse(
                text="Final submit",
                tool_calls=[
                    {"id": "c2", "name": "submit_findings", "args": {"findings": [finding]}}
                ],
                input_tokens=15,
                output_tokens=5,
            ),
        ]
    )

    cfg = AgentConfig(
        max_tokens_total=100,
        final_answer_ratio=0.75,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="soft-token-limit-run",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "max_tokens"
    assert result.steps == 2
    assert len(result.findings) == 1
    assert result.findings[0].vuln_class == VulnClass.HARDCODED_SECRET
    # Tool result was executed normally before the soft-limit final prompt.
    assert client.recorded_messages[1][-2]["role"] == "tool"
    assert client.recorded_messages[1][-2]["content"] != "Not executed"
    assert "Token limit reached" in client.recorded_messages[1][-1]["content"]
    assert client.recorded_tools[1] == [SUBMIT_FINDINGS_SPEC]


def test_run_agent_verify_retry_succeeds(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    bad_citation = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'not-on-line-1';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    fixed_citation = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }

    client = FakeLLMClient(
        [
            LLMResponse(
                text="First submit",
                tool_calls=[
                    {
                        "id": "c1",
                        "name": "submit_findings",
                        "args": {"findings": [bad_citation]},
                    }
                ],
            ),
            LLMResponse(
                text="Fixed submit",
                tool_calls=[
                    {
                        "id": "c2",
                        "name": "submit_findings",
                        "args": {"findings": [fixed_citation]},
                    }
                ],
            ),
        ]
    )

    cfg = AgentConfig(
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="verify-retry-ok",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "submitted"
    assert result.steps == 2
    assert len(result.findings) == 1
    assert result.fabricated_count == 0
    assert result.fabrication_rate == 0.0
    feedback_msg = client.recorded_messages[1][-1]["content"]
    assert "failed verification" in feedback_msg
    assert "evidence_match" in feedback_msg


def test_run_agent_verify_retry_drops_still_failing_as_fabricated(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    valid_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    fabricated_finding = {
        "vuln_class": "sql_injection",
        "file": "missing.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "db.query(req.body.id)",
        "severity": "critical",
        "explanation": "Fabricated finding.",
    }

    client = FakeLLMClient(
        [
            LLMResponse(
                text="First submit",
                tool_calls=[
                    {
                        "id": "c1",
                        "name": "submit_findings",
                        "args": {"findings": [valid_finding, fabricated_finding]},
                    }
                ],
            ),
            LLMResponse(
                text="Second submit still fabricated",
                tool_calls=[
                    {
                        "id": "c2",
                        "name": "submit_findings",
                        "args": {"findings": [valid_finding, fabricated_finding]},
                    }
                ],
            ),
        ]
    )

    cfg = AgentConfig(
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="verify-retry-drop",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "submitted"
    assert result.steps == 2
    assert len(result.findings) == 1
    assert result.findings[0].vuln_class == VulnClass.HARDCODED_SECRET
    assert result.fabricated_count == 1
    assert result.fabrication_rate == 0.5
    feedback_msg = client.recorded_messages[1][-1]["content"]
    assert "Finding #2" in feedback_msg
    assert "file_exists" in feedback_msg


def test_run_agent_preserves_verified_findings_on_repeat_detected(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    valid_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    bad_finding = {
        "vuln_class": "sql_injection",
        "file": "missing.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "db.query(req.body.id)",
        "severity": "critical",
        "explanation": "Fabricated finding.",
    }

    client = FakeLLMClient(
        [
            # Step 1: submit one valid + one invalid finding; triggers single verification retry.
            LLMResponse(
                text="Initial submit",
                tool_calls=[
                    {
                        "id": "c1",
                        "name": "submit_findings",
                        "args": {"findings": [valid_finding, bad_finding]},
                    }
                ],
            ),
            # Steps 2-6: instead of re-submitting, re-read app.js until repeat_detected fires.
            LLMResponse(
                text="Read 1",
                tool_calls=[{"id": "c2", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 50}}],
            ),
            LLMResponse(
                text="Read 2",
                tool_calls=[{"id": "c3", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 50}}],
            ),
            LLMResponse(
                text="Read 3",
                tool_calls=[{"id": "c4", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 50}}],
            ),
            LLMResponse(
                text="Read 4",
                tool_calls=[{"id": "c5", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 50}}],
            ),
            LLMResponse(
                text="Read 5",
                tool_calls=[{"id": "c6", "name": "read_file", "args": {"path": "app.js", "start": 1, "end": 50}}],
            ),
        ]
    )

    cfg = AgentConfig(
        max_steps=10,
        repeat_window=3,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="preserve-on-repeat",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "repeat_detected"
    assert len(result.findings) == 1
    assert result.findings[0].vuln_class == VulnClass.HARDCODED_SECRET
    assert result.findings[0].file == "app.js"
    assert result.fabricated_count == 1
    assert result.fabrication_rate == 0.5


def test_run_agent_retry_resubmit_only_corrected_keeps_both(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    target_file = repo_root / "targets" / "sample_app" / "app.js"
    target_file.write_text(
        "const secret = 'hardcoded-123';\n"
        "const token = 'other-456';\n",
        encoding="utf-8",
    )
    good_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }
    bad_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const token = 'wrong-quote';",
        "severity": "high",
        "explanation": "Second hardcoded secret with typo.",
    }
    corrected_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const token = 'other-456';",
        "severity": "high",
        "explanation": "Second hardcoded secret.",
    }

    client = FakeLLMClient(
        [
            LLMResponse(
                text="First submit",
                tool_calls=[
                    {
                        "id": "c1",
                        "name": "submit_findings",
                        "args": {"findings": [good_finding, bad_finding]},
                    }
                ],
            ),
            # Retry submits ONLY the corrected finding.
            LLMResponse(
                text="Retry submit",
                tool_calls=[
                    {
                        "id": "c2",
                        "name": "submit_findings",
                        "args": {"findings": [corrected_finding]},
                    }
                ],
            ),
        ]
    )

    cfg = AgentConfig(
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="retry-merge-both",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "submitted"
    assert len(result.findings) == 2
    assert {f.line_start for f in result.findings} == {1, 2}
    assert result.fabricated_count == 0
    assert result.fabrication_rate == 0.0


def test_run_agent_over_budget_submission_is_kept(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    valid_finding = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }

    client = FakeLLMClient(
        [
            LLMResponse(
                text="Over budget submit",
                tool_calls=[
                    {
                        "id": "c1",
                        "name": "submit_findings",
                        "args": {"findings": [valid_finding]},
                    }
                ],
                input_tokens=40,
                output_tokens=25,
            )
        ]
    )

    cfg = AgentConfig(
        max_tokens_total=50,
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="over-budget-submit",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "max_tokens"
    assert len(result.findings) == 1
    assert result.findings[0].vuln_class == VulnClass.HARDCODED_SECRET
    assert result.fabricated_count == 0
    assert result.fabrication_rate == 0.0


def test_run_agent_rejected_submission_replies_with_tool_messages(tmp_path: Path) -> None:
    repo_root, task = _make_sample_repo(tmp_path)
    bad_citation = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 1,
        "line_end": 1,
        "evidence": "not_in_file_at_all()",
        "severity": "high",
        "explanation": "Bad citation.",
    }
    fixed_citation = {
        "vuln_class": "hardcoded_secret",
        "file": "app.js",
        "line_start": 2,
        "line_end": 2,
        "evidence": "const secret = 'hardcoded-123';",
        "severity": "high",
        "explanation": "Hardcoded secret.",
    }

    class _TimedFakeClient(FakeLLMClient):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.0,
        ) -> LLMResponse:
            return self._send(messages, tools, temperature)

    client = _TimedFakeClient(
        [
            LLMResponse(
                text="Submitting + extra read",
                tool_calls=[
                    {
                        "id": "sub_1",
                        "name": "submit_findings",
                        "args": {"findings": [bad_citation]},
                    },
                    {
                        "id": "extra_1",
                        "name": "read_file",
                        "args": {"path": "app.js", "start": 1, "end": 5},
                    },
                ],
                latency_s=1.25,
            ),
            LLMResponse(
                text="Fixed submit",
                tool_calls=[
                    {
                        "id": "sub_2",
                        "name": "submit_findings",
                        "args": {"findings": [fixed_citation]},
                    }
                ],
                latency_s=2.5,
            ),
        ]
    )

    cfg = AgentConfig(
        repo_root=repo_root,
        traces_dir=tmp_path / "traces",
        run_id="rejected-tool-reply",
    )
    result = run_agent(task, client, cfg)

    assert result.stop_reason == "submitted"
    assert len(result.findings) == 1
    # Latency is the sum of response latencies (1.25 + 2.5 = 3.75).
    assert result.latency_s == 3.75

    # The retry prompt ended with tool messages answering both tool calls.
    last_two = client.recorded_messages[1][-2:]
    assert last_two[0]["role"] == "tool"
    assert last_two[0]["tool_call_id"] == "sub_1"
    assert "failed verification" in last_two[0]["content"]
    assert last_two[1]["role"] == "tool"
    assert last_two[1]["tool_call_id"] == "extra_1"
    assert last_two[1]["content"] == "Not executed"
