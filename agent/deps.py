"""Deterministic OSV dependency checking for variant V4A."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import json
from pathlib import Path
import re
from typing import Any

import httpx

from agent.app_map import build_app_map
from agent.check import check_findings
from agent.group_check import check_findings_grouped
from agent.llm import LLMClient
from agent.loop import AgentConfig, RunResult
from agent.merge import merge_repeats
from agent.prompts import CHECKLIST_SYSTEM_PROMPT
from agent.schema import Finding, Severity, Task, VulnClass
from agent.split import merge_findings, write_split_summary
from agent.tools import Sandbox, _iter_scoped_files
from agent.verify import verify
from evals.baselines import run_raw_split

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
DEFAULT_OSV_SNAPSHOT_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "osv_snapshot.json"
)
OSV_TIMEOUT_S = 20.0

_EXACT_NPM_VERSION_RE = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
_EXACT_PYPI_VERSION_RE = re.compile(
    r"^[0-9][0-9A-Za-z._+!-]*$"
)
_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)\s*(?:#.*)?$"
)
_REQ_RANGE_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([~!<>=]+.+?)\s*(?:#.*)?$"
)
_JSON_SECTION_RE = re.compile(r'^\s*"(dependencies|devDependencies)"\s*:\s*\{')
_JSON_KV_RE = re.compile(r'^\s*"([^"]+)"\s*:\s*"([^"]*)"')

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class OSVLookupError(RuntimeError):
    """Raised when an OSV API lookup fails or returns an invalid response."""


@dataclass(frozen=True)
class PinnedDependency:
    """A single dependency pinned to an exact version in a scoped manifest."""

    file: str
    line: int
    line_text: str
    ecosystem: str  # "npm" or "PyPI"
    package: str
    version: str

    @property
    def dedup_key(self) -> tuple[str, str, str]:
        pkg = self.package.lower()
        if self.ecosystem == "PyPI":
            pkg = re.sub(r"[-_.]+", "-", pkg)
        return (self.ecosystem.lower(), pkg, self.version)

    @property
    def snapshot_key(self) -> str:
        return f"{self.ecosystem}:{self.package}@{self.version}"


@dataclass
class ManifestScanResult:
    """Parsed dependencies from scoped manifests."""

    pinned: list[PinnedDependency]
    not_checked: list[dict[str, Any]]


@dataclass
class DependencyCheckResult:
    """Result of checking all scoped pinned dependencies against OSV."""

    findings: list[Finding]
    checked: list[dict[str, Any]]
    not_checked: list[dict[str, Any]]
    by_file_line: dict[tuple[str, int], dict[str, Any]]


def _is_exact_npm_version(spec: str) -> bool:
    return bool(_EXACT_NPM_VERSION_RE.match(spec.strip()))


def _is_exact_pypi_version(version: str) -> bool:
    v = version.strip()
    if not v or "*" in v or "," in v:
        return False
    return bool(_EXACT_PYPI_VERSION_RE.match(v))


def _scan_package_json(rel_posix: str, text: str) -> ManifestScanResult:
    pinned: list[PinnedDependency] = []
    not_checked: list[dict[str, Any]] = []

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return ManifestScanResult(pinned=pinned, not_checked=not_checked)

    if not isinstance(data, dict):
        return ManifestScanResult(pinned=pinned, not_checked=not_checked)

    lines = text.splitlines()
    # Map (section, package) -> (lineno, line_text)
    locations: dict[tuple[str, str], tuple[int, str]] = {}
    current_section: str | None = None
    brace_depth = 0
    for lineno, raw_line in enumerate(lines, start=1):
        if current_section is None:
            sec_match = _JSON_SECTION_RE.match(raw_line)
            if sec_match:
                current_section = sec_match.group(1)
                brace_depth = raw_line.count("{") - raw_line.count("}")
                if brace_depth <= 0:
                    current_section = None
            continue

        kv_match = _JSON_KV_RE.match(raw_line)
        if kv_match:
            pkg_name = kv_match.group(1)
            locations.setdefault((current_section, pkg_name), (lineno, raw_line.strip()))

        brace_depth += raw_line.count("{") - raw_line.count("}")
        if brace_depth <= 0:
            current_section = None

    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            if not isinstance(spec, str):
                continue
            lineno, line_text = locations.get((section, pkg), (1, f'"{pkg}": "{spec}"'))
            if _is_exact_npm_version(spec):
                pinned.append(
                    PinnedDependency(
                        file=rel_posix,
                        line=lineno,
                        line_text=line_text,
                        ecosystem="npm",
                        package=pkg,
                        version=spec.strip(),
                    )
                )
            else:
                not_checked.append(
                    {
                        "file": rel_posix,
                        "line": lineno,
                        "ecosystem": "npm",
                        "package": pkg,
                        "spec": spec,
                        "status": "not checked",
                        "reason": "not pinned to an exact version",
                    }
                )

    return ManifestScanResult(pinned=pinned, not_checked=not_checked)


def _scan_requirements_txt(rel_posix: str, text: str) -> ManifestScanResult:
    pinned: list[PinnedDependency] = []
    not_checked: list[dict[str, Any]] = []

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue

        pin_match = _REQ_PIN_RE.match(raw_line)
        if pin_match:
            pkg, version = pin_match.group(1), pin_match.group(2)
            if _is_exact_pypi_version(version):
                pinned.append(
                    PinnedDependency(
                        file=rel_posix,
                        line=lineno,
                        line_text=stripped,
                        ecosystem="PyPI",
                        package=pkg,
                        version=version,
                    )
                )
                continue

        range_match = _REQ_RANGE_RE.match(raw_line)
        if range_match:
            not_checked.append(
                {
                    "file": rel_posix,
                    "line": lineno,
                    "ecosystem": "PyPI",
                    "package": range_match.group(1),
                    "spec": range_match.group(2).strip(),
                    "status": "not checked",
                    "reason": "not pinned to an exact version",
                }
            )
        else:
            not_checked.append(
                {
                    "file": rel_posix,
                    "line": lineno,
                    "ecosystem": "PyPI",
                    "package": stripped.split()[0],
                    "spec": stripped,
                    "status": "not checked",
                    "reason": "not pinned to an exact version",
                }
            )

    return ManifestScanResult(pinned=pinned, not_checked=not_checked)


def scan_scoped_manifests(sandbox: Sandbox) -> ManifestScanResult:
    """Find exact-pinned dependencies and skipped ranges in scoped manifests."""
    pinned: list[PinnedDependency] = []
    not_checked: list[dict[str, Any]] = []

    for rel_posix, file_path in _iter_scoped_files(sandbox):
        lower_name = file_path.name.lower()
        if lower_name not in {"package.json", "requirements.txt"}:
            continue
        text = file_path.read_text(encoding="utf-8", errors="replace")
        res = (
            _scan_package_json(rel_posix, text)
            if lower_name == "package.json"
            else _scan_requirements_txt(rel_posix, text)
        )
        pinned.extend(res.pinned)
        not_checked.extend(res.not_checked)

    return ManifestScanResult(pinned=pinned, not_checked=not_checked)


def _load_snapshot(snapshot_path: Path) -> dict[str, Any]:
    if not snapshot_path.is_file():
        return {}
    try:
        data = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OSVLookupError(f"Failed to read OSV snapshot '{snapshot_path}': {exc}") from exc
    if not isinstance(data, dict):
        raise OSVLookupError(f"Invalid OSV snapshot '{snapshot_path}': expected JSON object")
    return data


def _save_snapshot(snapshot_path: Path, snapshot: dict[str, Any]) -> None:
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot_path.write_text(
        json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _parse_severity_label(raw: Any) -> Severity | None:
    if not isinstance(raw, str):
        return None
    label = raw.strip().lower()
    if label == "critical":
        return Severity.CRITICAL
    if label == "high":
        return Severity.HIGH
    if label in {"medium", "moderate"}:
        return Severity.MEDIUM
    if label == "low":
        return Severity.LOW
    try:
        score = float(label)
    except ValueError:
        return None
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return None


def _highest_severity(vulns: list[dict[str, Any]]) -> Severity:
    best: Severity | None = None
    for vuln in vulns:
        candidates: list[Severity | None] = []
        db_spec = vuln.get("database_specific")
        if isinstance(db_spec, dict):
            candidates.append(_parse_severity_label(db_spec.get("severity")))
        eco_spec = vuln.get("ecosystem_specific")
        if isinstance(eco_spec, dict):
            candidates.append(_parse_severity_label(eco_spec.get("severity")))
        sev_list = vuln.get("severity")
        if isinstance(sev_list, list):
            for entry in sev_list:
                if isinstance(entry, dict):
                    candidates.append(_parse_severity_label(entry.get("score")))
        for cand in candidates:
            if cand is not None and (best is None or _SEVERITY_RANK[cand] > _SEVERITY_RANK[best]):
                best = cand
    return best or Severity.MEDIUM


def _fetch_osv_vulns(
    dep: PinnedDependency,
    *,
    client: httpx.Client,
) -> list[dict[str, Any]]:
    all_vulns: list[dict[str, Any]] = []
    page_token: str | None = None

    while True:
        body: dict[str, Any] = {
            "version": dep.version,
            "package": {
                "name": dep.package,
                "ecosystem": dep.ecosystem,
            },
        }
        if page_token:
            body["page_token"] = page_token

        try:
            resp = client.post(OSV_QUERY_URL, json=body, timeout=OSV_TIMEOUT_S)
        except httpx.HTTPError as exc:
            raise OSVLookupError(
                f"OSV lookup failed for {dep.snapshot_key}: {exc}"
            ) from exc

        if resp.status_code != 200:
            raise OSVLookupError(
                f"OSV lookup failed for {dep.snapshot_key}: HTTP {resp.status_code}"
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise OSVLookupError(
                f"OSV lookup returned invalid JSON for {dep.snapshot_key}: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise OSVLookupError(
                f"OSV lookup returned unexpected payload for {dep.snapshot_key}"
            )

        page_vulns = payload.get("vulns") or []
        if not isinstance(page_vulns, list):
            raise OSVLookupError(
                f"OSV lookup returned non-list 'vulns' for {dep.snapshot_key}"
            )
        all_vulns.extend(v for v in page_vulns if isinstance(v, dict) and not v.get("withdrawn"))

        next_token = payload.get("next_page_token")
        if not next_token:
            break
        page_token = str(next_token)

    return all_vulns


def lookup_osv(
    dep: PinnedDependency,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> list[dict[str, Any]]:
    """Return non-withdrawn OSV advisories for `dep`, reading/saving the snapshot."""
    snap_path = snapshot_path if snapshot_path is not None else DEFAULT_OSV_SNAPSHOT_PATH
    snapshot = _load_snapshot(snap_path)
    key = dep.snapshot_key

    if key in snapshot:
        entry = snapshot[key]
        raw_vulns = entry.get("vulns", []) if isinstance(entry, dict) else []
        return [v for v in raw_vulns if isinstance(v, dict) and not v.get("withdrawn")]

    if http_client is not None:
        vulns = _fetch_osv_vulns(dep, client=http_client)
    else:
        with httpx.Client() as own_client:
            vulns = _fetch_osv_vulns(dep, client=own_client)

    snapshot[key] = {
        "fetched_at": date.today().isoformat(),
        "vulns": vulns,
    }
    _save_snapshot(snap_path, snapshot)
    return vulns


def check_scoped_dependencies(
    sandbox: Sandbox,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> DependencyCheckResult:
    """Check every exact-pinned dependency in scoped manifests against OSV."""
    scan = scan_scoped_manifests(sandbox)
    findings: list[Finding] = []
    checked: list[dict[str, Any]] = []
    by_file_line: dict[tuple[str, int], dict[str, Any]] = {}
    seen_packages: set[tuple[str, str, str]] = set()
    vulns_cache: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    for dep in scan.pinned:
        dedup_key = dep.dedup_key
        if dedup_key in vulns_cache:
            vulns = vulns_cache[dedup_key]
        else:
            vulns = lookup_osv(
                dep,
                snapshot_path=snapshot_path,
                http_client=http_client,
            )
            vulns_cache[dedup_key] = vulns

        advisory_ids = [str(v["id"]) for v in vulns if v.get("id")]
        is_vuln = bool(vulns)
        severity = _highest_severity(vulns) if is_vuln else None

        record = {
            "file": dep.file,
            "line": dep.line,
            "ecosystem": dep.ecosystem,
            "package": dep.package,
            "version": dep.version,
            "vulnerable": is_vuln,
            "advisory_ids": advisory_ids,
            "severity": severity.value if severity is not None else None,
        }
        checked.append(record)
        by_file_line[(dep.file, dep.line)] = record

        if is_vuln and dedup_key not in seen_packages:
            seen_packages.add(dedup_key)
            ids_str = ", ".join(advisory_ids) if advisory_ids else "unspecified advisory"
            findings.append(
                Finding(
                    vuln_class=VulnClass.VULNERABLE_DEPENDENCY,
                    file=dep.file,
                    line_start=dep.line,
                    line_end=dep.line,
                    evidence=dep.line_text,
                    severity=severity or Severity.MEDIUM,
                    explanation=(
                        f"{dep.ecosystem} package {dep.package}=={dep.version} has known "
                        f"vulnerabilities reported by OSV: {ids_str}."
                    ),
                )
            )

    return DependencyCheckResult(
        findings=findings,
        checked=checked,
        not_checked=scan.not_checked,
        by_file_line=by_file_line,
    )


def _run_v4(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    second_pass: bool,
    use_checker: bool = False,
    second_opinion: bool = False,
    grouped_checker: bool = False,
    use_app_map: bool = False,
    merge: bool = False,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Shared runner for V4A (single pass + OSV), V4B (two passes + OSV), V4C (+ checker), V4D (+ second opinion),
    V5E (V4B + grouped checker and second opinion), V5F (V5E + app map),
    V6 (V5F + merging repeats of the same bug).
    """
    cfg = config or AgentConfig()
    repo_root = (
        Path(cfg.repo_root).resolve()
        if cfg.repo_root is not None
        else Path(__file__).resolve().parent.parent
    )
    target_path = Path(task.target)
    if not target_path.is_absolute():
        target_path = repo_root / target_path
    sandbox = Sandbox(target_path, scope=task.scope)

    pass1_res = run_raw_split(task, client, cfg)
    model_findings = list(pass1_res.findings)
    finding_sources: dict[int, str] = {id(f): "pass1" for f in model_findings}

    stop_reason = pass1_res.stop_reason
    total_steps = pass1_res.steps
    total_tokens = pass1_res.tokens
    total_latency_s = pass1_res.latency_s
    total_cost = pass1_res.cost

    if second_pass:
        pass2_cfg = AgentConfig(
            max_steps=cfg.max_steps,
            max_tokens_total=cfg.max_tokens_total,
            final_answer_ratio=cfg.final_answer_ratio,
            repeat_window=cfg.repeat_window,
            temperature=cfg.temperature,
            use_verifier=cfg.use_verifier,
            repo_root=repo_root,
            traces_dir=pass1_res.trace_path,
            run_id="pass2",
        )
        pass2_res = run_raw_split(
            task,
            client,
            pass2_cfg,
            system_prompt=CHECKLIST_SYSTEM_PROMPT,
        )
        before_len = len(model_findings)
        merge_findings(model_findings, pass2_res.findings)
        for finding in model_findings[before_len:]:
            finding_sources[id(finding)] = "pass2"

        total_steps += pass2_res.steps
        total_tokens += pass2_res.tokens
        total_latency_s += pass2_res.latency_s
        total_cost += pass2_res.cost
        if pass2_res.stop_reason != "submitted":
            stop_reason = "partial"

    dep_res = check_scoped_dependencies(
        sandbox,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )

    kept_model_findings: list[Finding] = []
    dropped_model_findings: list[dict[str, Any]] = []

    for finding in model_findings:
        if finding.vuln_class != VulnClass.VULNERABLE_DEPENDENCY:
            kept_model_findings.append(finding)
            continue

        matched_records = [
            dep_res.by_file_line[(finding.file, ln)]
            for ln in range(finding.line_start, finding.line_end + 1)
            if (finding.file, ln) in dep_res.by_file_line
        ]
        if matched_records:
            if all(not r["vulnerable"] for r in matched_records):
                dropped_model_findings.append(
                    {
                        "finding": finding.model_dump(),
                        "reason": "osv_clean",
                    }
                )
                continue
            dropped_model_findings.append(
                {
                    "finding": finding.model_dump(),
                    "reason": "duplicate_of_osv",
                }
            )
            continue

        kept_model_findings.append(finding)

    if use_checker or grouped_checker:
        if grouped_checker:
            check_res = check_findings_grouped(
                kept_model_findings,
                sandbox,
                client,
                app_map=build_app_map(sandbox) if use_app_map else "",
                temperature=cfg.temperature,
                trace_dir=pass1_res.trace_path / "checks",
            )
        else:
            check_res = check_findings(
                kept_model_findings,
                sandbox,
                client,
                temperature=cfg.temperature,
                trace_dir=pass1_res.trace_path / "checks",
                second_opinion=second_opinion,
            )
        kept_model_findings = check_res.kept_findings
        total_steps += check_res.steps
        total_tokens += check_res.tokens
        total_latency_s += check_res.latency_s
        total_cost += check_res.cost
        if check_res.partial:
            stop_reason = "partial"
        (pass1_res.trace_path / "checks.json").write_text(
            json.dumps(check_res.records, indent=2),
            encoding="utf-8",
        )

    final_findings = [*kept_model_findings, *dep_res.findings]
    unmerged_findings = final_findings
    if merge:
        final_findings, usage = merge_repeats(
            final_findings,
            client,
            temperature=cfg.temperature,
            trace_path=pass1_res.trace_path / "merge.jsonl",
        )
        total_steps += usage.steps
        total_tokens += usage.tokens
        total_latency_s += usage.latency_s
        total_cost += usage.cost
    fabricated_count = sum(1 for f in final_findings if not verify(f, sandbox).ok)
    fabrication_rate = fabricated_count / len(final_findings) if final_findings else 0.0

    deps_trace = {
        "checked": dep_res.checked,
        "not_checked": dep_res.not_checked,
        "dropped_model_findings": dropped_model_findings,
        "osv_findings_count": len(dep_res.findings),
    }
    (pass1_res.trace_path / "deps_check.json").write_text(
        json.dumps(deps_trace, indent=2),
        encoding="utf-8",
    )

    if second_pass:
        sources_trace = [
            {
                "source": finding_sources.get(id(f), "osv"),
                "finding": f.model_dump(),
            }
            for f in unmerged_findings
        ]
        (pass1_res.trace_path / "finding_sources.json").write_text(
            json.dumps(sources_trace, indent=2),
            encoding="utf-8",
        )

    summary_path = pass1_res.trace_path / "summary.json"
    if summary_path.is_file():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        write_split_summary(
            pass1_res.trace_path,
            run_id=summary["run_id"],
            task_id=summary["task"],
            stop_reason=stop_reason,
            file_summaries=summary["files"],
            unreviewed_files=summary["unreviewed_files"],
            total_steps=total_steps,
            total_tokens=total_tokens,
            total_latency_s=total_latency_s,
            total_cost=total_cost,
            findings_count=len(final_findings),
            total_fabricated=fabricated_count,
            fabrication_rate=fabrication_rate,
        )

    return RunResult(
        findings=final_findings,
        stop_reason=stop_reason,
        steps=total_steps,
        tokens=total_tokens,
        latency_s=total_latency_s,
        cost=total_cost,
        fabricated_count=fabricated_count,
        fabrication_rate=fabrication_rate,
        trace_path=pass1_res.trace_path,
    )


def run_v4a(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V4A: exact V0S followed by deterministic OSV dependency checking."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=False,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )


def run_v4b(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V4B: V0S pass 1, checklist pass 2, merge, then OSV dependency check."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=True,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )


def run_v4c(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V4C: exact V4B followed by a checker agent on non-OSV findings."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=True,
        use_checker=True,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )


def run_v4d(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V4D: V4C, but a finding is dropped only if a second opinion agrees."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=True,
        use_checker=True,
        second_opinion=True,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )


def run_v5e(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V5E: V4B, then check findings in groups, with a grouped second opinion."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=True,
        grouped_checker=True,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )


def run_v5f(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V5F: V5E, but the checker also gets a map of routes and their checks."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=True,
        grouped_checker=True,
        use_app_map=True,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )


def run_v6(
    task: Task,
    client: LLMClient,
    config: AgentConfig | None = None,
    *,
    snapshot_path: Path | None = None,
    http_client: httpx.Client | None = None,
) -> RunResult:
    """Run variant V6: V5F, then merge reports that describe the same bug."""
    return _run_v4(
        task,
        client,
        config,
        second_pass=True,
        grouped_checker=True,
        use_app_map=True,
        merge=True,
        snapshot_path=snapshot_path,
        http_client=http_client,
    )
