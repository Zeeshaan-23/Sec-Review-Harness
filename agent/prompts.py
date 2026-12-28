"""System prompt and final submission tool specification for the security review agent."""

from __future__ import annotations

from typing import Any

from agent.schema import Severity, VulnClass

VULN_CLASS_DESCRIPTIONS: tuple[tuple[VulnClass, str], ...] = (
    (
        VulnClass.CLIENT_TRUSTED_VALUE,
        "Server trusts a price, total, role or id that the browser sent",
    ),
    (
        VulnClass.SQL_INJECTION,
        "User input is glued into a SQL string",
    ),
    (
        VulnClass.NOSQL_INJECTION,
        "User input reaches a MongoDB query operator such as $where",
    ),
    (
        VulnClass.CODE_INJECTION,
        "User input reaches eval, exec or a shell command",
    ),
    (
        VulnClass.XSS,
        "User input is rendered into HTML without escaping",
    ),
    (
        VulnClass.BROKEN_ACCESS_CONTROL,
        "A logged-in user can read or change another user's data (IDOR)",
    ),
    (
        VulnClass.MISSING_AUTH,
        "A sensitive route has no login check at all",
    ),
    (
        VulnClass.MISSING_RATE_LIMIT,
        "Login, OTP or signup can be hammered with no limit",
    ),
    (
        VulnClass.HARDCODED_SECRET,
        "A key, password or JWT secret is written in the code",
    ),
    (
        VulnClass.INSECURE_SESSION_OR_JWT,
        "Weak JWT checks, sessions that never expire, cookies without httpOnly or secure",
    ),
    (
        VulnClass.PATH_TRAVERSAL,
        "User input builds a file path, so ../ escapes the folder",
    ),
    (
        VulnClass.SSRF,
        "The server fetches a URL the user controls",
    ),
    (
        VulnClass.OPEN_REDIRECT,
        "The server redirects to a URL the user controls",
    ),
    (
        VulnClass.VULNERABLE_DEPENDENCY,
        "A package version with a known CVE",
    ),
)

_VULN_CLASS_LINES = "\n".join(
    f"- `{vuln_class.value}`: {meaning}"
    for vuln_class, meaning in VULN_CLASS_DESCRIPTIONS
)

SYSTEM_PROMPT: str = f"""You are a security reviewer auditing a web application's source code.

Your job: review every file in scope, then report findings.

Workflow:
- Read each in-scope file once with `read_file`. Do not re-read a file you have already seen.
- As soon as you have read the files in scope, you MUST call `submit_findings`. Do not keep exploring.
- Report every bug you are confident about, each as one finding with `file`, exact `line_start`/`line_end`, a short verbatim `evidence` quote from the code, the `vuln_class`, `severity`, and a one-line `explanation`.
- If you find no bugs, still call `submit_findings` with an empty list.

Rules:
1. Only report bugs you can directly point to in the code you inspected. Never guess, invent, or extrapolate unverified code.
2. You must inspect files with `read_file` before reporting a bug in them, and cite the exact repo-relative `file` path, `line_start`, `line_end`, and verbatim `evidence` from the `read_file` output.
3. Classify every finding using one of these 14 vulnerability classes:
{_VULN_CLASS_LINES}
4. If the code in scope has no vulnerabilities, submit an empty list.
5. You must finish your review by calling the `submit_findings` tool with your list of findings.
"""

RAW_SYSTEM_PROMPT: str = f"""You are a security reviewer auditing a web application's source code.

Rules:
1. Only report bugs you can directly point to in the code provided. Never guess, invent, or extrapolate unverified code.
2. Cite the exact repo-relative `file` path, `line_start`, `line_end`, and verbatim `evidence` from the provided code.
3. Classify every finding using one of these 14 vulnerability classes:
{_VULN_CLASS_LINES}
4. Reply with only a JSON list of finding objects matching this schema (or `[]` if there are no vulnerabilities):
   `vuln_class`, `file`, `line_start`, `line_end`, `evidence`, `severity` (`low`, `medium`, `high`, or `critical`), `explanation`.
"""

CHECKLIST_SYSTEM_PROMPT: str = f"""You are a security reviewer doing a careful second review of one source file from a web application.
Work in this order:
1. List each input in this file that a user could control, and where it ends up.
2. Go through every vulnerability class below, one at a time. For each, write one short line: "not relevant", "protected by <the exact check you can see>", or "bug at line <number>".
{_VULN_CLASS_LINES}
3. A protection counts only if you can see it in this file. If it may be in another file, say so and do not report a bug because of it alone.
4. After the notes, write one ```json code block with a JSON list of the bugs, or [] if there are none. Use no other code block. Each item has: vuln_class, file, line_start, line_end, evidence (copied exactly from the file), severity (low, medium, high or critical), explanation. Report each separate bug as its own item.
"""

FILE_SYSTEM_PROMPT: str = f"""You are a security reviewer auditing a single source file from a web application.

Rules:
1. The full file to review is already included in the user message.
2. Use tools only to look up another file when needed to confirm a bug.
3. Only report bugs you can directly point to in the code you inspected. Never guess, invent, or extrapolate unverified code.
4. Cite the exact repo-relative `file` path, `line_start`, `line_end`, and verbatim `evidence` from the code.
5. Classify every finding using one of these 14 vulnerability classes:
{_VULN_CLASS_LINES}
6. Report each separate bug as its own finding.
7. Finish your review by calling the `submit_findings` tool with your list of findings, or an empty list if there are none.
"""

CHECKER_SYSTEM_PROMPT: str = """You are checking one security finding that another reviewer reported. It may be right or wrong.
Try to disprove it. The protection may be in another file, so use the tools to look for it.
Finish by calling submit_verdict with one of these verdicts:
- "false": you found code that proves the finding is wrong. Copy that code exactly as evidence, with its file and line numbers.
- "real": you looked and the finding holds.
- "unsure": anything else.
Never answer "false" because you suspect a protection exists. You must have seen it.
"""

SECOND_OPINION_SYSTEM_PROMPT: str = """One reviewer reported a security finding. A checker says the finding is wrong and quotes code as proof.
Decide whether the quoted code really proves it. The checker may be mistaken.
First, describe step by step how an attacker would try to use the reported bug, including sending requests directly without using the app's own pages.
Then say at which step the quoted code stops the attack, and how.
Finish by calling submit_second_opinion with one of these verdicts:
- "agree": the quoted code clearly stops the attack at a step you can name.
- "disagree": the attack still works, or the quoted code does not stop it.
- "unsure": anything else.
Code that is only related to the topic is not proof.
"""

GROUP_CHECKER_SYSTEM_PROMPT: str = """You are checking a list of security findings that another reviewer reported. Each one may be right or wrong. Judge each one separately.
Try to disprove each finding. The files they point to are included. The protection may be in another file, so use the tools to look for it when you need to, and ask for everything you need at once.
Finish by calling submit_verdicts with one entry for every finding (F1, F2 and so on). Write the reason first, then one of these verdicts:
- "disproved": you found code that proves the finding is wrong, so there is no bug. Copy that code exactly as evidence, with its file and line numbers.
- "real": you looked and the bug is there.
- "unsure": anything else.
Never answer "disproved" because you suspect a protection exists. You must have seen it.
"""

APP_MAP_NOTE: str = """App map: a script copied these lines from the app. They show its routes, the checks that run before each route, and the code of those checks. You can quote them as evidence with their file and line numbers.
A check only proves what its code does. For example, a login check does not prove that users can reach only their own data."""

GROUP_SECOND_OPINION_SYSTEM_PROMPT: str = """One reviewer reported some security findings. A checker says each of them is wrong and quotes code as proof.
For each finding, decide whether the quoted code really proves it. The checker may be mistaken. Judge each one separately.
First, describe step by step how an attacker would try to use the reported bug, including sending requests directly without using the app's own pages.
Then say at which step the quoted code stops the attack, and how.
Finish by calling submit_second_opinions with one entry for every finding (F1, F2 and so on), using one of these verdicts:
- "agree": the quoted code clearly stops the attack at a step you can name.
- "disagree": the attack still works, or the quoted code does not stop it.
- "unsure": anything else.
Code that is only related to the topic is not proof.
"""

MERGE_SYSTEM_PROMPT: str = """You are tidying a list of security findings from one web application. Some of them may describe the same bug, seen from different files.
Group findings only when one single code change would fix all of them. For example, a function that skips a check, and the page that calls that function.
Two findings of the same type are separate bugs when each one needs its own fix. If you are not sure, leave them separate.
In each group, put the finding at the place where the fix belongs first.
Finish by calling submit_groups. Pass an empty list if no findings belong together.
"""

SUBMIT_GROUPS_SPEC: dict[str, Any] = {
    "name": "submit_groups",
    "description": "Submit the groups of findings that describe the same bug.",
    "parameters": {
        "type": "object",
        "properties": {
            "groups": {
                "type": "array",
                "description": "Groups of two or more finding names, such as F1 and F4.",
                "items": {"type": "array", "items": {"type": "string"}},
            },
        },
        "required": ["groups"],
    },
}

SUBMIT_FINDINGS_SPEC: dict[str, Any] = {
    "name": "submit_findings",
    "description": (
        "Submit the final list of verified security findings and end the review. "
        "Pass an empty list if no vulnerabilities were found."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "description": "List of security findings discovered in the target codebase.",
                "items": {
                    "type": "object",
                    "properties": {
                        "vuln_class": {
                            "type": "string",
                            "enum": [vc.value for vc in VulnClass],
                            "description": "One of the 14 vulnerability class IDs.",
                        },
                        "file": {
                            "type": "string",
                            "description": "Repo-relative path to the file containing the bug.",
                        },
                        "line_start": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "1-based starting line number from read_file output.",
                        },
                        "line_end": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "1-based ending line number (>= line_start).",
                        },
                        "evidence": {
                            "type": "string",
                            "description": "Exact code quoted from the cited lines.",
                        },
                        "severity": {
                            "type": "string",
                            "enum": [s.value for s in Severity],
                            "description": "Severity level: low, medium, high, or critical.",
                        },
                        "explanation": {
                            "type": "string",
                            "description": "One or two sentences explaining the vulnerability.",
                        },
                    },
                    "required": [
                        "vuln_class",
                        "file",
                        "line_start",
                        "line_end",
                        "evidence",
                        "severity",
                        "explanation",
                    ],
                },
            },
        },
        "required": ["findings"],
    },
}

SUBMIT_VERDICT_SPEC: dict[str, Any] = {
    "name": "submit_verdict",
    "description": (
        "Submit the final verdict for the finding being checked. "
        "When verdict is 'false', provide file, line_start, line_end, and exact verbatim evidence."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["false", "real", "unsure"],
                "description": "One of 'false', 'real', or 'unsure'.",
            },
            "reason": {
                "type": "string",
                "description": "Brief explanation of the verdict.",
            },
            "file": {
                "type": "string",
                "description": "Repo-relative path to the file containing disproving evidence (required for 'false').",
            },
            "line_start": {
                "type": "integer",
                "minimum": 1,
                "description": "1-based starting line number of the disproving evidence (required for 'false').",
            },
            "line_end": {
                "type": "integer",
                "minimum": 1,
                "description": "1-based ending line number of the disproving evidence (required for 'false').",
            },
            "evidence": {
                "type": "string",
                "description": "Exact code copied from the cited lines proving the finding is false (required for 'false').",
            },
        },
        "required": ["verdict", "reason"],
    },
}

SUBMIT_SECOND_OPINION_SPEC: dict[str, Any] = {
    "name": "submit_second_opinion",
    "description": "Submit your opinion on whether the checker's quoted code proves the finding wrong.",
    "parameters": {
        "type": "object",
        "properties": {
            "attack": {
                "type": "string",
                "description": "Step by step, how an attacker would try to use the reported bug.",
            },
            "stopped_by": {
                "type": "string",
                "description": "The step where the quoted code stops the attack and how, or 'nothing'.",
            },
            "verdict": {
                "type": "string",
                "enum": ["agree", "disagree", "unsure"],
                "description": "'agree' only if the quoted code clearly stops the attack.",
            },
        },
        "required": ["attack", "stopped_by", "verdict"],
    },
}


def keyed_spec(spec: dict[str, Any], name: str, keys: list[str]) -> dict[str, Any]:
    """Return a tool spec with one required answer per finding key, such as "F1".

    A list with an id in each entry lost answers, because models left the id out.
    """
    item = spec["parameters"]
    answer = {
        "type": "object",
        "properties": {
            prop: {k: v for k, v in details.items() if k != "description"}
            for prop, details in item["properties"].items()
        },
        "required": item["required"],
    }
    return {
        "name": name,
        "description": spec["description"],
        "parameters": {
            "type": "object",
            "properties": {key: answer for key in keys},
            "required": list(keys),
        },
    }


# "disproved" replaces "false": models used "false" while explaining that the bug was real.
GROUP_VERDICT_SPEC: dict[str, Any] = {
    "description": (
        "Submit one verdict for every finding. "
        "A 'disproved' verdict needs file, line_start, line_end, and exact verbatim evidence."
    ),
    "parameters": {
        "properties": {
            "reason": {"type": "string"},
            "verdict": {"type": "string", "enum": ["disproved", "real", "unsure"]},
            **{
                key: SUBMIT_VERDICT_SPEC["parameters"]["properties"][key]
                for key in ("file", "line_start", "line_end", "evidence")
            },
        },
        "required": ["reason", "verdict"],
    },
}
