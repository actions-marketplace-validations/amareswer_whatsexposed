"""Helpers shared by every analyzer: JSON loading, hashing, line lookup, and the common finding builders."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional

from ..credentials import fingerprint
from ..models import Finding, clean_text
from .patterns import LAUNCHER, hook_reasons


Facts = Dict[str, Dict[str, str]]  # {"hooks": {sha: label}, "mcp": {name: sha}, "tasks": {sha: label}}


def _strip_trailing_commas_and_comments(text: str) -> str:
    out: List[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if c == ",":
            j = i + 1
            while j < n:  # look past whitespace and comments for a closing bracket
                if text[j].isspace():
                    j += 1
                elif text.startswith("//", j):
                    while j < n and text[j] != "\n":
                        j += 1
                elif text.startswith("/*", j):
                    k = text.find("*/", j + 2)
                    j = n if k == -1 else k + 2
                else:
                    break
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


def strip_jsonc(text: str) -> str:
    return _strip_trailing_commas_and_comments(text)


def load_json(text: str) -> Optional[Any]:
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        return json.loads(strip_jsonc(text))
    except ValueError:
        return None


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:12]


def _line_of(text: str, needle: str) -> int:
    needle = needle[:40]
    pos = text.find(needle) if needle else -1
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 0


def _safe_key(name: str) -> str:
    """A name for the baseline. If scrubbing changed it, add a short hash of the real name so two different names that
    scrub to the same text can never collapse into one entry (that would hide a change in one of them)."""
    shown = clean_text(name)
    return shown if shown == name else "%s#%s" % (shown, fingerprint(name)[:8])


def _short(s: str, n: int = 140) -> str:
    # Redact secrets and strip control characters before the text can reach output or a baseline file.
    s = clean_text(s[: max(4 * n, 400)]).replace("\n", " ")  # bounded work; scrub before folding newlines
    return s if len(s) <= n else s[: n - 1] + "…"


def _list(v: Any) -> list:
    return v if isinstance(v, list) else []


def _new_facts() -> Facts:
    return {"hooks": {}, "mcp": {}, "tasks": {}}


def _command_finding(cmd: str, label: str, rel: str, text: str, tool: str, plain_rule: str, plain_sev: str = "medium",
                     launcher_sev: str = "high", detail: str = "") -> Finding:
    """Classify one auto-run command: malicious-looking -> critical, launches a script/package runner -> launcher_sev."""
    why = hook_reasons(cmd)
    if why:
        rule, sev, extra = "hook.suspicious", "critical", "; looks malicious: " + ", ".join(why)
    elif LAUNCHER.search(cmd):
        rule, sev, extra = "hook.launcher", launcher_sev, ""
    else:
        rule, sev, extra = plain_rule, plain_sev, ""
    return Finding(
        rule=rule, severity=sev, title="%s runs a command automatically%s" % (label, extra), path=rel,
        line=_line_of(text, cmd),
        detail=detail or ("Runs without a prompt once the tool loads this config. " + _HOOK_TRUST_NOTE),
        evidence=_short(cmd), tool=tool)


def _unparseable(rel: str, tool: str) -> Finding:
    return Finding(
        rule="cfg.unparseable",
        severity="info",
        title="Config file could not be parsed, so it was only scanned for secrets",
        path=rel,
        tool=tool,
    )


_HOOK_TRUST_NOTE = ("Hooks run without a per-hook prompt. In interactive Claude Code, project settings load only after the "
                    "workspace trust dialog is accepted; non-interactive (-p) and SDK sessions have no such dialog.")
