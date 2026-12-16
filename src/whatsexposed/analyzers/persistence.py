"""Login persistence: shell startup files, macOS LaunchAgents, XDG autostart and systemd user services."""

from __future__ import annotations

import plistlib
import re
from typing import List, Tuple

from ..models import Finding
from .patterns import _TEMP_LOCATION, suspicious_reasons
from .util import Facts, _line_of, _new_facts, _safe_key, _sha, _short, _unparseable


# `eval "$(pyenv init -)"` and `python3 -c ...` are routine in startup files, so these two reasons alone never count there.
_ROUTINE_STARTUP_REASONS = {"uses eval", "runs inline interpreter code"}


_EXEC_PREFIX = re.compile(r"^[-@+!:]+")


def _startup_reasons(cmd: str) -> List[str]:
    return [r for r in suspicious_reasons(cmd) if r not in _ROUTINE_STARTUP_REASONS]


def _startup_findings(cmd: str, what: str, rel: str, text: str, tool: str, facts: Facts, key: str, rule_prefix: str) -> List[Finding]:
    facts["hooks"][_sha("%s|%s|%s" % (tool, key, cmd))] = "%s: %s" % (_short(what, 40), _short(cmd, 80))
    why = _startup_reasons(cmd)
    if why:
        return [Finding("hook.suspicious", "critical", "%s runs a command automatically; looks malicious: %s" % (what, ", ".join(why)),
                        rel, line=_line_of(text, cmd[:60]), evidence=_short(cmd), tool=tool,
                        detail="Runs by itself when you log in or open a terminal, so it survives removing the package that planted it.")]
    if _TEMP_LOCATION.search(cmd):
        return [Finding("hook.launcher", "high", "%s starts a program from a temporary or shared location" % what, rel,
                        line=_line_of(text, cmd[:60]), evidence=_short(cmd), tool=tool,
                        detail="Legitimate login items live in an app or system folder, not in a temp, Downloads or shared folder.")]
    return []


# An unindented line that shuts the machine down: sabotage when it sits in a file that runs at every terminal (the s1ngularity /
# Nx attack appended `sudo shutdown -h 0` to ~/.bashrc and ~/.zshrc). Indented lines inside functions are not matched.
_POWER_OFF = re.compile(r"^(?:sudo\s+)?(?:/(?:usr/)?sbin/)?(?:shutdown|poweroff|halt|reboot)\b", re.I)


def analyze_shell_rc(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Shell startup files run on every terminal: only malicious-looking lines are reported (like .envrc)."""
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    for i, line in enumerate(text.splitlines(), 1):
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        why = _startup_reasons(st)
        if _POWER_OFF.match(line):
            why = why + ["powers the machine off every time a terminal opens"]
        if why:
            facts["hooks"][_sha("shell-rc|" + st)] = "shell startup: " + _short(st, 80)
            found.append(Finding("hook.suspicious", "critical",
                                 "A shell startup line looks malicious (runs every time you open a terminal): " + ", ".join(why),
                                 rel, line=i, evidence=_short(st), tool="shell",
                                 detail="Runs automatically with your user rights and survives removing the package that planted it."))
    return found, facts


def analyze_launch_agent(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """macOS launchd user agent (~/Library/LaunchAgents/*.plist). Every agent is recorded so a NEW one shows as drift."""
    tool = "launchd"
    facts = _new_facts()  # type: Facts
    try:
        data = plistlib.loads(text.encode("utf-8", errors="replace"))
    except Exception:
        return [_unparseable(rel, tool)], facts
    if not isinstance(data, dict):
        return [], facts
    args = data.get("ProgramArguments")
    parts = [str(a) for a in args] if isinstance(args, list) else []
    if not parts and isinstance(data.get("Program"), str):
        parts = [data["Program"]]
    cmd = " ".join(parts)
    if not cmd.strip():
        return [], facts
    label = _safe_key(str(data.get("Label") or rel))
    return _startup_findings(cmd, "Launch agent %s" % _short(label, 50), rel, text, tool, facts, label, "launchd"), facts


def _exec_lines(text: str, keys: Tuple[str, ...]) -> List[str]:
    out = []
    for line in text.splitlines():
        k, sep, v = line.strip().partition("=")
        if sep and k.strip() in keys and v.strip():
            out.append(_EXEC_PREFIX.sub("", v.strip()))
    return out


def _exec_analyzer(tool: str, what: str, keys: Tuple[str, ...]):
    def analyze(text: str, rel: str) -> Tuple[List[Finding], Facts]:
        facts, found = _new_facts(), []  # type: Facts, List[Finding]
        for cmd in _exec_lines(text, keys):
            found.extend(_startup_findings(cmd, what, rel, text, tool, facts, rel, tool))
        return found, facts
    return analyze


analyze_autostart = _exec_analyzer("autostart", "Autostart entry", ("Exec",))


analyze_systemd_user = _exec_analyzer("systemd", "systemd user service", ("ExecStart", "ExecStartPre", "ExecStartPost"))
