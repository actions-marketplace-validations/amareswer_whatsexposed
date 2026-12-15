"""Dev container lifecycle commands, direnv .envrc and git hook scripts."""

from __future__ import annotations

from typing import Any, List, Tuple

from ..models import Finding
from .patterns import suspicious_reasons
from .util import Facts, _command_finding, _new_facts, _sha, _short, _unparseable, load_json


_DEVCONTAINER_KEYS = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                      "postStartCommand", "postAttachCommand")


def _cmd_strings(v: Any) -> List[str]:
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return [" ".join(v)]
    if isinstance(v, dict):  # named parallel commands: {"a": "npm i", "b": ["make", "x"]}
        return [s for x in v.values() for s in _cmd_strings(x)]
    return []


def analyze_devcontainer(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """Dev container lifecycle commands run when the container is created or opened. initializeCommand runs on the HOST."""
    tool = "devcontainer"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts
    for key in _DEVCONTAINER_KEYS:
        host = key == "initializeCommand"
        for cmd in _cmd_strings(data.get(key)):
            if not cmd.strip():
                continue
            facts["hooks"][_sha(key + "|" + cmd)] = "%s: %s" % (key, _short(cmd, 80))
            found.append(_command_finding(
                cmd, key, rel, text, tool, plain_rule="hook.devcontainer", plain_sev="medium" if host else "low",
                launcher_sev="high" if host else "medium",
                detail="Runs on your HOST machine when the dev container is built." if host
                else "Runs when the dev container is created or opened (you are asked to reopen in the container)."))
    return found, facts


def _script_analyzer(rule: str, tool: str, title: str, shell_only: bool = False):
    """Only malicious-looking lines are reported: legitimate .envrc / hook scripts are routine and mostly benign.
    With shell_only, files with a non-shell extension (.mjs, .py ...) are skipped: their text is not shell commands,
    and a message such as "install with: curl ... | sh" would be misread as one."""
    def analyze(text: str, rel: str) -> Tuple[List[Finding], Facts]:
        facts, found = _new_facts(), []  # type: Facts, List[Finding]
        base = rel.rsplit("/", 1)[-1]
        if shell_only and "." in base.lstrip(".") and base.rsplit(".", 1)[-1].lower() not in ("sh", "bash", "zsh"):
            return found, facts
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            why = suspicious_reasons(s)
            if why:
                facts["hooks"][_sha(rule + "|" + s)] = "%s: %s" % (rule, _short(s, 80))
                found.append(Finding(rule, "critical", "%s: %s" % (title, ", ".join(why)), rel, line=i,
                                     detail="Runs automatically with your user rights.", evidence=_short(s), tool=tool))
        return found, facts
    return analyze


analyze_envrc = _script_analyzer("hook.envrc", "direnv", "A .envrc line looks malicious (direnv runs it after you allow the folder)")


analyze_githook = _script_analyzer("hook.git", "git-hook", "A git hook line looks malicious", shell_only=True)
