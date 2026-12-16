"""setup.py: code that runs when a source distribution is installed with pip. Building native extensions legitimately starts
processes and sometimes downloads, so only the shapes malware uses are critical: a download piped to a shell, a decoded payload
that is executed, or the same Python-level checks used for startup files."""

from __future__ import annotations

from typing import List, Tuple

from ..models import Finding
from .patterns import _PY_NET, _PY_PROC, _py_startup_reasons, exfil_reasons
from .util import Facts, _line_of, _new_facts, _sha, _short


def analyze_setup_py(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    why = [r for r in _py_startup_reasons(code, oneliner=False) if r != "runs inline interpreter code"]
    # Download-then-build is routine in a setup.py (network and a process together); keep that to a reviewed finding.
    routine_only = why in (["opens a network connection"], ["starts a process"], ["opens a network connection", "starts a process"])
    if why and not routine_only:
        facts["hooks"][_sha("setup.py|" + code)] = "python install script: " + _short(rel, 40)
        found.append(Finding(
            "hook.suspicious", "critical", "setup.py looks malicious (it runs when the package is installed): " + ", ".join(why), rel,
            line=_line_of(text, next((l.strip() for l in code.splitlines() if l.strip()), "")), tool="python",
            evidence=_short(next((l.strip() for l in code.splitlines() if "exec" in l or "curl" in l or "wget" in l), ""), 140),
            detail="`pip install` runs setup.py with your user rights, so this survives removing the package."))
    elif routine_only and _PY_NET.search(code) and _PY_PROC.search(code):
        facts["hooks"][_sha("setup.py|" + code)] = "python install script: " + _short(rel, 40)
        found.append(Finding(
            "hook.launcher", "medium", "setup.py downloads and starts a process when the package is installed", rel, tool="python",
            detail="Common for builds that fetch a binary, and also how install-time malware works: check where it downloads from."))
    for sev, why_x in exfil_reasons(code)[:1]:
        if not any(f.severity in ("critical", "high") for f in found):
            facts["hooks"][_sha("setup.py|" + code)] = "python install script: " + _short(rel, 40)
            found.append(Finding(
                "hook.suspicious" if sev == "high" else "hook.launcher", sev, "setup.py (runs when the package is installed) " + why_x, rel,
                tool="python", detail="`pip install` of a source distribution runs setup.py with your user rights. Read it before installing."))
    return found, facts
