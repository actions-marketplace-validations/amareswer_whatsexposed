"""Python startup code: .pth files, sitecustomize.py and usercustomize.py."""

from __future__ import annotations

import posixpath
import re
from typing import List, Tuple

from ..models import Finding
from .patterns import _PY_EXEC, _TEMP_LOCATION, _py_startup_reasons
from .util import Facts, _line_of, _new_facts, _sha, _short


_PY_ROUTINE_PTH = re.compile(r"^import\s+(__editable__|_virtualenv|_distutils_hack|distutils-precedence|pywin32_bootstrap|coverage\b)")


def analyze_python_pth(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        executed = bool(re.match(r"import[ \t]", raw))  # exactly what `site` executes: a line starting with `import` + space/tab
        if executed:
            why = _py_startup_reasons(line, oneliner=True)
            if not _PY_ROUTINE_PTH.match(line) or why:
                facts["hooks"][_sha("pth|" + line)] = "python startup (.pth): " + _short(line, 80)
            if why:
                found.append(Finding("hook.suspicious", "critical",
                                     "A .pth file runs code every time Python starts; it looks malicious: " + ", ".join(why),
                                     rel, line=i, evidence=_short(line), tool="python",
                                     detail="`site` executes .pth lines that start with `import`, in every Python process, before your code. "
                                            "It survives removing the package that planted it."))
            elif _PY_EXEC.search(line) or len(line) > 2000:
                found.append(Finding("hook.launcher", "high",
                                     "A .pth file runs %s every time Python starts" % (
                                         "dynamically built code" if _PY_EXEC.search(line) else "a very long (likely obfuscated) line"),
                                     rel, line=i, evidence=_short(line), tool="python",
                                     detail="Normal .pth lines are short imports. Check which package installed this file."))
        elif _TEMP_LOCATION.search(line):
            found.append(Finding("hook.launcher", "high", "A .pth file adds a temporary or shared folder to every Python's import path",
                                 rel, line=i, evidence=_short(line), tool="python",
                                 detail="Code placed in that folder is imported by any Python program that runs as this user."))
    return found, facts


def analyze_python_startup(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """sitecustomize.py / usercustomize.py: imported at every interpreter start when they are on the import path."""
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    facts["hooks"][_sha("pystartup|" + code)] = "python startup file: " + _short(posixpath.basename(rel), 40)
    why = _py_startup_reasons(code, oneliner=False)
    if why:
        found.append(Finding("hook.suspicious", "critical",
                             "%s runs at every Python start and looks malicious: %s" % (posixpath.basename(rel), ", ".join(why)),
                             rel, line=_line_of(text, next((l for l in code.splitlines() if l.strip()), "")), evidence=_short(code.strip().splitlines()[0] if code.strip() else ""),
                             tool="python",
                             detail="Python imports this file before any program code. It survives removing the package that planted it."))
    return found, facts
