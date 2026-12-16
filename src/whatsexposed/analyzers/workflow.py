"""GitHub Actions workflows: a step that serialises every repository secret, the way the Shai-Hulud worm pushed a workflow that
sent all of them to an external URL."""

from __future__ import annotations

import re
from typing import List, Tuple

from ..models import Finding
from .util import Facts, _new_facts, _short

_DUMP = re.compile(r"\$\{\{\s*toJSON\(\s*secrets\s*\)\s*\}\}", re.I)
_SEND = re.compile(r"\b(curl|wget|nc|ncat|socat)\b|\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\b|/dev/tcp/|urlopen\(|requests\.(?:post|put)\(|fetch\(", re.I)


def analyze_workflow(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    m = _DUMP.search(text)
    if not m:
        return found, facts
    line = text.count("\n", 0, m.start()) + 1
    if _SEND.search(text):
        found.append(Finding(
            "ci.suspicious", "critical", "A workflow serialises every repository secret and also makes a network call", rel, line=line,
            evidence=_short(text.splitlines()[line - 1].strip()), tool="github-actions",
            detail="`toJSON(secrets)` puts ALL secrets in one value; next to curl, wget or similar that is how a planted workflow "
                   "exfiltrates them. Check who added the file and rotate every secret this repository can use."))
    else:
        found.append(Finding(
            "ci.secrets_dump", "medium", "A workflow serialises every repository secret into one value", rel, line=line,
            evidence=_short(text.splitlines()[line - 1].strip()), tool="github-actions",
            detail="`toJSON(secrets)` exposes all secrets to the step, and to its logs if it prints them. Pass only the secrets a "
                   "step needs."))
    return found, facts
