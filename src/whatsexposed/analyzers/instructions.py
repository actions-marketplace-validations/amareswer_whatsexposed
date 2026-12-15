"""Agent instruction files: invisible characters that carry hidden instructions."""

from __future__ import annotations

import re
from typing import List, Tuple

from ..models import Finding
from .patterns import HIDDEN
from .util import Facts, _new_facts


def _joiner_suspicious(body: str, m: "re.Match") -> bool:
    """U+200D is a normal part of emoji sequences; it is suspicious only next to plain ASCII letters/digits."""
    before = body[m.start() - 1] if m.start() > 0 else ""
    after = body[m.end()] if m.end() < len(body) else ""
    return (before.isascii() and before.isalnum()) or (after.isascii() and after.isalnum())


def _hidden_hits(body: str) -> list:
    hits = list(HIDDEN.finditer(body))
    hits += [m for m in re.finditer("‍", body) if _joiner_suspicious(body, m)]
    return sorted(hits, key=lambda m: m.start())


def analyze_instructions(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    found: List[Finding] = []
    body = text[1:] if text.startswith("﻿") else text
    hits = _hidden_hits(body)
    if hits:
        codes = sorted({"U+%04X" % ord(m.group()) for m in hits})[:6]
        found.append(
            Finding(
                rule="instr.hidden_unicode",
                severity="high",
                title="Agent instruction file contains %d invisible Unicode characters" % len(hits),
                path=rel,
                detail="Invisible text can carry instructions you cannot see but an agent will read.",
                line=body.count("\n", 0, hits[0].start()) + 1,
                evidence=", ".join(codes),
                tool="agent",
            )
        )
    return found, _new_facts()
