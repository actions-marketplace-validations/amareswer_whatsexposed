"""Compatibility module: the analyzers now live in `whatsexposed.analyzers`, one module per config format.

Kept so `from whatsexposed.agentcfg import ANALYZERS, suspicious_reasons` keeps working."""

from __future__ import annotations

from .analyzers import ANALYZERS
from .analyzers.patterns import (HIDDEN, LAUNCHER, RUNNERS, SECRET_ENV_KEY, SHELLS, SUSPICIOUS, hook_reasons,
                                 suspicious_reasons)
from .analyzers.util import load_json, strip_jsonc

__all__ = ["ANALYZERS", "HIDDEN", "LAUNCHER", "RUNNERS", "SECRET_ENV_KEY", "SHELLS", "SUSPICIOUS", "hook_reasons",
           "load_json", "strip_jsonc", "suspicious_reasons"]
