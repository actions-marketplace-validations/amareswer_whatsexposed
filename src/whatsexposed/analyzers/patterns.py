"""Shared command patterns: what looks malicious, what launches code, and which Python code is suspicious."""

from __future__ import annotations

import re
from typing import List, Tuple


class _DownloadThenRun:
    """curl/wget ... -o FILE (or > FILE) ... ; then chmod +x / bash / ./ / node / python, on one line.

    Written as a linear scan rather than one regex with two lazy gaps, which was cubic on hostile input.
    Only the first curl/wget on a line matters: a later one would imply the same match from the first.
    """

    _TOOL = re.compile(r"\b(?:curl|wget)\b", re.I)
    _OUT = re.compile(r"-o\s{0,200}\S|-O|>\s{0,200}\S", re.I)
    _RUN = re.compile(r"(?:&&|;)\s{0,200}(?:chmod\s+\+x\b|bash\b|sh\b|\./|node\b|python3?\b)", re.I)

    def search(self, text: str) -> bool:
        for line in text.split("\n"):
            tool = self._TOOL.search(line)
            if not tool:
                continue
            out = self._OUT.search(line, tool.end())
            if out and self._RUN.search(line, out.end()):
                return True
        return False


SUSPICIOUS = [
    (re.compile(r"(curl|wget)\b[^|;&\n]{0,1000}\|\s{0,20}(sudo\s{1,20})?(ba|z|da)?sh\b", re.I), "downloads and pipes to a shell"),
    (re.compile(r"base64\s+(-d|--decode|-D)", re.I), "decodes a base64 payload"),
    (re.compile(r"\beval\b\s*[\(\$\"'`]"), "uses eval"),
    (re.compile(r"/dev/tcp/|\bnc\s+-[a-z]*e|\bncat\b|\bsocat\b", re.I), "opens a raw network connection"),
    (re.compile(r"powershell[^\n]{0,1000}\s-(enc|encodedcommand)\b", re.I), "runs encoded PowerShell"),
    (
        re.compile(
            r"(\.ssh/|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|\.config/gh/|\.claude/\.credentials|\.codex/auth\.json|keychain|id_rsa|id_ed25519)",
            re.I,
        ),
        "reads credential files",
    ),
    (re.compile(r"\b(curl|wget)\b[^\n]{0,1000}\s(-d|--data|--data-binary|-F|--upload-file|-T)\b", re.I), "uploads data over HTTP"),
    (re.compile(r"\b(python3?|node|perl|ruby)\s+-(c|e)\b", re.I), "runs inline interpreter code"),
    # bash -c "$(curl ...)", bash <(curl ...), source <(curl ...): the downloaded text is executed, not just captured
    (re.compile(r"(?:\b(?:ba|z|da)?sh\b(?:\s+-[a-z]+)*\s+|\bsource\s+|(?:^|\s)\.\s+)[\"']?(?:\$\(|<\()\s*(?:curl|wget)\b", re.I),
     "executes downloaded content"),
    (re.compile(r"\bgit\s+clone\b[^\n]{0,1000}(?:&&|;|\|\|)\s{0,200}\S{0,200}(?:\.sh|\.py|\.mjs|\.js|\bbash|\bsh|\bnode|\bpython3?)\b", re.I),
     "clones a repository and runs code from it"),
    (_DownloadThenRun(), "downloads a file and runs it"),
    # PowerShell: Invoke-Expression on downloaded text, in either order (iex (iwr URL), iwr URL | iex, (New-Object Net.WebClient).DownloadString)
    (re.compile(r"\b(?:iex|invoke-expression)\b[^\n]{0,400}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|webclient)\b"
                r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,400}\|\s*(?:iex|invoke-expression)\b"
                r"|\bdownloadstring\s*\(", re.I), "downloads and executes PowerShell"),
]


_NETWORK = re.compile(r"\b(curl|wget|nc|ncat|socat|scp|sftp|ftp)\b|\bssh\s|https?://", re.I)


# A hook/task that launches repo-local code or a package runner: how worm persistence usually looks.
LAUNCHER = re.compile(
    r"(^|[\s;&|(])(\./|\.\./|\$CLAUDE_PROJECT_DIR|\$\{CLAUDE_PROJECT_DIR\}|\$GEMINI_PROJECT_DIR|\$\{GEMINI_PROJECT_DIR\}|"
    r"\$\(git rev-parse --show-toplevel\)|node\s|python3?\s|bash\s|sh\s|zsh\s|"
    r"npx\s|bunx\s|uvx\s|pipx\s|deno\s|bun\s)"
    r"|(^|[\s;&|(])/(?:[\w.+-]+/)*(?:node|python3?|bash|sh|zsh|deno|bun)\s",
    re.I,
)


SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}


RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx"}


# Invisible or direction-changing characters. U+200D (joiner) is handled separately because emoji use it.
HIDDEN = re.compile(
    "[​‌‎‏‪-‮⁠-⁤⁦-⁩­͏؜ᅟᅠ឴឵"
    "᠎ㅤﾠ︀-︍﻿\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


SECRET_ENV_KEY = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD)", re.I)


def suspicious_reasons(cmd: str) -> List[str]:
    reasons = [why for rx, why in SUSPICIOUS if rx.search(cmd)]
    # Merely naming a credential path (e.g. `echo ~/.ssh/`) is not exfiltration; require a network tool too.
    if reasons == ["reads credential files"] and not _NETWORK.search(cmd):
        return []
    return reasons


# An AI agent CLI started with its safety prompts turned off: how an install script can make the developer's own agent search the
# machine for secrets (the s1ngularity / Nx attack). Never a reason to run one from an install script.
_AGENT_CLI = re.compile(r"(^|[\s;&|(/])(claude|gemini|codex|q|cursor-agent|copilot|opencode)\s", re.I)
_AGENT_BYPASS = re.compile(r"--(dangerously-skip-permissions|yolo|trust-all-tools|dangerously-bypass-approvals-and-sandbox)\b")


def install_reasons(cmd: str) -> List[str]:
    """suspicious_reasons for a command that runs on install, where an AI agent with its permission checks off is also malicious."""
    why = suspicious_reasons(cmd)
    if _AGENT_BYPASS.search(cmd) and _AGENT_CLI.search(cmd):
        why = why + ["runs an AI agent CLI with its permission checks off"]
    return why


def hook_reasons(cmd: str) -> List[str]:
    """suspicious_reasons for an automatic hook command. Inline interpreter code alone (`python3 -c "...json.load(sys.stdin)..."`)
    is the usual way a hook reads the event JSON, so it is not evidence of malice: it counts only when the code itself decodes
    and executes, opens a connection or starts a process. It is still a launcher, so it is reviewed."""
    why = suspicious_reasons(cmd)
    if why == ["runs inline interpreter code"]:
        extra = [r for r in _py_startup_reasons(cmd, oneliner=False) if r != "runs inline interpreter code"]
        if _PY_NET.search(cmd) and "opens a network connection" not in extra:  # a one-liner that connects out is exfiltration-shaped
            extra.append("opens a network connection")
        return extra  # starting a process alone (a formatter, a linter) is routine, so it stays a reviewed launcher
    return why


_TEMP_LOCATION = re.compile(r"(^|[\s=\"'])(/private)?/(tmp|var/tmp)/|/Users/Shared/|/Downloads/|~/Downloads/|/dev/shm/", re.I)


# Python runs these on EVERY interpreter start, before any user code: a `.pth` line that begins with `import` is executed by
# `site`, and `sitecustomize` / `usercustomize` are imported if found. That makes them a persistence and theft route that
# survives uninstalling the package that planted it. Legitimate ones are tiny (editable-install finders, namespace packages,
# virtualenv bootstraps), so only code that decodes-and-executes, opens a connection or starts a process is reported.
_PY_DECODE = re.compile(r"\b(b64decode|b64encode|decodebytes|a85decode|b85decode|marshal|fromhex|unhexlify|codecs\.decode|rot13)\b|(?<![\w.])(zlib|lzma|bz2)\b")


_PY_EXEC = re.compile(r"(?<!\bre\.)\b(exec|eval|compile)\s*\(|\bnew\s+Function\s*\(|\bpickle\.loads?\b|\bmarshal\.loads?\b")


# `socket` counts only as a module (`import socket`, `import os, socket`, `socket.x`, `__import__("socket")`), not as a bare word: build scripts
# name it as a C library to link (`libraries=["socket"]`). `urllib.parse` / `urllib.error` only handle URL text, they do not connect.
_PY_NET = re.compile(
    r"\b(urlopen|urllib(?!\.(?:parse|error)\b)|http\.client|httplib|requests\.|httpx|aiohttp|ftplib|smtplib|telnetlib|paramiko)\b"
    r"|(?:\bimport\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*|\bfrom\s+|__import__\(\s*['\"]|import_module\(\s*['\"])socket\b|\bsocket\."
    r"|\bfetch\s*\(|\brequire\(\s*['\"](?:node:)?(?:https?|net|tls|dgram)['\"]")


_PY_PROC = re.compile(r"\b(subprocess|os\.system|os\.popen|os\.exec[lv]p?e?|pty\.spawn|Popen|check_output|ctypes|child_process|execSync|spawnSync)\b")


# Install-time code that gathers information about the machine or the user AND can send it out. Reading one variable
# (os.environ.get("X")) is routine; dumping the whole environment, touching credential folders or wallet/browser stores is not.
_NET_OUT = re.compile(_PY_NET.pattern + r"|\b(https?|net|tls|dgram|dns)\.(get|request|connect|createConnection|resolve\w*|lookup)\b"
                      r"|\baxios\b|XMLHttpRequest|\bnode-fetch\b|\bgot\s*\(|\bcurl\s|\bwget\s|\bInvoke-WebRequest\b", re.I)
_COLLECT_SECRETS = re.compile(
    r"(?<!\w)\.(ssh|aws|npmrc|pypirc|netrc|kube|git-credentials)\b|id_rsa|id_ed25519|\.docker/config|\bkeychain\b|\bwallet\.dat\b|Login Data|"
    r"\bdict\(\s*os\.environ|json\.dumps\(\s*(dict\(\s*)?os\.environ|JSON\.stringify\(\s*process\.env|"
    r"Object\.(keys|entries|values)\(\s*process\.env|\bos\.environ\s*[,)]", re.I)
_COLLECT_HOST = re.compile(r"\b(gethostname|getfqdn|getlogin|getuser)\s*\(|platform\.node\(|\bos\.hostname\(|\buserInfo\s*\(|\bnetworkInterfaces\s*\(|\bwhoami\b")


def exfil_reasons(code: str) -> List[Tuple[str, str]]:
    """(severity, reason) when code can send data out and also gathers it. Credentials or the whole environment: high.
    Only host or user identity (telemetry-shaped, often benign): medium."""
    if not _NET_OUT.search(code):
        return []
    if _COLLECT_SECRETS.search(code):
        return [("high", "collects credentials or the whole environment and can send it over the network")]
    if _COLLECT_HOST.search(code):
        return [("medium", "collects host or user identity and can send it over the network")]
    return []


# JavaScript install scripts that decode a payload and run it IN-PROCESS (no child process needed): atob / base64 or hex Buffer / char codes
# feeding eval, new Function or vm. A plain use of base64 (to print or compare) is not enough, and child_process alone is not either.
_JS_DECODE = re.compile(r"\batob\s*\(|Buffer\.from\([^)]{0,200}['\"](?:base64|hex)['\"]|\.toString\(\s*['\"](?:base64|hex)['\"]|\bfromCharCode\b|"
                        r"\bunescape\s*\(|\bzlib\.(?:inflate|gunzip|unzip)\w*")
_JS_EVAL = re.compile(r"(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(|(?<![.\w])Function\s*\(\s*['\"`]|\bvm\.(?:runIn\w+|Script)\b|\bnew\s+vm\.Script\b")


def js_payload_reasons(code: str) -> List[str]:
    """Why a JavaScript install script looks like a decoded-payload loader (empty when it does not)."""
    if _JS_DECODE.search(code) and _JS_EVAL.search(code):
        return ["decodes a payload and runs it"]
    if _PY_EXEC.search(code) and _PY_DECODE.search(code) and re.search(r"child_process|execSync|spawn", code):
        return ["decodes a payload and runs it"]
    return []


def _py_startup_reasons(code: str, oneliner: bool) -> List[str]:
    """Why Python startup code looks malicious. A one-liner in a .pth never needs a network or a process; a whole
    sitecustomize.py may use either alone (proxy and certificate setup is common), so it needs a combination."""
    why = [r for r in suspicious_reasons(code) if r != "uses eval"]
    ex, dec, net, proc = (bool(rx.search(code)) for rx in (_PY_EXEC, _PY_DECODE, _PY_NET, _PY_PROC))
    if ex and dec:
        why.append("decodes a payload and executes it")
    if net and (proc or ex) or (oneliner and net):
        why.append("opens a network connection")
    if proc and (oneliner or ex):
        why.append("starts a process")
    return list(dict.fromkeys(why))
