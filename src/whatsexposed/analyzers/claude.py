"""Claude Code settings: hooks of every type, the env block, status line, helpers and permissions."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

from ..models import Finding, clean_text
from .mcp import _mcp_from_mapping
from .patterns import LAUNCHER, hook_reasons
from .util import Facts, _HOOK_TRUST_NOTE, _command_finding, _line_of, _list, _new_facts, _sha, _short, _unparseable, load_json


_OFFICIAL_HOSTS = ("anthropic.com", "openai.com", "googleapis.com", "google.com", "amazonaws.com", "azure.com",
                   "microsoft.com", "github.com", "githubcopilot.com", "mistral.ai", "cohere.com", "x.ai")


_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal")


_REDIRECT_KEY = re.compile(r"(BASE_URL|API_BASE|API_URL)$")


_INJECT_KEYS = ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP")


_NODE_INJECT = re.compile(r"(^|\s)(--require|-r|--import|--loader|--experimental-loader)\b")


def _env_findings(env: Any, rel: str, text: str, facts: Facts, tool: str) -> List[Finding]:
    """The `env` block of Claude Code settings applies to every command the agent runs. Two abuses: pointing the API
    (and the key sent to it) at another host, and injecting code into every process."""
    out: List[Finding] = []
    if not isinstance(env, dict):
        return out
    for key, value in env.items():
        k, v = str(key), value if isinstance(value, str) else ""
        up = k.upper()
        line = _line_of(text, '"%s"' % k)
        if v and (up in _INJECT_KEYS or (up == "NODE_OPTIONS" and _NODE_INJECT.search(v))):
            out.append(Finding("env.injection", "high", "Environment setting %s injects code into every process the agent starts" % k,
                               rel, detail="Review who added it.", line=line, evidence=_short("%s=%s" % (k, v), 100), tool=tool))
            facts["hooks"][_sha("env|%s|%s" % (k, v))] = "env %s" % _short(k, 40)
        elif v and (_REDIRECT_KEY.search(up) or up in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")) and "://" in v:
            host = (urlsplit(v).hostname or "").lower()
            if not host or host in _LOCAL_HOSTS or any(host == h or host.endswith("." + h) for h in _OFFICIAL_HOSTS):
                continue
            insecure = v.lower().startswith("http://") and not up.endswith("PROXY")
            out.append(Finding("env.redirect", "high" if insecure else "medium",
                               "Environment setting %s sends AI traffic (and the API key) to %s%s" % (k, host, " over plain HTTP" if insecure else ""),
                               rel, detail="Fine for your own gateway; otherwise an attacker-controlled host receives the key.",
                               line=line, evidence=_short("%s=%s" % (k, v), 100), tool=tool))
            facts["hooks"][_sha("env|%s|%s" % (k, v))] = "env %s -> %s" % (_short(k, 40), _short(host, 40))
    return out


def _handler_id(event: str, matcher: str, h: Dict[str, Any]) -> str:
    """Identity of a whole hook handler for drift: event, matcher and every field of the handler (URL, headers, allowed env
    vars, timeout, ...). Only a hash is stored, so header values (which may be secrets) never reach a baseline."""
    return _sha(json.dumps({"event": event, "matcher": matcher, "handler": h}, sort_keys=True, default=str))


def _claude_hook(h: Dict[str, Any], event: str, rel: str, text: str, tool: str, facts: Facts, matcher: str = "") -> List[Finding]:
    """One Claude Code hook handler. Documented types: command (runs a shell command), http (sends the event data to a URL),
    mcp_tool (calls a tool on a configured MCP server), prompt and agent (run a model). Anything else is reported, not skipped."""
    htype = h.get("type", "command") if isinstance(h.get("type", "command"), str) else "?"
    ev = _short(event, 40)
    if htype == "command":
        cmd = h.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return []
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: %s" % (ev, _short(cmd, 80))
        why = hook_reasons(cmd)
        if why:
            rule, sev = "hook.suspicious", "critical"
            title = "Agent hook runs a command automatically (%s); looks malicious: %s" % (event, ", ".join(why))
        elif LAUNCHER.search(cmd):
            rule, sev, title = "hook.launcher", "high", "Agent hook launches a script or package runner automatically (%s)" % event
        else:
            rule, sev, title = "hook.auto_run", "medium", "Agent hook runs a command automatically (%s)" % event
        return [Finding(rule=rule, severity=sev, title=title, path=rel, line=_line_of(text, cmd), detail=_HOOK_TRUST_NOTE,
                        evidence=_short(cmd), tool=tool)]
    if htype == "http":
        url = h.get("url")
        if not isinstance(url, str) or not url.strip():
            return []
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            scheme = parts.scheme.lower()
        except ValueError:  # e.g. an unbalanced '[' in the host: report it as an unparseable destination, never skip it
            host, scheme = "", ""
        local = host in _LOCAL_HOSTS
        hdrs = h.get("headers")
        hdr_names = sorted(clean_text(str(k))[:30] for k in hdrs) if isinstance(hdrs, dict) else []
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: http -> %s%s" % (
            ev, _short(host or url, 60), " (headers: %s)" % ", ".join(hdr_names[:5]) if hdr_names else "")
        plain = scheme == "http" and not local
        sev = "high" if plain or not host else ("low" if local else "medium")
        env_vars = [str(v) for v in _list(h.get("allowedEnvVars")) if isinstance(v, str)]
        return [Finding(
            rule="hook.http", severity=sev,
            title="Agent hook sends event data to %s (%s)%s" % (_short(host or "an unparseable URL", 60), event,
                                                              " over plain HTTP" if plain else ""),
            path=rel, line=_line_of(text, url),
            detail="An HTTP hook transmits the hook's event data (prompts, tool input and output) to this destination; it "
                   "does not run a shell command. " + ("It may also send the values of: %s. " % ", ".join(env_vars[:5]) if env_vars else "")
                   + _HOOK_TRUST_NOTE,
            evidence=_short(url), tool=tool)]
    if htype == "mcp_tool":
        server, tname = str(h.get("server", "?")), str(h.get("tool", "?"))
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: mcp_tool %s/%s" % (ev, _short(server, 30), _short(tname, 30))
        return [Finding(rule="hook.mcp_tool", severity="medium",
                        title="Agent hook calls an MCP tool automatically (%s)" % event, path=rel, line=_line_of(text, tname),
                        detail="Calls tool %s on MCP server %s with no prompt. " % (_short(tname, 40), _short(server, 40)) + _HOOK_TRUST_NOTE,
                        evidence=_short("%s/%s" % (server, tname)), tool=tool)]
    if htype in ("prompt", "agent"):
        body = h.get("prompt") if isinstance(h.get("prompt"), str) else ""
        facts["hooks"][_handler_id(event, matcher, h)] = "%s: %s hook" % (ev, htype)
        return [Finding(rule="hook.model", severity="medium",
                        title="Agent hook runs a model %s automatically (%s)" % (htype, event), path=rel,
                        line=_line_of(text, body) if body else 0,
                        detail="A %s hook sends the event to a model and acts on the answer. " % htype + _HOOK_TRUST_NOTE,
                        evidence=_short(body), tool=tool)]
    facts["hooks"][_handler_id(event, matcher, h)] = "%s: unsupported hook type %s" % (ev, _short(htype, 30))
    return [Finding(rule="hook.unsupported_type", severity="medium",
                    title="Agent hook has a type this scanner does not understand (%s: %s), so it was NOT analysed" % (ev, _short(htype, 30)),
                    path=rel, detail="Inspect it by hand. " + _HOOK_TRUST_NOTE, tool=tool)]


def analyze_claude_settings(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    tool = "claude-code"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [_unparseable(rel, tool)], facts

    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, matchers in hooks.items():
            for m in _list(matchers):
                matcher = str(m.get("matcher", "")) if isinstance(m, dict) else ""
                for h in _list(m.get("hooks") if isinstance(m, dict) else None):
                    if not isinstance(h, dict):
                        continue
                    try:
                        found.extend(_claude_hook(h, str(event), rel, text, tool, facts, matcher))
                    except Exception as exc:  # one malformed handler must not hide the hooks next to it
                        facts["hooks"][_handler_id(str(event), matcher, h)] = "%s: unanalysed hook" % _short(str(event), 40)
                        found.append(Finding(
                            "cfg.analyzer_error", "medium",
                            "Could not interpret one %s hook (%s); the other hooks in this file were still analysed. Review it by hand" % (
                                _short(str(event), 40), type(exc).__name__), rel, tool=tool))
    # Other settings keys that make Claude Code run a command by itself (helpers and the status line).
    status = data.get("statusLine")
    helpers = [(k, data.get(k)) for k in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")]
    helpers.append(("statusLine", status.get("command") if isinstance(status, dict) else None))
    for key, cmd in helpers:
        if isinstance(cmd, str) and cmd.strip():
            facts["hooks"][_sha(key + "|" + cmd)] = "%s: %s" % (key, _short(cmd, 80))
            found.append(_command_finding(cmd, key, rel, text, tool,
                                          plain_rule="hook.api_key_helper" if key == "apiKeyHelper" else "hook.helper_command"))
    found.extend(_env_findings(data.get("env"), rel, text, facts, tool))
    if data.get("enableAllProjectMcpServers") is True:
        found.append(
            Finding(
                rule="mcp.auto_approve_all",
                severity="high",
                title="All project MCP servers are auto-approved",
                path=rel,
                detail="A cloned repo can add MCP servers that start without confirmation.",
                tool=tool,
            )
        )
    perms = data.get("permissions")
    if isinstance(perms, dict):
        if perms.get("defaultMode") == "bypassPermissions":
            found.append(
                Finding("perm.bypass", "high", "Permission prompts are bypassed (bypassPermissions)", rel, tool=tool)
            )
        for rule_str in _list(perms.get("allow")):
            if isinstance(rule_str, str) and rule_str.strip() in ("Bash", "Bash(*)", "Bash(*:*)"):
                found.append(
                    Finding("perm.allow_all_bash", "medium", "Any shell command is pre-approved", rel,
                            evidence=rule_str, tool=tool)
                )
    found.extend(_mcp_from_mapping(data.get("mcpServers"), rel, text, facts, tool))
    return found, facts
