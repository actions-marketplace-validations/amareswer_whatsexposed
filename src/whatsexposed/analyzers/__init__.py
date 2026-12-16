"""Analyzers for agent/editor config that runs code automatically or loads tools.

Every analyzer tolerates unexpected JSON shapes; the scanner additionally wraps each call so a
malformed file can never stop the rest of the scan.
"""

from __future__ import annotations

from .claude import analyze_claude_settings
from .pyinstall import analyze_setup_py
from .workflow import analyze_workflow
from .vscode import analyze_vscode_tasks, analyze_vscode_settings
from .mcp import analyze_mcp_json
from .toolhooks import analyze_codex_toml, analyze_gemini_settings, analyze_codex_hooks_json, analyze_cursor_hooks
from .npm import analyze_package_json
from .persistence import analyze_shell_rc, analyze_launch_agent, analyze_autostart, analyze_systemd_user
from .pystartup import analyze_python_pth, analyze_python_startup
from .devenv import analyze_devcontainer, analyze_envrc, analyze_githook
from .instructions import analyze_instructions

ANALYZERS = {
    "claude_settings": analyze_claude_settings,
    "vscode_tasks": analyze_vscode_tasks,
    "vscode_settings": analyze_vscode_settings,
    "mcp_json": analyze_mcp_json,
    "codex_toml": analyze_codex_toml,
    "gemini_settings": analyze_gemini_settings,
    "cursor_hooks": analyze_cursor_hooks,
    "package_json": analyze_package_json,
    "shell_rc": analyze_shell_rc,
    "python_pth": analyze_python_pth,
    "python_startup": analyze_python_startup,
    "python_setup": analyze_setup_py,
    "workflow": analyze_workflow,
    "launch_agent": analyze_launch_agent,
    "autostart": analyze_autostart,
    "systemd_user": analyze_systemd_user,
    "codex_hooks_json": analyze_codex_hooks_json,
    "agent_instructions": analyze_instructions,
    "devcontainer": analyze_devcontainer,
    "envrc": analyze_envrc,
    "githook": analyze_githook,
}
