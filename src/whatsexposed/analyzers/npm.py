"""npm install-time and publish-time scripts in package.json."""

from __future__ import annotations

import re
from typing import List, Tuple

from ..models import Finding
from .patterns import suspicious_reasons
from .util import Facts, _line_of, _new_facts, _sha, _short, load_json


# Which npm operation runs each script (npm "Life Cycle Scripts"). Everyone who installs the project runs the first group;
# the second group runs only for whoever packs or publishes it, so a malicious one is serious but reaches maintainers, not installers.
_NPM_INSTALL_SCRIPTS = {
    "preinstall": "npm install, npm ci, npm rebuild",
    "install": "npm install, npm ci, npm rebuild",
    "postinstall": "npm install, npm ci, npm rebuild",
    "prepublish": "a bare `npm install` or `npm ci` in the project (deprecated, but still run), and npm publish",
    "preprepare": "a bare `npm install` or `npm ci` in the project, and when installed from git",
    "prepare": "a bare `npm install` or `npm ci` in the project, when installed from git, and npm pack or publish",
    "postprepare": "a bare `npm install` or `npm ci` in the project, and when installed from git",
}


_NPM_MAINTAINER_SCRIPTS = {
    "prepublishOnly": "npm publish only (not npm install)",
    "prepack": "npm pack and npm publish",
    "postpack": "npm pack and npm publish",
    "publish": "npm publish",
    "postpublish": "npm publish",
}


# Local code: a path run as a command (`./x.sh`, not the `../server` in `cd ../server`) or an interpreter given a file.
_LOCAL_CODE = re.compile(r"((^|[;&|(])\s*(\./|\.\./)|(^|[\s;&|(])(node|python3?|bash|sh|zsh|deno|bun)\s+\S)", re.I)


_PKG_RUNNER = re.compile(r"(^|[\s;&|(])(npx|bunx|pnpx|uvx|pipx)\s+(?:-\S+\s+)*([^\s]+)", re.I)


# Routine install-time guards and hook installers: quiet even though npx fetches them.
_BENIGN_RUNNERS = ("only-allow", "husky", "lefthook", "simple-git-hooks", "patch-package", "is-ci", "nx")


def analyze_package_json(text: str, rel: str) -> Tuple[List[Finding], Facts]:
    """npm lifecycle scripts that run on install: the way npm worms persist and spread. Only malicious-looking commands
    (critical) and commands that run local code (medium) or a package runner (low) are reported; routine tooling such as
    `husky install` or `node-gyp rebuild` is quiet. Every lifecycle script is recorded so a NEW one shows as drift."""
    tool = "npm"
    facts, found = _new_facts(), []  # type: Facts, List[Finding]
    data = load_json(text)
    if not isinstance(data, dict):
        return [], facts  # a package.json that does not parse is npm's problem, not a finding
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return found, facts
    for key in list(_NPM_INSTALL_SCRIPTS) + list(_NPM_MAINTAINER_SCRIPTS):
        cmd = scripts.get(key)
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        installers = key in _NPM_INSTALL_SCRIPTS
        trigger = _NPM_INSTALL_SCRIPTS.get(key) or _NPM_MAINTAINER_SCRIPTS[key]
        facts["hooks"][_sha("npm|%s|%s" % (key, cmd))] = "npm %s: %s" % (key, _short(cmd, 80))
        why = suspicious_reasons(cmd)
        runner = _PKG_RUNNER.search(cmd)
        if why == ["runs inline interpreter code"]:  # `node -e "console.log(...)"` banners are common in install scripts
            rule, sev, extra = "hook.launcher", "medium", "; runs inline interpreter code"
        elif why:
            rule, sev, extra = "hook.suspicious", ("critical" if installers else "high"), "; looks malicious: " + ", ".join(why)
        elif not installers:
            continue  # maintainer-only scripts are inventoried (drift) but only malicious-looking ones are findings
        elif _LOCAL_CODE.search(cmd):
            rule, sev, extra = "hook.launcher", "medium", ""
        elif runner and runner.group(3).lstrip("@").split("@")[0].split("/")[-1] not in _BENIGN_RUNNERS:
            rule, sev, extra = "hook.launcher", "low", ""
        else:
            continue
        found.append(Finding(
            rule=rule, severity=sev,
            title="npm %s script runs a command %s%s" % (key, "on install" if installers else "when the package is packed or published", extra),
            path=rel, line=_line_of(text, '"%s"' % key),
            detail=("Runs automatically on: %s. Install-time scripts are how npm worms spread." if installers else
                    "Runs automatically on: %s. Not run for people who only install the package, but it runs for whoever publishes it.") % trigger,
            evidence=_short(cmd), tool=tool))
    return found, facts
