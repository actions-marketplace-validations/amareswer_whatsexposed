"""Checks that follow one reference from a scanned file to a local file: a `.pth` line `import NAME` to the module it runs, an npm
install hook to the local script it starts. The referenced file is READ and analysed, never run.

Safety properties (each has a test):
- a target is read only if its path has no symlink in ANY component and stays inside the scanned root;
- work is bounded globally for the whole scan (reads, bytes, installed-package manifests), and hitting a bound is reported
  as `scan.truncated`, never silent;
- each target is read once per scan, even if many files point at it."""

from __future__ import annotations

import ast
import itertools
import os
import posixpath
import re
import shlex
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple

from .analyzers.npm import _NPM_INSTALL_SCRIPTS
from .analyzers.patterns import _py_startup_reasons, exfil_reasons, js_payload_reasons
from .analyzers.util import _line_of, load_json
from .models import Finding

MAX_FOLLOW_READS = 50_000        # referenced files read in one scan
MAX_FOLLOW_BYTES = 256_000_000   # total bytes of those files
MAX_DEP_MANIFESTS = 20_000       # installed npm packages listed in one scan with include_deps
MAX_NODE_MODULES_NESTING = 8     # node_modules/a/node_modules/b/... depth
MAX_NPM_RUN_DEPTH = 6            # `npm run x` that runs `npm run y` ...
MAX_ENTRIES_PER_DIR = 50_000     # directory entries looked at in one node_modules folder
MAX_PROBES = 400_000             # candidate paths looked up in one scan (.pth imports and npm targets)
MAX_PTH_LINE_AST = 4_096         # longer lines are not parsed (a 1 MB dotted name exhausts memory): a capped regex is used instead
MAX_PTH_IMPORT_LINES = 1_000     # executed-looking lines followed per .pth file
MAX_NAMES_PER_LINE = 32
MAX_NAME_LENGTH = 255
MAX_NPM_TARGETS = 64             # files followed per install script
MAX_SCRIPT_CHARS = 16_384        # a longer npm script is only read up to here (shlex is quadratic on a long single token)
MAX_SCRIPT_SEGMENTS = 128        # `a && b && c` pieces looked at per script
MAX_SEGMENT_CHARS = 2_048        # a longer piece is split on whitespace, not parsed as shell
MAX_CWD_CHARS = 512              # a `cd` chain that grows past this stops being followed

_SEGMENTS = re.compile(r"&&|\|\||[;|\n]")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_]\w*=")
_NODE_PRELOAD_FLAGS = ("-r", "--require", "--import", "--loader", "--experimental-loader")
_JS_SUFFIXES = ("", ".js", ".cjs", ".mjs", "/index.js", "/index.cjs", "/index.mjs")


def pth_modules(line: str) -> List[str]:
    """Dotted module names a `.pth` line imports. `site` runs such a line with exec(), so a normal line is parsed the way Python
    parses it (`import a as b`, `import os, a`, `import a; import b`), never executed. A very long line (itself reported as suspicious
    elsewhere) is not parsed, because parsing hostile input of that size can exhaust memory; a capped regex finds its imports."""
    names: List[str] = []
    tree = None
    if len(line) <= MAX_PTH_LINE_AST:
        try:
            tree = ast.parse(line)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.append(node.module)
    else:  # a line that does not parse, or is too long: still look for obvious imports rather than skip the file
        for m in itertools.islice(re.finditer(r"(?:\bimport|\bfrom)[ \t]+([A-Za-z_][\w.]{0,254})", line), MAX_NAMES_PER_LINE):
            names.append(m.group(1))
    names = [n for n in names if len(n) <= MAX_NAME_LENGTH]
    return list(dict.fromkeys(names))[:MAX_NAMES_PER_LINE]


def npm_targets(scripts: dict, key: str, _seen: Optional[Set[str]] = None, _depth: int = 0) -> List[str]:
    """Package-relative file candidates (posix) that the npm script `key` starts with `node`: `node setup`, `node 'a b.js'`,
    `cd scripts && node install.js`, `node -r ./pre.js app.js` (the preload runs too), and `npm run other` (followed to that script).
    A bounded, honest subset of shell: anything else is simply not followed."""
    seen = _seen if _seen is not None else set()
    cmd = scripts.get(key)
    if not isinstance(cmd, str) or key in seen or _depth > MAX_NPM_RUN_DEPTH:
        return []
    seen.add(key)
    out: List[str] = []
    cwd = ""
    for seg in itertools.islice(_SEGMENTS.split(cmd[:MAX_SCRIPT_CHARS]), MAX_SCRIPT_SEGMENTS):
        if len(seg) > MAX_SEGMENT_CHARS:
            toks = seg.split()[:64]
        else:
            try:
                toks = shlex.split(seg, posix=True)
            except ValueError:
                toks = seg.split()
        while toks and _ENV_ASSIGN.match(toks[0]):
            toks = toks[1:]
        if not toks:
            continue
        head = posixpath.basename(toks[0])
        if head == "cd" and len(toks) > 1:
            cwd = posixpath.normpath(posixpath.join(cwd, toks[1]))
            if len(cwd) > MAX_CWD_CHARS:
                break
        elif head in ("node", "nodejs"):
            i = 1
            while i < len(toks):
                t = toks[i]
                if t in _NODE_PRELOAD_FLAGS and i + 1 < len(toks):
                    out.append(posixpath.normpath(posixpath.join(cwd, toks[i + 1])))
                    i += 2
                elif t in ("-e", "--eval", "-p", "--print"):
                    break  # inline code is judged by the script analyzer, there is no file
                elif t.startswith("-"):
                    i += 1
                else:
                    out.append(posixpath.normpath(posixpath.join(cwd, t)))
                    break
        elif head in ("npm", "pnpm", "yarn") and len(toks) >= 3 and toks[1] in ("run", "run-script"):
            out.extend(npm_targets(scripts, toks[2], seen, _depth + 1))
    return list(dict.fromkeys(out))[:MAX_NPM_TARGETS]


class CrossFile:
    """Per-scan state for the follow-up checks: the global budgets and a read cache."""

    def __init__(self, root_real: str, res, read: Callable, inside: Callable) -> None:
        self.root_real, self.res, self._read, self._inside = root_real, res, read, inside
        self.cache: Dict[str, Optional[str]] = {}
        self.reads = 0
        self.bytes = 0
        self.probes = 0
        self.stopped = False

    # -- safe access ---------------------------------------------------------------------------------------------------
    def plain_file(self, path: str) -> Optional[str]:
        """Real path of a regular file when NO component of `path` is a symlink and it is inside the root, else None."""
        self.probes += 1
        if self.probes > MAX_PROBES:
            self._stop(path)
            return None
        norm = os.path.normpath(path)
        try:
            real = os.path.realpath(norm)
        except OSError:
            return None
        if real != norm or not self._inside(self.root_real, Path(real)) or not os.path.isfile(real):
            return None
        return real

    def text(self, real: str, rel: str) -> Optional[str]:
        if real in self.cache:
            return self.cache[real]
        if self.reads >= MAX_FOLLOW_READS or self.bytes >= MAX_FOLLOW_BYTES:
            self._stop(rel)
            return None
        got = self._read(Path(real), rel, self.res)
        self.reads += 1
        out = got[0] if got is not None else None
        self.bytes += len(out or "")
        self.cache[real] = out
        return out

    def _stop(self, rel: str) -> None:
        if not self.stopped:
            self.stopped = True
            self.res.findings.append(Finding(
                "scan.truncated", "high",
                "Follow-up checks of referenced files stopped at a size limit; later .pth imports and install-hook scripts were NOT read",
                rel))

    # -- .pth -> module ------------------------------------------------------------------------------------------------
    def pth(self, pth: Path, rel: str, text: str, max_findings: int) -> None:
        followed = 0
        for i, raw in enumerate(text.splitlines(), 1):
            if len(self.res.findings) > max_findings or self.stopped:
                return
            if not re.match(r"import[ \t]", raw):  # only these lines are executed by `site`
                continue
            followed += 1
            if followed > MAX_PTH_IMPORT_LINES:
                self._stop(rel)
                return
            for name in pth_modules(raw):
                parts = name.split(".")[:4]
                for k in range(1, len(parts) + 1):
                    base = os.path.join(str(pth.parent), *parts[:k])
                    for cand in (base + ".py", os.path.join(base, "__init__.py")):
                        real = self.plain_file(cand)
                        code = self.text(real, rel) if real else None
                        if code is None:
                            continue
                        code = "\n".join(l for l in code.splitlines() if not l.lstrip().startswith("#"))
                        why = _py_startup_reasons(code, oneliner=False)
                        why += [r for sev, r in exfil_reasons(code) if sev == "high" and r not in why]
                        if why:
                            self.res.findings.append(Finding(
                                "hook.suspicious", "critical",
                                "A .pth file imports %s at every Python start, and that module looks malicious: %s" % (name, ", ".join(why)),
                                rel, line=i, evidence=raw.strip()[:200], tool="python",
                                detail="`site` runs the import line in every Python process. The module sits next to the .pth file and was read, not run."))

    # -- package.json install hook -> local script ----------------------------------------------------------------------
    def npm(self, pkg: Path, rel: str, text: str, max_findings: int) -> None:
        data = load_json(text.lstrip("﻿"))
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict):
            return
        done: Set[str] = set()
        for key in _NPM_INSTALL_SCRIPTS:
            if not isinstance(scripts.get(key), str):
                continue
            for target in npm_targets(scripts, key):
                if len(self.res.findings) > max_findings:
                    return
                real = None
                for suffix in _JS_SUFFIXES:
                    real = self.plain_file(os.path.join(str(pkg.parent), target + suffix))
                    if real:
                        break
                if not real or real in done:
                    continue
                done.add(real)
                code = self.text(real, rel)
                if code is None:
                    continue
                reasons = list(exfil_reasons(code)) + [("high", r) for r in js_payload_reasons(code)]
                reasons.sort(key=lambda r: r[0] != "high")  # a high reason is reported first
                for sev, why in reasons[:1]:
                    self.res.findings.append(Finding(
                        "hook.suspicious" if sev == "high" else "hook.launcher", sev,
                        "npm %s runs %s on install, and that script %s" % (key, target, why), rel,
                        line=_line_of(text, '"%s"' % key), evidence=str(scripts.get(key))[:200], tool="npm",
                        detail="The script was read, not run. npm runs install hooks for everyone who installs the package."))


def npm_dep_manifests(full: str, name: str, res) -> Tuple[List[str], bool]:
    """With include_deps: `package.json` of each INSTALLED npm package in a node_modules folder, including packages nested in other
    packages' own node_modules and pnpm's `.pnpm/<pkg>/node_modules` layout. Only manifests are listed (the packages' source is never
    walked). Names are relative to `full`'s parent. One budget covers the whole scan; the bool is True when it, or a directory-size
    limit, was hit."""
    out: List[str] = []
    capped = False
    stack: List[Tuple[str, str, int]] = [(full, name, 0)]
    pnpm = os.path.join(full, ".pnpm")
    try:
        with os.scandir(pnpm) as it:
            stores = sorted(e.name for e in itertools.islice(it, MAX_ENTRIES_PER_DIR) if e.is_dir(follow_symlinks=False))
    except OSError:
        stores = []
    for st in stores:
        stack.append((os.path.join(pnpm, st, "node_modules"), posixpath.join(name, ".pnpm", st, "node_modules"), 0))

    def children(d: str) -> Iterator[str]:
        nonlocal capped
        try:
            with os.scandir(d) as it:
                names = [e.name for e in itertools.islice(it, MAX_ENTRIES_PER_DIR + 1) if e.is_dir(follow_symlinks=False)]
        except OSError:
            return
        if len(names) > MAX_ENTRIES_PER_DIR:
            capped = True
            names = names[:MAX_ENTRIES_PER_DIR]
        yield from sorted(names)

    while stack and not capped:
        nm_dir, prefix, depth = stack.pop()
        for e in children(nm_dir):
            if e.startswith("."):
                continue
            pkgs = [e + "/" + x for x in children(os.path.join(nm_dir, e))] if e.startswith("@") else [e]
            for pkg in pkgs:
                if res.dep_manifests >= MAX_DEP_MANIFESTS:
                    return out, True
                pdir = os.path.join(nm_dir, pkg)
                mf = os.path.join(pdir, "package.json")
                if os.path.isfile(mf) and not os.path.islink(mf):
                    out.append(posixpath.join(prefix, pkg, "package.json"))
                    res.dep_manifests += 1
                nested = os.path.join(pdir, "node_modules")
                if depth < MAX_NODE_MODULES_NESTING and os.path.isdir(nested) and not os.path.islink(nested):
                    stack.append((nested, posixpath.join(prefix, pkg, "node_modules"), depth + 1))
    return out, capped
