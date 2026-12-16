"""Read-only scanner. Never follows symlinks, never leaves the given root, never uses the network.

Anything it could not examine is reported (never silently skipped) when it matters: an agent or
credential config that was too large, binary, unreadable or outside the root becomes a finding,
because hiding persistence in a file the scanner skips is an obvious evasion.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import plistlib
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

from . import catalog
from .analyzers import ANALYZERS
from .analyzers.npm import _NPM_INSTALL_SCRIPTS
from .analyzers.patterns import _PY_DECODE, _PY_EXEC, _py_startup_reasons, exfil_reasons
from .analyzers.util import _line_of, load_json
from .credentials import fingerprint, scan_text
from .models import Finding, clean_text, sev_rank

MAX_BYTES = 1_000_000
MAX_FILES = 200_000
MAX_DEPTH = 256  # directory nesting; deeper trees are reported, never silently skipped
MAX_DEP_MANIFESTS = 20_000  # installed npm packages read with include_deps; more than this is reported, never silently skipped
MAX_FINDINGS = 20_000  # bounds memory on hostile trees; hitting it is itself a high finding
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", "dist", "build", ".next", ".cache", "site-packages",
}


@dataclass
class ScanResult:
    root: str
    home_mode: bool
    findings: List[Finding] = field(default_factory=list)
    files: Dict[str, dict] = field(default_factory=dict)  # rel -> {"kinds","sha256","hooks","mcp","tasks"}
    credentials: Dict[str, dict] = field(default_factory=dict)  # fingerprint -> {"path","rule","provider"}
    scanned: int = 0
    skipped: Dict[str, int] = field(
        default_factory=lambda: {"symlink": 0, "outside_root": 0, "special": 0, "too_large": 0,
                                 "binary": 0, "unreadable": 0, "unreadable_dir": 0}
    )


def _file_key(rel: str) -> str:
    """Key for res.files / the baseline. A name that held a token is shown redacted, plus a short hash of the real
    name so two different files can never collapse into one entry (that would hide drift in one of them)."""
    shown = clean_text(rel)
    return shown if shown == rel else "%s#%s" % (shown, fingerprint(rel)[:8])


def _inside(root_real: str, path: Path) -> bool:
    """True only if the file's real location (every ancestor resolved) is inside the real root."""
    try:
        real = os.path.realpath(str(path))
    except OSError:
        return False
    return real == root_real or real.startswith(root_real + os.sep)


def _python_startup_files(full: str, name: str) -> List[str]:
    """`.pth`, `sitecustomize.py` and `usercustomize.py` directly inside a site-packages folder, which the walk otherwise
    skips (it is huge and holds third-party code). Python runs these at every start, so they are the part worth reading.
    For a virtualenv the site-packages folder is found under lib/pythonX.Y or Lib. Names are relative to `full`'s parent."""
    sites: List[str] = []
    if name in catalog.PY_SITE_DIRS:
        sites.append(name)
    elif name in (".venv", "venv"):
        for lib in ("lib", "Lib"):
            base = os.path.join(full, lib)
            try:
                subs = sorted(e.name for e in os.scandir(base) if e.is_dir(follow_symlinks=False))
            except OSError:
                continue
            for sub in subs:
                if sub.startswith("python") or lib == "Lib":
                    sites.append(posixpath.join(name, lib, sub, "site-packages") if lib != "Lib" else posixpath.join(name, "Lib", "site-packages"))
            if lib == "Lib":
                break
    out: List[str] = []
    parent = os.path.dirname(full)
    for site in dict.fromkeys(sites):
        try:
            names = sorted(e.name for e in os.scandir(os.path.join(parent, site)) if not e.is_dir(follow_symlinks=False))
        except OSError:
            continue
        out.extend(posixpath.join(site, n) for n in names
                   if n.lower().endswith(".pth") or n.lower() in catalog.PY_STARTUP_NAMES)
    return out


def _npm_dep_manifests(full: str, name: str) -> Tuple[List[str], bool]:
    """With include_deps: `package.json` of each INSTALLED npm package directly inside a node_modules folder (scoped packages
    and pnpm's `.pnpm/<pkg>/node_modules` layout included). Only the manifest is read here (the install script it names is read
    by _check_npm_hook_scripts); the packages' source is never walked. Names are relative to `full`'s parent. The bool is
    True when the cap was hit."""
    out: List[str] = []

    def packages(nm_dir: str, prefix: str) -> bool:
        try:
            entries = sorted(e.name for e in os.scandir(nm_dir) if e.is_dir(follow_symlinks=False))
        except OSError:
            return False
        for e in entries:
            if e.startswith("."):
                continue
            subs = [(e + "/" + x) for x in _scoped(os.path.join(nm_dir, e))] if e.startswith("@") else [e]
            for pkg in subs:
                if len(out) >= MAX_DEP_MANIFESTS:
                    return True
                if os.path.isfile(os.path.join(nm_dir, pkg, "package.json")) and not os.path.islink(os.path.join(nm_dir, pkg, "package.json")):
                    out.append(posixpath.join(prefix, pkg, "package.json"))
        return False

    def _scoped(d: str) -> List[str]:
        try:
            return sorted(x.name for x in os.scandir(d) if x.is_dir(follow_symlinks=False))
        except OSError:
            return []

    capped = packages(full, name)
    pnpm = os.path.join(full, ".pnpm")
    try:
        stores = sorted(e.name for e in os.scandir(pnpm) if e.is_dir(follow_symlinks=False))
    except OSError:
        stores = []
    for st in stores:
        if capped:
            break
        capped = packages(os.path.join(pnpm, st, "node_modules"), posixpath.join(name, ".pnpm", st, "node_modules"))
    return out, capped


def _iter_tree(root: Path, res: ScanResult, include_deps: bool = False) -> Iterator[Tuple[Path, str]]:
    def onerror(err: OSError) -> None:
        res.skipped["unreadable_dir"] += 1
        name = getattr(err, "filename", None)
        rel = os.path.relpath(name, str(root)) if isinstance(name, str) else "?"
        res.findings.append(Finding("scan.unreadable_dir", "medium",
                                    "A directory could not be read, so its contents were NOT checked", rel))

    # Iterative walk: os.walk recurses, and on Python 3.9 a deeply nested tree raises RecursionError.
    count = 0
    stack: List[Tuple[str, int]] = [(str(root), 0)]
    while stack:
        dirpath, depth = stack.pop()
        try:
            with os.scandir(dirpath) as it:
                entries = list(it)
        except OSError as err:
            onerror(err)
            continue
        dirnames: List[str] = []
        filenames: List[str] = []
        for e in entries:
            try:
                is_dir = e.is_dir()
            except OSError:
                is_dir = False
            (dirnames if is_dir else filenames).append(e.name)
        kept = []
        extra: List[str] = []  # Python startup files inside directories that are otherwise skipped
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if d in SKIP_DIRS:
                if not os.path.islink(full):
                    extra.extend(_python_startup_files(full, d))
                    if include_deps and d == "node_modules":
                        found, capped = _npm_dep_manifests(full, d)
                        extra.extend(found)
                        if capped:
                            res.findings.append(Finding(
                                "scan.truncated", "high",
                                "More than %d installed npm packages: the rest were NOT checked" % MAX_DEP_MANIFESTS,
                                os.path.relpath(full, str(root)).replace(os.sep, "/")))
                continue
            if os.path.islink(full):
                res.skipped["symlink"] += 1
                if d.lower() in catalog.CONFIG_DIRS:  # a config folder that is a link is not inspected: say so
                    res.findings.append(Finding(
                        "scan.config_skipped", "high",
                        "Agent/editor config directory is a symbolic link, so its contents were NOT analyzed",
                        os.path.relpath(full, str(root)).replace(os.sep, "/"),
                        detail="An attacker can hide persistence behind a link. Inspect the target by hand, or scan it directly."))
                continue
            kept.append(d)
        for x in sorted(extra):  # paths relative to this directory
            yield Path(dirpath) / x, Path(dirpath, x).relative_to(root).as_posix()
        for f in sorted(filenames):
            count += 1
            if count > MAX_FILES:
                res.findings.append(Finding(
                    "scan.truncated", "high",
                    "Scan stopped after %d files; the rest of the tree was NOT checked" % MAX_FILES,
                    os.path.relpath(dirpath, str(root))))
                return
            p = Path(dirpath) / f
            yield p, p.relative_to(root).as_posix()
        if kept and depth >= MAX_DEPTH:
            res.findings.append(Finding(
                "scan.truncated", "high",
                "Directories nested deeper than %d levels were NOT checked" % MAX_DEPTH,
                os.path.relpath(dirpath, str(root))))
            continue
        for d in sorted(kept, reverse=True):  # reversed so the stack pops them in sorted order, like os.walk
            stack.append((os.path.join(dirpath, d), depth + 1))


def _iter_home(root: Path, res: ScanResult) -> Iterator[Tuple[Path, str]]:
    seen = set()
    candidates: List[Path] = [root / rel for rel in catalog.HOME_PATHS]
    for pattern in catalog.HOME_GLOBS:
        candidates.extend(sorted(root.glob(pattern)))
    for p in candidates:
        rel = p.relative_to(root).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        if os.path.lexists(str(p)):
            yield p, rel


def _skip_finding(rel: str, why: str) -> Optional[Finding]:
    """A skipped agent/credential config is itself a finding: hiding persistence there must not look clean."""
    if catalog.classify(rel):
        return Finding("scan.config_skipped", "high",
                       "Agent/credential config was NOT analyzed (%s)" % why, rel,
                       detail="An attacker can hide persistence in a file the scanner cannot read. Inspect it by hand.")
    return None


def _read(path: Path, rel: str, res: ScanResult) -> Optional[Tuple[str, os.stat_result]]:
    try:
        lst = os.lstat(str(path))
    except OSError:
        res.skipped["unreadable"] += 1
        f = _skip_finding(rel, "unreadable")
        if f:
            res.findings.append(f)
        return None
    if stat.S_ISLNK(lst.st_mode):
        res.skipped["symlink"] += 1
        return None
    if not stat.S_ISREG(lst.st_mode):  # FIFOs, sockets and devices are never opened (a FIFO would block forever)
        res.skipped["special"] += 1
        f = _skip_finding(rel, "it is a special file (pipe, socket or device), which is never opened")
        if f:
            res.findings.append(f)
        return None
    if lst.st_size > MAX_BYTES:
        res.skipped["too_large"] += 1
        f = _skip_finding(rel, "larger than 1 MB")
        if f:
            res.findings.append(f)
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        res.skipped["unreadable"] += 1
        f = _skip_finding(rel, "unreadable")
        if f:
            res.findings.append(f)
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            res.skipped["special"] += 1
            f = _skip_finding(rel, "it is a special file (pipe, socket or device), which is never opened")
            if f:
                res.findings.append(f)
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError:
        res.skipped["unreadable"] += 1
        f = _skip_finding(rel, "unreadable")
        if f:
            res.findings.append(f)
        return None
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        res.skipped["too_large"] += 1
        f = _skip_finding(rel, "larger than 1 MB")
        if f:
            res.findings.append(f)
        return None
    if data.startswith(b"bplist00") and rel.lower().endswith(".plist"):  # binary plist: readable, so convert, do not skip
        try:
            data = plistlib.dumps(plistlib.loads(data), fmt=plistlib.FMT_XML)
        except Exception:
            pass
    if b"\0" in data[:4096]:
        res.skipped["binary"] += 1
        f = _skip_finding(rel, "binary content")
        if f:
            res.findings.append(f)
        return None
    return data.decode("utf-8", errors="replace"), st


_CRED_SEVERITY = [("cred_store", "low"), ("env_file", "medium")]

# Directories and file names that conventionally hold test data (kept deliberately conservative: no "examples").
_TEST_PATH = re.compile(
    r"(^|/)(tests?|testing|__tests__|testdata|test_data|fixtures?|__fixtures__|specs?|mocks?|expectations|cassettes|recordings|t)(/|$)"
    r"|(_tests?|\.tests?|\.spec)\.[a-z0-9]+$|\.t$|(^|/)test_[^/]*$",  # `t/` and `*.t` are the Perl test layout (Test::Nginx, prove)
    re.I,
)


# Labelled assignments ("password: ...", "secret_key = ...") are checked in config-like files, not in source code,
# where such names are mostly code identifiers. Source code is still checked for known token formats.
_CONFIG_EXT = (".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".tf", ".tfvars", ".json", ".sh",
               ".bash", ".zsh", ".env")
_CONFIG_NAMES = {".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile"}


# Lockfiles list package names and integrity hashes ("verdaccio-htpasswd: 13.1.8(...)"): a key containing "auth" or "htpasswd"
# there is a package name, not a labelled secret. Known token FORMATS are still checked in them.
_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "deno.lock", "poetry.lock",
              "pipfile.lock", "uv.lock", "composer.lock", "cargo.lock", "gemfile.lock", "flake.lock", "packages.lock.json",
              ".terraform.lock.hcl", "pubspec.lock", "podfile.lock", "mix.lock", "go.sum"}


def _is_lockfile(rel: str) -> bool:
    return rel.lower().rsplit("/", 1)[-1] in _LOCKFILES


def _config_like(rel: str) -> bool:
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    return low.endswith(_CONFIG_EXT) or name in _CONFIG_NAMES or name.startswith(".env")


# Findings from guesswork (labelled values, URL passwords, Bearer headers) are demoted in example env files and docs, where
# demo values are the norm. Known token FORMATS stay at full severity there: a real key pasted into a README is a leak.
_HEURISTIC_RULES = ("cred.assigned_secret", "cred.url_password", "cred.bearer_token")
_EXAMPLE_FILE = re.compile(r"(\.env\.(example|sample|template|dist)$)|(\.(example|sample|template|dist)$)", re.I)
_DOC_EXT = (".md", ".mdx", ".rst", ".txt", ".adoc")


def _is_example_or_doc(rel: str) -> bool:
    low = rel.lower()
    return bool(_EXAMPLE_FILE.search(low)) or low.endswith(_DOC_EXT)


def _first_cfg_test_line(text: str) -> int:
    """Rust keeps unit tests inline after #[cfg(test)]; everything below it is test code."""
    i = text.find("#[cfg(test)]")
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


def _secret_severity(kinds: List[str]) -> str:
    for kind, sev in _CRED_SEVERITY:
        if kind in kinds:
            return sev
    return "high"


def _analyze(rel: str, text: str, st: os.stat_result, res: ScanResult) -> None:
    if text.startswith("\ufeff"):
        # A byte-order mark (Windows editors add one) is not part of the content, and a strict JSON/TOML parser rejects it,
        # which would leave the whole config unanalysed. The agents' own readers accept such files.
        text = text[1:]
    raw = text  # the baseline hashes the file as it is, so a line-ending change alone is still seen as a change
    if "\r\n" in text:
        # Windows line endings. Several matchers anchor on the end of a line (`$`), which does not match before `\r\n`, so a
        # CRLF `.env` file silently lost its secrets. Line numbers are unchanged.
        text = text.replace("\r\n", "\n")
    kinds = catalog.classify(rel)
    sev = _secret_severity(kinds)
    entry: dict = {"kinds": kinds, "hooks": {}, "mcp": {}, "tasks": {}}

    cred_findings = scan_text(
        text, rel, sev, tool=kinds[0] if kinds else "",
        assignments=(bool(set(kinds) & {"cred_store", "env_file", "mcp_json", "claude_settings", "codex_toml"}) or _config_like(rel))
        and not _is_lockfile(rel),
        netrc=rel.lower().endswith(".netrc"),
        pgpass=rel.lower().endswith(".pgpass"),
    )
    # Demoted to "medium" (and kept out of the exposure count, baseline and revoke list) in test/fixture code: weak guessed
    # rules (labelled assignments, URL passwords, bearer values) and known-format tokens whose VALUE looks made-up
    # (placeholder words, repeats, sequences, low randomness). A random-looking known-format token or a private key stays
    # actionable there: a real key pasted into a test is still a leak. Intentional fixtures are accepted with --allowlist.
    test_path = bool(_TEST_PATH.search(rel))
    cfg_test_line = _first_cfg_test_line(text) if rel.endswith(".rs") else 0
    for f in cred_findings:
        in_test = test_path or bool(cfg_test_line and f.line >= cfg_test_line)
        if in_test and (f.rule in _HEURISTIC_RULES or getattr(f, "_synthetic", False)):
            f.context = "test"
            if sev_rank(f.severity) > sev_rank("medium"):
                f.severity = "medium"
            f.title += " (in a test/fixture path)"
            f.detail = "This path or code block looks like test data; check it is not a real secret. " + f.detail
        elif in_test:  # a random-looking known format, or a private key: possibly real, so it stays actionable
            f.title += " (in a test/fixture path: confirm it is a fixture, or accept it with --allowlist)"
        elif f.rule in _HEURISTIC_RULES and _is_example_or_doc(rel):
            f.context = "example"
            if sev_rank(f.severity) > sev_rank("medium"):
                f.severity = "medium"
            f.title += " (in an example or documentation file)"
            f.detail = "Example env files and docs routinely hold demo values; check this is not a real secret. " + f.detail
    res.findings.extend(cred_findings)
    real_creds = [f for f in cred_findings if not f.context]
    for f in real_creds:
        res.credentials.setdefault(f.fingerprint, {"path": clean_text(rel), "rule": f.rule, "provider": f.provider})

    for kind in kinds:
        analyzer = ANALYZERS.get(kind)
        if not analyzer:
            continue
        try:
            found, facts = analyzer(text, rel)
        except RecursionError:
            # Valid JSON that nests deeper than Python can parse is how a hook can be hidden from this scanner while the
            # agent's own (Node) parser still reads it, so it is as serious as a config that could not be read at all.
            res.findings.append(Finding(
                "cfg.analyzer_error", "high",
                "This config nests too deeply to analyze, so any hook or server in it was NOT checked; review it by hand", rel,
                detail="An agent's own parser may read a file this scanner cannot. Treat it as suspicious until inspected."))
            continue
        except Exception as exc:  # a malformed file must never hide findings in the rest of the scan
            res.findings.append(Finding(
                "cfg.analyzer_error", "medium",
                "Could not interpret this config (%s); review it by hand" % type(exc).__name__, rel,
                detail="Unexpected structure. Other files were still scanned."))
            continue
        for f in found:
            if f.fingerprint:
                res.credentials.setdefault(f.fingerprint, {"path": clean_text(rel), "rule": f.rule, "provider": f.provider})
        res.findings.extend(found)
        for key in ("hooks", "mcp", "tasks"):
            entry[key].update(facts[key])

    # The same secret can be reported twice (generic assignment + MCP-specific). Keep the more specific one.
    rel_s = clean_text(rel)
    inline = {f.fingerprint for f in res.findings if f.rule == "mcp.inline_secret" and f.path == rel_s}
    if inline:
        res.findings[:] = [f for f in res.findings
                           if not (f.rule == "cred.assigned_secret" and f.path == rel_s and f.fingerprint in inline)]

    # Only warn about loose permissions on files that actually hold a credential (git checkouts make every file 0644).
    if os.name == "posix" and (st.st_mode & 0o044) and real_creds:  # readable by group or others
        if "cred_store" in kinds:
            res.findings.append(
                Finding("perm.loose", "high", "Credential file is readable by other users", rel,
                        detail="Run: chmod 600 on this file (whatsexposed never changes permissions itself).",
                        evidence=oct(stat.S_IMODE(st.st_mode)), tool=kinds[0]))
        elif "env_file" in kinds:
            res.findings.append(
                Finding("perm.loose", "medium", "Environment file is readable by other users", rel,
                        evidence=oct(stat.S_IMODE(st.st_mode)), tool="env"))

    if kinds or cred_findings:
        entry["sha256"] = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
        res.files[_file_key(rel)] = entry


_PTH_IMPORT = re.compile(r"import[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:;|$)")


def _check_pth_sibling_modules(pth: Path, rel: str, text: str, root_real: str, res: ScanResult) -> None:
    """`import cook` in cook.pth runs cook.py at every Python start. Read the sibling module and apply the startup-code rules."""
    for i, raw in enumerate(text.splitlines(), 1):
        m = _PTH_IMPORT.match(raw.strip()) if re.match(r"import[ \t]", raw) else None
        if not m or m.group(1) in ("os", "sys", "site"):
            continue
        sib = pth.parent / (m.group(1) + ".py")
        if sib.is_symlink() or not sib.is_file() or not _inside(root_real, sib):
            continue
        got = _read(sib, rel, res)
        if got is None:
            continue
        code = "\n".join(l for l in got[0].splitlines() if not l.lstrip().startswith("#"))
        why = _py_startup_reasons(code, oneliner=False)
        if why:
            res.findings.append(Finding(
                "hook.suspicious", "critical",
                "A .pth file imports %s.py at every Python start, and that module looks malicious: %s" % (m.group(1), ", ".join(why)),
                rel, line=i, evidence=raw.strip()[:200], tool="python",
                detail="`site` runs the import line in every Python process. The module sits next to the .pth file and was read, not run."))


_NODE_FILE = re.compile(r"(?:^|[\s;&|(])node\s+(?:--?\S+\s+)*['\"]?(\.?/?[\w@./-]+\.(?:c|m)?js)\b")


def _check_npm_hook_scripts(pkg: Path, rel: str, text: str, root_real: str, res: ScanResult) -> None:
    """An install hook that runs `node setup.js` hides its behaviour in that file. Read the local script (never run it)."""
    data = load_json(text.lstrip("\ufeff"))
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return
    seen = set()
    for key in _NPM_INSTALL_SCRIPTS:
        cmd = scripts.get(key)
        if not isinstance(cmd, str):
            continue
        for m in _NODE_FILE.finditer(cmd):
            target = pkg.parent / m.group(1)
            real = os.path.realpath(str(target))
            if real in seen or target.is_symlink() or not os.path.isfile(real) or not _inside(root_real, Path(real)):
                continue
            seen.add(real)
            got = _read(Path(real), rel, res)
            if got is None:
                continue
            code = got[0]
            reasons = list(exfil_reasons(code))
            if _PY_EXEC.search(code) and _PY_DECODE.search(code) and re.search(r"child_process|execSync|spawn", code):
                reasons.append(("high", "decodes a payload and runs it"))
            for sev, why in reasons[:1]:
                res.findings.append(Finding(
                    "hook.suspicious" if sev == "high" else "hook.launcher", sev,
                    "npm %s runs %s on install, and that script %s" % (key, m.group(1), why), rel,
                    line=_line_of(text, '"%s"' % key), evidence=cmd[:200], tool="npm",
                    detail="The script was read, not run. npm runs install hooks for everyone who installs the package."))


def scan(root: str, home_mode: bool = False, include_deps: bool = False) -> ScanResult:
    root_path = Path(root).resolve()
    root_real = os.path.realpath(str(root_path))
    res = ScanResult(root=str(root_path), home_mode=home_mode)
    it = _iter_home(root_path, res) if home_mode else _iter_tree(root_path, res, include_deps)
    pth_files = []  # type: list
    pkg_files = []  # type: list
    for path, rel in it:
        if len(res.findings) > MAX_FINDINGS:  # checked on every path, including skipped files and walk errors
            res.findings.append(Finding(
                "scan.truncated", "high",
                "Scan stopped after %d findings; the rest of the tree was NOT checked" % MAX_FINDINGS, rel))
            break
        if path.is_symlink():
            # A link to a regular file INSIDE the scanned folder is read through (analysed under the link's own name, so
            # a `.claude/settings.json` link to another file in the repo is still checked as Claude settings). Anything
            # else (outside the folder, broken, a directory) is not followed, and a recognised config is reported.
            target = Path(os.path.realpath(str(path)))
            if _inside(root_real, target) and target.is_file():
                path = target
            else:
                res.skipped["symlink"] += 1
                f = _skip_finding(rel, "it is a symbolic link that points outside the scanned folder, is broken or is not a file, "
                                       "so its target was not inspected")
                if f:
                    res.findings.append(f)
                continue
        if not _inside(root_real, path):  # e.g. an ancestor directory such as ~/.claude is a symlink elsewhere
            res.skipped["outside_root"] += 1
            f = _skip_finding(rel, "its real location is outside the scanned folder")
            if f:
                res.findings.append(f)
            continue
        got = _read(path, rel, res)
        if got is None:
            continue
        text, st = got
        res.scanned += 1
        _analyze(rel, text, st, res)
        if rel.lower().endswith(".pth"):
            pth_files.append((path, rel, text))
        elif rel.endswith("package.json"):
            pkg_files.append((path, rel, text))
    for path, rel, text in pth_files:
        _check_pth_sibling_modules(path, rel, text, root_real, res)
    for path, rel, text in pkg_files:
        _check_npm_hook_scripts(path, rel, text, root_real, res)
    res.findings.sort(key=lambda f: (-sev_rank(f.severity), f.path, f.line))
    return res
