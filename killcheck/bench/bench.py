#!/usr/bin/env python3
"""Recall / false-positive benchmark for whatsexposed on package directories.

  bench.py split  PKGROOT OUT.json [--salt S]     deterministic DEV / FROZEN split of the package directories under PKGROOT
  bench.py scan   PKGROOT OUTDIR [--only LIST.json --part dev|frozen] [--container IMAGE SRC]
  bench.py score  OUTDIR [--label NAME] [--frozen]  per-package results; --frozen can be used ONCE per tool version

Discipline: tune detectors against DEV only. FROZEN is scored once (a lock file records the tool version) and never read package by
package until then. Nothing here executes a package: the scanner only reads files, and for untrusted samples --container runs it with
no network, a read-only filesystem and no capabilities."""

import argparse, collections, hashlib, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.normpath(os.path.join(ROOT, "..", "..", "src"))


def packages(pkgroot):
    out = []
    for name in sorted(os.listdir(pkgroot)):
        p = os.path.join(pkgroot, name)
        if name.startswith(".") or not os.path.isdir(p) or os.path.islink(p):
            continue
        if name.startswith("@"):  # npm scope
            for sub in sorted(os.listdir(p)):
                q = os.path.join(p, sub)
                if os.path.isdir(q) and not os.path.islink(q):
                    out.append(name + "/" + sub)
        else:
            out.append(name)
    return out


def part_of(name, salt):
    return "frozen" if int(hashlib.sha256((salt + name).encode()).hexdigest(), 16) % 10 < 7 else "dev"  # 30% dev, 70% frozen


def cmd_split(a):
    pk = packages(a.pkgroot)
    json.dump({"salt": a.salt, "dev": [p for p in pk if part_of(p, a.salt) == "dev"], "frozen": [p for p in pk if part_of(p, a.salt) == "frozen"]},
              open(a.out, "w"), indent=1)
    d = json.load(open(a.out)); print("packages", len(pk), "dev", len(d["dev"]), "frozen", len(d["frozen"]))


def scan_one(a, name):
    target = os.path.join(a.pkgroot, name)
    out = os.path.join(a.outdir, name.replace("/", "__") + ".json")
    if a.container:
        image, src = a.container
        cmd = ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "-v", "%s:/pkg:ro" % os.path.abspath(target), "-v", "%s:/new/src:ro" % os.path.abspath(src), "--entrypoint", "python", image,
               "-I", "-c", "import sys;sys.path.insert(0,'/new/src');from whatsexposed.cli import main;sys.exit(main())", "scan", "/pkg", "--json"]
    else:
        cmd = [sys.executable, "-I", "-c", "import sys;sys.path.insert(0,%r);from whatsexposed.cli import main;sys.exit(main())" % SRC, "scan", target, "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    open(out, "w").write(r.stdout or json.dumps({"error": r.stderr[-300:]}))


def cmd_scan(a):
    os.makedirs(a.outdir, exist_ok=True)
    names = packages(a.pkgroot)
    if a.only:
        names = [n for n in names if n in set(json.load(open(a.only))[a.part])]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(lambda n: scan_one(a, n), names))
    print("scanned", len(names), "->", a.outdir)


SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def cmd_score(a):
    lock = os.path.join(a.outdir, "FROZEN.lock")
    if a.frozen:
        if os.path.exists(lock):
            sys.exit("refusing: the frozen set was already scored (%s). It is measured once." % open(lock).read().strip())
        open(lock, "w").write("scored once\n")
    rows = []
    for f in sorted(os.listdir(a.outdir)):
        if not f.endswith(".json"): continue
        d = json.load(open(os.path.join(a.outdir, f)))
        if "error" in d: rows.append((f[:-5], -1, [], d["error"])); continue
        fs = [x for x in d["findings"] if not x["rule"].startswith(("scan.", "cfg.unparseable"))]
        rows.append((f[:-5], max([SEV[x["severity"]] for x in fs], default=-1), sorted({x["rule"] for x in fs if SEV[x["severity"]] >= 2}), ""))
    n = len(rows); err = sum(1 for r in rows if r[1] == -1 and r[3])
    tiers = {"gate (>= high)": sum(1 for r in rows if r[1] >= 3), "review (>= medium)": sum(1 for r in rows if r[1] >= 2), "any finding": sum(1 for r in rows if r[1] >= 0)}
    print("== %s: %d packages, %d scan errors" % (a.label, n, err))
    for k, v in tiers.items(): print("  %-22s %4d  (%.1f%%)" % (k, v, 100.0 * v / max(n, 1)))
    c = collections.Counter(rule for r in rows if r[1] >= 2 for rule in r[2])
    print("  rules at >= medium:", dict(c.most_common(12)))
    if not a.frozen:  # per-package detail is for DEV and for benign sets only
        for r in rows:
            if r[1] >= 3: print("   gate:", r[0], r[2])


def main():
    p = argparse.ArgumentParser(); sub = p.add_subparsers(dest="c", required=True)
    s = sub.add_parser("split"); s.add_argument("pkgroot"); s.add_argument("out"); s.add_argument("--salt", default="whatsexposed-bench-1")
    s = sub.add_parser("scan"); s.add_argument("pkgroot"); s.add_argument("outdir"); s.add_argument("--only"); s.add_argument("--part", choices=["dev", "frozen"])
    s.add_argument("--container", nargs=2, metavar=("IMAGE", "SRC")); s.add_argument("--workers", type=int, default=4)
    s = sub.add_parser("score"); s.add_argument("outdir"); s.add_argument("--label", default="set"); s.add_argument("--frozen", action="store_true")
    a = p.parse_args(); {"split": cmd_split, "scan": cmd_scan, "score": cmd_score}[a.c](a)


if __name__ == "__main__":
    main()
