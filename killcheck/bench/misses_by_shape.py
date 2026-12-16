import json, os, collections, sys
eco = sys.argv[1]; out = "/data/out_%s_dev" % eco; root = "/data/mal/%s" % eco
c = collections.Counter(); ex = collections.defaultdict(list)
for f in sorted(os.listdir(out)):
    if not f.endswith(".json"): continue
    d = json.load(open(os.path.join(out, f))); name = f[:-5]
    top = max([{"info":0,"low":1,"medium":2,"high":3,"critical":4}[x["severity"]] for x in d["findings"] if not x["rule"].startswith("scan.")], default=-1)
    if top >= 3: continue
    p = os.path.join(root, name); files = []
    for dp, _, fn in os.walk(p):
        files += [os.path.join(dp, x) for x in fn]
    names = {os.path.basename(x) for x in files}
    cat = []
    if eco == "npm":
        pj = [x for x in files if x.endswith("package.json") and "node_modules" not in x]
        inst = False
        for x in pj[:1]:
            try:
                s = json.load(open(x)).get("scripts", {}) or {}
                inst = any(k in s for k in ("preinstall", "install", "postinstall", "prepare"))
            except Exception: cat.append("pkgjson_unparseable")
        cat.append("install_hook(medium)" if inst else "no_install_hook")
        cat.append("has_js" if any(x.endswith((".js", ".mjs", ".cjs")) for x in files) else "no_js")
    else:
        cat.append("has_setup.py" if "setup.py" in names else "no_setup.py")
        cat.append("pyproject" if "pyproject.toml" in names else "no_pyproject")
        cat.append("has_py" if any(x.endswith(".py") for x in files) else "no_py")
    k = " + ".join(cat); c[k] += 1
print(eco, "not at gate:", sum(c.values())); [print("  %4d  %s" % (v, k)) for k, v in c.most_common()]
