import json, os, sys
out = sys.argv[1]
for f in sorted(os.listdir(out)):
    if not f.endswith(".json"): continue
    d = json.load(open(os.path.join(out, f)))
    for x in d["findings"]:
        if x["rule"].startswith("hook.") and x["severity"] in ("high", "critical", "medium") and ("setup.py" in x["path"] or "package.json" in x["path"] or True):
            if x["severity"] != "medium" or "runs" in x["title"] and "that script" in x["title"] or "setup.py" in x["title"]:
                print(f[:-5], "|", x["severity"], "|", x["path"][-50:], "|", x["title"][:150])
