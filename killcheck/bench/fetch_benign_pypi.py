import json, os, tarfile, urllib.request, io
D='/data'
top = json.load(urllib.request.urlopen("https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json", timeout=60))["rows"][:1200]
os.makedirs(D + "/ben/pypi", exist_ok=True); ok = 0
for row in top:
    n = row["project"]
    try:
        j = json.load(urllib.request.urlopen("https://pypi.org/pypi/%s/json" % n, timeout=30))
        u = next(f["url"] for f in j["urls"] if f["packagetype"] == "sdist")
        data = urllib.request.urlopen(u, timeout=60).read()
        if len(data) > 30e6: continue
        out = "%s/ben/pypi/%s" % (D, n); os.makedirs(out, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as t: t.extractall(out, filter="data")
        ok += 1
    except Exception: pass
print("pypi sdists", ok)
