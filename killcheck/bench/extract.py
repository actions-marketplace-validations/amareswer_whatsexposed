import os, hashlib, subprocess, glob
SRC, DST = "/data/src/samples", "/data/mal"
def pick(eco, z):
    return eco == "pypi" or int(hashlib.sha256(("x1" + z).encode()).hexdigest(), 16) % 9 == 0  # ~11% of npm
n = {"npm": 0, "pypi": 0}; fail = 0
for eco in ("pypi", "npm"):
    for z in sorted(glob.glob("%s/%s/*/*/*/*.zip" % (SRC, eco))):
        if not pick(eco, z): continue
        parts = z[len(SRC) + 1:].split("/")  # eco, category, pkg, version, file
        name = "__".join([parts[1], parts[2], parts[3]]).replace("@", "_")
        out = "%s/%s/%s" % (DST, eco, name)
        os.makedirs(out, exist_ok=True)
        r = subprocess.run(["unzip", "-q", "-P", "infected", "-d", out, z], capture_output=True, timeout=60)
        if r.returncode not in (0, 1): fail += 1
        else: n[eco] += 1
print("extracted", n, "failed", fail)
