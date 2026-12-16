# Recall and false-positive benchmark (Docker only)

Measures what the scanner does on packages known to be malicious (recall) and on ordinary popular packages (false positives).
**Nothing malicious is ever written to your own filesystem.** The dataset is cloned, unzipped and scanned inside Docker, in a
named volume. Every step that touches samples runs with `--network none`, `--cap-drop ALL` and `--security-opt no-new-privileges`;
the scanner only READS files and never runs a package. Only the `git clone` (and the benign fetches) use the network.

Source of malicious samples: Datadog's public malicious-software-packages-dataset (Apache-2.0; archives are zips with the password
`infected`; layout `samples/<ecosystem>/<category>/<package>/<version>/*.zip`, check its README first). Expect about 50 GB for the
clone and about 9 GB for the extracted subset; the Docker VM disk must have room.

## Setup

    docker build -f killcheck/bench/Dockerfile -t we-bench .          # from the repository root
    docker volume create we_bench_data
    docker run --rm -u 0 --cap-drop ALL --cap-add CHOWN -v we_bench_data:/data we-bench chown 10001 /data

## Fetch (network, one container, clone only)

    docker run --rm -u runner -v we_bench_data:/data --cap-drop ALL --security-opt no-new-privileges we-bench \
      git clone --depth 1 -q https://github.com/DataDog/malicious-software-packages-dataset.git /data/src

## Extract (no network)

All of PyPI and a hash-sampled ~11% of npm (edit `extract.py` to change the sample):

    docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --memory 2g --pids-limit 256 \
      -u runner -v we_bench_data:/data we-bench python3 -I /opt/we/extract.py

After extraction, `rm -rf /data/src` inside the volume frees most of the space.

## Split, scan, score (no network, read-only root)

    R() { docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
          --memory 4g --pids-limit 512 -u runner -v we_bench_data:/data we-bench python3 -I /opt/we/bench.py "$@"; }
    R split /data/mal/npm /data/split_npm.json                       # fixed salt: 30% DEV, 70% FROZEN
    R scan  /data/mal/npm /data/out_npm_dev --only /data/split_npm.json --part dev --workers 4
    R score /data/out_npm_dev --label "npm DEV"                      # per-package detail allowed on DEV only
    # tune detectors on DEV only, release, then once per tool version:
    R scan  /data/mal/npm /data/out_npm_frozen --only /data/split_npm.json --part frozen --workers 4
    R score /data/out_npm_frozen --frozen                            # writes a lock; refuses a second run

`misses_by_shape.py` prints counts (never sample content) of what the DEV packages below the gate look like; `hook_findings.py`
lists hook findings in a scan output (use it on benign sets only).

## Benign baseline (false positives)

Separate volume. `fetch_benign_npm.js` installs popular packages with `--ignore-scripts` (run it in a `node:20-slim` container, as its header says);
`fetch_benign_pypi.py` downloads the top PyPI sdists and unpacks them without running anything. Then scan with the same `R` command
(different volume) and `score` (no `--frozen`).

## Reading the numbers

Tiers: gate (>= high, what the default exit code uses), review (>= medium), any finding. Malice that sits in a file type the scanner
does not analyse (plain JS or Python with no install hook or startup file reaching it) will not be found: that is a limit of a
config-and-hook scanner, and the benchmark exists to show how large it is. Benign PyPI gate hits are mostly private keys in test
fixtures, which stay high by policy.

Clean up when done: `docker volume rm we_bench_data`.
