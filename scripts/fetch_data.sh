#!/usr/bin/env bash
# Check out both advisory databases at the commits pinned in data/sources.lock (GitHub-reviewed advisories only
# for the GitHub database) and write data/sources.json.
set -euo pipefail
cd "$(dirname "$0")/.."
D=.cache/data
mkdir -p "$D"

pin() { awk -v k="$1" '$1 == k {print $2, $3}' data/sources.lock; }

checkout() {                       # checkout NAME [SPARSE_DIR]
  read -r url rev < <(pin "$1")
  local dir="$D/$1"
  if [ ! -d "$dir/.git" ]; then
    git init -q "$dir" && git -C "$dir" remote add origin "$url"
  fi
  if [ -n "${2:-}" ]; then
    git -C "$dir" sparse-checkout init --cone && git -C "$dir" sparse-checkout set "$2"
  fi
  git -C "$dir" fetch -q --depth 1 --filter=blob:none origin "$rev"
  git -C "$dir" checkout -q --detach FETCH_HEAD
  test "$(git -C "$dir" rev-parse HEAD)" = "$rev"
  echo "$1 $rev $(git -C "$dir" log -1 --format=%cs)"
}

checkout pypa-advisory-database
checkout advisory-database advisories/github-reviewed

python3 - <<'PY'
import json, subprocess
out = {}
for line in open("data/sources.lock"):
    if line.startswith("#") or not line.strip():
        continue
    name, url, rev = line.split()
    date = subprocess.run(["git", "-C", f".cache/data/{name}", "log", "-1", "--format=%cs"],
                          capture_output=True, text=True, check=True).stdout.strip()
    out[name] = {"url": url, "commit": rev, "date": date}
json.dump(out, open("data/sources.json", "w"), indent=1, sort_keys=True)
open("data/sources.json", "a").write("\n")
PY
