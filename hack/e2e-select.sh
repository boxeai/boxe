#!/usr/bin/env bash
# The e2e suites `make gate` runs, as a go test -run regexp: the smoke
# suites plus the suites the changed paths map to (test/e2e/select.conf).
# Changed paths are those since the merge base with main, committed or not.
# It prints "none" when only documentation changed, and "all" when a
# changed path is not in the map (so nothing is under-tested).
#
#   hack/e2e-select.sh           the selection
#   hack/e2e-select.sh --check   fails if a mapped path or suite is gone
#   hack/e2e-select.sh -v        also says why each suite is selected
#   hack/e2e-select.sh --paths a b   the selection for these changed paths
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONF="$ROOT/test/e2e/select.conf"
cd "$ROOT"
exec python3 -I - "$CONF" "$@" <<'PY'
import glob, re, subprocess, sys
conf, args = sys.argv[1], sys.argv[2:]
verbose, check = "-v" in args, "--check" in args
given = args[args.index("--paths") + 1:] if "--paths" in args else None

suites = set()
defined = {}  # test file -> suites it defines
for f in glob.glob("test/e2e/*_test.go"):
    names = re.findall(r"^func (Test\w+)\(t \*testing\.T\)", open(f).read(), re.M)
    defined[f] = [n for n in names if n != "TestMain"]
    suites.update(defined[f])

smoke, prefixes = [], []
for line in open(conf):
    line = line.split("#", 1)[0].split()
    if not line:
        continue
    if line[0] == "smoke":
        smoke = line[1:]
    else:
        prefixes.append((line[0], [] if line[1:] == ["-"] else line[1:]))

if check:
    bad = [s for s in smoke if s not in suites]
    bad += [p for p, _ in prefixes if not glob.glob(p + "*")]
    bad += [s for _, ss in prefixes for s in ss if s not in suites]
    if bad:
        sys.exit("test/e2e/select.conf names what does not exist: " + " ".join(bad))
    print("test/e2e/select.conf: every path and suite exists")
    sys.exit(0)

def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout.split()
base = subprocess.run(["git", "merge-base", "HEAD", "main"], capture_output=True, text=True).stdout.strip() or "HEAD"
changed = given if given is not None else sorted(set(git("diff", "--name-only", base)) | set(git("ls-files", "--others", "--exclude-standard")))

picked, why, code = {}, [], False
for path in changed:
    if path in defined:
        code = True
        for s in defined[path]:
            picked.setdefault(s, path)
        continue
    best = max((p for p in prefixes if path.startswith(p[0])), key=lambda p: len(p[0]), default=None)
    if best is None:
        if verbose:
            print(f"{path}: not in test/e2e/select.conf, so every suite runs", file=sys.stderr)
        print("all")
        sys.exit(0)
    if best[1]:
        code = True
    for s in best[1]:
        picked.setdefault(s, path)
if not code:
    print("none")
    sys.exit(0)
for s in smoke:
    picked.setdefault(s, "smoke")
if verbose:
    for s in sorted(picked):
        print(f"{s}: {picked[s]}", file=sys.stderr)
print("^(" + "|".join(sorted(picked)) + ")$")
PY
