#!/usr/bin/env python3
"""Run the shell blocks of one section of a Markdown doc, as a reader would.

    hack/doc-run.py FILE HEADING [--occurrence K] [--only N]... [--skip N]...
                    [--sub OLD=NEW]... [--expect N=TEXT]... [--list]

HEADING is the heading line exactly as written, e.g. "### 2. Install boxe".
The section runs to the next heading of the same or a higher level. Each
```shell block in it runs in order, under bash -eo pipefail, from the current
directory. N counts the section's shell blocks from 1. --sub replaces text in
a block before it runs (a placeholder such as <version>).

Expected output: a ```text block that follows a shell block (with no other
block between) lists lines the output must contain, each within one line of
the output, compared with runs of whitespace collapsed. --expect N=TEXT
replaces block N's expected output, for a run whose result differs from the
doc's on purpose (a dummy API key). HEADING may occur more than once:
--occurrence picks one. A block followed by one may exit non-zero, as a curl
the policy denies does; any other block must exit 0. The first block that
fails stops the run.

Exported variables and the working directory carry from one block to the
next, and from one run to the next, through the file $DOC_RUN_STATE (default
$RUNNER_TEMP or /tmp, doc-run.state), so `export PATH=...` in one section
holds in the next. The state is saved however the block exits, so a block
whose output is checked may exit non-zero and still hand on its exports. A
block must not set its own EXIT trap. A command a block starts in the
background keeps running.

The fresh-cluster workflow (.github/workflows/fresh-cluster.yaml) runs the
install guide and the quickstart with it. docs/dev/ci.md has more.
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile

FENCE = re.compile(r"^(\s*)```(\S*)\s*$")
HEADING = re.compile(r"^(#+)\s")


def section(lines, heading, occurrence):
    found = [i for i, line in enumerate(lines) if line.rstrip("\n") == heading]
    if len(found) < occurrence:
        sys.exit(f"doc-run: heading {heading!r} found {len(found)} times, not {occurrence}")
    start = found[occurrence - 1]
    level = len(HEADING.match(heading).group(1))
    end = len(lines)
    in_fence = False
    for i in range(start + 1, len(lines)):
        if FENCE.match(lines[i]):
            in_fence = not in_fence
        m = HEADING.match(lines[i])
        if not in_fence and m and len(m.group(1)) <= level:
            end = i
            break
    return lines[start + 1:end]


def blocks(lines):
    """(lang, text) for each fenced block, in order, de-indented."""
    out, i = [], 0
    while i < len(lines):
        m = FENCE.match(lines[i])
        if not m or not m.group(2):
            i += 1
            continue
        indent, lang, body = m.group(1), m.group(2), []
        i += 1
        while i < len(lines) and lines[i].strip() != "```":
            body.append(lines[i][len(indent):] if lines[i].startswith(indent) else lines[i])
            i += 1
        out.append((lang, "".join(body)))
        i += 1
    return out


def norm(s):
    return " ".join(s.split())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("heading")
    ap.add_argument("--only", type=int, action="append", default=[])
    ap.add_argument("--skip", type=int, action="append", default=[])
    ap.add_argument("--sub", action="append", default=[])
    ap.add_argument("--occurrence", type=int, default=1)
    ap.add_argument("--expect", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()

    with open(a.file) as f:
        bs = blocks(section(f.readlines(), a.heading, a.occurrence))
    runs = []  # (n, script, expected or None)
    n = 0
    for k, (lang, text) in enumerate(bs):
        if lang != "shell":
            continue
        n += 1
        expected = bs[k + 1][1] if k + 1 < len(bs) and bs[k + 1][0] == "text" else None
        runs.append((n, text, expected))
    if not runs:
        sys.exit(f"doc-run: no shell block under {a.heading!r}")
    for e in a.expect:
        k, _, line = e.partition("=")
        if not k.isdigit() or not 1 <= int(k) <= n:
            sys.exit(f"doc-run: --expect {e!r}: no shell block {k}")
        runs[int(k) - 1] = (int(k), runs[int(k) - 1][1], line)
    for want in a.only + a.skip:
        if not 1 <= want <= n:
            sys.exit(f"doc-run: {a.heading!r} has {n} shell blocks, not {want}")

    state = os.environ.get("DOC_RUN_STATE") or os.path.join(
        os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), "doc-run.state")
    if a.list:
        for n, script, expected in runs:
            print(f"[{n}]\n{script}" + (f"expect:\n{expected}" if expected else ""))
        return
    for n, script, expected in runs:
        if (a.only and n not in a.only) or n in a.skip:
            continue
        for sub in a.sub:
            old, _, new = sub.partition("=")
            script = script.replace(old, new)
        print(f"::group::{a.file} {a.heading} [{n}]\n{script.rstrip()}", flush=True)
        # The EXIT trap saves the state however the block ends: a block with
        # expected output may set a variable and then exit non-zero.
        wrapped = (
            f'[ -f "{state}" ] && . "{state}"\n'
            f'trap \'{{ export -p; printf "cd %q\\n" "$PWD"; }} > "{state}"\' EXIT\n'
            "set -eo pipefail\n"
            f"{script}\n"
        )
        # Output to a file, not a pipe: a command the block leaves running in
        # the background would hold a pipe open.
        with tempfile.TemporaryFile("w+") as out:
            try:
                rc = subprocess.run(["bash", "-c", wrapped], stdout=out, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, timeout=a.timeout).returncode
            except subprocess.TimeoutExpired:
                rc = "timeout"
            out.seek(0)
            got = out.read()
        print(got.rstrip())
        print("::endgroup::", flush=True)
        if expected is None:
            if rc != 0:
                sys.exit(f"::error::{a.file}: {a.heading!r} block {n} exited {rc}")
            continue
        have = [norm(line) for line in got.splitlines()]
        missing = [line for line in expected.splitlines()
                   if norm(line) and not any(norm(line) in h for h in have)]
        if missing or rc == "timeout":
            sys.exit(f"::error::{a.file}: {a.heading!r} block {n} (exit {rc}) did not print: {missing}")
        print(f"{a.file}: {a.heading!r} block {n}: exit {rc}, output as documented")


if __name__ == "__main__":
    main()
