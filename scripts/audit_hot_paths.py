#!/usr/bin/env python3
"""Static panic-hazard audit for builds WITHOUT a Rust toolchain.

Release profile uses `panic = "abort"`: ONE panic on a network-reachable path kills the whole
tunnel process. This scanner strips `#[cfg(test)]` modules, comments and string literals and then
reports, per file, constructs that can panic on attacker-influenced data:

  unwrap      `.unwrap()`            (excluding `unwrap_or*`, `unwrap_or_else(|e| e.into_inner())`)
  expect      `.expect(`
  panic       panic!/unreachable!/todo!/unimplemented!/assert!/assert_eq!  (non debug_assert)
  index       `buf[expr]` or `buf[a..b]` on a non-literal bound (possible OOB)
  divmod      `/ x` or `% x` with a non-literal divisor (possible div-by-zero)
  sub         `a - b` on likely-unsigned lengths/counters (possible underflow -> panic in debug,
              wrap in release; flagged only for `len() -`)

It is a TRIAGE tool (false positives expected), not a proof. Usage:
    python3 scripts/audit_hot_paths.py [--top N] [--file src/x.rs] [--json]
Exit code is 0 unless --max-panic-sites N is given and production
unwrap+expect+panic sites exceed N (CI ratchet: the count may only shrink).
"""
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "src")


def strip_tests_and_noise(s: str) -> str:
    """Remove #[cfg(test)] blocks, comments, string/char literal bodies. Keeps line structure."""
    out = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if s.startswith("//", i):
            j = s.find("\n", i)
            j = n if j < 0 else j
            i = j
            continue
        if s.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if s.startswith("/*", i):
                    depth += 1
                    i += 2
                elif s.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    if s[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        m = re.match(r'b?r(#*)"', s[i:i + 12])
        if m and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")):
            end = '"' + m.group(1)
            j = s.find(end, i + len(m.group(0)))
            j = n if j < 0 else j
            out.append('""' + "\n" * s.count("\n", i, j))
            i = j + len(end)
            continue
        if c == '"' or (c == "b" and s.startswith('b"', i)):
            if c == "b":
                i += 1
            i += 1
            nl = 0
            while i < n and s[i] != '"':
                if s[i] == "\\":
                    i += 1
                if i < n and s[i] == "\n":
                    nl += 1
                i += 1
            i += 1
            out.append('""' + "\n" * nl)
            continue
        if c == "'":
            m = re.match(r"'(\\.[^']*|[^\\'])'", s[i:i + 12])
            if m:
                out.append("'_'")
                i += len(m.group(0))
                continue
        out.append(c)
        i += 1
    text = "".join(out)
    # drop `#[cfg(test)] mod x { ... }` (brace matched)
    res, pos = [], 0
    for m in re.finditer(r"#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{", text):
        if m.start() < pos:
            continue
        depth, k = 1, m.end()
        while k < len(text) and depth:
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
            k += 1
        res.append(text[pos:m.start()])
        res.append("\n" * text.count("\n", m.start(), k))
        pos = k
    res.append(text[pos:])
    return "".join(res)


PATTERNS = {
    "unwrap": re.compile(r"\.unwrap\(\)"),
    "expect": re.compile(r"\.expect\("),
    "panic": re.compile(r"\b(?:panic|unreachable|todo|unimplemented|assert|assert_eq|assert_ne)!\s*[\(\[{]"),
    "index": re.compile(r"[A-Za-z_\)\]]\[(?!\s*\]) *(?:[^\]\[\n]*\.\.[^\]\[\n]*|[a-z_][A-Za-z0-9_\.\(\)]*)\]"),
    "divmod": re.compile(r"[\w\)\]]\s*[/%]\s*(?![0-9_\.]+\b)[a-z_][\w\.\(\)]*"),
    "sub": re.compile(r"\.len\(\)\s*-\s*[a-z0-9_]"),
}
# lock-poison unwraps are harmless under panic=abort and are conventionally recovered; skip them.
BENIGN_UNWRAP = re.compile(r"\.(lock|read|write)\(\)\.unwrap\(\)")


def scan_file(path: str):
    raw = open(path, encoding="utf-8").read()
    txt = strip_tests_and_noise(raw)
    hits = {k: [] for k in PATTERNS}
    for ln, line in enumerate(txt.split("\n"), 1):
        for k, rx in PATTERNS.items():
            if not rx.search(line):
                continue
            if k == "unwrap" and BENIGN_UNWRAP.search(line):
                continue
            if k == "index" and ("vec![" in line or "&[" in line and "]" in line and "[" not in line.replace("&[", "")):
                continue
            hits[k].append(ln)
    return hits


def main():
    top, only, as_json, max_panic_sites = 25, None, False, None
    a = sys.argv[1:]
    while a:
        x = a.pop(0)
        if x == "--top":
            top = int(a.pop(0))
        elif x == "--file":
            only = a.pop(0)
        elif x == "--json":
            as_json = True
        elif x == "--max-panic-sites":
            max_panic_sites = int(a.pop(0))
    files = []
    for dp, _, fn in os.walk(SRC):
        for f in fn:
            if f.endswith(".rs"):
                files.append(os.path.join(dp, f))
    files.sort()
    rows = []
    for p in files:
        rel = os.path.relpath(p, ROOT)
        if only and os.path.normpath(only) != os.path.normpath(rel):
            continue
        h = scan_file(p)
        score = len(h["unwrap"]) * 3 + len(h["expect"]) * 3 + len(h["panic"]) * 2 + len(h["index"]) + len(h["divmod"]) + len(h["sub"])
        rows.append((score, rel, h))
    rows.sort(key=lambda r: -r[0])
    if as_json:
        print(json.dumps({r[1]: {k: v for k, v in r[2].items() if v} for r in rows}, indent=1))
        return
    print(f"{'file':34} {'unwrap':>6} {'expect':>6} {'panic':>5} {'index':>5} {'divmod':>6} {'sub':>4} {'score':>6}")
    tot = {k: 0 for k in PATTERNS}
    for score, rel, h in rows:
        for k in PATTERNS:
            tot[k] += len(h[k])
    for score, rel, h in rows[:top]:
        print(f"{rel:34} {len(h['unwrap']):6} {len(h['expect']):6} {len(h['panic']):5} {len(h['index']):5} {len(h['divmod']):6} {len(h['sub']):4} {score:6}")
    print("-" * 80)
    print(f"{'TOTAL (' + str(len(rows)) + ' files)':34} {tot['unwrap']:6} {tot['expect']:6} {tot['panic']:5} {tot['index']:5} {tot['divmod']:6} {tot['sub']:4}")
    if only:
        for k, v in rows[0][2].items():
            if v:
                print(k, v)
    if max_panic_sites is not None:
        sites = tot["unwrap"] + tot["expect"] + tot["panic"]
        print(f"panic sites (unwrap+expect+panic): {sites} (ratchet max {max_panic_sites})")
        if sites > max_panic_sites:
            print("FAIL: new production panic site(s); convert to a graceful error "
                  "or, if provably safe, lower the ratchet only with justification.")
            sys.exit(1)


if __name__ == "__main__":
    main()
