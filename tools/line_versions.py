#!/usr/bin/env python3
"""A package that differs from the previous Stable line needs a higher version.

pkg replaces an installed package only when the offered version is higher. If a
port changed in this line but kept (or lowered) its version, a firewall updated
from the previous line keeps the old files.

Usage: line_versions.py <previous line ref> [<this line ref>]
"""
import re
import subprocess
import sys


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def version(makefile: str) -> tuple[list[int], int]:
    name = re.search(r"^(?:PORTVERSION|DISTVERSION)\s*[?:]?=\s*(\S+)", makefile, re.M)
    revision = re.search(r"^PORTREVISION\s*[?:]?=\s*(\d+)", makefile, re.M)
    return [int(n) for n in re.findall(r"\d+", name[1])] if name else [], int(revision[1]) if revision else 0


def problems(before: str, now: str) -> list[str]:
    changed = set(git("diff", "--name-only", before, now).split("\n"))
    old_files = set(git("ls-tree", "-r", "--name-only", before).split("\n"))
    found = []
    for path in git("ls-tree", "-r", "--name-only", now).split("\n"):
        if not re.fullmatch(r"[^/]+/[^/]+/Makefile", path) or path not in old_files:
            continue
        port = path[: -len("Makefile")]
        if not any(name.startswith(port) for name in changed):
            continue
        old, new = version(git("show", f"{before}:{path}")), version(git("show", f"{now}:{path}"))
        if new <= old:
            found.append(f"{port.rstrip('/')}: {old} -> {new}, raise PORTREVISION above the previous line")
    return found


if __name__ == "__main__":
    result = problems(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "HEAD")
    print("\n".join(result) or "every changed package has a higher version than the previous line")
    raise SystemExit(1 if result else 0)
