#!/usr/bin/env python3
"""Checks that every relative link in the Markdown files leads to a file and a heading."""

import os
import re
import subprocess
import sys


def anchors(path):
    """The names that GitHub gives to the headings of a file."""
    names, seen, in_code = set(), {}, False
    for line in open(path, encoding="utf-8"):
        if line.startswith("```"):
            in_code = not in_code
        heading = re.match(r"#{1,6} +(.*)", line)
        if in_code or not heading:
            continue
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.group(1).strip().lower())
        name = re.sub(r"[^\w\- ]", "", text).replace(" ", "-")
        count = seen.get(name, 0)
        seen[name] = count + 1
        names.add(f"{name}-{count}" if count else name)
    return names


def problems(path):
    text = re.sub(r"^```.*?^```", "", open(path, encoding="utf-8").read(), flags=re.S | re.M)
    for link in re.findall(r"\]\(([^)\s]+)\)", text):
        if re.match(r"[a-z]+:", link):
            continue
        name, _, heading = link.partition("#")
        target = os.path.normpath(os.path.join(os.path.dirname(path), name)) if name else path
        if not os.path.exists(target):
            yield f"{path}: {link}: there is no such file"
        elif heading and heading not in anchors(target):
            yield f"{path}: {link}: there is no such heading"


os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
listed = ["git", "ls-files", "-co", "--exclude-standard", "*.md", ":!vendor"]
files = subprocess.run(listed, check=True, capture_output=True, text=True).stdout.split()
found = [problem for path in files if os.path.exists(path) for problem in problems(path)]
print("\n".join(found), end="\n" if found else "")
sys.exit(1 if found else 0)
