#!/usr/bin/env python3
"""Move every pin that names a specification hash or a reviewed source span.

`pins` recomputes the document hashes and the two profile hashes and writes
them wherever the tree pins the previous value. `baseline` records the commit
that holds those documents, and runs after that commit exists. `coverage`
follows each reviewed region to its place in the current source. A region whose
text changed is listed and refused until `--reviewed` states that a person or
agent read the change.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import hashlib
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import NoReturn

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = "docs/specification-manifest.txt"
BASELINE = "conformance/spec-baseline.toml"
ARCHITECTURE = "docs/arc-architecture-and-implementation-spec.md"
COMPANION = "docs/arc-mls-e2ee-extension.md"
REGISTRY = "docs/federation-v1-profile.registry"
SOURCES = "docs/protocol-sources-and-decisions.md"
CHECKER = "scripts/check-spec.sh"
PROFILES = (
    ("base-federation-v1", REGISTRY, b"agenc-chat base federation profile registry v1\0"),
    ("e2ee-mls-v1", COMPANION, b"agenc-chat ARC-MLS specification profile v1\0"),
)
# Records of one past revision. They keep the values of their own time.
HISTORY = re.compile(r"TODO\.md|docs/stage-.*|conformance/evidence/.*|conformance/.*-evidence.*\.md")
POLICIES = ("conformance/critical-coverage.toml", "conformance/release-critical-coverage.toml")
REGION = re.compile(
    r'file = "(?P<file>[^"]+)"\nitem = "(?P<item>[^"]+)"\nsource_sha256 = "(?P<source>[0-9a-f]{64})"\n'
    r'start_line = (?P<start>\d+)\nend_line = (?P<end>\d+)\nspan_sha256 = "(?P<span>[0-9a-f]{64})"\n'
)


class RefreezeError(ValueError):
    """A pin that cannot be moved without a decision."""


def digest(data: bytes) -> str:
    """Return the lowercase SHA-256 digest of `data`."""
    return hashlib.sha256(data).hexdigest()


def git(*arguments: str) -> bytes:
    """Return the output of one read-only Git command."""
    done = subprocess.run(["git", *arguments], cwd=ROOT, capture_output=True, check=False)
    if done.returncode != 0:
        raise RefreezeError(done.stderr.decode("utf-8", errors="replace").strip())
    return done.stdout


def manifest_values(text: str) -> dict[tuple[str, str], str]:
    """Return the frozen values, keyed by kind and name."""
    rows = [line.split("|") for line in text.splitlines()]
    return {(kind, name): value for kind, name, value in rows if kind != "manifest"}


def current_values() -> dict[tuple[str, str], str]:
    """Compute the frozen values from the documents as they are now."""
    values = {
        ("sha256", path): digest((ROOT / path).read_bytes())
        for path in (ARCHITECTURE, COMPANION, REGISTRY, SOURCES, CHECKER)
    }
    for name, path, label in PROFILES:
        raw = hashlib.sha256(label + (ROOT / path).read_bytes()).digest()
        values["profile-sha256", name] = raw.hex()
        values["profile-base64url", name] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return values


def move_pins() -> int:
    """Rewrite each previous value to its current one until nothing changes."""
    tracked = [
        path
        for path in git("ls-files", "-z").decode().split("\0")
        if path and path != BASELINE and not HISTORY.fullmatch(path) and (ROOT / path).is_file()
    ]
    moved: set[str] = set()
    # The architecture and the checker embed other values, so their own hashes settle last.
    for _round in range(len(PROFILES) + 3):
        previous = manifest_values((ROOT / MANIFEST).read_text(encoding="utf-8"))
        current = current_values()
        changes = {old: current[key] for key, old in previous.items() if old != current[key]}
        if not changes:
            break
        pattern = re.compile(b"|".join(re.escape(old.encode()) for old in changes))
        for path in tracked:
            data = (ROOT / path).read_bytes()
            result = pattern.sub(lambda match: changes[match.group().decode()].encode(), data)
            if result != data:
                (ROOT / path).write_bytes(result)
                moved.add(path)
    else:
        raise RefreezeError("the pinned values do not settle")
    for command in (
        ["scripts/requirements.py", "generate"],
        ["scripts/generate-stage-one.py"],
        ["scripts/generate-stage-three.py"],
    ):
        subprocess.run([sys.executable, *command], cwd=ROOT, check=True)
    return len(moved)


def move_baseline() -> str:
    """Record HEAD as the commit that holds the current frozen documents."""
    commit = git("rev-parse", "HEAD").decode().strip()
    for path in (ARCHITECTURE, COMPANION, REGISTRY, SOURCES, CHECKER, MANIFEST):
        if git("show", f"{commit}:{path}") != (ROOT / path).read_bytes():
            raise RefreezeError(f"commit the frozen document first: {path}")
    values = manifest_values((ROOT / MANIFEST).read_text(encoding="utf-8"))
    text = (ROOT / BASELINE).read_text(encoding="utf-8")
    text = re.sub(r'(frozen_at_commit = ")[0-9a-f]{40}', rf"\g<1>{commit}", text)
    for name, _path, _label in PROFILES:
        table = re.escape(name.replace("-", "_"))
        text = re.sub(
            rf'(\[profiles\.{table}\]\nsha256 = ")[^"]+("\nbase64url = ")[^"]+',
            rf"\g<1>{values['profile-sha256', name]}\g<2>{values['profile-base64url', name]}",
            text,
        )
    hashes = {path: value for (kind, path), value in values.items() if kind == "sha256"}
    hashes[MANIFEST] = digest((ROOT / MANIFEST).read_bytes())
    for path, value in hashes.items():
        text = re.sub(
            rf'(path = "{re.escape(path)}"\nrole = "[^"]+"\nsha256 = ")[^"]+',
            rf"\g<1>{value}",
            text,
        )
    (ROOT / BASELINE).write_text(text, encoding="utf-8")
    return commit


def coverage_checker() -> ModuleType:
    """Load the policy checker, whose item scan and inventory digest are used here."""
    spec = importlib.util.spec_from_file_location("check_coverage", ROOT / "scripts/check-coverage.py")
    if spec is None or spec.loader is None:
        raise RefreezeError("scripts/check-coverage.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Sources:
    """The current and previously reviewed bytes of each covered source."""

    def __init__(self, checker: ModuleType) -> None:
        self.checker = checker
        self.reviewed: dict[tuple[str, str], bytes] = {}
        self.maps: dict[tuple[str, str], dict[int, int]] = {}
        self.items: dict[str, dict[str, list[tuple[int, int]]]] = {}

    def old(self, path: str, expected: str) -> bytes:
        """Find the reviewed bytes in the history of `path`."""
        if (path, expected) not in self.reviewed:
            for commit in git("log", "--format=%H", "--full-history", "--", path).decode().split():
                found = subprocess.run(
                    ["git", "show", f"{commit}:{path}"], cwd=ROOT, capture_output=True, check=False
                )
                self.reviewed.setdefault((path, digest(found.stdout)), found.stdout)
                if (path, expected) in self.reviewed:
                    break
            else:
                raise RefreezeError(f"no commit holds the reviewed source of {path}")
        return self.reviewed[path, expected]

    def lines(self, path: str, expected: str, new: bytes) -> dict[int, int]:
        """Map each unchanged line number of the reviewed source to its current one."""
        if (path, expected) not in self.maps:
            before = self.old(path, expected).split(b"\n")
            after = new.split(b"\n")
            matcher = difflib.SequenceMatcher(None, before, after, autojunk=False)
            self.maps[path, expected] = {
                block.a + offset + 1: block.b + offset + 1
                for block in matcher.get_matching_blocks()
                for offset in range(block.size)
            }
        return self.maps[path, expected]

    def binds(self, path: str, new: bytes, item: str, start: int, end: int) -> bool:
        """Whether the moved span still holds the item it names."""
        if path not in self.items:
            self.items[path] = self.checker.source_items(new.decode("utf-8"))
        return self.checker.span_binds_item(self.items[path], item, start, end)


def move_coverage(reviewed: bool) -> list[str]:
    """Follow every reviewed region and return those whose text changed."""
    checker = coverage_checker()
    sources = Sources(checker)
    changed: list[str] = []
    lost: list[str] = []

    def follow(match: re.Match[str]) -> str:
        path, item, expected = match["file"], match["item"], match["source"]
        where = f"{path}: {item} (reviewed lines {match['start']}-{match['end']})"
        if not (ROOT / path).is_file():
            lost.append(where)
            return match.group()
        new = (ROOT / path).read_bytes()
        source = digest(new)
        if source == expected:
            return match.group()
        lines = sources.lines(path, expected, new)
        start, end = lines.get(int(match["start"])), lines.get(int(match["end"]))
        if start is None or end is None or not sources.binds(path, new, item, start, end):
            lost.append(where)
            return match.group()
        span = digest(b"\n".join(new.split(b"\n")[start - 1 : end]) + b"\n")
        if span != match["span"]:
            changed.append(where)
        return (
            f'file = "{path}"\nitem = "{item}"\nsource_sha256 = "{source}"\n'
            f'start_line = {start}\nend_line = {end}\nspan_sha256 = "{span}"\n'
        )

    count, inventory = checker.production_source_inventory(ROOT)
    results = {}
    for policy in POLICIES:
        text = REGION.sub(follow, (ROOT / policy).read_text(encoding="utf-8"))
        text = re.sub(r"(?m)^reviewed_source_files = \d+$", f"reviewed_source_files = {count}", text)
        text = re.sub(
            r'(?m)^reviewed_source_sha256 = "[0-9a-f]+"$',
            f'reviewed_source_sha256 = "{inventory}"',
            text,
        )
        results[policy] = text
    if lost or (changed and not reviewed):
        listing = [f"cannot follow: {entry}" for entry in sorted(set(lost))]
        listing += [f"changed, not reviewed: {entry}" for entry in sorted(set(changed))]
        raise RefreezeError("\n".join(listing))
    for policy, text in results.items():
        (ROOT / policy).write_text(text, encoding="utf-8")
    return sorted(set(changed))


def fail(message: str) -> NoReturn:
    """Print a stable command-line error and exit unsuccessfully."""
    print(f"refreeze failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    """Dispatch the three refreeze commands."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pins", "baseline", "coverage"))
    parser.add_argument(
        "--reviewed", action="store_true", help="accept regions whose text changed and was read"
    )
    arguments = parser.parse_args()
    try:
        if arguments.command == "pins":
            print(f"refreeze pins: {move_pins()} files moved; commit, then run baseline")
        elif arguments.command == "baseline":
            print(f"refreeze baseline: {move_baseline()}")
        else:
            changed = move_coverage(arguments.reviewed)
            print(f"refreeze coverage: ok ({len(changed)} changed regions accepted)")
    except (RefreezeError, OSError, UnicodeError, subprocess.CalledProcessError) as error:
        fail(str(error))


if __name__ == "__main__":
    main()
