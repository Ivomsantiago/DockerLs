"""Measure Docker build inputs without following symlinks in the context."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

MAX_CONTEXT_FILES = 50_000
_MAX_IGNORE_BYTES = 1024 * 1024
_LITERAL = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
_ROOT_SUFFIX = re.compile(r"\*\.[A-Za-z0-9._-]+")


class ContextTooLargeError(RuntimeError):
    """The context cannot be measured within its resource budget."""


def hash_file(path: Path) -> str:
    """Hash a regular file and refuse replacements or changes during the read."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise OSError(f"{path}: expected a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise OSError(f"{path}: file changed during open")
        digest = hashlib.file_digest(handle, "sha256")
        after = os.fstat(handle.fileno())
        if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise OSError(f"{path}: file changed during read")
    return f"sha256:{digest.hexdigest()}"


def _safe_exclusions(ignore: Path) -> tuple[frozenset[str], tuple[str, ...]]:
    """Only prune paths whose exclusion follows from a supported Docker rule.

    Complex positive rules only broaden the measurement. Complex negations
    disable pruning because they can bring an excluded descendant back.
    """
    try:
        info = ignore.lstat()
    except FileNotFoundError:
        return frozenset(), ()
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{ignore}: expected a regular Docker ignore file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(ignore, flags), "rb") as handle:
        if not os.path.samestat(info, os.fstat(handle.fileno())):
            raise OSError(f"{ignore}: ignore file changed during open")
        raw = handle.read(_MAX_IGNORE_BYTES + 1)
    if len(raw) > _MAX_IGNORE_BYTES:
        raise ContextTooLargeError("dockerignore is too large to measure")

    literals: set[str] = set()
    suffixes: set[str] = set()
    protected: set[str] = set()
    for raw_line in raw.decode("utf-8-sig").split("\n"):
        if raw_line.startswith("#"):
            continue
        line = raw_line.strip()
        if line.startswith("!"):
            name = line[1:].strip().strip("/")
            if not _LITERAL.fullmatch(name) or any(part in (".", "..") for part in name.split("/")):
                return frozenset(), ()
            protected.add(name.split("/", 1)[0])
        else:
            name = line.strip("/")
            if _LITERAL.fullmatch(name) and all(
                part not in (".", "..") for part in name.split("/")
            ):
                literals.add(name)
            elif _ROOT_SUFFIX.fullmatch(name):
                suffixes.add(name[1:])
    return (
        frozenset(name for name in literals if name.split("/", 1)[0] not in protected),
        tuple(
            sorted(
                suffix
                for suffix in suffixes
                if not any(name.endswith(suffix) for name in protected)
            )
        ),
    )


def hash_context(root: Path, *, dockerignore: Path | None = None) -> tuple[str, int]:
    """Return deterministic input digests, conservatively including uncertain paths."""
    ignore = dockerignore if dockerignore is not None else root / ".dockerignore"

    def ignore_digest() -> str:
        try:
            return hash_file(ignore)
        except FileNotFoundError:
            return ""

    before_ignore = ignore_digest()
    literals, suffixes = _safe_exclusions(ignore) if os.name == "posix" else (frozenset(), ())
    entries: list[tuple[str, bytes]] = []
    stack = [(root, "")]
    counted = 0
    while stack:
        directory, prefix = stack.pop()
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise OSError(f"{directory}: context directory changed during walk")
        with os.scandir(directory) as children:
            for child in children:
                relative = prefix + child.name
                path = directory / child.name
                if (
                    relative not in ("Dockerfile", ".dockerignore")
                    and path != ignore
                    and (relative in literals or (not prefix and child.name.endswith(suffixes)))
                ):
                    continue
                if len(entries) >= MAX_CONTEXT_FILES:
                    raise ContextTooLargeError(
                        f"context exceeds {MAX_CONTEXT_FILES} entries. Check .dockerignore"
                    )
                mode = child.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    stack.append((path, relative + "/"))
                    payload = b"d"
                elif stat.S_ISLNK(mode):
                    payload = b"l:" + os.fsencode(os.readlink(path))
                    counted += 1
                elif stat.S_ISREG(mode):
                    payload = b"f:" + hash_file(path).encode("ascii")
                    counted += 1
                else:
                    raise OSError(f"{path}: unsupported context entry")
                permissions = str(stat.S_IMODE(mode)).encode("ascii")
                entries.append((relative, permissions + b":" + payload))

    if ignore_digest() != before_ignore:
        raise OSError("Docker ignore file changed during measurement")
    digest = hashlib.sha256(b"dockerls-context-v2\0" + before_ignore.encode("ascii") + b"\0")
    for relative, payload in sorted(entries):
        digest.update(os.fsencode(relative) + b"\0" + payload + b"\0")
    return f"sha256:{digest.hexdigest()}", counted
