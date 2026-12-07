"""Shared file-walking, so the code scanner and the dependency scanner skip the
same noise (vendored code, virtualenvs, build output, .git)."""
from __future__ import annotations

from pathlib import Path

IGNORED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build",
    ".tox", ".mypy_cache", ".pytest_cache", "site-packages", ".eggs", "egg-info",
}


def is_ignored(path: Path) -> bool:
    return any(part in IGNORED_DIRS for part in path.parts)


def iter_files(root: Path):
    for path in sorted(root.rglob("*")):
        if path.is_file() and not is_ignored(path):
            yield path
