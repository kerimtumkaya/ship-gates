"""What both preflight scripts share: the finding itself, running a command, listing the files git tracks."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Finding:
    check: str
    path: str
    key: str                 # with check and path: what makes it the same finding in another commit
    text: str
    line: int = 0
    value: float = 0         # a measurement; a known finding blocks again when it grows
    blocks: bool = True
    old: bool = False
    package: str = ""        # the rest is for known vulnerabilities only
    advisory: str = ""
    score: float = 0
    fix: str | None = None

    @property
    def identity(self):
        return self.check, self.path, self.key

    def __str__(self):
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"- **{self.check}** `{where}` {self.text}{' (already there)' if self.old else ''}"


def sh(cmd, cwd):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
    except FileNotFoundError as e:
        raise RuntimeError(f"{cmd[0]} is not installed, so this check did not run") from e


def tracked(repo):
    """Tracked files and new files that are not ignored, as they are in the working tree."""
    out = sh(["git", "ls-files", "-co", "--exclude-standard", "-z"], repo).stdout.split("\0")
    return sorted({f for f in out if f and (Path(repo) / f).is_file()})
