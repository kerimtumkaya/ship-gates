"""Shared helpers: load the skill scripts as modules and build throwaway git repositories."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def qg():
    return load("quality_gate", SKILLS / "quality-gate" / "scripts" / "quality_gate.py")


@pytest.fixture(scope="session")
def rc():
    return load("review_context", SKILLS / "pr-review" / "scripts" / "review_context.py")


class Repo:
    def __init__(self, path: Path):
        self.path = path
        path.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "Test")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.path, capture_output=True, text=True, check=True).stdout

    def write(self, name, text):
        p = self.path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def commit(self, message="change"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD").strip()


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path / "repo")


CLEAN = '''def add(a, b):
    return a + b


def scale(values, factor):
    out = []
    for v in values:
        out.append(v * factor)
    return out
'''

CLEAN_TEST = '''from calc import add, scale


def test_add():
    assert add(2, 3) == 5


def test_scale():
    assert scale([1, 2], 3) == [3, 6]
'''


def block(name):
    lines = "\n".join(f"    total = total + {i} * factor  # step {i}" for i in range(14))
    return f"def {name}(factor):\n    total = 0\n{lines}\n    return total\n"
