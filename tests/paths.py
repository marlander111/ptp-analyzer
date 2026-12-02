"""Filesystem locations shared by the v2 test suite."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "tests" / "data"
LAB_DIR = DATA_DIR / "lab"
PUBLIC_DIR = DATA_DIR / "public"
LAB_TOOL_DIR = REPO_ROOT / "tools" / "lab"
