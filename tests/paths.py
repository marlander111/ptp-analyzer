"""Filesystem locations shared by the v2 test suite."""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "tests" / "data"
LAB_DIR = DATA_DIR / "lab"
LAB_VALIDATION_DIR = DATA_DIR / "lab-validation"
"""Held-out corpus (generator seed 20261211): never used to tune episode thresholds."""
PUBLIC_DIR = DATA_DIR / "public"
LAB_TOOL_DIR = REPO_ROOT / "tools" / "lab"
