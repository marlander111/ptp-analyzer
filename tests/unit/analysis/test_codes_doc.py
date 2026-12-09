"""docs/findings.md documents every finding code with its actual severity, and nothing else."""

import re

from ptp_analyzer.analysis import FindingCode
from tests.paths import REPO_ROOT

ROW = re.compile(r"^\| `([A-Z0-9_]+)` \| (error|warning|info) \|", re.MULTILINE)


def test_every_code_is_documented_with_its_severity() -> None:
    text = (REPO_ROOT / "docs" / "findings.md").read_text(encoding="utf-8")
    rows = ROW.findall(text)
    documented = dict(rows)
    assert len(rows) == len(documented), "a code is documented twice"
    actual = {str(code): code.severity.name.lower() for code in FindingCode}
    assert documented == actual
