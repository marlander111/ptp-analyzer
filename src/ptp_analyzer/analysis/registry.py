"""Declarative analyzer registry and ``--only``/``--skip`` selection."""

from __future__ import annotations

from collections.abc import Sequence

from ptp_analyzer.analysis.base import Analyzer
from ptp_analyzer.analysis.inventory import InventoryAnalyzer

ANALYZERS: tuple[type[Analyzer], ...] = (InventoryAnalyzer,)
"""Execution and report order."""


def analyzer_names() -> list[str]:
    return [analyzer.name for analyzer in ANALYZERS]


def select_analyzers(only: Sequence[str] = (), skip: Sequence[str] = ()) -> list[Analyzer]:
    """Instantiate the selected analyzers in registry order.

    Raises ``ValueError`` for unknown names or when the selection is empty.
    """
    known = analyzer_names()
    unknown = sorted({name for name in (*only, *skip) if name not in known})
    if unknown:
        raise ValueError(f"unknown analyzer {', '.join(unknown)} (choose from {', '.join(known)})")
    chosen = [cls() for cls in ANALYZERS if (not only or cls.name in only) and cls.name not in skip]
    if not chosen:
        raise ValueError("the analyzer selection is empty")
    return chosen
