"""JSON Schema of ``report.json`` (draft 2020-12), shipped with the package for consumers and tests."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

SCHEMA_RESOURCE = "report.schema.json"


def schema_text() -> str:
    """The schema document as text, read from the installed package."""
    return files(__name__).joinpath(SCHEMA_RESOURCE).read_text(encoding="utf-8")


def load_schema() -> dict[str, Any]:
    """The parsed schema document."""
    document: dict[str, Any] = json.loads(schema_text())
    return document


__all__ = ["SCHEMA_RESOURCE", "load_schema", "schema_text"]
