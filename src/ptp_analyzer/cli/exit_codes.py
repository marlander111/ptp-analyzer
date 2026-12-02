"""Process exit codes (stable API, design §7.8)."""

from enum import IntEnum


class ExitCode(IntEnum):
    """Exit status of ``ptp-analyzer``."""

    OK = 0
    """No problems at or above the ``--fail-on`` threshold."""
    PROBLEMS = 1
    """Problems at or above the ``--fail-on`` threshold were found."""
    USAGE = 2
    """Invalid usage or unreadable input."""
    INTERNAL = 3
    """Unexpected internal error."""
