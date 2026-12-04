"""Logging setup. Task: FX-001.

Library code only calls ``logging.getLogger(__name__)``. Only the CLI calls :func:`setup_logging`,
which attaches a ``rich`` handler to the ``flawx`` logger.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

LOGGER_NAME = "flawx"


def setup_logging(verbose: bool = False) -> None:
    """Configure the ``flawx`` logger for console use. Safe to call more than once."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG if verbose else logging.WARNING)
    for handler in list(logger.handlers):
        if isinstance(handler, RichHandler):
            logger.removeHandler(handler)
    handler = RichHandler(
        console=Console(stderr=True),
        show_path=verbose,
        show_time=verbose,
        rich_tracebacks=True,
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
