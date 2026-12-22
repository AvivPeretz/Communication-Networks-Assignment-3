"""Congestion control algorithms behind one small interface.

``create(name, logger, max_window)`` returns the algorithm chosen by the ``cc`` key, so the
client never contains algorithm-specific branches:

- ``cubic``: ``rdt/congestion/cubic.py`` (section 11.2)
- ``compound``: ``rdt/congestion/compound.py`` (section 12, the bonus)
"""

from __future__ import annotations

from rdt.congestion.base import CongestionControl
from rdt.congestion.compound import Compound
from rdt.congestion.cubic import Cubic
from rdt.logger import EventLogger

ALGORITHMS: dict[str, type[CongestionControl]] = {"cubic": Cubic, "compound": Compound}


def create(name: str, logger: EventLogger | None, max_window: float) -> CongestionControl:
    """Return a new congestion control object for the algorithm ``name``.

    How it works:
    1. Look the class up by name and instantiate it.

    Syntax: ``type[CongestionControl]`` means "a class that is CongestionControl or a subclass".
    """
    try:
        algorithm = ALGORITHMS[name]
    except KeyError:
        raise ValueError(f"unknown congestion control algorithm {name!r}") from None
    return algorithm(logger, max_window)
