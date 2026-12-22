"""The interface every congestion control algorithm implements, and its shared logging.

Responsibility:
    Define the four calls the client makes (``window``, ``on_ack``, ``on_loss``,
    ``on_timeout``) and log every change of the congestion window in one uniform format.

How it fits in the system:
    ``client.py`` holds one ``CongestionControl`` object and never asks which algorithm it
    is: the allowed window is ``min(window_size, rwnd, floor(cc.window()))``. CUBIC
    (``cubic.py``) and Compound TCP (``compound.py``) are subclasses. A window is measured in
    segments and kept as a float; only the client rounds it down, when it decides how many
    segments may be in flight (D-30).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from rdt.logger import EventLogger

INITIAL_CWND = 2.0       # "example initial size: 2 packets" (section 11.2)
INITIAL_SSTHRESH = 64.0  # "arbitrarily high ... say 64 packets" (section 11.2)
MIN_CWND = 1.0           # the window never goes below one segment
MIN_SSTHRESH = 2.0       # a reduction never sets ssthresh below two segments
LOG_DECIMALS = 4         # window values are rounded to this many decimals in the log
SLOW_START_ACK_LIMIT = 2  # one ACK grows cwnd by at most 2 segments in slow start (RFC 3465, D-37)


class CongestionControl(ABC):
    """Base class: slow start state, the window cap and uniform change logging.

    How it works:
    1. ``cwnd`` and ``ssthresh`` exist in every algorithm (loss-based part).
    2. ``max_window`` caps the window at the receive window (64): a larger value could never
       be used and would only distort the algorithm's memory of the last maximum.
    3. Subclasses implement the four abstract methods and call ``_record`` after every update.

    Syntax: ``ABC`` with ``@abstractmethod`` makes Python refuse to create an object of a
    class that does not implement every abstract method.
    """

    name = "base"

    def __init__(self, logger: EventLogger | None, max_window: float) -> None:
        """Start in slow start with cwnd = 2 and ssthresh = 64.

        How it works:
        1. Keep the logger (None disables logging, used by unit tests).
        """
        self.logger = logger
        self.max_window = max_window
        self.cwnd = INITIAL_CWND
        self.ssthresh = INITIAL_SSTHRESH

    # ------------------------------------------------------------------ interface
    @abstractmethod
    def window(self) -> float:
        """Return the congestion window in segments (a float; the client rounds it down).

        How it works:
        1. Each algorithm returns its own window (CUBIC: cwnd; Compound: cwnd + dwnd).
        """

    @abstractmethod
    def on_ack(self, newly_acked: int, ack: int, rtt: float | None, now: float) -> None:
        """React to a new cumulative ACK that acknowledged ``newly_acked`` segments.

        ``rtt`` is the RTT sample in seconds, or None when no valid sample exists (D-28).
        ``now`` is the monotonic time in seconds.

        How it works:
        1. Called by the client for every new ACK, partial ACKs during recovery included.
        2. The algorithm grows its window (slow start or congestion avoidance) and logs it.
        """

    @abstractmethod
    def on_loss(self, seq: int, now: float) -> None:
        """React to a loss detected by three duplicate ACKs (one congestion event).

        How it works:
        1. Called once per recovery, so several losses in one window reduce the window once.
        """

    @abstractmethod
    def on_timeout(self, seq: int, now: float) -> None:
        """React to a retransmission timeout (a severe congestion signal).

        How it works:
        1. Called on every timeout; the algorithm returns to cwnd = 1 and slow start.
        """

    @abstractmethod
    def state(self) -> dict[str, Any]:
        """Return the algorithm's variables, for the log.

        How it works:
        1. A dictionary of rounded values; it is merged into every CWND_CHANGE event.
        """

    # ------------------------------------------------------------------ helpers
    def in_slow_start(self) -> bool:
        """Return True while cwnd is below ssthresh (slow start), False in congestion avoidance.

        How it works:
        1. The classic TCP rule: below ssthresh the window grows exponentially.
        """
        return self.cwnd < self.ssthresh

    def slow_start_increase(self, newly_acked: int) -> float:
        """Return how much one ACK grows cwnd in slow start: one per segment, at most 2.

        How it works:
        1. Slow start adds one segment per acknowledged segment, so cwnd doubles per RTT.
        2. One ACK that jumps over many segments (a hole filled after a timeout) must not
           lift cwnd from 1 to ssthresh at once; Appropriate Byte Counting (RFC 3465)
           limits the increase per ACK to 2 segments (D-37).
        """
        return float(min(newly_acked, SLOW_START_ACK_LIMIT))

    def is_backed_off(self) -> bool:
        """Return True if the window is already at its minimum after an earlier timeout.

        How it works:
        1. After a timeout cwnd = 1, and any new ACK in slow start grows it. A second
           timeout while the window is still 1 therefore means no progress since the
           first one: the same loss, timed out again (D-38).
        """
        return self.window() <= MIN_CWND

    def phase(self) -> str:
        """Return the current phase name, as written in the log.

        How it works:
        1. "slow_start" or "congestion_avoidance", from ``in_slow_start``.
        """
        return "slow_start" if self.in_slow_start() else "congestion_avoidance"

    def _cap(self) -> None:
        """Keep cwnd between MIN_CWND and max_window.

        How it works:
        1. ``min`` then ``max`` clamp the value into the range.
        """
        self.cwnd = max(MIN_CWND, min(self.cwnd, self.max_window))

    def _record(self, old_window: float, cause: str, **reference: int) -> None:
        """Log a CWND_CHANGE event if the window changed.

        How it works:
        1. Compare the old and the new total window (rounded, so float noise is not logged).
        2. Log: algorithm, old, new, cause, the sequence or ACK number given as ``reference``
           (``ack=...`` or ``seq=...``), the phase, and every variable from ``state()``.

        Syntax: ``**reference`` collects keyword arguments, so callers write
        ``self._record(old, "loss", seq=7)``.
        """
        new_window = self.window()
        if self.logger is None or round(old_window, LOG_DECIMALS) == round(new_window, LOG_DECIMALS):
            return
        self.logger.log("CWND_CHANGE", algorithm=self.name, old=round(old_window, LOG_DECIMALS),
                        new=round(new_window, LOG_DECIMALS), cause=cause, **reference,
                        phase=self.phase(), **self.state())


def rounded(value: float | None) -> float | None:
    """Round a value for the log, keeping None as None.

    How it works:
    1. ``round(value, LOG_DECIMALS)`` unless the value is missing.
    """
    return None if value is None else round(value, LOG_DECIMALS)
