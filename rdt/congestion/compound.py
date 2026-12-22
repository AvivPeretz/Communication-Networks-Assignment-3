"""Compound TCP congestion control (section 12, the bonus).

Responsibility:
    Keep two windows, the loss-based ``cwnd`` and the delay-based ``dwnd``, plus ``RTT`` and
    ``BaseRTT``, and send with ``wnd = cwnd + dwnd`` (the client then applies
    ``min(wnd, rwnd)`` and ``window_size``).

How it fits in the system:
    A subclass of ``CongestionControl``; the client calls it through the shared interface
    and gives it an RTT sample with every new ACK that has a valid one (Karn's rule, D-28).

The algorithm (after Tan et al., "A Compound TCP Approach", 2006):
    - ``cwnd`` behaves like Reno: slow start, then +1 segment per window per RTT
      (``cwnd += newly_acked / wnd``), halved on loss, 1 after a timeout.
    - ``dwnd`` is updated once per round trip, in congestion avoidance only::

          Expected = wnd / BaseRTT        Actual = wnd / RTT
          diff     = (Expected - Actual) * BaseRTT        (segments queued in the network)
          diff <  GAMMA:  dwnd += max(ALPHA * wnd**K - 1, 0)   (network looks free: grow)
          diff >= GAMMA:  dwnd  = max(dwnd - ZETA * diff, 0)   (queues build up: back off)

    - Loss: the total window is multiplied by (1 - BETA): cwnd = cwnd / 2 and
      dwnd = max(wnd * (1 - BETA) - cwnd_new, 0).
    - Timeout: cwnd = 1, dwnd = 0, slow start again (the conservative state).

    The constants are adapted to this emulated network (D-33): RTT stays between about 40 and
    60 ms and the window is at most 64, so ``diff`` never reaches the literature's 30 segments.
"""

from __future__ import annotations

from typing import Any

from rdt.congestion.base import MIN_CWND, MIN_SSTHRESH, CongestionControl, rounded
from rdt.logger import EventLogger

CTCP_ALPHA = 0.5          # scale of the dwnd increase (literature: 1/8, too small for wnd <= 64)
CTCP_K = 0.75             # exponent of the dwnd increase (literature value)
CTCP_ZETA = 1.0           # how many segments dwnd loses per segment of diff (literature value)
CTCP_BETA = 0.5           # multiplicative decrease of the total window on loss (literature value)
CTCP_GAMMA = 5.0          # diff threshold in segments (literature: 30, unreachable here)
MS_PER_SECOND = 1000.0


class Compound(CongestionControl):
    """Compound TCP: wnd = cwnd (loss-based) + dwnd (delay-based)."""

    name = "compound"

    def __init__(self, logger: EventLogger | None, max_window: float) -> None:
        """Start like Reno (cwnd = 2, ssthresh = 64) with dwnd = 0 and no RTT measured yet.

        How it works:
        1. ``base_rtt`` is the smallest RTT seen so far: the transit time without queueing.
        2. ``rtt`` is the latest valid sample.
        3. ``last_dwnd_update`` makes the delay-based part run once per round trip.
        """
        super().__init__(logger, max_window)
        self.dwnd = 0.0
        self.rtt: float | None = None
        self.base_rtt: float | None = None
        self.diff: float | None = None
        self.last_dwnd_update: float | None = None

    def window(self) -> float:
        """Return the total window wnd = cwnd + dwnd.

        How it works:
        1. The sum of the two components; ``_limit`` keeps it at most max_window.
        """
        return self.cwnd + self.dwnd

    def _limit(self) -> None:
        """Keep cwnd in [1, max_window] and dwnd in [0, max_window - cwnd].

        How it works:
        1. Cap cwnd first (shared helper), then give dwnd only the room that is left, so
           the total never exceeds the receive window.
        """
        self._cap()
        self.dwnd = max(0.0, min(self.dwnd, self.max_window - self.cwnd))

    def _take_rtt_sample(self, rtt: float | None) -> None:
        """Record an RTT sample: RTT = this sample, BaseRTT = the smallest sample so far.

        How it works:
        1. None (no valid sample for this ACK) changes nothing.
        """
        if rtt is None:
            return
        self.rtt = rtt
        self.base_rtt = rtt if self.base_rtt is None else min(self.base_rtt, rtt)

    def compute_diff(self) -> float:
        """Return diff = (Expected - Actual) * BaseRTT, in segments.

        How it works:
        1. Expected = wnd / BaseRTT: the rate if no packet waited in a queue.
        2. Actual = wnd / RTT: the rate actually achieved with the current RTT.
        3. Their difference times BaseRTT estimates how many segments are queued.
        """
        assert self.rtt is not None and self.base_rtt is not None
        wnd = self.window()
        expected = wnd / self.base_rtt
        actual = wnd / self.rtt
        return (expected - actual) * self.base_rtt

    def on_ack(self, newly_acked: int, ack: int, rtt: float | None, now: float) -> None:
        """Grow cwnd (Reno) on every new ACK and update dwnd once per round trip.

        How it works:
        1. Take the RTT sample (updates RTT and BaseRTT).
        2. Slow start: cwnd += newly acknowledged segments (at most 2 per ACK, D-37), up to
           ssthresh; dwnd is frozen.
        3. Congestion avoidance: cwnd += newly_acked / wnd (about +1 segment per RTT).
           If at least one RTT passed since the last dwnd update, run the delay-based step.
        4. Keep both within their limits and log the change, with RTT, BaseRTT, diff,
           cwnd and dwnd.
        """
        old = self.window()
        self._take_rtt_sample(rtt)
        cause = "slow_start"
        if self.in_slow_start():
            self.cwnd = min(self.cwnd + self.slow_start_increase(newly_acked), self.ssthresh)
        else:
            cause = "congestion_avoidance"
            self.cwnd += newly_acked / self.window()
            if self._round_trip_passed(now):
                cause = self._update_dwnd(now, ack)
        self._limit()
        self._record(old, cause, ack=ack)

    def _round_trip_passed(self, now: float) -> bool:
        """Return True when the delay-based step is due (once per RTT).

        How it works:
        1. Without an RTT sample there is nothing to compare yet.
        2. The first time, start counting from now.
        3. Afterwards, due when at least one RTT (the latest sample) has passed.
        """
        if self.rtt is None or self.base_rtt is None:
            return False
        if self.last_dwnd_update is None:
            self.last_dwnd_update = now
            return False
        return now - self.last_dwnd_update >= self.rtt

    def _update_dwnd(self, now: float, ack: int) -> str:
        """Run the delay-based step and return the cause to log.

        How it works:
        1. Compute diff from the current window, RTT and BaseRTT.
        2. diff < GAMMA: little queueing, so grow dwnd by max(ALPHA * wnd^K - 1, 0).
        3. diff >= GAMMA: queues are building, so shrink dwnd by ZETA * diff (not below 0),
           even though no packet was lost.
        4. Log a DWND_UPDATE event every round (also when dwnd does not change).

        Syntax: ``wnd ** CTCP_K`` raises wnd to the power 0.75.
        """
        assert self.rtt is not None and self.base_rtt is not None
        self.last_dwnd_update = now
        self.diff = self.compute_diff()
        wnd = self.window()
        old_dwnd = self.dwnd
        if self.diff < CTCP_GAMMA:
            self.dwnd += max(CTCP_ALPHA * wnd ** CTCP_K - 1.0, 0.0)
            action = "dwnd_increase"
        else:
            self.dwnd = max(0.0, self.dwnd - CTCP_ZETA * self.diff)
            action = "dwnd_decrease"
        self._limit()
        if self.logger is not None:
            self.logger.log("DWND_UPDATE", ack=ack, action=action, diff=rounded(self.diff),
                            gamma=CTCP_GAMMA, old_dwnd=rounded(old_dwnd), dwnd=rounded(self.dwnd),
                            cwnd=rounded(self.cwnd), rtt_ms=rounded(self.rtt * MS_PER_SECOND),
                            base_rtt_ms=rounded(self.base_rtt * MS_PER_SECOND))
        return action

    def on_loss(self, seq: int, now: float) -> None:
        """Multiplicative decrease of both components after three duplicate ACKs.

        How it works:
        1. wnd = cwnd + dwnd before the event.
        2. cwnd = cwnd * (1 - BETA) (halved, as Reno), at least 1; ssthresh = the new cwnd.
        3. dwnd = max(wnd * (1 - BETA) - cwnd_new, 0), so the total is also halved.
        """
        old = self.window()
        self.cwnd = max(MIN_CWND, self.cwnd * (1 - CTCP_BETA))
        self.dwnd = max(0.0, old * (1 - CTCP_BETA) - self.cwnd)
        self.ssthresh = max(MIN_SSTHRESH, self.cwnd)
        self._limit()
        self._record(old, "loss", seq=seq)

    def on_timeout(self, seq: int, now: float) -> None:
        """Reset to the most conservative state after a timeout.

        How it works:
        1. ssthresh = half the total window (at least 2).
        2. cwnd = 1 and dwnd = 0: the delay-based part starts again from nothing, and only
           grows again once slow start has ended.
        3. A repeated timeout with no progress since the last one (window still 1) keeps
           ssthresh: the congestion was already counted (D-38).
        """
        old = self.window()
        if not self.is_backed_off():
            self.ssthresh = max(MIN_SSTHRESH, old * (1 - CTCP_BETA))
        self.cwnd = MIN_CWND
        self.dwnd = 0.0
        self.last_dwnd_update = None
        self._record(old, "timeout", seq=seq)

    def state(self) -> dict[str, Any]:
        """Return Compound's variables for the log: cwnd, dwnd, ssthresh, RTT, BaseRTT, diff.

        How it works:
        1. Times are logged in milliseconds; values not measured yet are None.
        """
        return {"cwnd": rounded(self.cwnd), "dwnd": rounded(self.dwnd), "ssthresh": rounded(self.ssthresh),
                "rtt_ms": rounded(None if self.rtt is None else self.rtt * MS_PER_SECOND),
                "base_rtt_ms": rounded(None if self.base_rtt is None else self.base_rtt * MS_PER_SECOND),
                "diff": rounded(self.diff)}
