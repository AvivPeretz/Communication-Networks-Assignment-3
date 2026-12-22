"""CUBIC congestion control (section 11.2).

Responsibility:
    Keep ``cwnd``, ``ssthresh``, ``Wmax``, ``K`` and the epoch start time, and update the
    window after every new ACK, loss and timeout as CUBIC prescribes.

How it fits in the system:
    A subclass of ``CongestionControl``; the client calls it through the shared interface.

The algorithm:
    - Slow start (cwnd < ssthresh): cwnd grows by one segment per acknowledged segment.
    - Congestion avoidance: cwnd follows the cubic curve of the time since the epoch began::

          W(t) = C * (t - K)^3 + W_origin      with  K = cbrt((W_origin - cwnd_at_epoch) / C)

      After a loss, cwnd_at_epoch = beta * Wmax and W_origin = Wmax, so this is exactly the
      assignment's ``K = cbrt(Wmax * (1 - beta) / C)``: the window climbs fast, flattens
      near Wmax (concave part), then accelerates past it (convex part).
    - Loss (three duplicate ACKs): Wmax = cwnd, cwnd = beta * cwnd, new epoch.
    - Timeout: Wmax = cwnd, ssthresh = beta * cwnd, cwnd = 1, slow start again; the epoch
      restarts when slow start ends (D-31).
"""

from __future__ import annotations

from typing import Any

from rdt.congestion.base import MIN_CWND, MIN_SSTHRESH, CongestionControl, rounded
from rdt.logger import EventLogger

CUBIC_C = 0.4      # growth constant of the cubic function (section 11.2)
CUBIC_BETA = 0.7   # multiplicative decrease factor after a loss (section 11.2)


class Cubic(CongestionControl):
    """The CUBIC algorithm with the constants of the assignment (C = 0.4, beta = 0.7)."""

    name = "cubic"

    def __init__(self, logger: EventLogger | None, max_window: float) -> None:
        """Start in slow start with no congestion event seen yet.

        How it works:
        1. ``w_max`` is 0 until the first congestion event.
        2. ``epoch_start`` is None until congestion avoidance begins; ``t`` is measured from it.
        3. ``w_origin`` is the plateau of the cubic curve (Wmax, or the current window if
           there was no larger window before).
        """
        super().__init__(logger, max_window)
        self.w_max = 0.0
        self.k = 0.0
        self.w_origin = 0.0
        self.epoch_start: float | None = None
        self.last_t = 0.0

    def window(self) -> float:
        """Return cwnd (CUBIC has only the loss-based window).

        How it works:
        1. The congestion window is cwnd itself.
        """
        return self.cwnd

    def target_window(self, t: float) -> float:
        """Return W(t) = C * (t - K)^3 + W_origin, the cubic target at ``t`` seconds into the epoch.

        How it works:
        1. At t = K the target equals W_origin (the old maximum); before K it is below and
           rising ever more slowly, after K it rises ever faster.

        Syntax: ``x ** 3`` is x to the power 3; it keeps the sign, so (t - K)^3 is negative
        while t < K.
        """
        return CUBIC_C * (t - self.k) ** 3 + self.w_origin

    def start_epoch(self, now: float) -> None:
        """Begin a congestion avoidance epoch at time ``now``.

        How it works:
        1. If the last maximum Wmax is above the current window, the curve's plateau is Wmax
           and K is the time needed to climb back to it: K = cbrt((Wmax - cwnd) / C).
        2. Otherwise (no congestion event yet, or the window is already above Wmax) the
           plateau is the current window and K = 0: growth is convex from the start (D-31).
        3. Either way W(0) equals the current cwnd, so the window never jumps.

        Syntax: ``value ** (1 / 3)`` is the cube root of a non-negative number.
        """
        self.epoch_start = now
        if self.w_max > self.cwnd:
            self.w_origin = self.w_max
            self.k = ((self.w_max - self.cwnd) / CUBIC_C) ** (1 / 3)
        else:
            self.w_origin = self.cwnd
            self.k = 0.0
        if self.logger is not None:
            self.logger.log("CUBIC_EPOCH_START", w_max=rounded(self.w_max), w_origin=rounded(self.w_origin),
                            k=rounded(self.k), cwnd=rounded(self.cwnd), ssthresh=rounded(self.ssthresh))

    def on_ack(self, newly_acked: int, ack: int, rtt: float | None, now: float) -> None:
        """Grow the window after a new ACK.

        How it works:
        1. Slow start: cwnd += newly acknowledged segments, but not beyond ssthresh
           (exponential growth: the window doubles every RTT).
        2. Congestion avoidance: start an epoch if none is running, then set cwnd to the
           cubic target W(t), t = seconds since the epoch began. W(t) never decreases, so
           ``max`` only guards against rounding.
        3. Cap at max_window and log the change.
        """
        old = self.window()
        if self.in_slow_start():
            self.cwnd = min(self.cwnd + self.slow_start_increase(newly_acked), self.ssthresh)
            cause = "slow_start"
        else:
            if self.epoch_start is None:
                self.start_epoch(now)
            assert self.epoch_start is not None
            self.last_t = now - self.epoch_start
            self.cwnd = max(self.cwnd, self.target_window(self.last_t))
            cause = "congestion_avoidance"
        self._cap()
        self._record(old, cause, ack=ack)

    def on_loss(self, seq: int, now: float) -> None:
        """Multiplicative decrease after three duplicate ACKs.

        How it works:
        1. Remember the window before the reduction: Wmax = cwnd.
        2. cwnd = beta * cwnd (70 % of its value), never below 1 segment.
        3. ssthresh = the new cwnd (at least 2), so growth continues in congestion avoidance.
        4. Start a new epoch now: K = cbrt(Wmax * (1 - beta) / C). Exception: if the window
           was so small that the new cwnd is below the minimum ssthresh of 2, the sender is
           back in slow start; then the epoch starts when slow start ends (D-31, D-38).
        """
        old = self.window()
        self.w_max = self.cwnd
        self.cwnd = max(MIN_CWND, self.cwnd * CUBIC_BETA)
        self.ssthresh = max(MIN_SSTHRESH, self.cwnd)
        self.last_t = 0.0
        if self.in_slow_start():
            self.epoch_start = None
        else:
            self.start_epoch(now)
        self._record(old, "loss", seq=seq)

    def on_timeout(self, seq: int, now: float) -> None:
        """Return to the most conservative state after a timeout.

        How it works:
        1. Wmax = cwnd (the window before the event), ssthresh = beta * cwnd (at least 2).
        2. cwnd = 1 segment, as the assignment requires, and slow start begins again.
        3. The epoch is cleared; a new one starts when slow start reaches ssthresh, with
           K computed from Wmax and the window at that moment (D-31).
        4. A repeated timeout with no progress since the last one (cwnd still 1) keeps
           Wmax and ssthresh: the congestion was already counted (D-38).
        """
        old = self.window()
        if not self.is_backed_off():
            self.w_max = self.cwnd
            self.ssthresh = max(MIN_SSTHRESH, self.cwnd * CUBIC_BETA)
        self.cwnd = MIN_CWND
        self.epoch_start = None
        self.last_t = 0.0
        self._record(old, "timeout", seq=seq)

    def state(self) -> dict[str, Any]:
        """Return CUBIC's variables for the log: cwnd, ssthresh, Wmax, K and t.

        How it works:
        1. ``t`` is the time since the epoch began at the last update (0 outside an epoch).
        """
        return {"cwnd": rounded(self.cwnd), "ssthresh": rounded(self.ssthresh), "w_max": rounded(self.w_max),
                "k": rounded(self.k), "t": rounded(self.last_t)}
