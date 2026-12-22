"""Network emulation on the sender: loss and delay of DATA packets (section 11.1).

Responsibility:
    Decide, for every DATA transmission, whether it is dropped, and if not, when it may be
    sent. Packets that are not dropped wait in a delayed FIFO queue until their release time.

How it fits in the system:
    The client calls ``submit`` instead of ``sendto`` for every DATA transmission (new or
    retransmitted). On every loop it calls ``pop_due`` and sends what is due. The client never
    sleeps: many packets wait in the queue at the same time while the client keeps
    processing ACKs and its timer, so the window is not limited to one packet per delay.

Rules (D-22 to D-25):
    1. One dedicated ``random.Random(seed)`` generator. Every transmission draws exactly two
       numbers, in this order: the loss draw in [0, 1), then the jitter. So the same seed and
       the same order of transmissions give the same decisions, for both algorithms.
    2. Dropped if listed in ``drop_segments`` (controlled loss) or if the draw < loss_prob.
       Both use the same DROPPED path.
    3. Otherwise delay = delay_ms + jitter, with jitter uniform in ±min(10 ms, delay_ms),
       so the delay is never negative and delay_ms = 0 means no delay at all.
    4. FIFO: a packet's release time is at least the previous packet's release time, so the
       jitter never reorders packets (reordering would cause false duplicate ACKs).
"""

from __future__ import annotations

import random
from collections import Counter, deque
from dataclasses import dataclass, field
from typing import Any

JITTER_MS = 10.0          # the ±10 ms jitter of section 11.1
MS_PER_SECOND = 1000.0


@dataclass
class EmulationDecision:
    """What the emulator decided for one DATA transmission.

    How it works:
    1. ``tx_index`` counts DATA transmissions from 1; with ``draw`` it lets two runs be
       compared decision by decision.
    2. ``dropped`` / ``forced``: lost, and whether because of drop_segments.
    3. ``delay_seconds`` and ``release_time`` (monotonic) are set only when not dropped.
    """

    tx_index: int
    draw: float
    dropped: bool
    forced: bool
    delay_seconds: float = 0.0
    release_time: float | None = None


@dataclass
class QueuedDatagram:
    """A DATA datagram waiting in the delayed queue.

    How it works:
    1. ``release_time`` is when it may go to the socket (time.monotonic()).
    2. ``queued_at`` is when it entered the queue; the RTT and the timer start here.
    3. ``info`` holds the log fields recorded when it was queued (seq, attempt, window...).
    """

    release_time: float
    datagram: bytes
    queued_at: float
    info: dict[str, Any] = field(default_factory=dict)


class NetworkEmulator:
    """Seeded loss decisions plus a FIFO delayed send queue."""

    def __init__(self, loss_prob: float, delay_ms: float, seed: int,
                 drop_segments: list[int] | None = None) -> None:
        """Create the generator, the controlled-drop counter and the empty queue.

        How it works:
        1. ``random.Random(seed)`` is a generator separate from Python's global one, so no
           other code can consume its numbers and change the decisions.
        2. ``Counter(drop_segments)`` counts how many times each listed segment is still
           to be dropped ("5,5" means its first two transmissions).

        Syntax: ``Counter`` (module collections) is a dict that counts items; a missing key
        reads as 0. ``deque`` is a list with fast appends and pops at both ends.
        """
        self.loss_prob = loss_prob
        self.delay_ms = delay_ms
        self.jitter_ms = min(JITTER_MS, delay_ms)
        self.rng = random.Random(seed)
        self.forced_drops: Counter[int] = Counter(drop_segments or [])
        self.queue: deque[QueuedDatagram] = deque()
        self.last_release_time = 0.0
        self.transmissions = 0

    def submit(self, datagram: bytes, seq: int, now: float, info: dict[str, Any]) -> EmulationDecision:
        """Decide the fate of one DATA transmission and queue it if it survives.

        How it works:
        1. Draw the loss number and the jitter (always both, see the module docstring).
        2. A controlled drop for this segment, or draw < loss_prob, drops the packet: it is
           never queued and never reaches the socket, so it is not in the PCAP either.
        3. Otherwise compute release = max(now + delay, previous release): the FIFO rule.
        4. Append to the queue with the log fields to use when it is actually sent.
        """
        self.transmissions += 1
        draw = self.rng.random()
        jitter_ms = self.rng.uniform(-self.jitter_ms, self.jitter_ms)
        forced = self.forced_drops[seq] > 0
        if forced:
            self.forced_drops[seq] -= 1
        if forced or draw < self.loss_prob:
            return EmulationDecision(self.transmissions, draw, dropped=True, forced=forced)

        delay_seconds = max(0.0, self.delay_ms + jitter_ms) / MS_PER_SECOND
        release_time = max(now + delay_seconds, self.last_release_time)
        self.last_release_time = release_time
        self.queue.append(QueuedDatagram(release_time, datagram, now, info))
        return EmulationDecision(self.transmissions, draw, dropped=False, forced=False,
                                 delay_seconds=release_time - now, release_time=release_time)

    def pop_due(self, now: float) -> list[QueuedDatagram]:
        """Remove and return every queued datagram whose release time has come, in order.

        How it works:
        1. Release times never decrease along the queue (FIFO rule), so it is enough to
           look at the front and stop at the first one that is not yet due.

        Syntax: ``deque.popleft()`` removes and returns the first item.
        """
        due = []
        while self.queue and self.queue[0].release_time <= now:
            due.append(self.queue.popleft())
        return due

    def next_release_time(self) -> float | None:
        """Return the release time of the first queued datagram, or None if the queue is empty.

        How it works:
        1. The front of the queue is always the next one to be released.
        """
        return self.queue[0].release_time if self.queue else None

    def pending(self) -> int:
        """Return how many datagrams wait in the queue.

        How it works:
        1. ``len`` of the deque.
        """
        return len(self.queue)

    def discard_all(self) -> int:
        """Empty the queue and return how many datagrams were thrown away.

        How it works:
        1. Used when the transfer is over: queued copies are no longer needed.
        """
        count = len(self.queue)
        self.queue.clear()
        return count
