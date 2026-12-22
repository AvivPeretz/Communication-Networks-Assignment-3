"""Which maximum message size applies to which sequence number.

Responsibility:
    Keep the list of size announcements ``(from_seq, limit)`` and answer
    "what is the largest payload segment number N may carry?".

How it fits in the system:
    The server owns the maximum message size (D-05). It sends the first announcement
    ``(0, maximum_msg_size)`` in the SYN-ACK and, with dynamic message size enabled, later
    announcements in its DATA-ACKs. Both sides keep the same ``SizeSchedule``:

    - the client cuts segment N with ``limit_for(N)``, only when N is first sent;
    - the server checks every DATA against ``limit_for(seq)``.

    Because a limit is tied to sequence numbers and not to the moment it was announced, a
    retransmission of an older, larger segment never breaks the rule: that segment number
    was governed by the older limit (D-11).
"""

from __future__ import annotations

from bisect import bisect_right


class SizeSchedule:
    """An ordered list of ``(from_seq, limit)`` announcements.

    How it works:
    1. The first entry always starts at segment 0.
    2. Each later entry says: from this segment number on, payloads may be at most this many bytes.
    3. ``limit_for(seq)`` finds the last entry whose ``from_seq`` is not above ``seq``.
    """

    def __init__(self, initial_limit: int) -> None:
        """Create a schedule whose only entry is ``(0, initial_limit)``.

        How it works:
        1. Two parallel lists keep the start numbers and the limits in increasing order,
           so ``bisect`` can search the start numbers.
        """
        if initial_limit < 1:
            raise ValueError("a size limit must be at least 1 byte")
        self._starts: list[int] = [0]
        self._limits: list[int] = [initial_limit]

    def limit_for(self, seq: int) -> int:
        """Return the maximum payload size of segment number ``seq``.

        How it works:
        1. ``bisect_right(starts, seq)`` returns how many start numbers are <= seq.
        2. The entry just before that position is the one in force for ``seq``.

        Syntax: ``bisect_right`` (module ``bisect``) is a binary search in a sorted list.
        """
        index = bisect_right(self._starts, seq) - 1
        return self._limits[index]

    def latest(self) -> tuple[int, int]:
        """Return the newest announcement as ``(from_seq, limit)``.

        How it works:
        1. The lists are sorted, so the newest entry is the last one.
        """
        return self._starts[-1], self._limits[-1]

    def announce(self, from_seq: int, limit: int) -> bool:
        """Add the announcement "from ``from_seq`` on, at most ``limit`` bytes".

        How it works:
        1. Repeating the newest announcement changes nothing and returns False (every
           DATA-ACK repeats it, so this is the common case).
        2. A new announcement must start after the newest one; an older or conflicting one
           raises ValueError, because it would change the rule for segments that may
           already exist.
        3. Otherwise append it and return True.
        """
        if limit < 1:
            raise ValueError("a size limit must be at least 1 byte")
        newest_start, newest_limit = self.latest()
        if (from_seq, limit) == (newest_start, newest_limit):
            return False
        if from_seq <= newest_start:
            raise ValueError(f"announcement ({from_seq}, {limit}) does not come after the newest "
                             f"one ({newest_start}, {newest_limit})")
        self._starts.append(from_seq)
        self._limits.append(limit)
        return True

    def entries(self) -> list[tuple[int, int]]:
        """Return every announcement as a list of ``(from_seq, limit)`` pairs.

        How it works:
        1. ``zip`` pairs the two lists item by item; ``list`` collects the pairs.
        """
        return list(zip(self._starts, self._limits))
