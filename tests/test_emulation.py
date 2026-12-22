"""Milestone 4 check of ``rdt/emulation.py``: seeded loss, FIFO delay, controlled drops."""

import unittest

from rdt.emulation import NetworkEmulator


def decisions(emulator: NetworkEmulator, seqs: list[int]) -> list[bool]:
    """Submit one transmission per sequence number and return the list of "dropped" flags.

    How it works:
    1. Every submission happens at time 0; only the loss decision matters here.
    """
    return [emulator.submit(b"x", seq, 0.0, {}).dropped for seq in seqs]


class LossTest(unittest.TestCase):
    """Loss decisions are random but repeatable."""

    def test_same_seed_same_decisions(self) -> None:
        """Two emulators with the same seed decide identically for the same order of transmissions.

        How it works:
        1. 2000 transmissions at 10% loss with seed 7, twice.
        2. A different seed gives a different pattern.
        """
        seqs = list(range(2000))
        first = decisions(NetworkEmulator(0.1, 50, seed=7), seqs)
        second = decisions(NetworkEmulator(0.1, 50, seed=7), seqs)
        other = decisions(NetworkEmulator(0.1, 50, seed=8), seqs)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)

    def test_loss_rate_matches_probability(self) -> None:
        """Over many transmissions the drop rate is close to loss_prob.

        How it works:
        1. 20000 draws at 2%: the expected count is 400; allow a generous margin.
        """
        dropped = sum(decisions(NetworkEmulator(0.02, 0, seed=1), list(range(20000))))
        self.assertTrue(300 < dropped < 500, dropped)

    def test_zero_loss_never_drops(self) -> None:
        """loss_prob 0 never drops (a draw is in [0, 1), never below 0).

        How it works:
        1. 5000 transmissions, none dropped.
        """
        self.assertFalse(any(decisions(NetworkEmulator(0.0, 0, seed=3), list(range(5000)))))

    def test_controlled_drops(self) -> None:
        """drop_segments "2,5,5" drops segment 2 once and segment 5 twice, nothing else.

        How it works:
        1. Transmissions: 0 1 2 2 5 5 5 3 -> dropped: F F T F T T F F.
        2. Controlled drops still consume their random draws (same draw sequence as without them).
        """
        emulator = NetworkEmulator(0.0, 0, seed=1, drop_segments=[2, 5, 5])
        self.assertEqual(decisions(emulator, [0, 1, 2, 2, 5, 5, 5, 3]),
                         [False, False, True, False, True, True, False, False])
        self.assertEqual(emulator.transmissions, 8)


class DelayTest(unittest.TestCase):
    """Delay with jitter, without ever reordering packets."""

    def test_fifo_release_times_never_decrease(self) -> None:
        """Release times along the queue never decrease, even with ±10 ms jitter.

        How it works:
        1. Submit 500 packets 1 ms apart (jitter is larger than the spacing, so a naive queue
           would reorder them).
        2. Check the queue order and that pop_due returns them in submission order.
        """
        emulator = NetworkEmulator(0.0, 50, seed=11)
        for index in range(500):
            emulator.submit(str(index).encode(), index, index * 0.001, {"seq": index})
        releases = [item.release_time for item in emulator.queue]
        self.assertEqual(releases, sorted(releases))
        popped = emulator.pop_due(10.0)
        self.assertEqual([item.info["seq"] for item in popped], list(range(500)))

    def test_delay_range(self) -> None:
        """Each delay is delay_ms ± 10 ms (or more, only because of the FIFO rule).

        How it works:
        1. Submit packets far apart in time, so the FIFO rule never applies.
        2. Every delay must be within [40, 60] ms.
        """
        emulator = NetworkEmulator(0.0, 50, seed=5)
        delays = [emulator.submit(b"x", i, i * 1.0, {}).delay_seconds for i in range(1000)]
        self.assertTrue(all(0.040 <= delay <= 0.060 for delay in delays))
        self.assertLess(min(delays), 0.042)
        self.assertGreater(max(delays), 0.058)

    def test_zero_delay_is_immediate(self) -> None:
        """delay_ms 0 means no delay and no jitter: the packet is due at once.

        How it works:
        1. The jitter amplitude is min(10, delay_ms) = 0.
        """
        emulator = NetworkEmulator(0.0, 0, seed=5)
        decision = emulator.submit(b"x", 0, 1.0, {})
        self.assertEqual(decision.delay_seconds, 0.0)
        self.assertEqual(len(emulator.pop_due(1.0)), 1)

    def test_dropped_packets_are_not_queued(self) -> None:
        """A dropped packet never enters the queue, so it can never reach the socket.

        How it works:
        1. Force a drop and check the queue stays empty.
        """
        emulator = NetworkEmulator(0.0, 50, seed=5, drop_segments=[0])
        self.assertTrue(emulator.submit(b"x", 0, 0.0, {}).dropped)
        self.assertEqual(emulator.pending(), 0)


if __name__ == "__main__":
    unittest.main()
