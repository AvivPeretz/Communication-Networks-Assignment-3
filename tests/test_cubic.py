"""Milestone 5 check: CUBIC. Unit tests of K, W(t), the loss reduction and the timeout,
then a real transfer whose log shows slow start, congestion avoidance and reductions.
"""

import random
import unittest

from rdt.congestion import create
from rdt.congestion.cubic import CUBIC_BETA, CUBIC_C, Cubic
from rdt.logger import EventLogger
from tests.harness import quick_config, run_transfer

MAX_WINDOW = 64.0


def cubic_with_window(cwnd: float) -> Cubic:
    """Return a CUBIC object in congestion avoidance with the given window.

    How it works:
    1. Set ssthresh to the window, so the next ACK is handled by congestion avoidance.
    """
    cubic = Cubic(None, MAX_WINDOW)
    cubic.cwnd = cwnd
    cubic.ssthresh = cwnd
    return cubic


class CubicFormulaTest(unittest.TestCase):
    """The formulas of section 11.2."""

    def test_k_after_loss(self) -> None:
        """K = cbrt(Wmax * (1 - beta) / C); with Wmax = 10: cbrt(7.5) = 1.9574.

        How it works:
        1. A loss at cwnd 10 sets Wmax = 10 and computes K.
        """
        cubic = cubic_with_window(10.0)
        cubic.on_loss(seq=0, now=100.0)
        self.assertEqual(cubic.w_max, 10.0)
        self.assertAlmostEqual(cubic.k, (10.0 * (1 - CUBIC_BETA) / CUBIC_C) ** (1 / 3), places=9)
        self.assertAlmostEqual(cubic.k, 1.957434, places=5)

    def test_reduction_by_beta(self) -> None:
        """After a loss cwnd = 0.7 * cwnd and ssthresh = the new cwnd.

        How it works:
        1. 10 -> 7.0; the phase becomes congestion avoidance.
        """
        cubic = cubic_with_window(10.0)
        cubic.on_loss(seq=3, now=0.0)
        self.assertAlmostEqual(cubic.cwnd, 7.0)
        self.assertAlmostEqual(cubic.ssthresh, 7.0)
        self.assertEqual(cubic.phase(), "congestion_avoidance")

    def test_w_of_t(self) -> None:
        """W(0) = beta * Wmax, W(K) = Wmax, W(2K) = Wmax + C * K^3.

        How it works:
        1. Evaluate the target window at three moments after a loss at cwnd 10.
        2. The curve is concave before K (growth slows near Wmax) and convex after it.
        """
        cubic = cubic_with_window(10.0)
        cubic.on_loss(seq=0, now=0.0)
        k = cubic.k
        self.assertAlmostEqual(cubic.target_window(0.0), 7.0, places=9)
        self.assertAlmostEqual(cubic.target_window(k), 10.0, places=9)
        self.assertAlmostEqual(cubic.target_window(2 * k), 10.0 + CUBIC_C * k ** 3, places=9)
        early_growth = cubic.target_window(0.5) - cubic.target_window(0.0)
        late_growth = cubic.target_window(k) - cubic.target_window(k - 0.5)
        self.assertGreater(early_growth, late_growth)

    def test_ack_follows_the_curve(self) -> None:
        """In congestion avoidance an ACK sets cwnd to W(t), t = seconds since the loss.

        How it works:
        1. Loss at t = 100 s; an ACK at 100 + K gives cwnd = Wmax = 10.
        2. A later ACK at 100 + 2K gives 13 (10 + 0.4 * K^3 = 10 + 3).
        """
        cubic = cubic_with_window(10.0)
        cubic.on_loss(seq=0, now=100.0)
        cubic.on_ack(newly_acked=1, ack=1, rtt=None, now=100.0 + cubic.k)
        self.assertAlmostEqual(cubic.cwnd, 10.0, places=6)
        cubic.on_ack(newly_acked=1, ack=2, rtt=None, now=100.0 + 2 * cubic.k)
        self.assertAlmostEqual(cubic.cwnd, 13.0, places=6)


class CubicStateTest(unittest.TestCase):
    """Slow start, timeouts and the edge cases of D-31."""

    def test_slow_start(self) -> None:
        """cwnd starts at 2 and grows by one per acknowledged segment, up to ssthresh.

        How it works:
        1. Two ACKs of one segment: 2 -> 3 -> 4.
        2. With ssthresh lowered to 5, an ACK of 3 segments stops at 5.
        """
        cubic = Cubic(None, MAX_WINDOW)
        self.assertEqual((cubic.cwnd, cubic.ssthresh), (2.0, 64.0))
        cubic.on_ack(1, 0, None, 0.0)
        cubic.on_ack(1, 1, None, 0.0)
        self.assertEqual(cubic.cwnd, 4.0)
        cubic.ssthresh = 5.0
        cubic.on_ack(3, 4, None, 0.0)
        self.assertEqual(cubic.cwnd, 5.0)

    def test_timeout(self) -> None:
        """A timeout sets Wmax = cwnd, ssthresh = 0.7 * cwnd and cwnd = 1 (slow start again).

        How it works:
        1. Timeout at cwnd 20: Wmax 20, ssthresh 14, cwnd 1, no epoch.
        2. Slow start back to 14, then the epoch starts with K = cbrt((20 - 14) / C):
           the curve still aims at the old maximum (D-31).
        """
        cubic = cubic_with_window(20.0)
        cubic.on_timeout(seq=7, now=0.0)
        self.assertEqual((cubic.cwnd, cubic.ssthresh, cubic.w_max), (1.0, 14.0, 20.0))
        self.assertIsNone(cubic.epoch_start)
        self.assertEqual(cubic.phase(), "slow_start")
        for ack in range(13):
            cubic.on_ack(1, ack, None, 1.0)
        self.assertEqual(cubic.cwnd, 14.0)
        cubic.on_ack(1, 13, None, 2.0)
        self.assertEqual(cubic.epoch_start, 2.0)
        self.assertAlmostEqual(cubic.k, ((20.0 - 14.0) / CUBIC_C) ** (1 / 3))
        self.assertEqual(cubic.w_origin, 20.0)

    def test_avoidance_without_earlier_loss(self) -> None:
        """Entering congestion avoidance with no loss yet: K = 0, the curve starts at cwnd.

        How it works:
        1. Wmax is 0, so the plateau is the current window and growth is convex at once.
        """
        cubic = cubic_with_window(30.0)
        cubic.on_ack(1, 0, None, 10.0)
        self.assertEqual((cubic.k, cubic.w_origin), (0.0, 30.0))
        cubic.on_ack(1, 1, None, 12.0)
        self.assertAlmostEqual(cubic.cwnd, 30.0 + CUBIC_C * 2.0 ** 3)

    def test_window_never_below_one_or_above_cap(self) -> None:
        """Repeated losses stop at 1; the cubic curve stops at the receive window.

        How it works:
        1. Ten losses in a row from cwnd 2 leave cwnd at 1.0 exactly.
        2. A very late ACK in avoidance would give a huge W(t); cwnd stays at 64.
        """
        cubic = cubic_with_window(2.0)
        for index in range(10):
            cubic.on_loss(index, float(index))
        self.assertEqual(cubic.cwnd, 1.0)
        cubic = cubic_with_window(60.0)
        cubic.on_ack(1, 0, None, 0.0)
        cubic.on_ack(1, 1, None, 1000.0)
        self.assertEqual(cubic.cwnd, MAX_WINDOW)

    def test_changes_are_logged(self) -> None:
        """Every change writes CWND_CHANGE with old, new, cause and the seq or ack.

        How it works:
        1. One slow start ACK, one loss and one timeout give three records with those causes.
        """
        logger = EventLogger(None, role="client", quiet=True)
        cubic = create("cubic", logger, MAX_WINDOW)
        cubic.on_ack(1, 0, None, 0.0)
        cubic.on_loss(5, 1.0)
        cubic.on_timeout(6, 2.0)
        changes = logger.events("CWND_CHANGE")
        self.assertEqual([c["cause"] for c in changes], ["slow_start", "loss", "timeout"])
        self.assertEqual((changes[0]["old"], changes[0]["new"], changes[0]["ack"]), (2.0, 3.0, 0))
        self.assertEqual((changes[1]["seq"], changes[1]["new"]), (5, 2.1))
        self.assertEqual(changes[2]["new"], 1.0)
        for change in changes:
            self.assertTrue({"cwnd", "ssthresh", "w_max", "k", "t"} <= set(change))


class CubicInTransferTest(unittest.TestCase):
    """A real transfer with CUBIC: the log shows every phase."""

    def test_log_shows_all_phases(self) -> None:
        """Window 64 and controlled drops: slow start, avoidance, a loss and a timeout.

        How it works:
        1. 400 segments with a 2 ms delay; segment 150 is dropped (three duplicate ACKs:
           a "loss" reduction) and the last segment is dropped (a "timeout").
        2. Congestion avoidance after the loss must make the window grow again.
        3. The file must arrive intact.
        """
        data = random.Random(5).randbytes(4000)
        client = quick_config(window_size=64, delay_ms=2, timeout=0.3, drop_segments=[150, 399])
        run = run_transfer(data, client, quick_config(maximum_msg_size=10))
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.received, data)
        changes = run.client("CWND_CHANGE")
        causes = {change["cause"] for change in changes}
        self.assertTrue({"slow_start", "congestion_avoidance", "loss", "timeout"} <= causes, causes)
        loss = next(c for c in changes if c["cause"] == "loss")
        self.assertAlmostEqual(loss["new"], round(loss["old"] * CUBIC_BETA, 4), places=3)
        after_loss = changes[changes.index(loss) + 1:]
        self.assertTrue(any(c["cause"] == "congestion_avoidance" and c["new"] > loss["new"] for c in after_loss))
        sent = [e for e in run.client("DATA_QUEUED") if e["reason"] == "new"]
        self.assertTrue(all(e["in_flight"] <= e["allowed_window"] for e in sent))


class CubicEdgeCaseTest(unittest.TestCase):
    """Fixes from the code review: D-37 and D-38."""

    def test_slow_start_growth_per_ack_is_limited(self) -> None:
        """One ACK covering 40 segments after a timeout grows cwnd by 2, not to ssthresh.

        How it works:
        1. Timeout at cwnd 40 (ssthresh 28, cwnd 1), then one ACK for 40 segments.
        """
        cubic = cubic_with_window(40.0)
        cubic.on_timeout(seq=0, now=0.0)
        cubic.on_ack(newly_acked=40, ack=40, rtt=None, now=0.1)
        self.assertAlmostEqual(cubic.cwnd, 3.0)

    def test_repeated_timeout_keeps_w_max_and_ssthresh(self) -> None:
        """A second timeout with no progress does not shrink Wmax to 1 or ssthresh further.

        How it works:
        1. Timeout at cwnd 20 (Wmax 20, ssthresh 14), then two more timeouts at cwnd 1.
        """
        cubic = cubic_with_window(20.0)
        for _ in range(3):
            cubic.on_timeout(seq=0, now=0.0)
        self.assertEqual(cubic.w_max, 20.0)
        self.assertAlmostEqual(cubic.ssthresh, 14.0)
        self.assertEqual(cubic.cwnd, 1.0)

    def test_loss_into_slow_start_starts_no_epoch(self) -> None:
        """A loss at cwnd 2 leaves cwnd 1.4 < ssthresh 2: slow start, no stale epoch.

        How it works:
        1. The epoch must start only when congestion avoidance starts (D-31).
        """
        cubic = cubic_with_window(2.0)
        cubic.on_loss(seq=0, now=5.0)
        self.assertEqual(cubic.phase(), "slow_start")
        self.assertIsNone(cubic.epoch_start)
        cubic.on_ack(newly_acked=1, ack=1, rtt=None, now=9.0)    # reaches ssthresh 2
        cubic.on_ack(newly_acked=1, ack=2, rtt=None, now=9.0)    # first avoidance ACK
        self.assertEqual(cubic.epoch_start, 9.0)


if __name__ == "__main__":
    unittest.main()
