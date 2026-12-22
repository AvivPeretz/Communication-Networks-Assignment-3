"""Milestone 6 check (bonus): Compound TCP. Unit tests of diff, the dwnd increase and
decrease, the loss and timeout reactions, then a real transfer whose log shows dwnd both
growing and shrinking.
"""

import random
import unittest

from rdt.congestion import create
from rdt.congestion.compound import (CTCP_ALPHA, CTCP_BETA, CTCP_GAMMA, CTCP_K, CTCP_ZETA,
                                     Compound)
from rdt.logger import EventLogger
from tests.harness import quick_config, run_transfer

MAX_WINDOW = 64.0
BASE_RTT = 0.040   # seconds: the emulated 50 ms delay minus the 10 ms jitter


def compound_in_avoidance(cwnd: float, dwnd: float = 0.0) -> Compound:
    """Return a Compound object in congestion avoidance with BaseRTT already measured.

    How it works:
    1. ssthresh = cwnd, so the next ACK is handled by congestion avoidance.
    2. One RTT sample of BASE_RTT and a first dwnd-round start at t = 0.
    """
    ctcp = Compound(None, MAX_WINDOW)
    ctcp.cwnd = cwnd
    ctcp.ssthresh = cwnd
    ctcp.dwnd = dwnd
    ctcp.rtt = BASE_RTT
    ctcp.base_rtt = BASE_RTT
    ctcp.last_dwnd_update = 0.0
    return ctcp


class CompoundFormulaTest(unittest.TestCase):
    """The formulas of section 12."""

    def test_total_window_is_sum(self) -> None:
        """wnd = cwnd + dwnd.

        How it works:
        1. Set both components and read window().
        """
        ctcp = compound_in_avoidance(10.0, 4.5)
        self.assertAlmostEqual(ctcp.window(), 14.5)

    def test_diff_formula(self) -> None:
        """diff = (wnd/BaseRTT - wnd/RTT) * BaseRTT; wnd 20, 40 ms vs 50 ms gives 4 segments.

        How it works:
        1. Expected = 500 seg/s, Actual = 400 seg/s, difference 100 * 0.04 = 4.
        """
        ctcp = compound_in_avoidance(20.0)
        ctcp.rtt = 0.050
        self.assertAlmostEqual(ctcp.compute_diff(), 4.0)

    def test_diff_is_zero_without_queueing(self) -> None:
        """With RTT == BaseRTT, diff = 0 (the reason constant delay alone is not enough).

        How it works:
        1. Both rates are equal, so nothing is queued.
        """
        self.assertAlmostEqual(compound_in_avoidance(20.0).compute_diff(), 0.0)

    def test_dwnd_grows_when_diff_small(self) -> None:
        """diff < gamma: dwnd += alpha * wnd^k - 1, once per RTT.

        How it works:
        1. An ACK one RTT after the last round with RTT == BaseRTT (diff 0).
        2. cwnd also grows by 1/wnd (Reno congestion avoidance), so compute the expected
           dwnd from the window at the moment of the dwnd step.
        """
        ctcp = compound_in_avoidance(16.0)
        ctcp.on_ack(newly_acked=1, ack=10, rtt=BASE_RTT, now=BASE_RTT)
        wnd_at_step = 16.0 + 1 / 16.0
        self.assertAlmostEqual(ctcp.dwnd, CTCP_ALPHA * wnd_at_step ** CTCP_K - 1.0, places=9)
        self.assertAlmostEqual(ctcp.diff, 0.0)

    def test_dwnd_shrinks_when_diff_large(self) -> None:
        """diff >= gamma: dwnd = max(dwnd - zeta * diff, 0), without any loss.

        How it works:
        1. wnd = 30 with RTT 60 ms against BaseRTT 40 ms gives diff = 10 > gamma.
        """
        ctcp = compound_in_avoidance(10.0, 20.0)
        ctcp.on_ack(newly_acked=1, ack=10, rtt=0.060, now=0.1)
        self.assertGreaterEqual(ctcp.diff, CTCP_GAMMA)
        expected_wnd = 30.0 + 1 / 30.0
        expected_diff = expected_wnd * (1 - BASE_RTT / 0.060)
        self.assertAlmostEqual(ctcp.dwnd, 20.0 - CTCP_ZETA * expected_diff, places=9)

    def test_dwnd_once_per_rtt(self) -> None:
        """Two ACKs within the same RTT change dwnd once.

        How it works:
        1. The first ACK after one RTT runs the step; the next, 1 ms later, does not.
        """
        ctcp = compound_in_avoidance(16.0)
        ctcp.on_ack(1, 10, BASE_RTT, now=BASE_RTT)
        after_first = ctcp.dwnd
        ctcp.on_ack(1, 11, BASE_RTT, now=BASE_RTT + 0.001)
        self.assertEqual(ctcp.dwnd, after_first)

    def test_dwnd_frozen_in_slow_start(self) -> None:
        """In slow start only cwnd grows (the delay-based part starts in avoidance).

        How it works:
        1. A fresh object (cwnd 2, ssthresh 64) receives ACKs with RTT samples.
        """
        ctcp = Compound(None, MAX_WINDOW)
        for index in range(5):
            ctcp.on_ack(1, index, BASE_RTT, now=index * 0.05)
        self.assertEqual(ctcp.dwnd, 0.0)
        self.assertAlmostEqual(ctcp.cwnd, 7.0)

    def test_base_rtt_is_minimum(self) -> None:
        """BaseRTT is the smallest sample; RTT the latest; None samples (Karn) are ignored.

        How it works:
        1. Feed 50, 42, None, 55 ms.
        """
        ctcp = Compound(None, MAX_WINDOW)
        for sample in (0.050, 0.042, None, 0.055):
            ctcp.on_ack(1, 0, sample, now=0.0)
        self.assertAlmostEqual(ctcp.base_rtt, 0.042)
        self.assertAlmostEqual(ctcp.rtt, 0.055)

    def test_loss_halves_both(self) -> None:
        """Loss: cwnd = cwnd/2, dwnd = wnd/2 - cwnd_new (total halved), ssthresh = cwnd.

        How it works:
        1. cwnd 20 + dwnd 10 = 30 -> cwnd 10, dwnd 5, total 15.
        """
        ctcp = compound_in_avoidance(20.0, 10.0)
        ctcp.on_loss(seq=5, now=1.0)
        self.assertAlmostEqual(ctcp.cwnd, 20.0 * (1 - CTCP_BETA))
        self.assertAlmostEqual(ctcp.dwnd, 5.0)
        self.assertAlmostEqual(ctcp.window(), 15.0)
        self.assertAlmostEqual(ctcp.ssthresh, 10.0)

    def test_timeout_resets_dwnd(self) -> None:
        """Timeout: cwnd = 1, dwnd = 0, ssthresh = wnd/2.

        How it works:
        1. cwnd 20 + dwnd 10 -> cwnd 1, dwnd 0, ssthresh 15; slow start again.
        """
        ctcp = compound_in_avoidance(20.0, 10.0)
        ctcp.on_timeout(seq=5, now=1.0)
        self.assertEqual((ctcp.cwnd, ctcp.dwnd), (1.0, 0.0))
        self.assertAlmostEqual(ctcp.ssthresh, 15.0)
        self.assertEqual(ctcp.phase(), "slow_start")

    def test_total_window_capped(self) -> None:
        """cwnd + dwnd never exceeds the receive window of 64, and cwnd never goes below 1.

        How it works:
        1. Random events for a while, checking the bounds after each.
        """
        rng = random.Random(3)
        ctcp = Compound(None, MAX_WINDOW)
        now = 0.0
        for _ in range(3000):
            now += 0.01
            roll = rng.random()
            if roll < 0.01:
                ctcp.on_timeout(0, now)
            elif roll < 0.03:
                ctcp.on_loss(0, now)
            else:
                ctcp.on_ack(rng.randint(1, 3), 0, rng.uniform(0.04, 0.07), now)
            self.assertLessEqual(ctcp.window(), MAX_WINDOW + 1e-9)
            self.assertGreaterEqual(ctcp.cwnd, 1.0)
            self.assertGreaterEqual(ctcp.dwnd, 0.0)

    def test_created_by_name(self) -> None:
        """``cc:compound`` creates this class through the shared factory.

        How it works:
        1. create("compound", ...) returns a Compound.
        """
        self.assertIsInstance(create("compound", None, MAX_WINDOW), Compound)


class CompoundLoggingTest(unittest.TestCase):
    """Every window change records RTT, BaseRTT, diff, cwnd and dwnd."""

    def test_change_records_compound_state(self) -> None:
        """A CWND_CHANGE from Compound has the delay-based variables in its state.

        How it works:
        1. Log to memory only (path None) and trigger one dwnd step.
        """
        logger = EventLogger(None, "client", quiet=True)
        ctcp = Compound(logger, MAX_WINDOW)
        ctcp.cwnd = ctcp.ssthresh = 16.0
        ctcp.on_ack(1, 0, BASE_RTT, now=0.0)
        ctcp.on_ack(1, 1, BASE_RTT, now=BASE_RTT)
        change = logger.events("CWND_CHANGE")[-1]
        for key in ("cwnd", "dwnd", "rtt_ms", "base_rtt_ms", "diff"):
            self.assertIn(key, change)
        self.assertTrue(logger.events("DWND_UPDATE"))


class CompoundTransferTest(unittest.TestCase):
    """In a real transfer dwnd grows, shrinks, and a timeout resets it."""

    def test_dwnd_grows_shrinks_and_resets(self) -> None:
        """Window 64, 50 ms delay with jitter, two forced losses (one recovered by timeout).

        How it works:
        1. Transfer 3000 segments of 10 bytes with Compound; the delay and jitter make
           RTT vary, and queueing in the delayed send queue raises it above BaseRTT.
        2. Drop segment 1500 twice: the first copy is recovered by fast retransmit, the
           retransmission is lost again, which ends in a timeout.
        3. Check the file, then the log: dwnd increases, dwnd decreases, and the first
           window change after a timeout shows dwnd == 0.
        """
        data = random.Random(11).randbytes(30_000)
        client_cfg = quick_config(cc="compound", window_size=64, delay_ms=50, timeout=0.3,
                                  drop_segments=[1500, 1500])
        server_cfg = quick_config(maximum_msg_size=10)
        run = run_transfer(data, client_cfg, server_cfg)
        self.assertTrue(run.result.success)
        self.assertEqual(run.received, data)
        actions = {event["action"] for event in run.client("DWND_UPDATE")}
        self.assertEqual(actions, {"dwnd_increase", "dwnd_decrease"})
        timeouts = [e for e in run.client("CWND_CHANGE") if e["cause"] == "timeout"]
        self.assertTrue(timeouts, "expected the double drop to end in a timeout")
        self.assertTrue(all(e["dwnd"] == 0.0 for e in timeouts))
        self.assertTrue(any(e["old"] > e["new"] and e["cause"] == "loss"
                            for e in run.client("CWND_CHANGE")))


class CompoundEdgeCaseTest(unittest.TestCase):
    """Fixes from the code review: D-37 and D-38."""

    def test_slow_start_growth_per_ack_is_limited(self) -> None:
        """After a timeout, one ACK for 30 segments grows cwnd from 1 to 3.

        How it works:
        1. Same rule as CUBIC (shared helper in the base class).
        """
        ctcp = compound_in_avoidance(20.0, 10.0)
        ctcp.on_timeout(seq=0, now=0.0)
        ctcp.on_ack(newly_acked=30, ack=30, rtt=None, now=0.1)
        self.assertAlmostEqual(ctcp.cwnd, 3.0)

    def test_repeated_timeout_keeps_ssthresh(self) -> None:
        """A second timeout at window 1 keeps ssthresh = 15 (it is not cut to 2).

        How it works:
        1. Timeout at wnd 30, then another with no progress.
        """
        ctcp = compound_in_avoidance(20.0, 10.0)
        ctcp.on_timeout(seq=0, now=0.0)
        ctcp.on_timeout(seq=0, now=0.3)
        self.assertAlmostEqual(ctcp.ssthresh, 15.0)


if __name__ == "__main__":
    unittest.main()
