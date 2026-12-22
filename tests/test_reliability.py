"""Milestone 4 check: timer, retransmission, fast retransmit, dynamic size and emulation.

Controlled drops (``drop_segments``) of the first, a middle and the last segment, and of the
same segment twice. Every run must end with a saved file identical to the source.
"""

import random
import unittest

from tests.harness import quick_config, run_transfer

SEGMENT = 10                      # server limit used by most tests
DATA = bytes(range(200))          # 20 segments of 10 bytes
LAST = len(DATA) // SEGMENT - 1   # number of the last segment (19)


def reliability_run(drops: list[int], window: int = 4, **client_overrides):
    """Run DATA with the given controlled drops and return the TransferRun.

    How it works:
    1. No random loss and no delay, so only the listed drops happen.
    """
    client = quick_config(window_size=window, drop_segments=drops, **client_overrides)
    return run_transfer(DATA, client, quick_config(maximum_msg_size=SEGMENT))


class ControlledLossTest(unittest.TestCase):
    """Each kind of controlled drop is recovered by the right mechanism."""

    def assert_intact(self, run) -> None:
        """Check success, the server's hash verdict and the bytes of the saved file.

        How it works:
        1. All three must agree: client success, FIN-ACK ok, and identical content.
        """
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertTrue(run.result.server_hash_ok)
        self.assertEqual(run.received, DATA)

    def test_first_segment_dropped(self) -> None:
        """Segment 0 dropped: recovered by the timer.

        How it works:
        1. The congestion window starts at 2 segments, so when segment 0 is lost only
           segment 1 is in flight: one duplicate ACK, never three. Only the timer can
           recover it (this is also what TCP does with a small initial window).
        2. The DROPPED event names segment 0; it is retransmitted exactly once.
        """
        run = reliability_run([0])
        self.assert_intact(run)
        self.assertEqual([event["seq"] for event in run.client("DROPPED")], [0])
        retransmits = run.client("RETRANSMIT")
        self.assertEqual([(event["seq"], event["reason"]) for event in retransmits], [(0, "timeout")])
        self.assertEqual(len(run.client("TIMEOUT")), 1)
        self.assertEqual(run.client("LOSS_DETECTED"), [])

    def test_fast_retransmit_once_window_is_large(self) -> None:
        """A drop after slow start opened the window: three duplicate ACKs, fast retransmit.

        How it works:
        1. By segment 9 the window is 4, so 10, 11 and 12 produce three duplicate ACKs for 8.
        2. The retransmission happens without any timeout.
        """
        run = reliability_run([9])
        self.assert_intact(run)
        self.assertEqual(run.client("LOSS_DETECTED")[0]["duplicate_acks"], 3)
        self.assertEqual(run.client("TIMEOUT"), [])

    def test_middle_segment_dropped(self) -> None:
        """A middle segment dropped is recovered by fast retransmit.

        How it works:
        1. Drop segment 9; three duplicate ACKs for 8 trigger its retransmission.
        """
        run = reliability_run([9])
        self.assert_intact(run)
        self.assertEqual([(e["seq"], e["reason"]) for e in run.client("RETRANSMIT")], [(9, "fast_retransmit")])

    def test_last_segment_dropped(self) -> None:
        """The last segment dropped: no later segments, so no duplicate ACKs: timeout.

        How it works:
        1. Only the timer can recover it: one TIMEOUT for segment 19, one retransmission.
        """
        run = reliability_run([LAST])
        self.assert_intact(run)
        self.assertEqual([e["seq"] for e in run.client("TIMEOUT")], [LAST])
        self.assertEqual([(e["seq"], e["reason"]) for e in run.client("RETRANSMIT")], [(LAST, "timeout")])

    def test_same_segment_dropped_twice(self) -> None:
        """Segment 5 dropped twice: fast retransmit is lost too, then the timer recovers it.

        How it works:
        1. Attempt 1 dropped, attempt 2 (fast retransmit) dropped, attempt 3 (timeout) delivered.
        2. The server receives segment 5 exactly once.
        """
        run = reliability_run([5, 5])
        self.assert_intact(run)
        self.assertEqual([(e["seq"], e["attempt"]) for e in run.client("DROPPED")], [(5, 1), (5, 2)])
        self.assertEqual([(e["seq"], e["reason"]) for e in run.client("RETRANSMIT")],
                         [(5, "fast_retransmit"), (5, "timeout")])
        received_five = [e for e in run.server("DATA_RECEIVED") if e["seq"] == 5]
        self.assertEqual(len(received_five), 1)

    def test_several_losses_in_one_window_are_one_event(self) -> None:
        """Two segments of the same window lost: one LOSS_DETECTED; the second hole is
        retransmitted on the partial ACK.

        How it works:
        1. Window 8, drop segments 4 and 6.
        2. Fast retransmit of 4 starts recovery; its ACK (3 -> 5) is partial, which
           retransmits 6 at once, with no second loss event.
        """
        run = reliability_run([4, 6], window=8)
        self.assert_intact(run)
        self.assertEqual(len(run.client("LOSS_DETECTED")), 1)
        self.assertEqual([(e["seq"], e["reason"]) for e in run.client("RETRANSMIT")],
                         [(4, "fast_retransmit"), (6, "partial_ack")])
        self.assertEqual(run.client("TIMEOUT"), [])


class TimerTest(unittest.TestCase):
    """One timer for the oldest unacknowledged segment."""

    def test_timer_restarts_after_retransmission(self) -> None:
        """Last segment dropped three times: three timeouts, each one timeout after the
        previous retransmission.

        How it works:
        1. Each retransmission restarts the timer (TIMER_SET with reason "retransmission").
        2. The gap between consecutive TIMEOUT events is about one timeout (0.2 s).
        """
        run = reliability_run([LAST, LAST, LAST])
        self.assertTrue(run.result.success, run.result.failure_reason)
        timeouts = run.client("TIMEOUT")
        self.assertEqual(len(timeouts), 3)
        gaps = [later["ts"] - earlier["ts"] for earlier, later in zip(timeouts, timeouts[1:])]
        for gap in gaps:
            self.assertAlmostEqual(gap, 0.2, delta=0.08)
        restarts = [e for e in run.client("TIMER_SET") if e["reason"] == "retransmission"]
        self.assertEqual([e["seq"] for e in restarts], [LAST, LAST, LAST])
        self.assertEqual(run.received, DATA)

    def test_timer_moves_when_window_advances(self) -> None:
        """Every new ACK points the timer at the new oldest unacknowledged segment.

        How it works:
        1. For each TIMER_SET with reason "window advanced", the timed segment is
           exactly the ack of the ACK just before it, plus one.
        """
        run = reliability_run([])
        self.assertTrue(run.result.success)
        last_new_ack = None
        checked = 0
        for event in run.client_events:
            if event["event"] == "ACK_RECEIVED" and event["kind"] == "new":
                last_new_ack = event["ack"]
            if event["event"] == "TIMER_SET" and event["reason"] == "window advanced":
                self.assertEqual(event["seq"], last_new_ack + 1)
                checked += 1
        self.assertGreater(checked, 10)
        self.assertEqual(run.client("TIMER_STOPPED")[-1]["reason"], "nothing in flight")


class EmulationInTransferTest(unittest.TestCase):
    """The emulated delay and random loss inside a real transfer."""

    def test_delay_pipelines_and_measures_rtt(self) -> None:
        """With 50 ms delay and window 8, up to eight packets wait in the queue at once.

        How it works:
        1. Some DATA_QUEUED event shows 8 segments in flight: 8 were queued before the first
           of them could be acknowledged, so the client did not sleep 50 ms per packet.
        2. The 20 segments take far less than 20 x 50 ms (what sleeping per packet would cost).
        3. Each DATA_SENT comes 40..60+ ms after it was queued, in the same order (FIFO).
        4. RTT samples include the emulated delay (measured from queue entry): >= 35 ms.
        """
        client = quick_config(window_size=8, delay_ms=50, timeout=1.0)
        run = run_transfer(DATA, client, quick_config(maximum_msg_size=SEGMENT))
        self.assertEqual(run.received, DATA)
        queued = run.client("DATA_QUEUED")
        self.assertEqual(max(e["in_flight"] for e in queued), 8)
        self.assertLess(run.result.data_seconds, 20 * 0.050 * 0.6)
        sent = run.client("DATA_SENT")
        self.assertEqual([e["seq"] for e in sent], [e["seq"] for e in queued])
        self.assertTrue(all(e["queued_ms"] >= 39.0 for e in sent))
        rtts = [e["rtt_ms"] for e in run.client("ACK_RECEIVED") if e.get("rtt_ms") is not None]
        self.assertTrue(rtts)
        self.assertGreaterEqual(min(rtts), 35.0)

    def test_random_loss_still_delivers(self) -> None:
        """10% random loss with delay: retransmissions happen and the file is intact.

        How it works:
        1. A fixed seed makes the run repeatable.
        """
        data = random.Random(3).randbytes(3000)
        client = quick_config(window_size=8, loss_prob=0.1, delay_ms=20, seed=4, timeout=0.3)
        run = run_transfer(data, client, quick_config(maximum_msg_size=50))
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertGreater(len(run.client("DROPPED")), 0)
        self.assertGreater(run.result.counters["retransmissions"], 0)
        self.assertEqual(run.received, data)

    def test_no_rtt_sample_from_retransmitted_segment(self) -> None:
        """Karn's rule: an ACK covering a retransmitted segment gives no RTT sample.

        How it works:
        1. Drop segment 5 once; the ACK that covers it (the jump after the hole) has no rtt_ms.
        """
        run = reliability_run([5], window=4)
        jump = [e for e in run.client("ACK_RECEIVED") if e["kind"] == "new" and e["ack"] >= 5][0]
        self.assertIsNone(jump["rtt_ms"])


class DynamicSizeTest(unittest.TestCase):
    """The server changes the size limit during the transfer; the client follows it."""

    def test_dynamic_size_with_loss(self) -> None:
        """Dynamic size plus random loss: no segment ever exceeds the limit of its number.

        How it works:
        1. Server maximum 40 with dynamic size: the limit cycles 40, 20, 10, 20, 40, ...
        2. Loss makes retransmissions of older (larger) segments happen after a smaller
           limit was announced; the server must never log DATA_REJECTED.
        3. Rebuild the schedule from the server's TRANSFER_END and check every DATA event.
        """
        data = random.Random(9).randbytes(4000)
        client = quick_config(window_size=6, loss_prob=0.08, seed=21, delay_ms=5, timeout=0.2)
        server = quick_config(maximum_msg_size=40, dynamic_message_size=True)
        run = run_transfer(data, client, server)
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.received, data)
        self.assertEqual(run.server("DATA_REJECTED"), [])
        updates = run.server("MSG_SIZE_UPDATE")
        new_limits = [u["new_limit"] for u in updates]
        self.assertIn(10, new_limits)
        self.assertTrue(any(later > earlier for earlier, later in zip(new_limits, new_limits[1:])))
        limits = run.server("TRANSFER_END")[0]["size_limits"]

        def limit_for(seq: int) -> int:
            """Return the limit of ``seq`` from the server's list of (from_seq, limit) pairs."""
            return [limit for start, limit in limits if start <= seq][-1]

        for event in run.client("DATA_QUEUED") + run.client("DROPPED"):
            self.assertLessEqual(event["size"], limit_for(event["seq"]))
        self.assertGreater(len(run.client("RETRANSMIT")), 0)
        self.assertEqual(run.client("PROTOCOL_ERROR"), [])


if __name__ == "__main__":
    unittest.main()
