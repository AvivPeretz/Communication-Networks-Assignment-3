"""Milestone 7 check: identical network conditions for both algorithms, and the helpers of
``compare.py`` (the full comparison itself is run with ``python compare.py``).
"""

import random
import unittest

from compare import RunResult, analyse, same_seed_check, time_weighted_mean
from tests.harness import quick_config, run_transfer


def loss_decisions(events: list[dict]) -> dict[int, bool]:
    """Return {transmission index: dropped?} from a client's DATA_QUEUED and DROPPED events.

    How it works:
    1. Every DATA transmission produces exactly one of the two events, with its tx_index.

    Syntax: ``{key: value for ...}`` is a dictionary comprehension.
    """
    decisions = {event["tx_index"]: False for event in events if event["event"] == "DATA_QUEUED"}
    decisions.update({event["tx_index"]: True for event in events if event["event"] == "DROPPED"})
    return decisions


class SameSeedTest(unittest.TestCase):
    """Same seed -> same loss decisions for the same order of transmissions."""

    def test_both_algorithms_face_the_same_losses(self) -> None:
        """CUBIC and Compound, seed 5, 5% loss: decision k is the same in both runs.

        How it works:
        1. Run the same file twice with only ``cc`` different.
        2. The two runs send different sequence numbers at different times, but the k-th
           transmission must get the same decision, since the emulator draws a fixed number
           of random values per transmission.
        3. A run with another seed must differ (the check is not trivially true).
        """
        data = random.Random(4).randbytes(6000)
        runs = {}
        for name, cc, seed in (("cubic", "cubic", 5), ("compound", "compound", 5), ("other", "cubic", 6)):
            run = run_transfer(data, quick_config(cc=cc, seed=seed, loss_prob=0.05, window_size=16),
                               quick_config())
            self.assertEqual(run.received, data)
            runs[name] = loss_decisions(run.client_events)
        common = set(runs["cubic"]) & set(runs["compound"])
        self.assertGreater(len(common), 250)
        self.assertTrue(any(runs["cubic"][index] for index in common), "expected some drops")
        self.assertTrue(all(runs["cubic"][index] == runs["compound"][index] for index in common))
        other_common = set(runs["cubic"]) & set(runs["other"])
        self.assertTrue(any(runs["cubic"][i] != runs["other"][i] for i in other_common))


class CompareHelpersTest(unittest.TestCase):
    """Helpers that turn a log into the section 13 metrics."""

    def test_time_weighted_mean(self) -> None:
        """Window 2 for 1 s, then 6 for 3 s: average (2 + 18) / 4 = 5.

        How it works:
        1. A step function from t = 0 to the end time 4.
        """
        self.assertAlmostEqual(time_weighted_mean([0.0, 1.0], [2.0, 6.0], 4.0), 5.0)

    def test_analyse_and_same_seed_check(self) -> None:
        """``analyse`` reads the window series, causes and loss decisions from events.

        How it works:
        1. A hand-written log: init, one slow-start change, one loss, two transmissions.
        2. Compare with a second result that disagrees on one index.
        """
        events = [
            {"event": "CWND_INIT", "ts": 10.0, "window": 2.0, "cwnd": 2.0},
            {"event": "CWND_CHANGE", "ts": 10.5, "new": 3.0, "cause": "slow_start", "cwnd": 3.0},
            {"event": "CWND_CHANGE", "ts": 11.0, "new": 2.1, "cause": "loss", "cwnd": 2.1},
            {"event": "DATA_QUEUED", "tx_index": 1},
            {"event": "DROPPED", "tx_index": 2, "forced": False},
            {"event": "TRANSFER_END", "data_seconds": 2.0},
        ]
        result = analyse("cubic", 0.02, events, file_ok=True)
        self.assertEqual(result.times, [0.0, 0.5, 1.0])
        self.assertEqual(result.windows, [2.0, 3.0, 2.1])
        self.assertEqual(result.point_causes, ["init", "slow_start", "loss"])
        self.assertEqual(result.loss_decisions, {1: False, 2: True})
        other = RunResult("compound", 0.02, {}, True, loss_decisions={1: False, 2: False})
        self.assertEqual(same_seed_check(result, other), (False, 2))


if __name__ == "__main__":
    unittest.main()
