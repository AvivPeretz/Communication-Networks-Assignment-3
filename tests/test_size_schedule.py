"""Unit tests of ``rdt/size_schedule.py``: which size limit applies to which segment."""

import unittest

from rdt.size_schedule import SizeSchedule


class SizeScheduleTest(unittest.TestCase):
    """Announcements are tied to sequence numbers and never rewrite the past."""

    def test_limits_by_sequence_number(self) -> None:
        """Each segment gets the limit of the last announcement at or below its number.

        How it works:
        1. Start at 400 bytes, then announce 200 from segment 10 and 100 from segment 20.
        2. Segment 9 keeps 400 even after the later announcements (retransmissions stay legal).
        """
        schedule = SizeSchedule(400)
        self.assertTrue(schedule.announce(10, 200))
        self.assertTrue(schedule.announce(20, 100))
        self.assertEqual(schedule.limit_for(0), 400)
        self.assertEqual(schedule.limit_for(9), 400)
        self.assertEqual(schedule.limit_for(10), 200)
        self.assertEqual(schedule.limit_for(19), 200)
        self.assertEqual(schedule.limit_for(20), 100)
        self.assertEqual(schedule.limit_for(10_000), 100)
        self.assertEqual(schedule.latest(), (20, 100))

    def test_repeat_is_ignored_and_past_is_rejected(self) -> None:
        """Repeating the newest announcement is a no-op; an older start is an error.

        How it works:
        1. Every DATA-ACK repeats the newest pair, so a repeat must return False.
        2. A start at or before the newest start would change existing segments: ValueError.
        """
        schedule = SizeSchedule(400)
        schedule.announce(10, 200)
        self.assertFalse(schedule.announce(10, 200))
        with self.assertRaises(ValueError):
            schedule.announce(5, 100)
        with self.assertRaises(ValueError):
            schedule.announce(10, 300)
        with self.assertRaises(ValueError):
            schedule.announce(30, 0)
        self.assertEqual(schedule.entries(), [(0, 400), (10, 200)])


if __name__ == "__main__":
    unittest.main()
