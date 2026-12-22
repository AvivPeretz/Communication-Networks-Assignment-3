"""Milestone 1 check: the event log is JSON Lines with an epoch timestamp and an event name."""

import json
import tempfile
import time
import unittest
from pathlib import Path

from rdt.logger import EventLogger


class EventLoggerTest(unittest.TestCase):
    """Each call to log() writes one JSON object per line."""

    def test_lines_are_json_with_epoch_time(self) -> None:
        """Log two events and read the file back.

        How it works:
        1. Write two events to a temporary file.
        2. Every line must parse as JSON and hold ts, role and event first.
        3. ts must be epoch seconds close to now, so it lines up with a PCAP.
        """
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sub" / "client.jsonl"
            logger = EventLogger(path, role="client")
            before = time.time()
            logger.log("SYN_SENT", attempt=1)
            logger.log("DATA_SENT", seq=3, size=20)
            logger.close()
            lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        records = [json.loads(line) for line in lines]
        for record in records:
            self.assertEqual(list(record)[:3], ["ts", "role", "event"])
            self.assertAlmostEqual(record["ts"], before, delta=5.0)
        self.assertEqual(records[1]["seq"], 3)
        self.assertEqual(len(logger.events("DATA_SENT")), 1)


if __name__ == "__main__":
    unittest.main()
