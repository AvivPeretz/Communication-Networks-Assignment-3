"""Milestone 3 check: segmentation, sliding window, cumulative ACK and reassembly.

End-to-end transfers on loopback without loss: the section 7 example (80 bytes at size 20
gives M0..M3), a tiny size and window, an empty file, Hebrew text and a binary file. Every
test compares the saved file with the source, byte for byte.
"""

import hashlib
import random
import unittest
from pathlib import Path

from tests.harness import quick_config, run_transfer

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class SegmentationTest(unittest.TestCase):
    """The file is split into numbered segments of at most the server's limit."""

    def test_eighty_bytes_at_twenty_gives_four_segments(self) -> None:
        """The example of section 7: 80 bytes, limit 20 -> M0, M1, M2, M3.

        How it works:
        1. Send 80 bytes with the server limit at 20.
        2. The client must send exactly segments 0..3, each of 20 bytes, once.
        3. The saved file must equal the source.
        """
        data = bytes(range(80))
        run = run_transfer(data, quick_config(), quick_config(maximum_msg_size=20))
        self.assertTrue(run.result.success, run.result.failure_reason)
        sent = [(event["seq"], event["size"]) for event in run.client("DATA_SENT")]
        self.assertEqual(sent, [(0, 20), (1, 20), (2, 20), (3, 20)])
        self.assertEqual(run.result.total_segments, 4)
        self.assertEqual(run.received, data)

    def test_tiny_size_and_window(self) -> None:
        """Limit 1 byte and window 1: one segment per byte, one at a time (stop-and-wait).

        How it works:
        1. With window 1, a new segment is sent only after the previous one is acknowledged.
        2. Every DATA_SENT event must show in_flight == 1.
        """
        data = b"The size is tiny compared with the file. " * 7 + b"!"
        run = run_transfer(data, quick_config(window_size=1), quick_config(maximum_msg_size=1))
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.result.total_segments, len(data))
        self.assertTrue(all(event["in_flight"] == 1 for event in run.client("DATA_SENT")))
        self.assertEqual(run.received, data)

    def test_last_segment_is_shorter(self) -> None:
        """A file that is not a multiple of the limit ends with a short segment.

        How it works:
        1. 45 bytes at limit 20 gives 20, 20 and 5 bytes.
        """
        data = b"x" * 45
        run = run_transfer(data, quick_config(), quick_config(maximum_msg_size=20))
        self.assertEqual([event["size"] for event in run.client("DATA_SENT")], [20, 20, 5])
        self.assertEqual(run.received, data)

    def test_empty_file(self) -> None:
        """An empty file sends no DATA at all, only the handshake and FIN.

        How it works:
        1. Zero segments, FIN with total_segments 0, an empty file saved.
        """
        run = run_transfer(b"", quick_config(), quick_config())
        self.assertTrue(run.result.success)
        self.assertEqual(run.client("DATA_SENT"), [])
        self.assertEqual(run.received, b"")


class ContentTest(unittest.TestCase):
    """Text with multi-byte characters and binary data arrive unchanged."""

    def test_hebrew_text(self) -> None:
        """Hebrew UTF-8 text cut at 7 bytes (so characters are split between segments).

        How it works:
        1. Hebrew letters take 2 bytes in UTF-8; a 7-byte limit cuts through characters.
        2. Splitting by bytes and joining by bytes must give the identical file.
        """
        data = (EXAMPLES / "hebrew.txt").read_bytes()
        run = run_transfer(data, quick_config(window_size=8), quick_config(maximum_msg_size=7),
                           file_name="hebrew.txt")
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.received, data)
        self.assertEqual(run.received.decode("utf-8"), data.decode("utf-8"))

    def test_binary_file(self) -> None:
        """Random binary data with every byte value, at a larger size and window.

        How it works:
        1. A seeded generator makes the data repeatable.
        2. Compare SHA-256 of source and result, as the program itself does.
        """
        data = bytes(range(256)) + random.Random(42).randbytes(20_000)
        run = run_transfer(data, quick_config(window_size=16), quick_config(maximum_msg_size=1000))
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(hashlib.sha256(run.received).hexdigest(), hashlib.sha256(data).hexdigest())
        self.assertTrue(run.result.server_hash_ok)


class WindowTest(unittest.TestCase):
    """The client never has more new segments in flight than the window allows."""

    def test_new_data_respects_the_window(self) -> None:
        """For every new segment, in_flight (after sending it) is at most the allowed window.

        How it works:
        1. Send 60 segments with window 5.
        2. Check every DATA_SENT event with reason "new"; the maximum must reach 5,
           so the window was actually used, not just respected.
        """
        data = b"w" * 600
        run = run_transfer(data, quick_config(window_size=5), quick_config(maximum_msg_size=10))
        new_sends = [event for event in run.client("DATA_SENT") if event["reason"] == "new"]
        self.assertTrue(all(event["in_flight"] <= event["allowed_window"] for event in new_sends))
        self.assertEqual(max(event["in_flight"] for event in new_sends), 5)
        self.assertEqual(run.received, data)

    def test_lost_handshake_ack_recovered_by_data(self) -> None:
        """If the handshake ACK is lost, the first DATA completes the handshake.

        How it works:
        1. The proxy drops the client's ACK.
        2. The server must log HANDSHAKE_COMPLETE with by=DATA and still save the file.
        """
        data = b"recover me " * 20
        run = run_transfer(data, quick_config(), quick_config(), drop={"ACK": 1})
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.server("HANDSHAKE_COMPLETE")[0]["by"], "DATA")
        self.assertEqual(run.received, data)


if __name__ == "__main__":
    unittest.main()
