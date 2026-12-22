"""Milestone 2 check: handshake, size limit and closing, normally and with each control
message lost once.

Every test runs a real server and client on loopback. Control-message loss is produced by
the test proxy (``tests/harness.py``), because the program's emulation drops DATA only.
"""

import unittest

from tests.harness import quick_config, run_transfer

CONTROL_TYPES = ("SYN", "SYN-ACK", "ACK", "FIN", "FIN-ACK")


class HandshakeAndCloseTest(unittest.TestCase):
    """Connection setup and teardown with an empty file (no DATA segments)."""

    def test_normal_connection(self) -> None:
        """No loss: one SYN, one FIN, the server saves an empty file that matches.

        How it works:
        1. Run an empty transfer with no proxy.
        2. Check the result, the attempt counts and the saved file.
        """
        run = run_transfer(b"", quick_config(), quick_config())
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(len(run.client("SYN_SENT")), 1)
        self.assertEqual(len(run.client("FIN_SENT")), 1)
        self.assertEqual(run.received, b"")
        self.assertEqual(run.server("HANDSHAKE_COMPLETE")[0]["by"], "ACK")

    def test_size_limit_comes_from_the_server(self) -> None:
        """The client learns maximum_msg_size from the SYN-ACK, not from its own config.

        How it works:
        1. Give the client a config with a different maximum_msg_size than the server.
        2. The client's HANDSHAKE_SYN_ACK_RECEIVED event must show the server's value.
        """
        run = run_transfer(b"", quick_config(maximum_msg_size=999), quick_config(maximum_msg_size=37))
        self.assertTrue(run.result.success)
        self.assertEqual(run.client("HANDSHAKE_SYN_ACK_RECEIVED")[0]["max_msg_size"], 37)
        self.assertEqual(run.client("HANDSHAKE_SYN_ACK_RECEIVED")[0]["rwnd"], 64)

    def test_each_control_message_lost_once(self) -> None:
        """Drop each control message once, in turn; the transfer must still succeed.

        How it works:
        1. For each type, the proxy drops its first occurrence.
        2. SYN or SYN-ACK lost: the client sends SYN again after one timeout.
        3. ACK lost: the server completes the handshake when the FIN arrives (empty file).
        4. FIN or FIN-ACK lost: the client sends FIN again; the server answers again.
        """
        for packet_type in CONTROL_TYPES:
            with self.subTest(lost=packet_type):
                run = run_transfer(b"", quick_config(), quick_config(), drop={packet_type: 1})
                self.assertTrue(run.result.success, run.result.failure_reason)
                self.assertEqual(run.proxy.dropped, [packet_type])
                self.assertEqual(run.received, b"")
                if packet_type in ("SYN", "SYN-ACK"):
                    self.assertEqual(len(run.client("SYN_SENT")), 2)
                if packet_type == "ACK":
                    self.assertEqual(run.server("HANDSHAKE_COMPLETE")[0]["by"], "FIN")
                if packet_type in ("FIN", "FIN-ACK"):
                    self.assertEqual(len(run.client("FIN_SENT")), 2)
                if packet_type == "FIN-ACK":
                    self.assertEqual(len(run.server("DUPLICATE_FIN")), 1)

    def test_handshake_gives_up_after_retry_limit(self) -> None:
        """If every SYN is lost, the client stops after its retry limit and reports failure.

        How it works:
        1. The proxy drops more SYNs than the client will ever send.
        2. The client must fail with a clear reason after MAX_HANDSHAKE_ATTEMPTS SYNs.
        """
        from client import MAX_HANDSHAKE_ATTEMPTS
        run = run_transfer(b"", quick_config(timeout=0.05), quick_config(), drop={"SYN": 100})
        self.assertFalse(run.result.success)
        self.assertIn("SYN-ACK", run.result.failure_reason)
        self.assertEqual(len(run.client("SYN_SENT")), MAX_HANDSHAKE_ATTEMPTS)
        self.assertIsNone(run.received)

    def test_duplicate_syn_does_not_reset(self) -> None:
        """A duplicated SYN is answered again but does not create a second connection.

        How it works:
        1. The proxy sends the first SYN twice.
        2. The server logs one HANDSHAKE_SYN_RECEIVED and one DUPLICATE_SYN.
        """
        run = run_transfer(b"", quick_config(), quick_config(), duplicate={"SYN": 1})
        self.assertTrue(run.result.success)
        self.assertEqual(len(run.server("HANDSHAKE_SYN_RECEIVED")), 1)
        self.assertEqual(len(run.server("DUPLICATE_SYN")), 1)


if __name__ == "__main__":
    unittest.main()
