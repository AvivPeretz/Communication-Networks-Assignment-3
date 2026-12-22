"""Edge cases that the milestone tests did not reach: giving up after 15 timeouts, an aborted
silent connection, a second client while busy, a lost DATA-ACK, discarded queue copies,
dangerous file names, and Compound TCP combined with dynamic message size.
"""

import random
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import client
from rdt import packet as pk
from rdt.config import Config
from rdt.logger import EventLogger
from server import FALLBACK_FILE_NAME, ReliableServer, safe_file_name
from tests.harness import quick_config, run_transfer

LOOPBACK = "127.0.0.1"
NO_ANSWER_SECONDS = 0.5      # how long a test waits to be sure the server stays silent
SERVER_EXIT_SECONDS = 5.0    # upper bound for a server thread to finish in these tests
SHORT_IDLE_SECONDS = 0.3     # replaces the 5 s minimum idle limit, to keep the test fast


class RawServerTest(unittest.TestCase):
    """Talk to a real server with hand-made packets from one or two raw sockets."""

    def setUp(self) -> None:
        """Create a server on a free port (started by ``start``).

        How it works:
        1. The server runs in a background thread; tests read its in-memory log.
        """
        self.folder = tempfile.TemporaryDirectory()
        self.logger = EventLogger(None, role="server", quiet=True)
        self.server = ReliableServer(Config(maximum_msg_size=10), self.logger, host=LOOPBACK,
                                     port=0, output_dir=Path(self.folder.name))
        self.address = (LOOPBACK, self.server.port)
        self.sockets: list[socket.socket] = []

    def tearDown(self) -> None:
        """Stop the server and close every socket.

        How it works:
        1. ``stop`` makes ``serve`` return at its next loop; then release the port.
        """
        self.server.stop()
        if hasattr(self, "thread"):
            self.thread.join(timeout=2)
        self.server.close()
        for sock in self.sockets:
            sock.close()
        self.folder.cleanup()

    def start(self) -> None:
        """Run ``serve(once=True)`` in a background thread.

        How it works:
        1. Kept separate from ``setUp`` so a test can patch constants before the start.
        """
        self.thread = threading.Thread(target=self.server.serve, kwargs={"once": True}, daemon=True)
        self.thread.start()

    def new_socket(self) -> socket.socket:
        """Open a raw UDP client socket with a short receive timeout.

        How it works:
        1. Each socket gets its own port, so the server sees a different client.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(NO_ANSWER_SECONDS)
        self.sockets.append(sock)
        return sock

    def send_syn(self, sock: socket.socket, timeout: float = 1.0) -> pk.Packet | None:
        """Send a SYN from ``sock`` and return the answer, or None if none came.

        How it works:
        1. ``socket.timeout`` (raised by ``recvfrom``) means the server did not answer.
        """
        sock.sendto(pk.encode(pk.make_syn(window=4, timeout=timeout, file_name="x.bin")), self.address)
        try:
            datagram, _ = sock.recvfrom(pk.RECV_BUFFER_BYTES)
        except socket.timeout:
            return None
        return pk.decode(datagram)

    def test_second_client_is_ignored_while_busy(self) -> None:
        """A SYN from another address during a connection gets no answer (SYN_IGNORED, D-15).

        How it works:
        1. Client A opens a connection (gets SYN-ACK).
        2. Client B sends SYN: no answer, and the server logs SYN_IGNORED "busy".
        3. Client A's connection is untouched: its repeated SYN is a DUPLICATE_SYN.
        """
        self.start()
        first, second = self.new_socket(), self.new_socket()
        self.assertEqual(self.send_syn(first).type, pk.SYN_ACK)
        self.assertIsNone(self.send_syn(second))
        ignored = self.logger.events("SYN_IGNORED")
        self.assertEqual(len(ignored), 1)
        self.assertEqual(ignored[0]["reason"], "busy with another client")
        self.assertEqual(self.send_syn(first).type, pk.SYN_ACK)
        self.assertEqual(len(self.logger.events("DUPLICATE_SYN")), 1)

    def test_silent_client_is_aborted(self) -> None:
        """A client that sends SYN and then disappears is dropped (CONNECTION_ABORTED, D-15).

        How it works:
        1. Patch the 5 s minimum idle limit down to 0.3 s; the client announces a 0.01 s
           timeout, so the idle limit is max(0.3, 25 * 0.01) = 0.3 s.
        2. Send SYN, never answer. ``serve(once=True)`` must return on its own.

        Syntax: ``mock.patch("server.MIN_IDLE_SECONDS", ...)`` replaces the module constant
        inside the ``with`` block and restores it afterwards.
        """
        with mock.patch("server.MIN_IDLE_SECONDS", SHORT_IDLE_SECONDS):
            self.start()
            self.assertEqual(self.send_syn(self.new_socket(), timeout=0.01).type, pk.SYN_ACK)
            self.thread.join(timeout=SERVER_EXIT_SECONDS)
        self.assertFalse(self.thread.is_alive(), "serve(once=True) should end after the abort")
        aborted = self.logger.events("CONNECTION_ABORTED")
        self.assertEqual(len(aborted), 1)
        self.assertEqual(aborted[0]["state"], "SYN_RECEIVED")
        self.assertIsNone(self.server.connection)


class ClientLimitTest(unittest.TestCase):
    """Client behavior at its limits."""

    def test_gives_up_after_fifteen_consecutive_timeouts(self) -> None:
        """Every DATA-ACK is lost: the client stops after exactly 15 timeouts in a row (D-26).

        How it works:
        1. A proxy drops every DATA-ACK; the handshake still succeeds.
        2. Each timeout retransmits send_base; with no new ACK the counter never resets.
        3. The transfer fails with the documented reason, after exactly 15 TIMEOUT events
           numbered 1..15.
        """
        run = run_transfer(b"x" * 100, quick_config(timeout=0.02), quick_config(),
                           drop={"DATA-ACK": 1_000_000})
        self.assertFalse(run.result.success)
        self.assertIn(f"{client.MAX_CONSECUTIVE_TIMEOUTS} consecutive timeouts", run.result.failure_reason)
        timeouts = run.client("TIMEOUT")
        self.assertEqual([event["consecutive"] for event in timeouts],
                         list(range(1, client.MAX_CONSECUTIVE_TIMEOUTS + 1)))

    def test_lost_data_ack_is_covered_by_the_next_one(self) -> None:
        """A lost DATA-ACK costs nothing: the next cumulative ACK acknowledges both segments.

        How it works:
        1. Ten segments of 20 bytes; the proxy drops the first DATA-ACK (ack 0).
        2. The ACK for segment 1 says "0..1 arrived", so segment 0 is acknowledged without
           any retransmission.
        """
        data = random.Random(2).randbytes(200)
        run = run_transfer(data, quick_config(), quick_config(), drop={"DATA-ACK": 1})
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.received, data)
        self.assertEqual(run.proxy.dropped, ["DATA-ACK"])
        self.assertEqual(run.client("RETRANSMIT"), [])
        first_new = [e for e in run.client("ACK_RECEIVED") if e["kind"] == "new"][0]
        self.assertEqual((first_new["ack"], first_new["newly_acked"]), (1, 2))

    def test_queued_copies_are_discarded_at_the_end(self) -> None:
        """Copies still in the delayed queue when everything is acknowledged are discarded (D-29).

        How it works:
        1. One segment, delay 50 +- 10 ms, timeout 20 ms: the timer expires before the
           first copy even leaves the queue, so retransmissions pile up behind it.
        2. The first copy is acknowledged; the transfer ends with copies still queued,
           which QUEUE_DISCARDED reports instead of sending them.
        """
        run = run_transfer(b"0123456789", quick_config(delay_ms=50, timeout=0.02), quick_config())
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.received, b"0123456789")
        self.assertGreater(len(run.client("TIMEOUT")), 0)
        discarded = run.client("QUEUE_DISCARDED")
        self.assertEqual(len(discarded), 1)
        self.assertGreaterEqual(discarded[0]["count"], 1)


class SafeFileNameTest(unittest.TestCase):
    """The file name comes from the network, so it must never leave the output folder (D-16)."""

    def test_dangerous_names(self) -> None:
        """Path components are removed for both slash styles; empty names fall back.

        How it works:
        1. Each input is mapped to the expected safe name.
        """
        cases = {
            "../../etc/passwd": "passwd",
            "..\\..\\Windows\\win.ini": "win.ini",
            "/absolute/path/report.txt": "report.txt",
            "C:\\Users\\x\\file.bin": "file.bin",
            "dir/": FALLBACK_FILE_NAME,
            "..": FALLBACK_FILE_NAME,
            "": FALLBACK_FILE_NAME,
            "normal.txt": "normal.txt",
        }
        for raw, expected in cases.items():
            with self.subTest(name=raw):
                self.assertEqual(safe_file_name(raw), expected)

    def test_server_saves_inside_the_output_folder(self) -> None:
        """A SYN naming "../../escape.bin" leads to a file inside the output folder.

        How it works:
        1. Raw handshake with the dangerous name, then FIN for an empty file.
        2. The saved file must be <output>/escape.bin and nothing outside the folder.
        """
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "out"
            logger = EventLogger(None, role="server", quiet=True)
            server = ReliableServer(Config(), logger, host=LOOPBACK, port=0, output_dir=output)
            thread = threading.Thread(target=server.serve, kwargs={"once": True}, daemon=True)
            thread.start()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            address = (LOOPBACK, server.port)
            try:
                sock.sendto(pk.encode(pk.make_syn(4, 0.05, "../../escape.bin")), address)
                sock.recvfrom(pk.RECV_BUFFER_BYTES)
                sock.sendto(pk.encode(pk.make_ack()), address)
                empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                sock.sendto(pk.encode(pk.make_fin(0, 0, empty_hash)), address)
                fin_ack = pk.decode(sock.recvfrom(pk.RECV_BUFFER_BYTES)[0])
                thread.join(timeout=SERVER_EXIT_SECONDS)
            finally:
                server.stop()
                thread.join(timeout=2)
                server.close()
                sock.close()
            self.assertTrue(fin_ack.get("ok"))
            self.assertTrue((output / "escape.bin").exists())
            self.assertFalse((Path(folder) / "escape.bin").exists())
            self.assertEqual([p.name for p in Path(folder).iterdir()], ["out"])


class CompoundDynamicSizeTest(unittest.TestCase):
    """Compound TCP and dynamic message size together, with loss."""

    def test_compound_with_dynamic_size_and_loss(self) -> None:
        """No segment exceeds the limit of its number, the file arrives, Compound is in charge.

        How it works:
        1. Same setup as the CUBIC dynamic-size test, with ``cc:compound``.
        2. Check: file intact, no DATA_REJECTED, the limit both shrank and grew, every DATA
           event within the limit of its sequence number, and window changes logged by
           Compound.
        """
        data = random.Random(9).randbytes(4000)
        client_cfg = quick_config(cc="compound", window_size=6, loss_prob=0.08, seed=21,
                                  delay_ms=5, timeout=0.2)
        server_cfg = quick_config(maximum_msg_size=40, dynamic_message_size=True)
        run = run_transfer(data, client_cfg, server_cfg)
        self.assertTrue(run.result.success, run.result.failure_reason)
        self.assertEqual(run.received, data)
        self.assertEqual(run.server("DATA_REJECTED"), [])
        new_limits = [u["new_limit"] for u in run.server("MSG_SIZE_UPDATE")]
        self.assertTrue(any(later < earlier for earlier, later in zip(new_limits, new_limits[1:])))
        self.assertTrue(any(later > earlier for earlier, later in zip(new_limits, new_limits[1:])))
        limits = run.server("TRANSFER_END")[0]["size_limits"]
        for event in run.client("DATA_QUEUED") + run.client("DROPPED"):
            limit = [lim for start, lim in limits if start <= event["seq"]][-1]
            self.assertLessEqual(event["size"], limit)
        changes = run.client("CWND_CHANGE")
        self.assertTrue(changes)
        self.assertTrue(all(change["algorithm"] == "compound" for change in changes))
        self.assertEqual(run.client("PROTOCOL_ERROR"), [])


if __name__ == "__main__":
    unittest.main()
