"""Milestone 3 check of the receiver alone: cumulative ACK, out-of-order buffering,
duplicates, and the size limit, by sending hand-made packets to a real server.

This reproduces the example of section 8: M0 arrives, then M2 while M1 is missing; the
server stores M2 and keeps acknowledging M0; when M1 arrives the ACK jumps to M2.
"""

import hashlib
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from rdt import packet as pk
from rdt.config import Config
from rdt.logger import EventLogger
from server import ReliableServer

RECEIVE_TIMEOUT_SECONDS = 2.0


class ReceiverTest(unittest.TestCase):
    """Talk to the server with a raw UDP socket, one packet at a time."""

    def setUp(self) -> None:
        """Start a server on a free port and open a raw client socket.

        How it works:
        1. ``setUp`` runs before every test method.
        2. The server runs in a background thread until ``tearDown`` stops it.
        """
        self.folder = tempfile.TemporaryDirectory()
        self.logger = EventLogger(None, role="server", quiet=True)
        config = Config(maximum_msg_size=10)
        self.server = ReliableServer(config, self.logger, host="127.0.0.1", port=0,
                                     output_dir=Path(self.folder.name))
        self.thread = threading.Thread(target=self.server.serve, daemon=True)
        self.thread.start()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(RECEIVE_TIMEOUT_SECONDS)
        self.address = ("127.0.0.1", self.server.port)

    def tearDown(self) -> None:
        """Stop the server and release every resource.

        How it works:
        1. ``tearDown`` runs after every test method, even a failed one.
        """
        self.server.stop()
        self.thread.join(timeout=2)
        self.server.close()
        self.sock.close()
        self.folder.cleanup()

    def exchange(self, packet: pk.Packet) -> pk.Packet:
        """Send one packet and return the server's answer.

        How it works:
        1. Encode, send, then block (up to the socket timeout) for one datagram.
        """
        self.sock.sendto(pk.encode(packet), self.address)
        datagram, _ = self.sock.recvfrom(pk.RECV_BUFFER_BYTES)
        return pk.decode(datagram)

    def handshake(self) -> None:
        """Do SYN / SYN-ACK / ACK so the server is ESTABLISHED.

        How it works:
        1. Check the SYN-ACK announces limit 10 from segment 0.
        """
        syn_ack = self.exchange(pk.make_syn(window=4, timeout=1.0, file_name="x.bin"))
        self.assertEqual((syn_ack.type, syn_ack.get("max_msg_size"), syn_ack.get("limit_from_seq")),
                         (pk.SYN_ACK, 10, 0))
        self.sock.sendto(pk.encode(pk.make_ack()), self.address)

    def test_cumulative_ack_with_hole(self) -> None:
        """M0, M2 (hole at M1), duplicate M2, M1, duplicate M0 -> ACKs 0, 0, 0, 2, 2.

        How it works:
        1. Each DATA is answered at once with the highest contiguous segment.
        2. M2 is buffered while M1 is missing; M1 fills the hole and the ACK jumps to 2.
        3. Duplicates are acknowledged too (that is what makes duplicate ACKs at the client).
        """
        self.handshake()
        sequence = [(0, b"aaaa"), (2, b"cccc"), (2, b"cccc"), (1, b"bbbb"), (0, b"aaaa")]
        acks = [self.exchange(pk.make_data(seq, payload)).ack for seq, payload in sequence]
        self.assertEqual(acks, [0, 0, 0, 2, 2])
        kinds = [event["kind"] for event in self.logger.events("DATA_RECEIVED")]
        self.assertEqual(kinds, ["in_order", "out_of_order", "duplicate", "in_order", "duplicate"])

        expected = b"aaaabbbbcccc"
        fin_ack = self.exchange(pk.make_fin(total_segments=3, total_bytes=len(expected),
                                            sha256=hashlib.sha256(expected).hexdigest()))
        self.assertTrue(fin_ack.get("ok"))
        self.assertEqual((Path(self.folder.name) / "x.bin").read_bytes(), expected)

    def test_ack_before_segment_zero_is_minus_one(self) -> None:
        """If segment 0 is missing, the ACK value is -1.

        How it works:
        1. Send M1 first; nothing is contiguous yet, so the ACK is -1.
        """
        self.handshake()
        self.assertEqual(self.exchange(pk.make_data(1, b"bb")).ack, -1)

    def test_oversized_segment_is_rejected(self) -> None:
        """A payload above the limit of its sequence number is not stored.

        How it works:
        1. The limit is 10; send 11 bytes as M0. The ACK stays at -1 and DATA_REJECTED is logged.
        """
        self.handshake()
        self.assertEqual(self.exchange(pk.make_data(0, b"x" * 11)).ack, -1)
        self.assertEqual(len(self.logger.events("DATA_REJECTED")), 1)

    def test_invalid_datagram_is_ignored(self) -> None:
        """Garbage is logged as INVALID_PACKET and the server keeps working.

        How it works:
        1. Send non-JSON bytes, then a normal handshake that must still succeed.
        """
        self.sock.sendto(b"not a packet", self.address)
        self.handshake()
        self.assertEqual(len(self.logger.events("INVALID_PACKET")), 1)


if __name__ == "__main__":
    unittest.main()
