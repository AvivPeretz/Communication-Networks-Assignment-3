"""Milestone 1 check: every packet type survives encode and decode.

These tests cover ``rdt/packet.py``: round trips of all seven types, payloads that are not
ASCII (Hebrew, binary), rejection of malformed datagrams, and the datagram size limit.
"""

import json
import unittest

from rdt import packet as pk


def sample_packets() -> list[pk.Packet]:
    """Return one example packet of every type.

    How it works:
    1. Use the ``make_*`` constructors with typical values.
    """
    return [
        pk.make_syn(window=4, timeout=5, file_name="input.txt"),
        pk.make_syn_ack(max_msg_size=400, limit_from_seq=0, rwnd=64, dynamic=False),
        pk.make_ack(),
        pk.make_data(seq=7, payload="שלום עולם".encode("utf-8")),
        pk.make_data_ack(ack=6, max_msg_size=200, limit_from_seq=12, rwnd=64),
        pk.make_data_ack(ack=-1, max_msg_size=400, limit_from_seq=0, rwnd=64),
        pk.make_fin(total_segments=19, total_bytes=7500, sha256="ab" * 32),
        pk.make_fin_ack(ok=True, received_bytes=7500),
    ]


class RoundTripTest(unittest.TestCase):
    """Encoding then decoding gives back the same packet."""

    def test_every_type_round_trips(self) -> None:
        """Encode and decode each sample packet and compare all fields.

        How it works:
        1. Dataclasses compare field by field with ``==``.
        2. The set of types covered must be all seven types.
        """
        covered = set()
        for original in sample_packets():
            with self.subTest(type=original.type):
                decoded = pk.decode(pk.encode(original))
                self.assertEqual(decoded, original)
                covered.add(original.type)
        self.assertEqual(covered, set(pk.ALL_TYPES))

    def test_encoded_packet_is_readable_json(self) -> None:
        """The datagram is plain JSON with the common fields first (readable in Wireshark).

        How it works:
        1. Parse the bytes with json and check the field order and values.
        """
        datagram = pk.encode(pk.make_data(seq=3, payload=b"abc"))
        obj = json.loads(datagram)
        self.assertEqual(list(obj)[:5], list(pk.COMMON_FIELDS))
        self.assertEqual((obj["type"], obj["seq"], obj["ack"], obj["size"]), ("DATA", 3, -1, 3))

    def test_binary_payload_survives(self) -> None:
        """All 256 byte values survive the base64 round trip.

        How it works:
        1. ``bytes(range(256))`` contains every byte value once.
        """
        payload = bytes(range(256))
        self.assertEqual(pk.decode(pk.encode(pk.make_data(0, payload))).payload, payload)


class MalformedInputTest(unittest.TestCase):
    """decode() must reject anything that is not a valid packet."""

    def test_rejections(self) -> None:
        """Feed broken datagrams and expect PacketError for each.

        How it works:
        1. Each case breaks one rule: JSON syntax, type, field set, base64, size, seq/ack.
        """
        good = json.loads(pk.encode(pk.make_data(seq=1, payload=b"hi")))
        cases = {
            "not json": b"hello",
            "not an object": b"[1,2]",
            "bad utf8": b"\xff\xfe",
            "unknown type": json.dumps({**good, "type": "RST"}).encode(),
            "missing field": json.dumps({k: v for k, v in good.items() if k != "ack"}).encode(),
            "extra field": json.dumps({**good, "x": 1}).encode(),
            "bad base64": json.dumps({**good, "payload": "@@@"}).encode(),
            "size mismatch": json.dumps({**good, "size": 5}).encode(),
            "negative data seq": json.dumps({**good, "seq": -1}).encode(),
            "seq is bool": json.dumps({**good, "seq": True}).encode(),
            "ack on data": json.dumps({**good, "ack": 3}).encode(),
            "too large": b" " * (pk.MAX_DATAGRAM_BYTES + 1),
        }
        for name, datagram in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(pk.PacketError):
                    pk.decode(datagram)

    def test_payload_only_on_data(self) -> None:
        """A control packet with a payload is invalid, also when encoding.

        How it works:
        1. Build an ACK with a payload by hand and try to encode it.
        """
        with self.assertRaises(pk.PacketError):
            pk.encode(pk.Packet(pk.ACK, payload=b"x"))


class DatagramLimitTest(unittest.TestCase):
    """The largest allowed payload must fit in one datagram on macOS (9216 bytes)."""

    def test_max_payload_fits(self) -> None:
        """A worst-case DATA packet with MAX_PAYLOAD_BYTES fits; one byte more does not.

        How it works:
        1. Encode with the largest planned sequence number at the limit and one above it.
        """
        at_limit = pk.encode(pk.make_data(pk.WORST_CASE_SEQ, b"\xff" * pk.MAX_PAYLOAD_BYTES))
        self.assertLessEqual(len(at_limit), pk.MAX_DATAGRAM_BYTES)
        above = pk.encode(pk.make_data(pk.WORST_CASE_SEQ, b"\xff" * (pk.MAX_PAYLOAD_BYTES + 3)))
        self.assertGreater(len(above), pk.MAX_DATAGRAM_BYTES)


if __name__ == "__main__":
    unittest.main()
