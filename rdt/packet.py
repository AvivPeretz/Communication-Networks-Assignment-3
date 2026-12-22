"""Wire format of the protocol: every message is one JSON object in one UDP datagram.

Responsibility:
    Build, encode, decode and validate the seven message types. The client and the
    server never touch raw bytes on the socket except through ``encode`` and ``decode``.

How it fits in the system:
    ``client.py`` and ``server.py`` create packets with the ``make_*`` helpers, turn them
    into bytes with ``encode`` before ``sendto``, and turn received bytes back into a
    ``Packet`` with ``decode``. JSON was chosen so that a reader with only the PCAP
    (for example Wireshark, or the future dashboard) can read type, sequence number,
    ACK number and payload size of every packet as plain text.

Every packet has the same five common fields, then a fixed set of extra fields that
depends on its type (see ``EXTRA_FIELDS`` and ``protocol.md``):

    type     str  one of SYN, SYN-ACK, ACK, DATA, DATA-ACK, FIN, FIN-ACK
    seq      int  segment number of a DATA packet (0, 1, 2, ...); -1 when it does not apply
    ack      int  highest contiguous segment received (DATA-ACK); -1 when it does not apply
    size     int  number of payload bytes (before base64)
    payload  str  the payload bytes encoded in base64 ("" when there is no payload)
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Message types
# ---------------------------------------------------------------------------
SYN = "SYN"            # client -> server: open the connection (handshake step 1)
SYN_ACK = "SYN-ACK"    # server -> client: accept, announce the maximum message size (step 2)
ACK = "ACK"            # client -> server: handshake step 3, data may start after it
DATA = "DATA"          # client -> server: one segment of the file
DATA_ACK = "DATA-ACK"  # server -> client: cumulative acknowledgment of DATA
FIN = "FIN"            # client -> server: all data is acknowledged, end of transfer
FIN_ACK = "FIN-ACK"    # server -> client: file saved, transfer closed

ALL_TYPES = (SYN, SYN_ACK, ACK, DATA, DATA_ACK, FIN, FIN_ACK)

# Value of "seq" or "ack" when the field has no meaning for this packet type.
# For "ack" it also means "no segment received yet": segment 0 is the first one,
# so the highest contiguous segment before anything arrives is -1.
NO_NUMBER = -1

COMMON_FIELDS = ("type", "seq", "ack", "size", "payload")

# The fixed extra fields of each type, with the Python type each value must have.
EXTRA_FIELDS: dict[str, dict[str, type]] = {
    SYN: {"window": int, "timeout": float, "file_name": str},
    SYN_ACK: {"max_msg_size": int, "limit_from_seq": int, "rwnd": int, "dynamic": bool},
    ACK: {},
    DATA: {},
    DATA_ACK: {"max_msg_size": int, "limit_from_seq": int, "rwnd": int},
    FIN: {"total_segments": int, "total_bytes": int, "sha256": str},
    FIN_ACK: {"ok": bool, "received_bytes": int},
}

# macOS limits a UDP datagram to 9216 bytes by default (net.inet.udp.maxdgram).
# We use it as the limit on every platform, so a configuration valid on one
# machine is valid on all of them. The limit counts the whole encoded packet.
MAX_DATAGRAM_BYTES = 9216

# Size of the buffer given to recvfrom. It is larger than any datagram we accept,
# so a too-large datagram is read whole and then rejected by decode().
RECV_BUFFER_BYTES = 65535

# Largest sequence number we plan for when computing the worst-case packet size
# (a billion segments; far beyond any file used in this assignment).
WORST_CASE_SEQ = 999_999_999


class PacketError(ValueError):
    """Raised when bytes received from the network are not a valid packet."""


@dataclass
class Packet:
    """One protocol message, in Python form (before encoding / after decoding).

    How it works:
    1. ``type``, ``seq`` and ``ack`` are the common header fields.
    2. ``payload`` holds the raw bytes (only DATA has a non-empty payload).
    3. ``fields`` holds the type-specific extra fields, e.g. ``max_msg_size``.

    Syntax: ``@dataclass`` makes Python generate ``__init__`` and ``__repr__`` from the
    annotated class attributes. ``field(default_factory=dict)`` gives every Packet its own
    new dict; a plain ``= {}`` default would be shared by all instances.
    """

    type: str
    seq: int = NO_NUMBER
    ack: int = NO_NUMBER
    payload: bytes = b""
    fields: dict[str, Any] = field(default_factory=dict)

    @property
    def size(self) -> int:
        """Return the number of payload bytes.

        How it works:
        1. The size is derived from the payload, so it can never disagree with it.

        Syntax: ``@property`` lets callers write ``packet.size`` (no parentheses) while
        the value is computed by this method.
        """
        return len(self.payload)

    def get(self, name: str) -> Any:
        """Return the extra field ``name`` (for example ``packet.get("rwnd")``).

        How it works:
        1. Look the name up in ``fields``; a missing name raises ``KeyError``,
           which cannot happen for a packet that passed ``decode``.
        """
        return self.fields[name]


# ---------------------------------------------------------------------------
# Constructors: one per message type, so the call site reads like the protocol.
# ---------------------------------------------------------------------------
def make_syn(window: int, timeout: float, file_name: str) -> Packet:
    """Build a SYN (handshake step 1).

    How it works:
    1. ``window`` is the client's configured window_size. The server needs it to pick a
       safe first sequence number for a new maximum message size (see size_schedule.py).
    2. ``timeout`` is the client's retransmission timeout in seconds. The server uses it
       to know how long to keep answering a retransmitted FIN after closing.
    3. ``file_name`` is the base name under which the server saves the file.
    """
    return Packet(SYN, fields={"window": window, "timeout": float(timeout), "file_name": file_name})


def make_syn_ack(max_msg_size: int, limit_from_seq: int, rwnd: int, dynamic: bool) -> Packet:
    """Build a SYN-ACK (handshake step 2), which tells the client the size limit.

    How it works:
    1. ``max_msg_size`` is the largest payload the server accepts, from ``limit_from_seq``
       on (0 in a fresh connection).
    2. ``rwnd`` is the server's receive window in segments.
    3. ``dynamic`` tells the client whether later DATA-ACKs may change the size.
    """
    return Packet(SYN_ACK, fields={"max_msg_size": max_msg_size, "limit_from_seq": limit_from_seq,
                                   "rwnd": rwnd, "dynamic": dynamic})


def make_ack() -> Packet:
    """Build the handshake ACK (step 3). It has no extra fields.

    How it works:
    1. Only the type matters: it moves the server from SYN_RECEIVED to ESTABLISHED.
    """
    return Packet(ACK)


def make_data(seq: int, payload: bytes) -> Packet:
    """Build a DATA packet carrying segment number ``seq``.

    How it works:
    1. The payload is kept as bytes here; ``encode`` turns it into base64 text.
    """
    return Packet(DATA, seq=seq, payload=payload)


def make_data_ack(ack: int, max_msg_size: int, limit_from_seq: int, rwnd: int) -> Packet:
    """Build a DATA-ACK: a cumulative acknowledgment plus the current size limit.

    How it works:
    1. ``ack`` is the highest contiguous segment received (-1 if segment 0 is missing).
    2. ``max_msg_size`` and ``limit_from_seq`` repeat the newest size announcement:
       "segments numbered limit_from_seq and above may carry at most max_msg_size bytes".
    3. ``rwnd`` is the server's receive window in segments.
    """
    return Packet(DATA_ACK, ack=ack, fields={"max_msg_size": max_msg_size,
                                             "limit_from_seq": limit_from_seq, "rwnd": rwnd})


def make_fin(total_segments: int, total_bytes: int, sha256: str) -> Packet:
    """Build a FIN, sent once every DATA segment has been acknowledged.

    How it works:
    1. ``seq`` is set to ``total_segments``: the number right after the last segment,
       so the FIN sits at the end of the sequence space.
    2. ``total_bytes`` and ``sha256`` let the server check the reassembled file.
    """
    return Packet(FIN, seq=total_segments, fields={"total_segments": total_segments,
                                                   "total_bytes": total_bytes, "sha256": sha256})


def make_fin_ack(ok: bool, received_bytes: int) -> Packet:
    """Build a FIN-ACK, the server's answer to FIN.

    How it works:
    1. ``ok`` is True when the saved file has the size and SHA-256 the client announced.
    2. ``received_bytes`` is the size of the saved file.
    """
    return Packet(FIN_ACK, fields={"ok": ok, "received_bytes": received_bytes})


# ---------------------------------------------------------------------------
# Encoding and decoding
# ---------------------------------------------------------------------------
def encode(packet: Packet) -> bytes:
    """Turn a Packet into the bytes of one UDP datagram.

    How it works:
    1. Check the packet first (``validate``), so we never send a malformed message.
    2. Put the five common fields first, then the type's extra fields, in a fixed order.
    3. Encode the payload in base64: JSON cannot hold raw bytes, and base64 keeps any
       file (Hebrew text, images) intact as plain ASCII text.
    4. Serialize with ``json.dumps`` and encode the text as UTF-8 bytes.

    Syntax: ``separators=(",", ":")`` removes the spaces json.dumps adds by default, which
    makes every datagram a little smaller. ``{**a, **b}`` builds one dict from two.
    """
    validate(packet)
    common = {
        "type": packet.type,
        "seq": packet.seq,
        "ack": packet.ack,
        "size": packet.size,
        "payload": base64.b64encode(packet.payload).decode("ascii"),
    }
    extras = {name: packet.fields[name] for name in EXTRA_FIELDS[packet.type]}
    text = json.dumps({**common, **extras}, separators=(",", ":"), ensure_ascii=True)
    return text.encode("utf-8")


def decode(datagram: bytes) -> Packet:
    """Turn the bytes of a received datagram back into a validated Packet.

    How it works:
    1. Reject datagrams above MAX_DATAGRAM_BYTES.
    2. Parse the JSON; it must be an object (a dict).
    3. Check that the type is known and that exactly the common and extra fields exist.
    4. Decode the base64 payload and check that its length matches "size".
    5. Build the Packet and run ``validate`` on it, which checks value types and ranges.

    Syntax: ``try / except (A, B) as error`` catches either exception class; ``raise ...
    from error`` keeps the original error attached, which helps when debugging.
    ``set(a) | set(b)`` is the union of two sets.
    """
    if len(datagram) > MAX_DATAGRAM_BYTES:
        raise PacketError(f"datagram of {len(datagram)} bytes exceeds {MAX_DATAGRAM_BYTES}")
    try:
        obj = json.loads(datagram.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise PacketError(f"not a JSON packet: {error}") from error
    if not isinstance(obj, dict):
        raise PacketError("packet must be a JSON object")

    packet_type = obj.get("type")
    if packet_type not in EXTRA_FIELDS:
        raise PacketError(f"unknown packet type {packet_type!r}")
    expected = set(COMMON_FIELDS) | set(EXTRA_FIELDS[packet_type])
    if set(obj) != expected:
        raise PacketError(f"{packet_type} must have exactly the fields {sorted(expected)}, "
                          f"got {sorted(obj)}")

    if not isinstance(obj["payload"], str):
        raise PacketError("payload must be a base64 string")
    try:
        payload = base64.b64decode(obj["payload"], validate=True)
    except (binascii.Error, ValueError) as error:
        raise PacketError(f"payload is not valid base64: {error}") from error
    if not _is_int(obj["size"]) or obj["size"] != len(payload):
        raise PacketError(f"size field {obj['size']!r} does not match payload length {len(payload)}")
    if not _is_int(obj["seq"]) or not _is_int(obj["ack"]):
        raise PacketError("seq and ack must be integers")

    extras = {name: obj[name] for name in EXTRA_FIELDS[packet_type]}
    packet = Packet(packet_type, seq=obj["seq"], ack=obj["ack"], payload=payload, fields=extras)
    validate(packet)
    return packet


def validate(packet: Packet) -> None:
    """Check that a Packet follows the fixed format of its type; raise PacketError if not.

    How it works:
    1. The type must be one of the seven known types.
    2. The extra fields must be exactly the ones listed for the type, with the right
       Python types (an int where an int is expected, and so on).
    3. Only DATA may carry a payload. DATA must have seq >= 0, every other type except
       FIN must have seq == -1, and only DATA-ACK may have an ack other than -1.

    Syntax: ``isinstance(value, expected_type)`` checks a value's type. ``bool`` is a
    subclass of ``int`` in Python, so ``_is_int`` rejects True/False explicitly.
    """
    if packet.type not in EXTRA_FIELDS:
        raise PacketError(f"unknown packet type {packet.type!r}")
    expected_fields = EXTRA_FIELDS[packet.type]
    if set(packet.fields) != set(expected_fields):
        raise PacketError(f"{packet.type} needs the extra fields {sorted(expected_fields)}, "
                          f"got {sorted(packet.fields)}")
    for name, expected_type in expected_fields.items():
        value = packet.fields[name]
        if expected_type is int and not _is_int(value):
            raise PacketError(f"{packet.type}.{name} must be an integer, got {value!r}")
        if expected_type is float and not (_is_int(value) or isinstance(value, float)):
            raise PacketError(f"{packet.type}.{name} must be a number, got {value!r}")
        if expected_type is bool and not isinstance(value, bool):
            raise PacketError(f"{packet.type}.{name} must be true or false, got {value!r}")
        if expected_type is str and not isinstance(value, str):
            raise PacketError(f"{packet.type}.{name} must be a string, got {value!r}")

    if packet.type != DATA and packet.payload:
        raise PacketError(f"only DATA may carry a payload, {packet.type} has {packet.size} bytes")
    if packet.type == DATA and packet.seq < 0:
        raise PacketError(f"DATA needs a sequence number >= 0, got {packet.seq}")
    if packet.type == FIN and packet.seq != packet.fields["total_segments"]:
        raise PacketError("FIN.seq must equal FIN.total_segments")
    if packet.type not in (DATA, FIN) and packet.seq != NO_NUMBER:
        raise PacketError(f"{packet.type} must have seq = {NO_NUMBER}")
    if packet.type == DATA_ACK and packet.ack < NO_NUMBER:
        raise PacketError(f"DATA-ACK.ack must be >= {NO_NUMBER}")
    if packet.type != DATA_ACK and packet.ack != NO_NUMBER:
        raise PacketError(f"{packet.type} must have ack = {NO_NUMBER}")
    if packet.type in (SYN_ACK, DATA_ACK):
        if packet.fields["max_msg_size"] < 1 or packet.fields["rwnd"] < 1:
            raise PacketError("max_msg_size and rwnd must be at least 1")
        if packet.fields["limit_from_seq"] < 0:
            raise PacketError("limit_from_seq must be >= 0")


def _is_int(value: Any) -> bool:
    """Return True for a real integer (True and False do not count).

    How it works:
    1. ``isinstance(value, int)`` is also True for booleans, so exclude ``bool`` first.
    """
    return isinstance(value, int) and not isinstance(value, bool)


def max_payload_for_datagram(datagram_limit: int = MAX_DATAGRAM_BYTES) -> int:
    """Return the largest DATA payload whose encoded packet fits in ``datagram_limit`` bytes.

    How it works:
    1. Base64 turns every 3 payload bytes into 4 characters, and the JSON header adds a
       fixed overhead. Estimate the answer from the empty packet's overhead.
    2. Encode a real worst-case packet (the largest planned sequence number) of the
       estimated size; while it is too big, lower the size by one byte.
    3. The result is what config.py allows for ``maximum_msg_size``.

    Syntax: ``b"\\x00" * n`` builds a bytes object of n zero bytes. ``//`` is integer division.
    """
    overhead = len(encode(make_data(WORST_CASE_SEQ, b"")))
    estimate = (datagram_limit - overhead) // 4 * 3
    while estimate > 0 and len(encode(make_data(WORST_CASE_SEQ, b"\x00" * estimate))) > datagram_limit:
        estimate -= 1
    return estimate


# Computed once when the module is imported; used by config validation.
MAX_PAYLOAD_BYTES = max_payload_for_datagram()


def describe(packet: Packet) -> dict[str, Any]:
    """Return the loggable header of a packet: everything except the payload bytes.

    How it works:
    1. Copy type, seq, ack and size, then add the extra fields.
    2. The payload itself is left out of the log; its size is enough for analysis.

    Syntax: ``dict(a, **b)`` copies dict ``a`` and adds the keys of ``b``.
    """
    return dict({"type": packet.type, "seq": packet.seq, "ack": packet.ack, "size": packet.size},
                **packet.fields)
