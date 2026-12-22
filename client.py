"""Client (sender) of the reliable transfer protocol over UDP.

Responsibility:
    Open a connection with a three-way handshake, learn the maximum message size from the
    server, send the file as numbered DATA segments under a sliding window, and close the
    connection with FIN / FIN-ACK once every segment is acknowledged.

How it fits in the system:
    ``server.py`` is the receiver. The client reads its settings with ``rdt/config.py``,
    builds packets with ``rdt/packet.py``, follows the server's size announcements with
    ``rdt/size_schedule.py`` and writes every event with ``rdt/logger.py``.

Run ``python client.py --help`` for the command line options.
"""

from __future__ import annotations

import argparse
import hashlib
import select
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from rdt import packet as pk
from rdt.config import Config, ConfigError, describe, load_config, prompt_config, validate_for_client
from rdt.logger import EventLogger, default_log_path
from rdt.size_schedule import SizeSchedule

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_LOG_DIR = Path("logs")

# Retry limits for the control messages. Each attempt waits one timeout.
MAX_HANDSHAKE_ATTEMPTS = 6   # SYN sent at most 6 times, then the client gives up
MAX_FIN_ATTEMPTS = 8         # FIN sent at most 8 times, then the client gives up


@dataclass
class TransferResult:
    """The outcome of one run of the client, also written to the log as TRANSFER_END.

    How it works:
    1. ``success`` is True only when the server answered FIN with FIN-ACK and said the
       saved file matches (size and SHA-256).
    2. The other fields are the measurements used by the comparison (section 13).

    Syntax: ``field(default_factory=dict)`` gives each result its own dict.
    """

    success: bool = False
    failure_reason: str = ""
    file_bytes: int = 0
    total_segments: int = 0
    sha256: str = ""
    server_hash_ok: bool = False
    handshake_seconds: float = 0.0
    data_seconds: float = 0.0
    total_seconds: float = 0.0
    counters: dict[str, int] = field(default_factory=dict)


@dataclass
class Segment:
    """One segment that has been cut from the file and sent at least once.

    How it works:
    1. ``payload`` is fixed when the segment is first sent; a retransmission resends the
       same bytes, so the segment never changes size (D-11).
    2. ``transmissions`` counts how many times it was handed to the network.
    3. ``first_sent`` and ``last_sent`` are monotonic clock times (time.monotonic()) of
       the first and the latest transmission, used for RTT samples and the timer.
    """

    payload: bytes
    transmissions: int = 0
    first_sent: float = 0.0
    last_sent: float = 0.0


class ReliableClient:
    """Sends one file to the server over the reliable protocol."""

    def __init__(self, config: Config, logger: EventLogger,
                 server_address: tuple[str, int] = (DEFAULT_HOST, DEFAULT_PORT)) -> None:
        """Prepare the socket, read the file and set the connection state to "closed".

        How it works:
        1. Read the whole file as bytes (never as text), so Hebrew and binary files are
           split by bytes and arrive unchanged.
        2. Compute its SHA-256; the FIN carries it so the server can verify the result.
        3. Create a UDP socket; the OS picks the client's port at the first send.
        """
        self.config = config
        self.logger = logger
        self.server_address = server_address
        assert config.message is not None, "validate_for_client must run first"
        self.file_path = config.message
        self.data = self.file_path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.result = TransferResult(file_bytes=len(self.data), sha256=self.sha256)

        # Learned from the server during the handshake (never from our own config, D-05).
        self.schedule: SizeSchedule | None = None
        self.rwnd = 0
        self.established = False

        # Sliding window state (Go-Back-N style numbering with selective buffering at the
        # server): segments send_base .. next_seq-1 are "in flight" (sent, not yet acked).
        self.segments: dict[int, Segment] = {}
        self.send_base = 0      # oldest unacknowledged segment
        self.next_seq = 0       # number the next new segment will get
        self.next_offset = 0    # first file byte not yet cut into a segment
        self.duplicate_acks = 0  # consecutive duplicate ACKs for send_base - 1
        self.counters: dict[str, int] = {
            "data_transmissions": 0, "new_segments": 0, "retransmissions": 0,
            "acks_new": 0, "acks_duplicate": 0, "acks_old": 0}
        self.result.counters = self.counters

    # ------------------------------------------------------------------ top level
    def run(self) -> TransferResult:
        """Run the whole connection: handshake, data transfer, closing.

        How it works:
        1. Each phase returns False on failure; the reason is kept in the result.
        2. The summary is logged (TRANSFER_END) and the socket is closed in every case.

        Syntax: ``try / finally`` guarantees the cleanup runs even if an exception escapes.
        """
        start = time.monotonic()
        self.logger.log("CLIENT_START", console=True, server=f"{self.server_address[0]}:{self.server_address[1]}",
                        file=str(self.file_path), file_bytes=len(self.data), sha256=self.sha256,
                        config=describe(self.config))
        try:
            if self._handshake():
                self.result.handshake_seconds = time.monotonic() - start
                data_start = time.monotonic()
                if self._transfer_data():
                    self.result.data_seconds = time.monotonic() - data_start
                    self._close_connection()
        finally:
            self.result.total_seconds = time.monotonic() - start
            self._log_summary()
            self.sock.close()
        return self.result

    def _fail(self, reason: str) -> bool:
        """Record why the transfer failed and return False (so callers can ``return self._fail(...)``).

        How it works:
        1. Keep the reason in the result and log it on the terminal.
        """
        self.result.failure_reason = reason
        self.logger.log("TRANSFER_FAILED", console=True, reason=reason)
        return False

    # ------------------------------------------------------------------ socket I/O
    def _send_control(self, packet: pk.Packet, attempt: int) -> None:
        """Send a control packet (SYN, ACK, FIN) immediately.

        How it works:
        1. Control packets are never dropped or delayed by the emulation: section 11.1
           applies loss and delay to DATA packets only (D-17).
        2. Log "<TYPE>_SENT" with the attempt number.
        """
        self.sock.sendto(pk.encode(packet), self.server_address)
        self.logger.log(f"{packet.type}_SENT", attempt=attempt, **pk.describe(packet))

    def _receive(self, timeout: float) -> pk.Packet | None:
        """Wait up to ``timeout`` seconds for one valid packet from the server.

        How it works:
        1. ``select`` waits for the socket to become readable, without blocking forever,
           so the caller can also run its timers.
        2. On Windows, a UDP socket raises ConnectionResetError when an earlier datagram
           reached a port where nobody listens (for example before the server starts);
           for UDP that simply means "nothing received".
        3. Datagrams from another address, or that are not valid packets, are logged and ignored.

        Syntax: ``max(0.0, timeout)`` avoids a negative timeout, which select rejects.
        """
        ready, _, _ = select.select([self.sock], [], [], max(0.0, timeout))
        if not ready:
            return None
        try:
            datagram, address = self.sock.recvfrom(pk.RECV_BUFFER_BYTES)
        except ConnectionResetError:
            return None
        if address != self.server_address:
            self.logger.log("UNEXPECTED_PACKET", sender=f"{address[0]}:{address[1]}", reason="not the server")
            return None
        try:
            return pk.decode(datagram)
        except pk.PacketError as error:
            self.logger.log("INVALID_PACKET", error=str(error), bytes=len(datagram))
            return None

    def _wait_for(self, packet_type: str, timeout: float) -> pk.Packet | None:
        """Wait up to ``timeout`` seconds for a packet of one type; ignore other types.

        How it works:
        1. Keep receiving until the deadline; packets of another type are logged and dropped
           (for example a late DATA-ACK while waiting for FIN-ACK).
        """
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            packet = self._receive(remaining)
            if packet is None:
                continue
            if packet.type == packet_type:
                return packet
            self.logger.log("IGNORED_PACKET", type=packet.type, ack=packet.ack, waiting_for=packet_type)

    # ------------------------------------------------------------------ handshake
    def _handshake(self) -> bool:
        """Open the connection: SYN, wait for SYN-ACK, answer ACK.

        How it works:
        1. Send SYN with our window, our timeout and the file name, then wait one timeout
           for the SYN-ACK. If it does not arrive (the SYN or the SYN-ACK was lost), send
           SYN again, up to MAX_HANDSHAKE_ATTEMPTS times.
        2. From the SYN-ACK, learn the maximum message size, the first sequence number it
           applies to, and the server's receive window.
        3. Send the ACK. If that ACK is lost, the server completes the handshake when the
           first DATA (or the FIN of an empty file) arrives, so no wait is needed here.
        """
        syn = pk.make_syn(window=self.config.window_size, timeout=self.config.timeout,
                          file_name=self.file_path.name)
        for attempt in range(1, MAX_HANDSHAKE_ATTEMPTS + 1):
            self._send_control(syn, attempt)
            self.logger.log("HANDSHAKE_SYN_SENT", console=True, attempt=attempt)
            syn_ack = self._wait_for(pk.SYN_ACK, self.config.timeout)
            if syn_ack is None:
                self.logger.log("HANDSHAKE_TIMEOUT", console=True, attempt=attempt, waiting_for=pk.SYN_ACK)
                continue
            self.schedule = SizeSchedule(syn_ack.get("max_msg_size"))
            if syn_ack.get("limit_from_seq") != 0:
                self.schedule.announce(syn_ack.get("limit_from_seq"), syn_ack.get("max_msg_size"))
            self.rwnd = syn_ack.get("rwnd")
            self.logger.log("HANDSHAKE_SYN_ACK_RECEIVED", console=True, max_msg_size=syn_ack.get("max_msg_size"),
                            limit_from_seq=syn_ack.get("limit_from_seq"), rwnd=self.rwnd,
                            dynamic=syn_ack.get("dynamic"))
            self._send_control(pk.make_ack(), attempt=1)
            self.established = True
            self.logger.log("HANDSHAKE_COMPLETE", console=True, attempts=attempt)
            return True
        return self._fail(f"no SYN-ACK after {MAX_HANDSHAKE_ATTEMPTS} attempts")

    # ------------------------------------------------------------------ data
    def _transfer_data(self) -> bool:
        """Send every segment of the file under the sliding window until all are acknowledged.

        How it works:
        1. Send new segments while the window allows it.
        2. Wait for a DATA-ACK (never longer than one timeout) and process it: a new ACK
           slides the window forward, which allows new segments in the next round.
        3. Stop when the whole file has been cut and every segment is acknowledged.
        """
        while not self._all_acknowledged():
            self._send_new_segments()
            packet = self._receive(self.config.timeout)
            if packet is not None:
                self._handle_packet_during_transfer(packet)
        self.result.total_segments = self.next_seq
        return True

    def _all_acknowledged(self) -> bool:
        """Return True when the whole file is cut into segments and every one is acknowledged.

        How it works:
        1. ``next_offset == len(data)``: no byte is left to cut.
        2. ``send_base == next_seq``: nothing is in flight.
        """
        return self.next_offset >= len(self.data) and self.send_base == self.next_seq

    def in_flight(self) -> int:
        """Return how many segments are sent and not yet acknowledged.

        How it works:
        1. Segments send_base .. next_seq-1 are in flight (some may be lost; the sender
           cannot know which, so it counts them all).
        """
        return self.next_seq - self.send_base

    def allowed_window(self) -> int:
        """Return how many segments may be in flight: min(window_size, rwnd), at least 1.

        How it works:
        1. ``window_size`` is the client's sliding window from the configuration.
        2. ``rwnd`` is the server's receive window from the SYN-ACK / DATA-ACK (D-13).
        """
        return max(1, min(self.config.window_size, self.rwnd))

    def _send_new_segments(self) -> None:
        """Cut and send new segments while fewer than ``allowed_window()`` are in flight.

        How it works:
        1. New data is allowed only while in_flight < allowed window (CLAUDE.md rule 14).
           When the window shrinks, in-flight segments may exceed it; then nothing new
           is sent until ACKs bring the count back below the window.
        2. Each new segment is cut now, at its first transmission (D-18).
        """
        while self.next_offset < len(self.data) and self.in_flight() < self.allowed_window():
            seq = self._cut_next_segment()
            self.counters["new_segments"] += 1
            self._transmit(seq, reason="new")

    def _cut_next_segment(self) -> int:
        """Cut the next segment from the file and return its sequence number.

        How it works:
        1. The size limit is the one in force for this sequence number (``SizeSchedule``),
           so a smaller limit announced by the server is respected from its first segment on.
        2. Slice the file bytes (never characters): ``data[a:b]`` copies bytes a..b-1.
        3. The last segment may be shorter than the limit.
        """
        assert self.schedule is not None
        seq = self.next_seq
        limit = self.schedule.limit_for(seq)
        payload = self.data[self.next_offset:self.next_offset + limit]
        self.segments[seq] = Segment(payload=payload)
        self.next_offset += len(payload)
        self.next_seq += 1
        return seq

    def _transmit(self, seq: int, reason: str) -> None:
        """Send (or resend) segment ``seq`` and log it.

        How it works:
        1. Count the transmission and remember when it happened.
        2. Encode a DATA packet and send it.
        3. Log DATA_SENT with the fields the dashboard needs to check the window:
           seq, attempt, size, segments in flight and the allowed window.
        """
        segment = self.segments[seq]
        now = time.monotonic()
        segment.transmissions += 1
        segment.last_sent = now
        if segment.transmissions == 1:
            segment.first_sent = now
        self.counters["data_transmissions"] += 1
        self.sock.sendto(pk.encode(pk.make_data(seq, segment.payload)), self.server_address)
        self.logger.log("DATA_SENT", seq=seq, attempt=segment.transmissions, size=len(segment.payload),
                        reason=reason, in_flight=self.in_flight(), allowed_window=self.allowed_window())

    def _handle_packet_during_transfer(self, packet: pk.Packet) -> None:
        """Process one packet received while DATA is being sent.

        How it works:
        1. DATA-ACK: the main case.
        2. SYN-ACK: a late copy (our SYN was resent); answer ACK again so the server is sure
           to be established, then ignore it.
        3. Anything else is unexpected and only logged.
        """
        if packet.type == pk.DATA_ACK:
            self._handle_data_ack(packet)
        elif packet.type == pk.SYN_ACK:
            self.logger.log("DUPLICATE_SYN_ACK", action="resend ACK")
            self._send_control(pk.make_ack(), attempt=1)
        else:
            self.logger.log("IGNORED_PACKET", type=packet.type, during="data transfer")

    def _handle_data_ack(self, packet: pk.Packet) -> None:
        """Process a cumulative DATA-ACK: new, duplicate, old or invalid.

        How it works:
        1. Update rwnd and learn any new size announcement carried by the ACK.
        2. ``ack`` is the highest contiguous segment the server holds (cumulative ACK).
        3. ack >= send_base: NEW, it acknowledges segments send_base..ack; slide the window.
        4. ack == send_base - 1: DUPLICATE, the server got something but still misses
           send_base (a hole). Counted, because three in a row signal loss (milestone 4).
        5. ack < send_base - 1: OLD, a delayed ACK already superseded; ignore it.
        6. ack >= next_seq would acknowledge a segment never sent: invalid, ignore it.
        """
        self.rwnd = packet.get("rwnd")
        self._learn_size_announcement(packet)
        ack = packet.ack
        if ack >= self.next_seq:
            self.logger.log("ACK_RECEIVED", ack=ack, kind="invalid", send_base=self.send_base,
                            next_seq=self.next_seq)
            return
        if ack >= self.send_base:
            self._handle_new_ack(ack)
        elif ack == self.send_base - 1:
            self.counters["acks_duplicate"] += 1
            self.duplicate_acks += 1
            self.logger.log("ACK_RECEIVED", ack=ack, kind="duplicate", duplicate_count=self.duplicate_acks,
                            send_base=self.send_base, in_flight=self.in_flight())
        else:
            self.counters["acks_old"] += 1
            self.logger.log("ACK_RECEIVED", ack=ack, kind="old", send_base=self.send_base)

    def _handle_new_ack(self, ack: int) -> None:
        """Slide the window forward after an ACK that acknowledges new segments.

        How it works:
        1. Segments send_base..ack are now acknowledged: forget them.
        2. send_base becomes ack + 1, the oldest segment still unacknowledged.
        3. The duplicate ACK counter restarts, since the hole (if any) has moved.

        Syntax: ``range(a, b)`` yields a, a+1, ..., b-1; ``dict.pop(key, None)`` removes a
        key without failing if it is missing.
        """
        newly_acked = ack - self.send_base + 1
        for seq in range(self.send_base, ack + 1):
            self.segments.pop(seq, None)
        self.send_base = ack + 1
        self.duplicate_acks = 0
        self.counters["acks_new"] += 1
        self.logger.log("ACK_RECEIVED", ack=ack, kind="new", newly_acked=newly_acked,
                        send_base=self.send_base, in_flight=self.in_flight())

    def _learn_size_announcement(self, packet: pk.Packet) -> None:
        """Record a new ``(limit_from_seq, max_msg_size)`` announcement from a DATA-ACK.

        How it works:
        1. Most ACKs repeat the newest announcement; ``announce`` then returns False.
        2. A new one is logged as MSG_SIZE_UPDATE. It must start at a segment we have not
           cut yet (D-12 guarantees it); if not, log a protocol error, because a segment
           already cut would be governed by a rule it was not cut with.
        """
        assert self.schedule is not None
        from_seq, limit = packet.get("limit_from_seq"), packet.get("max_msg_size")
        _, old_limit = self.schedule.latest()
        try:
            changed = self.schedule.announce(from_seq, limit)
        except ValueError as error:
            self.logger.log("PROTOCOL_ERROR", reason=str(error))
            return
        if changed:
            self.logger.log("MSG_SIZE_UPDATE", console=True, old_limit=old_limit, new_limit=limit,
                            from_seq=from_seq, next_seq=self.next_seq, ack=packet.ack)
            if from_seq < self.next_seq:
                self.logger.log("PROTOCOL_ERROR", reason="size announcement starts at a segment already cut",
                                from_seq=from_seq, next_seq=self.next_seq)

    # ------------------------------------------------------------------ closing
    def _close_connection(self) -> bool:
        """Close the connection: FIN, wait for FIN-ACK, retry if needed.

        How it works:
        1. FIN is sent only now, after every DATA segment has been acknowledged, so the
           server has the whole file when it receives FIN. It carries the number of segments,
           the file size and its SHA-256.
        2. If no FIN-ACK arrives within one timeout (FIN or FIN-ACK lost), send FIN again,
           up to MAX_FIN_ATTEMPTS times. The server answers every repeated FIN.
        3. The FIN-ACK says whether the saved file matches; that decides success.
        """
        fin = pk.make_fin(total_segments=self.result.total_segments, total_bytes=len(self.data),
                          sha256=self.sha256)
        for attempt in range(1, MAX_FIN_ATTEMPTS + 1):
            self._send_control(fin, attempt)
            self.logger.log("CLOSE_FIN_SENT", console=True, attempt=attempt,
                            total_segments=self.result.total_segments)
            fin_ack = self._wait_for(pk.FIN_ACK, self.config.timeout)
            if fin_ack is None:
                self.logger.log("CLOSE_TIMEOUT", console=True, attempt=attempt, waiting_for=pk.FIN_ACK)
                continue
            self.result.server_hash_ok = fin_ack.get("ok")
            self.logger.log("CLOSE_FIN_ACK_RECEIVED", console=True, ok=fin_ack.get("ok"),
                            received_bytes=fin_ack.get("received_bytes"))
            if not self.result.server_hash_ok:
                return self._fail("server reports that the saved file does not match")
            self.result.success = True
            return True
        return self._fail(f"no FIN-ACK after {MAX_FIN_ATTEMPTS} attempts")

    # ------------------------------------------------------------------ summary
    def _log_summary(self) -> None:
        """Log TRANSFER_END with every measurement of the run.

        How it works:
        1. Throughput is the file size divided by the data phase duration (bytes per second).
        """
        data_seconds = self.result.data_seconds
        throughput = (len(self.data) / data_seconds) if data_seconds > 0 else 0.0
        self.logger.log("TRANSFER_END", console=True, success=self.result.success,
                        failure_reason=self.result.failure_reason, file_bytes=len(self.data),
                        total_segments=self.result.total_segments, sha256=self.sha256,
                        server_hash_ok=self.result.server_hash_ok,
                        handshake_seconds=round(self.result.handshake_seconds, 6),
                        data_seconds=round(data_seconds, 6),
                        total_seconds=round(self.result.total_seconds, 6),
                        throughput_bytes_per_second=round(throughput, 1), **self.result.counters)


def build_argument_parser() -> argparse.ArgumentParser:
    """Define the command line options of the client.

    How it works:
    1. Every option has a default, so ``python client.py`` alone asks for the settings
       interactively and connects to 127.0.0.1:5000.
    """
    parser = argparse.ArgumentParser(description="Send a file over the reliable UDP protocol.")
    parser.add_argument("--config", help="input file (key:value lines); without it, ask interactively")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"server address (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"server UDP port (default {DEFAULT_PORT})")
    parser.add_argument("--log", help="log file path (default: a new file in logs/)")
    parser.add_argument("--verbose", action="store_true", help="print every event, not only the main ones")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the client from the command line; return 0 on success, 1 on failure, 2 on bad config.

    How it works:
    1. Read and validate the configuration (file or interactive).
    2. Run the transfer and print a short summary.
    """
    args = build_argument_parser().parse_args(argv)
    try:
        config = load_config(args.config) if args.config else prompt_config("client")
        validate_for_client(config)
    except ConfigError as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 2
    log_path = Path(args.log) if args.log else default_log_path(DEFAULT_LOG_DIR, "client")
    logger = EventLogger(log_path, role="client", verbose=args.verbose)
    try:
        result = ReliableClient(config, logger, (args.host, args.port)).run()
    except KeyboardInterrupt:
        print("\nClient stopped.")
        return 1
    finally:
        logger.close()
    status = "SUCCESS" if result.success else f"FAILED ({result.failure_reason})"
    print(f"{status}: {result.file_bytes} bytes in {result.total_segments} segments, "
          f"{result.total_seconds:.3f} s; log: {log_path}")
    return 0 if result.success else 1


if __name__ == "__main__":
    sys.exit(main())
