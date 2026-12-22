"""Client (sender) of the reliable transfer protocol over UDP.

Responsibility:
    Open a connection with a three-way handshake, learn the maximum message size from the
    server, send the file as numbered DATA segments under a sliding window, and close the
    connection with FIN / FIN-ACK once every segment is acknowledged.

How it fits in the system:
    ``server.py`` is the receiver. The client reads its settings with ``rdt/config.py``,
    builds packets with ``rdt/packet.py``, follows the server's size announcements with
    ``rdt/size_schedule.py``, passes every DATA transmission through the loss and delay
    emulation of ``rdt/emulation.py`` and writes every event with ``rdt/logger.py``.
    Reliability (timer, retransmission, fast retransmit) lives here.

Run ``python client.py --help`` for the command line options.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import select
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from rdt import congestion
from rdt import packet as pk
from rdt.config import RECEIVE_WINDOW_SEGMENTS, Config, ConfigError, describe, load_config, prompt_config, validate_for_client
from rdt.emulation import NetworkEmulator
from rdt.logger import EventLogger, default_log_path
from rdt.size_schedule import SizeSchedule

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_LOG_DIR = Path("logs")

# Retry limits for the control messages. Each attempt waits one timeout.
MAX_HANDSHAKE_ATTEMPTS = 6   # SYN sent at most 6 times, then the client gives up
MAX_FIN_ATTEMPTS = 8         # FIN sent at most 8 times, then the client gives up

# Fast retransmit: this many duplicate ACKs in a row mean "the oldest segment was lost"
# (as in TCP: one or two duplicates may just be reordering, three are a strong signal).
DUPLICATE_ACK_THRESHOLD = 3
# Give up the transfer after this many timeouts in a row without any new ACK in between.
MAX_CONSECUTIVE_TIMEOUTS = 15
SECONDS_TO_MS = 1000.0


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

        # Retransmission timer: ONE timer, for the oldest unacknowledged segment (send_base).
        # None means "not running" (nothing in flight).
        self.timer_deadline: float | None = None
        self.consecutive_timeouts = 0
        # Loss recovery (NewReno style): while recovery_point is not None, we are recovering
        # from one congestion event; it ends when segment recovery_point is acknowledged.
        self.recovery_point: int | None = None

        # Sender-side emulation of loss and delay for DATA packets (section 11.1).
        self.emulator = NetworkEmulator(config.loss_prob, config.delay_ms, config.seed,
                                        config.drop_segments)

        # Congestion control, chosen by the "cc" key. The client only uses the shared
        # interface (window, on_ack, on_loss, on_timeout), never the algorithm's name.
        self.cc = congestion.create(config.cc, logger, max_window=RECEIVE_WINDOW_SEGMENTS)

        self.counters: dict[str, int] = {
            "data_transmissions": 0, "new_segments": 0, "retransmissions": 0,
            "retransmissions_timeout": 0, "retransmissions_fast": 0, "retransmissions_partial_ack": 0,
            "timeouts": 0, "fast_retransmits": 0, "dropped": 0, "dropped_forced": 0,
            "acks_new": 0, "acks_duplicate": 0, "acks_old": 0, "rtt_samples": 0}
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
        self._sendto(pk.encode(packet))
        self.logger.log(f"{packet.type}_SENT", attempt=attempt, **pk.describe(packet))

    def _sendto(self, datagram: bytes) -> None:
        """Hand one datagram to the UDP socket, surviving a Windows "connection reset".

        How it works:
        1. On Windows, a UDP socket may report an earlier ICMP "port unreachable" as
           ConnectionResetError on a later call. UDP has no connection, so the error is
           logged and the datagram counts as lost: the timer will retransmit it.

        Syntax: ``try/except`` catches the exception instead of letting it end the program.
        """
        try:
            self.sock.sendto(datagram, self.server_address)
        except ConnectionResetError as error:
            self.logger.log("SEND_ERROR", error=str(error))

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

        How it works (one loop iteration, repeated):
        1. Hand every datagram whose emulated delay is over to the socket.
        2. Cut and queue new segments while the window allows it.
        3. Wait for a packet, but only until the next event that needs us: the next queued
           datagram's release time or the retransmission timer. The loop never sleeps for
           the emulated delay itself, so many packets can be in the delayed queue at once
           while ACKs and the timer are still processed (CLAUDE.md rule 15).
        4. Process the packet (a DATA-ACK slides the window), then check the timer.
        5. Stop when everything is acknowledged, or after too many timeouts in a row.
        """
        self.logger.log("CWND_INIT", algorithm=self.cc.name, window=self.cc.window(), **self.cc.state())
        while not self._all_acknowledged():
            if self.consecutive_timeouts >= MAX_CONSECUTIVE_TIMEOUTS:
                return self._fail(f"{MAX_CONSECUTIVE_TIMEOUTS} consecutive timeouts without progress")
            self._release_due_datagrams()
            self._send_new_segments()
            self._release_due_datagrams()
            packet = self._receive(self._seconds_until_next_event())
            if packet is not None:
                self._handle_packet_during_transfer(packet)
            if self.timer_deadline is not None and time.monotonic() >= self.timer_deadline:
                self._handle_timeout()
        self.result.total_segments = self.next_seq
        discarded = self.emulator.discard_all()
        if discarded:
            self.logger.log("QUEUE_DISCARDED", count=discarded, reason="all data acknowledged")
        return True

    def _seconds_until_next_event(self) -> float:
        """Return how long the loop may wait for a packet before it must act on its own.

        How it works:
        1. The next events are the release of the first queued datagram and the expiry of
           the retransmission timer; take the earliest.
        2. With neither pending, wait one timeout (this only happens briefly, e.g. while
           the last ACK is on its way).

        Syntax: a list comprehension with ``if`` keeps only the times that are not None.
        """
        now = time.monotonic()
        events = [t for t in (self.emulator.next_release_time(), self.timer_deadline) if t is not None]
        if not events:
            return self.config.timeout
        return max(0.0, min(events) - now)

    def _release_due_datagrams(self) -> None:
        """Send every queued DATA datagram whose emulated delay has passed.

        How it works:
        1. ``pop_due`` returns them in FIFO order.
        2. This ``sendto`` is the moment the packet appears in a PCAP, so DATA_SENT is
           logged here, with the real time it spent in the queue. The window fields are the
           ones recorded when the segment was queued (that is when the window was checked).
        """
        now = time.monotonic()
        for item in self.emulator.pop_due(now):
            self._sendto(item.datagram)
            self.logger.log("DATA_SENT", queued_ms=round((now - item.queued_at) * SECONDS_TO_MS, 3),
                            **item.info)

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
        """Return how many segments may be in flight: min(window_size, rwnd, cwnd), at least 1.

        How it works:
        1. ``window_size`` is the client's sliding window from the configuration.
        2. ``rwnd`` is the server's receive window from the SYN-ACK / DATA-ACK (D-13).
        3. The congestion window is a float; it is rounded DOWN only here, when deciding
           how many whole segments may be in flight (D-30). The result is never below 1.

        Syntax: ``math.floor(x)`` is the largest whole number <= x.
        """
        return max(1, min(self.config.window_size, self.rwnd, math.floor(self.cc.window())))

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
        """Hand segment ``seq`` (new or retransmitted) to the emulated network.

        How it works:
        1. Count the transmission and remember its time. This is the moment the packet
           ENTERS the delayed queue: the RTT and the timer are measured from here, not from
           the later ``sendto`` (otherwise the emulated delay would be invisible, rule 18).
        2. The emulator decides: DROPPED (never sent, logged with its seq) or queued with a
           delay (DATA_QUEUED; DATA_SENT follows when the delay is over).
        3. Every DATA event records seq, attempt, size, reason, segments in flight and the
           allowed window, so a log reader can check that the window was respected.
        4. If this is the oldest unacknowledged segment, (re)start the timer for it.
        """
        segment = self.segments[seq]
        now = time.monotonic()
        segment.transmissions += 1
        segment.last_sent = now
        if segment.transmissions == 1:
            segment.first_sent = now
        self.counters["data_transmissions"] += 1
        info = {"seq": seq, "attempt": segment.transmissions, "size": len(segment.payload),
                "reason": reason, "in_flight": self.in_flight(), "allowed_window": self.allowed_window()}
        datagram = pk.encode(pk.make_data(seq, segment.payload))
        decision = self.emulator.submit(datagram, seq, now, info)
        info["tx_index"] = decision.tx_index
        if decision.dropped:
            self.counters["dropped"] += 1
            self.counters["dropped_forced"] += int(decision.forced)
            self.logger.log("DROPPED", draw=round(decision.draw, 6), forced=decision.forced, **info)
        else:
            self.logger.log("DATA_QUEUED", delay_ms=round(decision.delay_seconds * SECONDS_TO_MS, 3), **info)
        if seq == self.send_base:
            self._restart_timer("oldest segment sent" if segment.transmissions == 1 else "retransmission")

    def _retransmit(self, seq: int, reason: str) -> None:
        """Retransmit segment ``seq`` and count it by reason.

        How it works:
        1. ``reason`` is "timeout", "fast_retransmit" or "partial_ack"; it is logged in the
           RETRANSMIT event and carried by the DATA events of this transmission.
        2. The same bytes as the first transmission are sent again (D-11).
        """
        self.counters["retransmissions"] += 1
        key = {"timeout": "retransmissions_timeout", "fast_retransmit": "retransmissions_fast",
               "partial_ack": "retransmissions_partial_ack"}[reason]
        self.counters[key] += 1
        self.logger.log("RETRANSMIT", seq=seq, attempt=self.segments[seq].transmissions + 1, reason=reason,
                        in_flight=self.in_flight(), allowed_window=self.allowed_window())
        self._transmit(seq, reason)

    # ------------------------------------------------------------------ timer
    def _restart_timer(self, reason: str) -> None:
        """Point the single retransmission timer at the oldest unacknowledged segment.

        How it works:
        1. With nothing in flight, stop the timer.
        2. Otherwise the deadline is the last transmission time of send_base plus the
           timeout. Called after send_base is (re)transmitted (the timer restarts after a
           retransmission) and after an ACK advances send_base (the timer moves to the next
           oldest segment, which keeps its own send time).
        """
        if self.send_base >= self.next_seq:
            if self.timer_deadline is not None:
                self.logger.log("TIMER_STOPPED", reason="nothing in flight")
            self.timer_deadline = None
            return
        oldest = self.segments[self.send_base]
        self.timer_deadline = oldest.last_sent + self.config.timeout
        self.logger.log("TIMER_SET", seq=self.send_base, reason=reason,
                        expires_in_ms=round((self.timer_deadline - time.monotonic()) * SECONDS_TO_MS, 3))

    def _handle_timeout(self) -> None:
        """The timer of the oldest unacknowledged segment expired: retransmit it.

        How it works:
        1. Count the timeout and log it.
        2. Only the oldest segment is retransmitted: the server buffers out-of-order data,
           so later segments that arrived do not need to be sent again.
        3. Enter loss recovery up to the highest segment sent so far: duplicate ACKs from the
           old window will not start a second reduction, and each partial ACK retransmits the
           next hole at once instead of waiting for another timeout (D-26).
        4. Tell congestion control (a timeout is the strongest congestion signal).
        5. The retransmission restarts the timer (inside ``_transmit``).
        """
        seq = self.send_base
        self.consecutive_timeouts += 1
        self.counters["timeouts"] += 1
        self.logger.log("TIMEOUT", console=True, seq=seq, consecutive=self.consecutive_timeouts,
                        in_flight=self.in_flight(), allowed_window=self.allowed_window())
        self.duplicate_acks = 0
        self.recovery_point = self.next_seq - 1
        self.cc.on_timeout(seq, time.monotonic())
        self._retransmit(seq, "timeout")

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
            self._handle_duplicate_ack(ack)
        else:
            self.counters["acks_old"] += 1
            self.logger.log("ACK_RECEIVED", ack=ack, kind="old", send_base=self.send_base)

    def _handle_duplicate_ack(self, ack: int) -> None:
        """Count a duplicate ACK; the third in a row triggers fast retransmit.

        How it works:
        1. A duplicate ACK means a later segment reached the server while send_base is still
           missing. Three in a row are taken as loss of send_base: "packet loss" as opposed
           to "timeout" in the assignment's terms (D-27).
        2. Outside recovery: log LOSS_DETECTED, start recovery up to the highest segment
           sent, tell congestion control (one congestion event: the window shrinks), and
           retransmit send_base at once (fast retransmit), without waiting for the
           timer. Recovery makes several losses in one window count as ONE event.
        3. Inside recovery (a loss in this window was already handled), do nothing more:
           partial ACKs and the timer take care of the remaining holes.
        """
        self.counters["acks_duplicate"] += 1
        self.duplicate_acks += 1
        self.logger.log("ACK_RECEIVED", ack=ack, kind="duplicate", duplicate_count=self.duplicate_acks,
                        send_base=self.send_base, in_flight=self.in_flight())
        if self.duplicate_acks != DUPLICATE_ACK_THRESHOLD:
            return
        if self.recovery_point is not None:
            self.logger.log("LOSS_IN_RECOVERY", seq=self.send_base, recovery_point=self.recovery_point,
                            action="no new congestion event")
            return
        self.counters["fast_retransmits"] += 1
        self.recovery_point = self.next_seq - 1
        self.cc.on_loss(self.send_base, time.monotonic())
        self.logger.log("LOSS_DETECTED", console=True, seq=self.send_base, duplicate_acks=self.duplicate_acks,
                        recovery_point=self.recovery_point, in_flight=self.in_flight())
        self._retransmit(self.send_base, "fast_retransmit")

    def _handle_new_ack(self, ack: int) -> None:
        """Slide the window forward after an ACK that acknowledges new segments.

        How it works:
        1. RTT sample (Karn's rule): take one only if none of the newly acknowledged
           segments was ever retransmitted. A retransmitted segment's ACK cannot be matched
           to one transmission, and an ACK that jumps over a filled hole arrives long after
           the later segments were sent; both would corrupt the RTT (D-28).
        2. Segments send_base..ack are acknowledged: forget them, send_base = ack + 1.
        3. Reset the duplicate ACK counter and the consecutive-timeout counter (progress).
           Tell congestion control (it may grow the window).
        4. Loss recovery: if ack reaches the recovery point, recovery ends; otherwise this is
           a partial ACK, which means the next segment is also missing: retransmit it now.
        5. Move the timer to the new oldest unacknowledged segment (or stop it).

        Syntax: ``any(generator)`` is True if at least one item is true. ``range(a, b)`` yields
        a..b-1. ``dict.pop(key, None)`` removes a key without failing if it is missing.
        """
        now = time.monotonic()
        acked_range = range(self.send_base, ack + 1)
        retransmitted = any(self.segments[seq].transmissions > 1 for seq in acked_range)
        rtt_sample = None if retransmitted else now - self.segments[ack].first_sent
        newly_acked = len(acked_range)
        for seq in acked_range:
            self.segments.pop(seq, None)
        self.send_base = ack + 1
        self.duplicate_acks = 0
        self.consecutive_timeouts = 0
        self.counters["acks_new"] += 1
        if rtt_sample is not None:
            self.counters["rtt_samples"] += 1
        self.logger.log("ACK_RECEIVED", ack=ack, kind="new", newly_acked=newly_acked,
                        send_base=self.send_base, in_flight=self.in_flight(),
                        rtt_ms=None if rtt_sample is None else round(rtt_sample * SECONDS_TO_MS, 3))
        self.cc.on_ack(newly_acked, ack, rtt_sample, now)

        if self.recovery_point is not None:
            if ack >= self.recovery_point:
                self.logger.log("RECOVERY_END", ack=ack, recovery_point=self.recovery_point)
                self.recovery_point = None
            else:
                self._retransmit(self.send_base, "partial_ack")
                return  # _transmit already restarted the timer for send_base
        self._restart_timer("window advanced")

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
        self.logger.log("TRANSFER_END", console=True, success=self.result.success, algorithm=self.config.cc,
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
