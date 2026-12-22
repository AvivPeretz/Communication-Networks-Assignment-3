"""Server (receiver) of the reliable transfer protocol over UDP.

Responsibility:
    Accept one client at a time with a three-way handshake, announce the maximum message
    size, receive DATA segments (in order, out of order or duplicated), acknowledge every
    one of them immediately with a cumulative DATA-ACK, reassemble the file, save it, check
    its SHA-256 and close the connection with FIN / FIN-ACK.

How it fits in the system:
    ``client.py`` is the sender. The server owns the maximum message size and, with dynamic
    message size enabled, changes it during the transfer (``rdt/size_schedule.py``). The
    server never emulates loss or delay: the assignment puts the emulation on the sender
    side, so everything the server sends goes straight to the socket.

Run ``python server.py --help`` for the command line options.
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
from rdt.config import (RECEIVE_WINDOW_SEGMENTS, Config, ConfigError, describe, load_config,
                        prompt_config)
from rdt.logger import EventLogger, default_log_path
from rdt.size_schedule import SizeSchedule

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
DEFAULT_OUTPUT_DIR = Path("received")
DEFAULT_LOG_DIR = Path("logs")
FALLBACK_FILE_NAME = "received.bin"

# Connection states (a small subset of TCP's state machine).
SYN_RECEIVED = "SYN_RECEIVED"  # SYN answered with SYN-ACK, waiting for the client's ACK
ESTABLISHED = "ESTABLISHED"    # handshake complete, DATA is accepted
CLOSED = "CLOSED"              # FIN answered, file saved; lingering to answer a repeated FIN

# After sending FIN-ACK, keep answering repeated FINs for this many client timeouts
# (like TCP's TIME_WAIT): if the FIN-ACK was lost, the client resends FIN after one timeout.
LINGER_TIMEOUT_FACTOR = 3
# Give up on a client that has been silent for this many of its timeouts. The client itself
# gives up after 15 consecutive timeouts (client.MAX_CONSECUTIVE_TIMEOUTS), so this is later.
IDLE_TIMEOUT_FACTOR = 25
MIN_IDLE_SECONDS = 5.0
# Longest wait in select() when no timer is due, so Ctrl+C and stop() are noticed quickly.
POLL_SECONDS = 0.5

# Dynamic message size policy (D-12): every time the current limit has been in force for
# DYNAMIC_HOLD_SEGMENTS segments, move to the next factor of the cycle (of the configured
# maximum). The cycle shrinks and grows the limit, so both directions are exercised.
DYNAMIC_HOLD_SEGMENTS = 8
DYNAMIC_FACTORS = (1.0, 0.5, 0.25, 0.5)


@dataclass
class Connection:
    """Everything the server remembers about the one client it is serving.

    How it works:
    1. ``expected_seq`` is the next in-order segment; the cumulative ACK is ``expected_seq - 1``.
    2. ``buffer`` holds segments that arrived out of order, until the hole before them fills.
    3. ``chunks`` holds the in-order payloads; joined, they are the file.
    4. ``schedule`` holds the size announcements (which limit applies to which segment).

    Syntax: ``tuple[str, int]`` is the type of an (IP address, port) pair.
    ``field(default_factory=dict)`` gives each Connection its own new dict; the lambda
    builds a new statistics dict for each Connection.
    """

    address: tuple[str, int]
    client_window: int
    client_timeout: float
    file_name: str
    schedule: SizeSchedule
    last_activity: float
    state: str = SYN_RECEIVED
    expected_seq: int = 0
    buffer: dict[int, bytes] = field(default_factory=dict)
    chunks: list[bytes] = field(default_factory=list)
    received_bytes: int = 0
    linger_until: float = 0.0
    size_change_count: int = 0
    file_ok: bool = False
    stats: dict[str, int] = field(default_factory=lambda: {
        "data_received": 0, "in_order": 0, "out_of_order": 0, "duplicate": 0,
        "rejected": 0, "acks_sent": 0})

    @property
    def cumulative_ack(self) -> int:
        """Return the highest contiguous segment received (-1 before segment 0 arrives).

        How it works:
        1. Segments 0 .. expected_seq-1 have all arrived, so that is the cumulative ACK.
        """
        return self.expected_seq - 1


class ReliableServer:
    """A UDP server that receives one file per connection, one connection at a time."""

    def __init__(self, config: Config, logger: EventLogger, host: str = DEFAULT_HOST,
                 port: int = DEFAULT_PORT, output_dir: Path = DEFAULT_OUTPUT_DIR) -> None:
        """Bind the UDP socket and prepare an empty connection slot.

        How it works:
        1. Create a UDP socket (SOCK_DGRAM) and bind it; port 0 lets the OS choose a free
           port, which the tests use. ``self.port`` holds the real port.
        2. No connection exists until a SYN arrives.

        Syntax: ``socket.socket(AF_INET, SOCK_DGRAM)`` creates an IPv4 UDP socket.
        """
        self.config = config
        self.logger = logger
        self.output_dir = output_dir
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.host, self.port = self.sock.getsockname()
        self.connection: Connection | None = None
        self.running = False
        self.last_saved_path: Path | None = None

    # ------------------------------------------------------------------ main loop
    def serve(self, once: bool = False) -> int:
        """Serve clients until stopped; return the number of transfers that completed.

        How it works:
        1. Wait for a datagram, but never longer than the next timer (linger or idle).
        2. Handle the datagram, if one arrived.
        3. Check the timers: release a connection whose linger ended, or abort a silent one.
        4. With ``once=True``, stop after the first connection ends (used by tests and
           by the comparison script).
        """
        self.running = True
        completed = 0
        self.logger.log("SERVER_START", console=True, host=self.host, port=self.port,
                        config=describe(self.config), rwnd=RECEIVE_WINDOW_SEGMENTS)
        while self.running:
            received = self._receive(self._seconds_until_next_timer(time.monotonic()))
            if received is not None:
                packet, address = received
                self._handle_packet(packet, address)
            outcome = self._check_timers(time.monotonic())
            if outcome == "released":
                completed += 1
            if outcome is not None and once:
                break
        self.logger.log("SERVER_STOP", console=True, completed_transfers=completed)
        return completed

    def stop(self) -> None:
        """Ask ``serve`` to return at its next loop (at most POLL_SECONDS later).

        How it works:
        1. Clear the flag that keeps the loop running.
        """
        self.running = False

    def close(self) -> None:
        """Close the socket and the log.

        How it works:
        1. Release the port, then close the log file.
        """
        self.sock.close()
        self.logger.close()

    def _seconds_until_next_timer(self, now: float) -> float:
        """Return how long ``select`` may wait before a timer must be checked.

        How it works:
        1. With no connection, only POLL_SECONDS (to notice stop()).
        2. In CLOSED, until the linger ends; otherwise until the idle limit.
        3. Never more than POLL_SECONDS and never negative.
        """
        conn = self.connection
        if conn is None:
            return POLL_SECONDS
        if conn.state == CLOSED:
            deadline = conn.linger_until
        else:
            deadline = conn.last_activity + self._idle_limit(conn)
        return max(0.0, min(POLL_SECONDS, deadline - now))

    def _idle_limit(self, conn: Connection) -> float:
        """Return how many silent seconds end a connection.

        How it works:
        1. Scale with the client's timeout (it retransmits once per timeout), with a minimum.
        """
        return max(MIN_IDLE_SECONDS, IDLE_TIMEOUT_FACTOR * conn.client_timeout)

    def _check_timers(self, now: float) -> str | None:
        """End the connection if its linger is over or it has been silent too long.

        How it works:
        1. CLOSED and linger over: the transfer is complete; free the slot ("released").
        2. Not CLOSED and silent for longer than the idle limit: the client is gone; free
           the slot without saving ("aborted").
        3. Otherwise return None.
        """
        conn = self.connection
        if conn is None:
            return None
        if conn.state == CLOSED and now >= conn.linger_until:
            self.logger.log("CONNECTION_RELEASED", client=f"{conn.address[0]}:{conn.address[1]}")
            self.connection = None
            return "released"
        if conn.state != CLOSED and now - conn.last_activity > self._idle_limit(conn):
            self.logger.log("CONNECTION_ABORTED", console=True, state=conn.state,
                            reason="client silent", silent_seconds=round(now - conn.last_activity, 3),
                            ack=conn.cumulative_ack)
            self.connection = None
            return "aborted"
        return None

    # ------------------------------------------------------------------ socket I/O
    def _receive(self, timeout: float) -> tuple[pk.Packet, tuple[str, int]] | None:
        """Wait up to ``timeout`` seconds for one valid packet; return it with its sender.

        How it works:
        1. ``select`` waits until the socket is readable or the timeout passes, so the loop
           can also check its timers.
        2. On Windows, recvfrom may raise ConnectionResetError when an earlier datagram hit
           a closed port (an ICMP "port unreachable"); that is not an error for UDP.
        3. A datagram that is not a valid packet is logged and ignored.

        Syntax: ``select.select(read_list, write_list, error_list, timeout)`` returns the
        sockets that are ready; ``ready, _, _ = ...`` unpacks the three lists and ignores two.
        """
        ready, _, _ = select.select([self.sock], [], [], timeout)
        if not ready:
            return None
        try:
            datagram, address = self.sock.recvfrom(pk.RECV_BUFFER_BYTES)
        except ConnectionResetError:
            return None
        try:
            return pk.decode(datagram), address
        except pk.PacketError as error:
            self.logger.log("INVALID_PACKET", sender=f"{address[0]}:{address[1]}", error=str(error),
                            bytes=len(datagram))
            return None

    def _send(self, conn: Connection, packet: pk.Packet) -> None:
        """Send a packet to the client immediately (no emulation on the server side).

        How it works:
        1. Encode and send; log "<TYPE>_SENT" with the packet's header fields.
        2. A send error (for example the client already closed its socket) is logged, not fatal.
        """
        try:
            self.sock.sendto(pk.encode(packet), conn.address)
        except OSError as error:
            self.logger.log("SEND_ERROR", type=packet.type, error=str(error))
            return
        self.logger.log(f"{packet.type}_SENT", **pk.describe(packet))

    # ------------------------------------------------------------------ dispatch
    def _handle_packet(self, packet: pk.Packet, address: tuple[str, int]) -> None:
        """Route a received packet to the handler of its type.

        How it works:
        1. A SYN may come from a new client, so it is handled before the address check.
        2. Any other packet must come from the client of the current connection.
        3. Every packet from that client refreshes its idle timer.
        """
        if packet.type == pk.SYN:
            self._handle_syn(packet, address)
            return
        conn = self.connection
        if conn is None or address != conn.address:
            self.logger.log("UNEXPECTED_PACKET", type=packet.type, sender=f"{address[0]}:{address[1]}",
                            reason="no connection with this client")
            return
        conn.last_activity = time.monotonic()
        if packet.type == pk.ACK:
            self._handle_handshake_ack(conn)
        elif packet.type == pk.DATA:
            self._handle_data(conn, packet)
        elif packet.type == pk.FIN:
            self._handle_fin(conn, packet)
        else:
            self.logger.log("UNEXPECTED_PACKET", type=packet.type, reason="servers do not receive this type")

    # ------------------------------------------------------------------ handshake
    def _handle_syn(self, packet: pk.Packet, address: tuple[str, int]) -> None:
        """Handle handshake step 1: open a connection, or answer a repeated SYN.

        How it works:
        1. No connection: create one in SYN_RECEIVED and answer with SYN-ACK, which carries
           the maximum message size (the client never reads it from its own config).
        2. SYN from the current client before CLOSED: the SYN-ACK was lost or is late, so
           send it again, but do NOT reset anything. A duplicate SYN must never restart an
           active transfer (the segments already received stay).
        3. SYN from another client while busy: ignore it; that client retries later.
        """
        conn = self.connection
        sender = f"{address[0]}:{address[1]}"
        if conn is None:
            window = packet.get("window")
            timeout = float(packet.get("timeout"))
            if window < 1 or timeout <= 0:
                self.logger.log("SYN_IGNORED", sender=sender, reason="invalid window or timeout")
                return
            conn = Connection(
                address=address,
                client_window=min(window, RECEIVE_WINDOW_SEGMENTS),
                client_timeout=timeout,
                file_name=safe_file_name(packet.get("file_name")),
                schedule=SizeSchedule(self.config.maximum_msg_size),
                last_activity=time.monotonic(),
            )
            self.connection = conn
            self.logger.log("HANDSHAKE_SYN_RECEIVED", console=True, client=sender,
                            client_window=window, client_timeout=timeout, file_name=conn.file_name)
            self._send_syn_ack(conn)
        elif address == conn.address and conn.state != CLOSED:
            conn.last_activity = time.monotonic()
            self.logger.log("DUPLICATE_SYN", state=conn.state, ack=conn.cumulative_ack,
                            action="resend SYN-ACK, keep connection state")
            self._send_syn_ack(conn)
        else:
            self.logger.log("SYN_IGNORED", sender=sender,
                            reason="transfer closed" if address == conn.address else "busy with another client")

    def _send_syn_ack(self, conn: Connection) -> None:
        """Send SYN-ACK with the size limit, the receive window and the dynamic flag.

        How it works:
        1. The newest size announcement is sent (in SYN_RECEIVED this is always
           ``(0, maximum_msg_size)``).
        """
        from_seq, limit = conn.schedule.latest()
        self._send(conn, pk.make_syn_ack(max_msg_size=limit, limit_from_seq=from_seq,
                                         rwnd=RECEIVE_WINDOW_SEGMENTS,
                                         dynamic=self.config.dynamic_message_size))

    def _handle_handshake_ack(self, conn: Connection) -> None:
        """Handle handshake step 3 (ACK): the connection becomes ESTABLISHED.

        How it works:
        1. In SYN_RECEIVED, complete the handshake.
        2. Otherwise the ACK is a duplicate (the client answered a repeated SYN-ACK); ignore it.
        """
        if conn.state == SYN_RECEIVED:
            self._complete_handshake(conn, by="ACK")
        else:
            self.logger.log("DUPLICATE_HANDSHAKE_ACK", state=conn.state)

    def _complete_handshake(self, conn: Connection, by: str) -> None:
        """Move from SYN_RECEIVED to ESTABLISHED.

        How it works:
        1. ``by`` records what completed it: the ACK, or (if the ACK was lost) the first
           DATA or FIN. Both prove that the client received the SYN-ACK, because the client
           sends DATA and FIN only after it.
        """
        conn.state = ESTABLISHED
        self.logger.log("HANDSHAKE_COMPLETE", console=True, by=by,
                        recovered_lost_ack=(by != "ACK"))

    # ------------------------------------------------------------------ data
    def _handle_data(self, conn: Connection, packet: pk.Packet) -> None:
        """Receive one DATA segment and acknowledge it immediately.

        How it works:
        1. In SYN_RECEIVED the handshake ACK was lost; DATA proves the client is
           established, so complete the handshake now.
        2. A payload above the limit of its sequence number is a protocol violation: it is
           not stored (the ACK still goes out, so the client keeps a correct picture).
        3. Classify the segment: duplicate (already delivered or buffered), outside the
           receive window, in order, or out of order.
        4. Store it; if it fills the hole at ``expected_seq``, deliver it and every buffered
           segment right after it (this is how a filled hole moves the cumulative ACK forward).
        5. Maybe announce a new size limit (dynamic message size).
        6. Send a DATA-ACK with the highest contiguous segment, for EVERY DATA, including
           duplicates and out-of-order ones: duplicate ACKs are how the client detects loss.
        """
        if conn.state == SYN_RECEIVED:
            self._complete_handshake(conn, by="DATA")
        seq = packet.seq
        conn.stats["data_received"] += 1
        limit = conn.schedule.limit_for(seq)
        if packet.size > limit:
            conn.stats["rejected"] += 1
            self.logger.log("DATA_REJECTED", seq=seq, size=packet.size, limit=limit,
                            reason="payload larger than the limit of this sequence number")
            self._send_data_ack(conn)
            return

        if seq < conn.expected_seq or seq in conn.buffer:
            kind = "duplicate"
            conn.stats["duplicate"] += 1
        elif seq >= conn.expected_seq + RECEIVE_WINDOW_SEGMENTS:
            kind = "outside_window"
            conn.stats["rejected"] += 1
        else:
            conn.buffer[seq] = packet.payload
            kind = "in_order" if seq == conn.expected_seq else "out_of_order"
            conn.stats[kind] += 1
            self._deliver_in_order(conn)

        self.logger.log("DATA_RECEIVED", seq=seq, size=packet.size, kind=kind,
                        ack=conn.cumulative_ack, buffered=len(conn.buffer))
        self._maybe_change_size_limit(conn)
        self._send_data_ack(conn)

    def _deliver_in_order(self, conn: Connection) -> None:
        """Move every segment that is now contiguous from the buffer to the file.

        How it works:
        1. While the segment at ``expected_seq`` is in the buffer, remove it, append it to
           the file chunks and advance ``expected_seq``.
        2. Segments after a hole stay buffered; the cumulative ACK stops before the hole.

        Syntax: ``dict.pop(key)`` removes the key and returns its value.
        """
        while conn.expected_seq in conn.buffer:
            payload = conn.buffer.pop(conn.expected_seq)
            conn.chunks.append(payload)
            conn.received_bytes += len(payload)
            conn.expected_seq += 1

    def _send_data_ack(self, conn: Connection) -> None:
        """Send a cumulative DATA-ACK that also repeats the newest size announcement.

        How it works:
        1. ``ack`` is the highest contiguous segment received.
        2. Every DATA-ACK repeats the newest ``(limit_from_seq, max_msg_size)``, so a client
           always learns it before it may send the first segment it applies to (D-11).
        """
        from_seq, limit = conn.schedule.latest()
        conn.stats["acks_sent"] += 1
        self._send(conn, pk.make_data_ack(ack=conn.cumulative_ack, max_msg_size=limit,
                                          limit_from_seq=from_seq, rwnd=RECEIVE_WINDOW_SEGMENTS))

    def _maybe_change_size_limit(self, conn: Connection) -> None:
        """With dynamic message size, announce a new limit when the policy says so.

        How it works:
        1. Only when dynamic message size is enabled.
        2. Wait until the newest limit has been in force for DYNAMIC_HOLD_SEGMENTS segments
           (so its first segment has arrived: proof that the client knows it).
        3. Pick the next factor of the cycle, times the configured maximum (at least 1).
        4. The new limit starts at ``ack + 1 + W``, where W = min(client window, rwnd). The
           client can never have more than W segments beyond the ACK, so no segment at or
           above that number has been cut yet: no existing segment changes its rule (D-11).
        """
        if not self.config.dynamic_message_size:
            return
        newest_start, newest_limit = conn.schedule.latest()
        ack = conn.cumulative_ack
        if ack < newest_start + DYNAMIC_HOLD_SEGMENTS:
            return
        conn.size_change_count += 1
        factor = DYNAMIC_FACTORS[conn.size_change_count % len(DYNAMIC_FACTORS)]
        new_limit = max(1, int(self.config.maximum_msg_size * factor))
        from_seq = ack + 1 + min(conn.client_window, RECEIVE_WINDOW_SEGMENTS)
        if new_limit == newest_limit:
            return
        conn.schedule.announce(from_seq, new_limit)
        self.logger.log("MSG_SIZE_UPDATE", console=True, old_limit=newest_limit, new_limit=new_limit,
                        from_seq=from_seq, ack=ack)

    # ------------------------------------------------------------------ closing
    def _handle_fin(self, conn: Connection, packet: pk.Packet) -> None:
        """Handle FIN: save the file, check it, answer with FIN-ACK and start lingering.

        How it works:
        1. In SYN_RECEIVED (empty file and a lost handshake ACK), FIN completes the handshake.
        2. In CLOSED the FIN is a repeat (our FIN-ACK was lost): resend the same FIN-ACK and
           extend the linger.
        3. The client sends FIN only after every segment is acknowledged, so
           ``total_segments`` must equal ``expected_seq``; if not, do not answer.
        4. Join the chunks, save the file, compare size and SHA-256 with the FIN's values.
        5. Send FIN-ACK, enter CLOSED and linger for a few client timeouts, so a repeated
           FIN still gets an answer.
        """
        now = time.monotonic()
        if conn.state == SYN_RECEIVED:
            self._complete_handshake(conn, by="FIN")
        if conn.state == CLOSED:
            conn.linger_until = now + LINGER_TIMEOUT_FACTOR * conn.client_timeout
            self.logger.log("DUPLICATE_FIN", action="resend FIN-ACK")
            self._send(conn, pk.make_fin_ack(ok=conn.file_ok, received_bytes=conn.received_bytes))
            return
        total_segments = packet.get("total_segments")
        self.logger.log("FIN_RECEIVED", console=True, total_segments=total_segments,
                        total_bytes=packet.get("total_bytes"), ack=conn.cumulative_ack)
        if total_segments != conn.expected_seq:
            self.logger.log("FIN_REJECTED", reason="segments missing", expected_seq=conn.expected_seq,
                            total_segments=total_segments)
            return

        data = b"".join(conn.chunks)
        digest = hashlib.sha256(data).hexdigest()
        conn.file_ok = digest == packet.get("sha256") and len(data) == packet.get("total_bytes")
        path = self._save_file(conn.file_name, data)
        self.logger.log("FILE_SAVED", console=True, path=str(path), bytes=len(data), sha256=digest,
                        hash_matches=conn.file_ok)
        conn.state = CLOSED
        conn.linger_until = now + LINGER_TIMEOUT_FACTOR * conn.client_timeout
        self._send(conn, pk.make_fin_ack(ok=conn.file_ok, received_bytes=len(data)))
        self.logger.log("TRANSFER_END", console=True, file_bytes=len(data), segments=total_segments,
                        hash_matches=conn.file_ok, size_limits=conn.schedule.entries(), **conn.stats)

    def _save_file(self, file_name: str, data: bytes) -> Path:
        """Write the reassembled file into the output folder and return its path.

        How it works:
        1. Create the folder if needed; write the bytes exactly as received (binary mode).
        """
        self.output_dir.mkdir(parents=True, exist_ok=True)
        path = self.output_dir / file_name
        path.write_bytes(data)
        self.last_saved_path = path
        return path


def safe_file_name(name: str) -> str:
    """Return a file name that cannot escape the output folder.

    How it works:
    1. Keep only the last path component (``../../etc/x`` becomes ``x``), for both
       slash styles, because the name comes from the network.
    2. Fall back to a fixed name when nothing usable is left.
    """
    base = name.replace("\\", "/").split("/")[-1].strip()
    if base in ("", ".", ".."):
        return FALLBACK_FILE_NAME
    return base


def build_argument_parser() -> argparse.ArgumentParser:
    """Define the command line options of the server.

    How it works:
    1. Every option has a default, so ``python server.py`` alone asks for the settings
       interactively and listens on 127.0.0.1:5000.
    """
    parser = argparse.ArgumentParser(description="Receive a file over the reliable UDP protocol.")
    parser.add_argument("--config", help="input file (key:value lines); without it, ask interactively")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"address to bind (default {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"UDP port (default {DEFAULT_PORT})")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR),
                        help=f"folder for received files (default {DEFAULT_OUTPUT_DIR})")
    parser.add_argument("--log", help="log file path (default: a new file in logs/)")
    parser.add_argument("--once", action="store_true", help="exit after one transfer")
    parser.add_argument("--verbose", action="store_true", help="print every event, not only the main ones")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the server from the command line; return the process exit code.

    How it works:
    1. Read the configuration from ``--config`` or interactively; on an invalid value,
       print the message and exit with code 2.
    2. Create the logger and the server, then serve until Ctrl+C (or one transfer with --once).

    Syntax: ``try / except KeyboardInterrupt`` catches Ctrl+C; ``finally`` runs in every case,
    so the socket and the log are always closed.
    """
    args = build_argument_parser().parse_args(argv)
    try:
        config = load_config(args.config) if args.config else prompt_config("server")
    except ConfigError as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        return 2
    log_path = Path(args.log) if args.log else default_log_path(DEFAULT_LOG_DIR, "server")
    logger = EventLogger(log_path, role="server", verbose=args.verbose)
    try:
        server = ReliableServer(config, logger, host=args.host, port=args.port,
                                output_dir=Path(args.output_dir))
    except OSError as error:
        print(f"Cannot bind {args.host}:{args.port}: {error}", file=sys.stderr)
        logger.close()
        return 1
    print(f"Server listening on {server.host}:{server.port}; log: {log_path}")
    try:
        server.serve(once=args.once)
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
