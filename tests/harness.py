"""Test helpers: run a real server and client on loopback, optionally through a lossy proxy.

Responsibility:
    Give every integration test one call, ``run_transfer``, that starts a server in a
    background thread, runs a client against it (directly or through ``LossyProxy``), waits
    for both to finish and returns the logs and the received file.

How it fits in the system:
    The proxy is test infrastructure only. It drops or duplicates chosen **control**
    messages (SYN, SYN-ACK, ACK, FIN, FIN-ACK), which the program's own emulation never
    touches (section 11.1 applies emulated loss to DATA only). This is how the tests check
    that the loss of each handshake and closing message is survived.
"""

from __future__ import annotations

import json
import select
import socket
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from client import ReliableClient, TransferResult
from rdt.config import Config
from rdt.logger import EventLogger
from server import ReliableServer

LOOPBACK = "127.0.0.1"
PROXY_POLL_SECONDS = 0.05
SERVER_JOIN_SECONDS = 30.0


class LossyProxy(threading.Thread):
    """A UDP relay between one client and the server that can drop or duplicate packets.

    How it works:
    1. The client sends to the proxy's port; the proxy forwards to the server and sends the
       server's answers back to the client's address.
    2. ``drop`` maps a packet type to how many of its FIRST occurrences to drop.
    3. ``duplicate`` maps a packet type to how many of its first occurrences to send twice.
    4. ``dropped`` and ``duplicated`` record what was done, for assertions.

    Syntax: subclassing ``threading.Thread`` and overriding ``run`` makes ``start()`` run
    the relay loop in a background thread.
    """

    def __init__(self, server_address: tuple[str, int], drop: dict[str, int] | None = None,
                 duplicate: dict[str, int] | None = None) -> None:
        """Bind the proxy socket on a free loopback port.

        How it works:
        1. Copy the rule dicts, so the caller's dicts are not changed.
        2. ``daemon=True`` lets the test process exit even if the thread is still running.
        """
        super().__init__(daemon=True)
        self.server_address = server_address
        self.drop = dict(drop or {})
        self.duplicate = dict(duplicate or {})
        self.dropped: list[str] = []
        self.duplicated: list[str] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LOOPBACK, 0))
        self.port = self.sock.getsockname()[1]
        self.client_address: tuple[str, int] | None = None
        self._stop_event = threading.Event()

    def run(self) -> None:
        """Relay datagrams until ``stop`` is called.

        How it works:
        1. Wait for a datagram with a short timeout, so the stop flag is noticed.
        2. Datagrams from the server go to the client; any other sender is the client.
        3. Apply the drop and duplicate rules by packet type.
        """
        while not self._stop_event.is_set():
            ready, _, _ = select.select([self.sock], [], [], PROXY_POLL_SECONDS)
            if not ready:
                continue
            try:
                datagram, sender = self.sock.recvfrom(65535)
            except OSError:
                return
            if sender == self.server_address:
                target = self.client_address
            else:
                self.client_address = sender
                target = self.server_address
            if target is None:
                continue
            packet_type = json.loads(datagram)["type"]
            if self.drop.get(packet_type, 0) > 0:
                self.drop[packet_type] -= 1
                self.dropped.append(packet_type)
                continue
            copies = 1
            if self.duplicate.get(packet_type, 0) > 0:
                self.duplicate[packet_type] -= 1
                self.duplicated.append(packet_type)
                copies = 2
            for _ in range(copies):
                self.sock.sendto(datagram, target)

    def stop(self) -> None:
        """Stop the relay loop and close the socket.

        How it works:
        1. Set the event, wait for the thread to end, then close the socket.
        """
        self._stop_event.set()
        self.join(timeout=2)
        self.sock.close()


@dataclass
class TransferRun:
    """Everything a test may want to inspect after one transfer.

    How it works:
    1. ``client_events`` and ``server_events`` are the in-memory log records.
    2. ``received`` is the content of the file the server saved (None if none was saved).
    """

    result: TransferResult
    client_events: list[dict[str, Any]]
    server_events: list[dict[str, Any]]
    received: bytes | None
    proxy: LossyProxy | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def client(self, event: str) -> list[dict[str, Any]]:
        """Return the client's events with the given name.

        How it works:
        1. Filter the list with a list comprehension.
        """
        return [record for record in self.client_events if record["event"] == event]

    def server(self, event: str) -> list[dict[str, Any]]:
        """Return the server's events with the given name.

        How it works:
        1. Filter the list with a list comprehension.
        """
        return [record for record in self.server_events if record["event"] == event]


def run_transfer(data: bytes, client_config: Config, server_config: Config,
                 file_name: str = "input.bin", drop: dict[str, int] | None = None,
                 duplicate: dict[str, int] | None = None) -> TransferRun:
    """Send ``data`` from a client to a server on loopback and return what happened.

    How it works:
    1. Write ``data`` to a temporary file and point the client's config at it.
    2. Start the server (port 0, ``once=True``) in a background thread.
    3. If drop/duplicate rules are given, put a LossyProxy between client and server.
    4. Run the client in this thread, then wait for the server to finish its linger.
    5. Read the saved file and return the logs.

    Syntax: ``with tempfile.TemporaryDirectory() as folder`` creates a folder that is
    deleted when the ``with`` block ends.
    """
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / file_name
        source.write_bytes(data)
        client_config.message = source
        output_dir = Path(folder) / "received"

        server_logger = EventLogger(None, role="server", quiet=True)
        server = ReliableServer(server_config, server_logger, host=LOOPBACK, port=0, output_dir=output_dir)
        server_thread = threading.Thread(target=server.serve, kwargs={"once": True}, daemon=True)
        server_thread.start()

        proxy = None
        target = (LOOPBACK, server.port)
        if drop or duplicate:
            proxy = LossyProxy(target, drop=drop, duplicate=duplicate)
            proxy.start()
            target = (LOOPBACK, proxy.port)

        client_logger = EventLogger(None, role="client", quiet=True)
        result: TransferResult | None = None
        try:
            result = ReliableClient(client_config, client_logger, target).run()
        finally:
            # A successful client means the server is lingering and will exit by itself;
            # after a failure the server may still be waiting for a SYN, so stop it now.
            if result is None or not result.success:
                server.stop()
            server_thread.join(timeout=SERVER_JOIN_SECONDS)
            server.stop()
            server_thread.join(timeout=2)
            server.close()
            if proxy is not None:
                proxy.stop()

        saved = output_dir / file_name
        received = saved.read_bytes() if saved.exists() else None
    return TransferRun(result, client_logger.records, server_logger.records, received, proxy)


def quick_config(**overrides: Any) -> Config:
    """Return a Config tuned for fast tests: no loss, no delay, short timeout.

    How it works:
    1. Start from a lossless, delay-free configuration with a 0.2 s timeout.
    2. Apply the keyword overrides, e.g. ``quick_config(window_size=1)``.

    Syntax: ``setattr(obj, name, value)`` sets an attribute whose name is in a variable.
    """
    config = Config(loss_prob=0.0, delay_ms=0.0, timeout=0.2, window_size=4, maximum_msg_size=20)
    for name, value in overrides.items():
        setattr(config, name, value)
    return config
