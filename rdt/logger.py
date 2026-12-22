"""Event log: one JSON object per line (JSON Lines), written by the client and the server.

Responsibility:
    Record every protocol event with an epoch timestamp, so that the log can be lined up
    with a PCAP recording (Wireshark also shows epoch time) and read by the dashboard.

How it fits in the system:
    ``client.py`` and ``server.py`` each create one ``EventLogger`` and call
    ``logger.log("EVENT_NAME", field=value, ...)``. Congestion control objects receive the
    same logger and write their window changes through it. Important events can also be
    printed to the terminal, so a person running the program sees what happens.

Line format (see protocol.md, section 4)::

    {"ts": 1766390000.123456, "role": "client", "event": "DATA_SENT", "seq": 3, ...}
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, TextIO

# Format of the clock shown on the terminal; milliseconds are appended separately.
CONSOLE_TIME_FORMAT = "%H:%M:%S"


class EventLogger:
    """Write events to a JSON Lines file and optionally echo them to the terminal.

    How it works:
    1. The file is opened once in append mode and every line is flushed immediately, so
       the log is complete even if the program is stopped with Ctrl+C.
    2. ``log`` builds the record: timestamp, role, event name, then the given fields.
    3. ``verbose=True`` prints every event; otherwise only events logged with
       ``console=True`` are printed. ``quiet=True`` prints nothing (used by the tests).
    """

    def __init__(self, path: Path | None, role: str, verbose: bool = False, quiet: bool = False) -> None:
        """Open the log file (or log to memory only when ``path`` is None).

        How it works:
        1. Create the parent folder if needed and open the file.
        2. Keep the role ("client" or "server"), which is written into every record.
        3. ``records`` keeps every event in memory as well; tests and the summary use it.
        """
        self.path = path
        self.role = role
        self.verbose = verbose
        self.quiet = quiet
        self.records: list[dict[str, Any]] = []
        self._file: TextIO | None = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("a", encoding="utf-8")

    def log(self, event: str, console: bool = False, **fields: Any) -> dict[str, Any]:
        """Record one event and return the record.

        How it works:
        1. Take the epoch time from ``time.time()``: the same clock Wireshark shows, so
           log lines and PCAP frames can be matched.
        2. Build the record in a fixed order: ts, role, event, then the fields.
        3. Append it to the file as one JSON line, flush, and print it if asked to.

        Syntax: ``**fields`` collects any keyword arguments into a dict, so callers write
        ``log("TIMEOUT", seq=5)``. ``{**a, **b}`` merges two dicts into a new one.
        """
        record = {"ts": round(time.time(), 6), "role": self.role, "event": event, **fields}
        self.records.append(record)
        if self._file is not None:
            self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
            self._file.flush()
        if (console or self.verbose) and not self.quiet:
            print(self.format_for_console(record), flush=True)
        return record

    @staticmethod
    def format_for_console(record: dict[str, Any]) -> str:
        """Format a record as one readable line, e.g. ``[12:00:01.234 client] TIMEOUT seq=5``.

        How it works:
        1. Turn the epoch time into local hours:minutes:seconds plus milliseconds.
        2. Append every other field as ``name=value``.

        Syntax: ``@staticmethod`` marks a method that does not use ``self``.
        ``" ".join(generator)`` joins the strings produced by the generator expression.
        """
        ts = record["ts"]
        clock = time.strftime(CONSOLE_TIME_FORMAT, time.localtime(ts))
        millis = int((ts % 1) * 1000)
        details = " ".join(f"{key}={value}" for key, value in record.items()
                           if key not in ("ts", "role", "event"))
        return f"[{clock}.{millis:03d} {record['role']}] {record['event']} {details}".rstrip()

    def events(self, name: str) -> list[dict[str, Any]]:
        """Return every recorded event with the given name (used by tests and summaries).

        How it works:
        1. Filter the in-memory list with a list comprehension.
        """
        return [record for record in self.records if record["event"] == name]

    def close(self) -> None:
        """Close the log file. Safe to call twice.

        How it works:
        1. Close the file if it is open and forget it.
        """
        if self._file is not None:
            self._file.close()
            self._file = None


def default_log_path(log_dir: Path, role: str) -> Path:
    """Return a new log file name such as ``logs/client-20261222-101500-123456.jsonl``.

    How it works:
    1. Build the name from the role and the current local date and time, with
       microseconds, so two runs never share a file.
    """
    now = time.time()
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    micros = int((now % 1) * 1_000_000)
    return log_dir / f"{role}-{stamp}-{micros:06d}.jsonl"
