"""Comparison of CUBIC and Compound TCP under identical conditions (section 13).

Responsibility:
    For every loss level, run one real transfer with each algorithm, using the same file,
    the same ``loss_prob``, ``delay_ms``, ``seed``, window and timeout. Then:
    1. verify that every received file is identical to the source (SHA-256);
    2. print the five metrics of section 13: total transfer time, throughput,
       retransmissions, timeouts, and the development of the send window;
    3. check that the emulator made the same loss decision for the same transmission
       index in both runs (same seed, so the same network conditions);
    4. draw the window over time for each algorithm (one PNG per loss level).

How it fits in the system:
    It starts ``server.py`` and ``client.py`` as separate processes, exactly as a user would,
    and reads only their JSON Lines logs. Everything it writes goes to ``results/`` (ignored
    by git). This is the only file allowed to use matplotlib (CLAUDE.md section 3). Without
    matplotlib it still prints the metrics and skips the graphs.

Run:
    python compare.py                      # loss 0.02 and 0.005, a 2 MB file
    python compare.py --loss 0.01 --size-bytes 500000
    python compare.py --from-logs          # numbers and graphs again from the saved logs

With ``--from-logs`` nothing is transferred: the logs already saved under
``<output-dir>/loss_<p>/<algorithm>/`` are read again (D-40).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ALGORITHMS = ("cubic", "compound")
DEFAULT_LOSS_LEVELS = (0.02, 0.005)     # the default loss and a lower one (CLAUDE.md rule 26)
DEFAULT_SIZE_BYTES = 2_000_000          # 2000 segments of 1000 bytes: many round trips
DEFAULT_SEGMENT_BYTES = 1000
DEFAULT_WINDOW = 64                     # with 4 the congestion window would have no effect
DEFAULT_DELAY_MS = 50
DEFAULT_TIMEOUT_S = 0.3                 # a few RTTs of about 40-70 ms
DEFAULT_SEED = 7
FILE_SEED = 2026                        # content of the test file (not the network seed)
DEFAULT_OUTPUT_DIR = Path("results")
SERVER_START_SECONDS = 0.5              # let the server bind before the client sends SYN
RUN_TIMEOUT_SECONDS = 600               # a hung run is stopped instead of blocking forever
BYTES_PER_KB = 1000
LOCALHOST = "127.0.0.1"
ROOT = Path(__file__).resolve().parent


@dataclass
class RunResult:
    """Everything measured in one transfer.

    Syntax: ``@dataclass`` generates ``__init__`` from the annotated fields;
    ``field(default_factory=list)`` gives each object its own new list.
    """

    algorithm: str
    loss_prob: float
    summary: dict[str, Any]                       # the client's TRANSFER_END event
    file_ok: bool                                 # received file hash == source hash
    times: list[float] = field(default_factory=list)       # seconds since the first window event
    windows: list[float] = field(default_factory=list)     # total window after each change
    cwnds: list[float] = field(default_factory=list)       # Compound: loss-based part
    dwnds: list[float] = field(default_factory=list)       # Compound: delay-based part
    point_causes: list[str] = field(default_factory=list)  # why each window point changed
    causes: dict[str, int] = field(default_factory=dict)   # number of window changes per cause
    dwnd_steps: dict[str, int] = field(default_factory=dict)
    loss_decisions: dict[int, bool] = field(default_factory=dict)  # tx_index -> dropped?


def free_udp_port() -> int:
    """Return a UDP port that is free right now on localhost.

    How it works:
    1. Bind to port 0, so the operating system picks a free port, read it, and release it.

    Syntax: ``with socket.socket(...) as probe`` closes the socket at the end of the block.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((LOCALHOST, 0))
        return probe.getsockname()[1]


def make_test_file(path: Path, size: int) -> str:
    """Write ``size`` pseudo-random bytes to ``path`` and return their SHA-256.

    How it works:
    1. A fixed seed makes the file identical in every run, so results can be repeated.
    2. Random bytes are a binary file, which also checks that nothing assumes text.
    """
    data = random.Random(FILE_SEED).randbytes(size)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def write_config(path: Path, message: Path, algorithm: str, args: argparse.Namespace,
                 loss_prob: float) -> None:
    """Write an input file in the section 10 format for one run.

    How it works:
    1. Only ``cc`` differs between the two runs of one loss level; everything else is equal.
    2. The server reads ``maximum_msg_size`` from the same file; the client ignores it and
       learns it from the server (CLAUDE.md rule 3).
    """
    lines = [f'message:"{message.resolve()}"',
             f"maximum_msg_size:{args.segment_bytes}",
             f"window_size:{args.window}",
             f"timeout:{args.timeout}",
             "dynamic message size:False",
             f"cc:{algorithm}",
             f"loss_prob:{loss_prob}",
             f"delay_ms:{args.delay_ms}",
             f"seed:{args.seed}"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_transfer(run_dir: Path, config: Path) -> tuple[Path, Path, int]:
    """Start a server and a client process for one transfer and wait for both.

    How it works:
    1. Pick a free port; start ``server.py --once`` so it exits after this transfer.
    2. Wait briefly, then run ``client.py`` to completion (it also retries SYN if needed).
    3. Wait for the server to finish its linger period and exit; stop it if it hangs.
    4. Return the client log path, the server's output folder and the client's exit code.

    Syntax: ``subprocess.Popen`` starts a process without waiting; ``subprocess.run``
    starts one and waits. ``sys.executable`` is the Python running this script.
    ``**quiet`` passes the dictionary's items as keyword arguments.
    """
    port = free_udp_port()
    server_log, client_log = run_dir / "server.jsonl", run_dir / "client.jsonl"
    received_dir = run_dir / "received"
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.STDOUT}
    server = subprocess.Popen([sys.executable, str(ROOT / "server.py"), "--config", str(config),
                               "--port", str(port), "--once", "--output-dir", str(received_dir),
                               "--log", str(server_log)], **quiet)
    try:
        time.sleep(SERVER_START_SECONDS)
        client = subprocess.run([sys.executable, str(ROOT / "client.py"), "--config", str(config),
                                 "--port", str(port), "--log", str(client_log)],
                                timeout=RUN_TIMEOUT_SECONDS, **quiet)
        server.wait(timeout=RUN_TIMEOUT_SECONDS)
    finally:
        if server.poll() is None:
            server.kill()
    return client_log, received_dir, client.returncode


def read_events(path: Path) -> list[dict[str, Any]]:
    """Read a JSON Lines log into a list of dictionaries.

    How it works:
    1. One JSON object per non-empty line.

    Syntax: the list comprehension ``[... for line in ... if ...]`` builds the list in one
    expression.
    """
    with path.open(encoding="utf-8") as log:
        return [json.loads(line) for line in log if line.strip()]


def file_matches(received_dir: Path, expected_sha256: str) -> bool:
    """Return True if the server saved exactly one file and its hash equals the source's.

    How it works:
    1. Hash every file the server wrote for this run; exactly one must exist and match.
    """
    files = [path for path in received_dir.glob("*") if path.is_file()]
    return len(files) == 1 and hashlib.sha256(files[0].read_bytes()).hexdigest() == expected_sha256


def analyse(algorithm: str, loss_prob: float, events: list[dict[str, Any]], file_ok: bool) -> RunResult:
    """Turn one client log into a ``RunResult``.

    How it works:
    1. TRANSFER_END holds the totals (time, throughput, retransmissions, timeouts).
    2. CWND_INIT and every CWND_CHANGE give the window series for the graph, with time
       measured from the first window event, and the cause of each change.
    3. Count window changes per cause, and Compound's dwnd steps per direction.
    4. Record the emulator's decision for every random-loss transmission index
       (DATA_QUEUED = kept, DROPPED = lost), for the same-seed check.

    Syntax: ``next(generator)`` returns the first item the generator expression produces.
    """
    summary = next(event for event in events if event["event"] == "TRANSFER_END")
    result = RunResult(algorithm, loss_prob, summary, file_ok)
    start = None
    for event in events:
        name = event["event"]
        if name in ("CWND_INIT", "CWND_CHANGE"):
            start = event["ts"] if start is None else start
            cause = "init" if name == "CWND_INIT" else event["cause"]
            result.times.append(event["ts"] - start)
            result.windows.append(event["window"] if name == "CWND_INIT" else event["new"])
            result.cwnds.append(event.get("cwnd", 0.0))
            result.dwnds.append(event.get("dwnd", 0.0))
            result.point_causes.append(cause)
            result.causes[cause] = result.causes.get(cause, 0) + 1
        elif name == "DWND_UPDATE":
            result.dwnd_steps[event["action"]] = result.dwnd_steps.get(event["action"], 0) + 1
        elif name == "DATA_QUEUED":
            result.loss_decisions[event["tx_index"]] = False
        elif name == "DROPPED" and not event["forced"]:
            result.loss_decisions[event["tx_index"]] = True
    return result


def time_weighted_mean(times: list[float], values: list[float], end: float) -> float:
    """Return the average window over time (each value counts for as long as it lasted).

    How it works:
    1. A step function: value i holds from times[i] to times[i + 1] (the last one until end).
    2. Sum value * duration and divide by the total duration.

    Syntax: ``zip(values, times, times[1:] + [end])`` walks the three lists side by side,
    pairing every start time with the next one.
    """
    if not times or end <= times[0]:
        return values[0] if values else 0.0
    total = sum(value * (stop - begin)
                for value, begin, stop in zip(values, times, times[1:] + [end]))
    return total / (end - times[0])


def same_seed_check(first: RunResult, second: RunResult) -> tuple[bool, int]:
    """Check that both runs got the same loss decision for every transmission index both made.

    How it works:
    1. The emulator draws exactly twice per DATA transmission, so the k-th transmission's
       decision depends only on the seed and k (D-23), whatever the algorithm sends.
    2. Compare decisions on the indices present in both runs; return (all equal, count).
    """
    common = sorted(set(first.loss_decisions) & set(second.loss_decisions))
    equal = all(first.loss_decisions[index] == second.loss_decisions[index] for index in common)
    return equal, len(common)


def average_window(result: RunResult) -> float:
    """Return the time-weighted average window during the data phase of one run.

    How it works:
    1. The series ends when the data phase ends (``data_seconds`` from TRANSFER_END).
    """
    return time_weighted_mean(result.times, result.windows, result.summary["data_seconds"])


def print_table(results: list[RunResult]) -> None:
    """Print the five metrics of section 13 for the runs of one loss level.

    How it works:
    1. One row per metric, one column per algorithm.
    2. "Window development" is summarised as average and peak window and the number of
       reductions by cause; the full development is in the graph.
    """
    def cell(result: RunResult, key: str) -> Any:
        """Return one value from a run's TRANSFER_END summary.

        How it works:
        1. A nested helper: it shortens the table rows below and is used nowhere else.
        """
        return result.summary[key]

    rows = [
        ("file intact (SHA-256)", ["yes" if r.file_ok else "NO" for r in results]),
        ("1. total transfer time [s]", [cell(r, "total_seconds") for r in results]),
        ("2. throughput [KB/s]",
         [round(cell(r, "throughput_bytes_per_second") / BYTES_PER_KB, 1) for r in results]),
        ("3. retransmissions", [cell(r, "retransmissions") for r in results]),
        ("   timeout / fast / partial ACK",
         [f'{cell(r, "retransmissions_timeout")} / {cell(r, "retransmissions_fast")} / '
          f'{cell(r, "retransmissions_partial_ack")}' for r in results]),
        ("4. timeouts", [cell(r, "timeouts") for r in results]),
        ("   packets dropped (emulator)", [cell(r, "dropped") for r in results]),
        ("5. average window [segments]", [round(average_window(r), 2) for r in results]),
        ("   peak window [segments]", [max(r.windows) for r in results]),
        ("   reductions: loss / timeout",
         [f'{r.causes.get("loss", 0)} / {r.causes.get("timeout", 0)}' for r in results]),
        ("   dwnd steps: up / down",
         [f'{r.dwnd_steps.get("dwnd_increase", 0)} / {r.dwnd_steps.get("dwnd_decrease", 0)}'
          if r.algorithm == "compound" else "-" for r in results]),
    ]
    width = max(len(label) for label, _ in rows) + 2
    print(f'{"metric":<{width}}' + "".join(f"{r.algorithm:>16}" for r in results))
    for label, values in rows:
        print(f"{label:<{width}}" + "".join(f"{str(value):>16}" for value in values))


def draw_graph(results: list[RunResult], loss_prob: float, path: Path) -> bool:
    """Draw the window over time of each algorithm, one panel each, into a PNG.

    How it works:
    1. Import matplotlib only here, so the rest works without it; return False if missing.
    2. Use the non-interactive "Agg" backend (writes files, needs no display).
    3. Step plots: the window holds its value until the next change. For Compound the
       total window, cwnd and dwnd are drawn separately. Points right after a loss
       reduction or a timeout are marked.

    Syntax: ``axis.scatter(*zip(*points))`` turns [(t1, w1), (t2, w2)] into two sequences
    (t1, t2) and (w1, w2), the x and y arguments.
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False
    figure, axes = plt.subplots(len(results), 1, figsize=(11, 3.6 * len(results)), sharex=True,
                                squeeze=False)
    for axis, result in zip(axes[:, 0], results):
        is_compound = result.algorithm == "compound"
        axis.step(result.times, result.windows, where="post", color="#1f4e8c", linewidth=1.4,
                  label="wnd = cwnd + dwnd" if is_compound else "cwnd")
        if is_compound:
            axis.step(result.times, result.cwnds, where="post", color="#d08a1c", linewidth=1,
                      label="cwnd (loss-based)")
            axis.step(result.times, result.dwnds, where="post", color="#3a8f5a", linewidth=1,
                      label="dwnd (delay-based)")
        for cause, marker, color in (("loss", "v", "#c03030"), ("timeout", "x", "black")):
            points = [(t, w) for t, w, c in zip(result.times, result.windows, result.point_causes)
                      if c == cause]
            if points:
                axis.scatter(*zip(*points), marker=marker, color=color, zorder=3, s=28,
                             label=f"after {cause}")
        summary = result.summary
        axis.set_title(f"{result.algorithm.upper()}: {summary['total_seconds']:.2f} s, "
                       f"{summary['retransmissions']} retransmissions, {summary['timeouts']} timeouts")
        axis.set_ylabel("segments")
        axis.grid(alpha=0.3)
        axis.legend(loc="upper right", fontsize=8)
    axes[-1, 0].set_xlabel("time since the transfer started [s]")
    figure.suptitle(f"Send window over time, loss_prob = {loss_prob}")
    figure.tight_layout()
    figure.savefig(path, dpi=120)
    plt.close(figure)
    return True


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    """Parse the command line; every option has the default used in the report.

    How it works:
    1. ``nargs="+"`` lets ``--loss`` take one or more values.
    """
    parser = argparse.ArgumentParser(description="Compare CUBIC and Compound TCP under identical conditions.")
    parser.add_argument("--loss", type=float, nargs="+", default=list(DEFAULT_LOSS_LEVELS),
                        help="loss levels to test (default: 0.02 0.005)")
    parser.add_argument("--size-bytes", type=int, default=DEFAULT_SIZE_BYTES, help="size of the test file")
    parser.add_argument("--segment-bytes", type=int, default=DEFAULT_SEGMENT_BYTES, help="maximum_msg_size")
    parser.add_argument("--window", type=int, default=DEFAULT_WINDOW, help="window_size")
    parser.add_argument("--delay-ms", type=int, default=DEFAULT_DELAY_MS, help="delay_ms")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="timeout in seconds")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="seed of the network emulation")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="where results go")
    parser.add_argument("--from-logs", action="store_true",
                        help="do not transfer; rebuild numbers and graphs from <output-dir>/loss_<p>/<algorithm>/")
    return parser.parse_args(argv)


def analyse_saved_run(algorithm: str, loss_prob: float, run_dir: Path) -> RunResult:
    """Rebuild one run's ``RunResult`` from its saved folder, without transferring anything.

    How it works:
    1. Read ``client.jsonl`` from the run folder (FileNotFoundError if it is missing).
    2. The expected hash is the one the client logged for its source file (TRANSFER_END
       ``sha256``), so the original file is not needed.
    3. If the server's ``received/`` folder was kept, hash the saved file again; otherwise
       fall back to what the server reported in its FIN-ACK (``server_hash_ok``).
    """
    events = read_events(run_dir / "client.jsonl")
    summary = next(event for event in events if event["event"] == "TRANSFER_END")
    received_dir = run_dir / "received"
    if received_dir.is_dir():
        file_ok = file_matches(received_dir, summary["sha256"])
    else:
        file_ok = bool(summary["server_hash_ok"])
    return analyse(algorithm, loss_prob, events, file_ok)


def compare_loss_level(loss_prob: float, source: Path | None, source_hash: str,
                       args: argparse.Namespace) -> tuple[list[RunResult], bool]:
    """Run (or re-read) both algorithms at one loss level, print the metrics, draw the graph.

    How it works:
    1. Normal mode, for each algorithm: a fresh run folder, its config, the transfer, the
       analysis.
    2. ``--from-logs`` mode: read the run folders that already exist (D-40).
    3. Print the table and the same-seed check; draw the graph.
    4. Return the results and whether every check passed.
    """
    print(f"\n=== loss_prob = {loss_prob} ===")
    results, ok = [], True
    for algorithm in ALGORITHMS:
        run_dir = args.output_dir / f"loss_{loss_prob}" / algorithm
        if args.from_logs:
            result = analyse_saved_run(algorithm, loss_prob, run_dir)
            ok = ok and bool(result.summary["success"]) and result.file_ok
            results.append(result)
            continue
        assert source is not None
        shutil.rmtree(run_dir, ignore_errors=True)   # old logs would mix with the new run
        run_dir.mkdir(parents=True)
        config = run_dir / "config.txt"
        write_config(config, source, algorithm, args, loss_prob)
        print(f"running {algorithm} ...", flush=True)
        client_log, received_dir, code = run_transfer(run_dir, config)
        result = analyse(algorithm, loss_prob, read_events(client_log),
                         file_matches(received_dir, source_hash))
        ok = ok and code == 0 and result.file_ok
        results.append(result)
    print()
    print_table(results)
    equal, compared = same_seed_check(*results)
    print(f"\nsame seed -> same loss decision per transmission index: "
          f"{'PASS' if equal else 'FAIL'} ({compared} indices compared)")
    graph = args.output_dir / f"window_loss_{loss_prob}.png"
    print(f"graph: {graph}" if draw_graph(results, loss_prob, graph)
          else "graph skipped: matplotlib is not installed (pip install -r requirements.txt)")
    return results, ok and equal


def main(argv: list[str] | None = None) -> int:
    """Run the whole comparison; return 0 if every file arrived intact and every check passed.

    How it works:
    1. Parse options; create the output folder and the test file (not with ``--from-logs``,
       which only reads logs that already exist).
    2. Compare both algorithms at every loss level.
    3. Save every number to ``summary.json`` in the output folder.
    """
    args = parse_arguments(argv)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    source, source_hash = None, ""
    if args.from_logs:
        print(f"Reading saved logs from {args.output_dir}/loss_<p>/<algorithm>/ (no transfer)")
    else:
        source = args.output_dir / "compare_input.bin"
        source_hash = make_test_file(source, args.size_bytes)
        print(f"Test file: {source} ({args.size_bytes} bytes), segment {args.segment_bytes} B, "
              f"window {args.window}, delay {args.delay_ms} ms, timeout {args.timeout} s, seed {args.seed}")
    all_ok, report = True, []
    for loss_prob in args.loss:
        results, ok = compare_loss_level(loss_prob, source, source_hash, args)
        all_ok = all_ok and ok
        report.extend({"algorithm": r.algorithm, "loss_prob": loss_prob, "file_ok": r.file_ok,
                       "summary": r.summary, "window_changes_by_cause": r.causes,
                       "dwnd_steps": r.dwnd_steps, "average_window": average_window(r),
                       "peak_window": max(r.windows)} for r in results)
    (args.output_dir / "summary.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nall files intact and checks passed: {'yes' if all_ok else 'NO'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
