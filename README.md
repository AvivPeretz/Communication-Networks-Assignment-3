# Reliable Transport over UDP, with CUBIC and Compound TCP

**Communication Networks, Assignment 3, Part 1.** A file transfer protocol built on top of
UDP, in the application layer. It follows TCP's core ideas: three-way handshake,
segmentation, sliding window, cumulative ACKs, a retransmission timer and fast
retransmit. It also implements two congestion control algorithms: **CUBIC**, and
**Compound TCP** (the bonus).

The goal is to understand the transport layer, not to replace TCP. Every packet is one
readable JSON object, so a recording in Wireshark shows exactly what the protocol did.
Every protocol event is also logged with an epoch timestamp that lines up with the PCAP.

- **Specification and decision log:** [protocol.md](protocol.md). It covers the packet format, connection, rules, log format, and every design decision with its reason (D-01 to D-41).
- **Recording the PCAP scenarios:** [RECORDING_GUIDE.md](RECORDING_GUIDE.md)

---

## Features

| | |
|---|---|
| **Handshake** | SYN, SYN-ACK and ACK; the SYN is sent up to 6 times. If the final ACK is lost, the server recovers when DATA arrives. A duplicate SYN never resets an active transfer. |
| **Maximum message size** | Owned by the server and sent to the client in the SYN-ACK. With *dynamic message size*, the server announces new limits in its ACKs, each with the first sequence number it applies to. |
| **Segmentation** | The file is split as **bytes** (Hebrew text and binary files are safe). A segment is cut only when it is first sent, so it always fits the limit in force. |
| **Sliding window** | New data is sent while `in_flight < min(window_size, rwnd, cwnd)`. |
| **Cumulative ACKs** | The ACK carries the highest *contiguous* sequence number received (−1 before segment 0). The server buffers out-of-order segments and acknowledges every DATA immediately. |
| **Timer and retransmission** | One timer for the oldest unacknowledged segment. It restarts after a retransmission and moves when the window advances. |
| **Fast retransmit** | Three duplicate ACKs count as a loss, with NewReno-style recovery. Several losses in one window are one congestion event. |
| **Closing** | FIN carries the segment count, byte count and SHA-256. The server verifies the saved file and answers with FIN-ACK. |
| **Network emulation** | Sender-side loss (`loss_prob`) and delay (`delay_ms` ±10 ms jitter) in a FIFO delay queue, with a dedicated seeded random generator. `drop_segments` drops chosen segments, for a controlled loss scenario. |
| **CUBIC** | `W(t) = C·(t − K)³ + Wmax`, with C = 0.4 and β = 0.7. Slow start with ssthresh 64; `cwnd = 1` after a timeout. |
| **Compound TCP** | `wnd = min(cwnd + dwnd, rwnd)`. `dwnd` grows while `diff` is small and shrinks when queueing builds up (γ = 5 segments). It resets on a timeout. |
| **Logs** | JSON Lines from client and server. Every window change records time, old value, new value, cause, and seq or ACK. Compound also logs RTT, BaseRTT, diff, cwnd and dwnd. |

## Where each assignment requirement is implemented

| Section of the assignment | Implementation | Details |
|---|---|---|
| §4 Client and server, input from user or file | `client.py`, `server.py`, `rdt/config.py` | protocol.md §5 |
| §5 Three-way handshake, lost messages | `client.py` (`_handshake`), `server.py` | protocol.md §2.1, §2.4 |
| §6 Maximum message size, dynamic size | `server.py`, `rdt/size_schedule.py` | protocol.md §3.6 |
| §7 Splitting and reassembly, result identical to the source | `client.py`, `server.py` (SHA-256 check) | protocol.md §3.1 |
| §8 Sliding window, cumulative ACK, duplicates and old ACKs | `client.py`, `server.py` | protocol.md §3.2, §3.3 |
| §9 Timeout, retransmission, controlled loss | `client.py`, `drop_segments` in `rdt/emulation.py` | protocol.md §3.4, §3.5 |
| §10 Input file | `rdt/config.py`, `examples/section10.txt` | protocol.md §5 |
| §11.1 Loss and delay emulation | `rdt/emulation.py` | protocol.md §3.7 |
| §11.2 CUBIC | `rdt/congestion/cubic.py` | protocol.md §3.8 |
| §12 Compound TCP (bonus) | `rdt/congestion/compound.py` | protocol.md §3.8 |
| §13 Window log, comparison, graphs | `rdt/congestion/base.py`, `compare.py` | protocol.md §4 |

The dashboard (sections 14 and 15) lives in a separate repository.

---

## Requirements

- **Python 3.11+.** The client, server, algorithms and tests use only the standard library.
- **matplotlib**, for the comparison graphs only (`requirements.txt`).
- Developed and tested on macOS. Written for Linux and Windows too; those were not tested.

## Quick start

Start the server in one terminal, then the client in another, from the repository root:

```bash
python server.py --config examples/no_loss.txt --once
python client.py --config examples/no_loss.txt
```

- Without `--config`, both programs ask for every value interactively.
- The received file is saved in `received/`; logs go to `logs/` (or `--log <file>`).
- The client exits with `0` when the server confirmed the SHA-256, `1` if the transfer failed, and `2` for an invalid configuration.

### Input file

The exact format of section 10, plus the emulation keys:

```text
message:"./input.txt"
maximum_msg_size:400
window_size:4
timeout:5
dynamic message size:False
cc:cubic
loss_prob:0.02
delay_ms:50
seed:7
```

`cc` is `cubic` or `compound`. Defaults: `loss_prob` 0.02 and `delay_ms` 50. A run without
loss must set `loss_prob:0` explicitly.

### Example configurations (`examples/`)

| File | Scenario |
|---|---|
| `section10.txt` | the exact example from section 10 |
| `no_loss.txt` | a correct run without loss |
| `controlled_loss.txt` | drops the first, a middle, and the last segment, and one segment twice |
| `small_window.txt` | Hebrew text, message size 10, window 2 |
| `dynamic_size.txt` | the server changes the size limit during the transfer |
| `cubic_compare.txt`, `compound_compare.txt` | identical conditions (1050 segments) for CUBIC and Compound |

### Tests

97 unit and end-to-end tests, 1 to 2 minutes:

```bash
python -m unittest discover -s tests -t . -v
```

They cover:

- every message type, and the loss of each handshake and closing message;
- the 80-byte / M0–M3 example, an empty file, Hebrew text and binary files;
- controlled drops of the first, middle and last segment, and of the same segment twice;
- dynamic message size, CUBIC's `K` and `W(t)`, and Compound's `dwnd` growing, shrinking and resetting;
- unsafe file names, and repeatable loss decisions from the same seed.

### CUBIC against Compound

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python compare.py                  # both algorithms, loss 0.02 and 0.005
.venv/bin/python compare.py --from-logs      # rebuild numbers and graphs from saved logs
```

---

## Results

Both algorithms ran on the same 2 MB file (2000 segments), window 64, delay 50 ms ±10 ms,
timeout 0.3 s and seed 7. They faced the same loss decisions, and both files arrived
intact.

| Metric | CUBIC, loss 2% | Compound, loss 2% | CUBIC, loss 0.5% | Compound, loss 0.5% |
|---|---|---|---|---|
| Total transfer time | 41.17 s | 9.30 s | 13.25 s | 6.35 s |
| Throughput | 48.6 KB/s | 215.2 KB/s | 151.0 KB/s | 315.3 KB/s |
| Retransmissions | 49 | 49 | 20 | 20 |
| Timeouts | 27 | 1 | 0 | 0 |
| Average window | 3.85 segments | 15.37 segments | 9.91 segments | 19.74 segments |

![Window over time, loss 2%](docs/images/window_loss_0.02.png)

![Window over time, loss 0.5%](docs/images/window_loss_0.005.png)

What the graphs show:

- **CUBIC:** after each loss, CUBIC cuts its window to 70% and climbs back along the cubic curve, slowing down as it nears `Wmax`. At 2% loss its window stays at a few segments, so three duplicate ACKs are often impossible and timeouts dominate. That is expected behavior, not a bug.
- **Compound:** its delay-based `dwnd` (green) fills the gap while the RTT stays close to BaseRTT, and shrinks when queueing raises `diff`.

Repeated runs, and an experiment with the literature value α = 1/8, are in protocol.md, D-33.

---

## Project structure

```text
client.py              sender: handshake, sliding window, timer, retransmission, FIN
server.py              receiver: buffering, cumulative ACKs, size announcements, reassembly, hash check
compare.py             CUBIC vs Compound: runs, the five metrics, window graphs
rdt/
  packet.py            wire format: the seven message types (JSON, base64 payload)
  config.py            input file parsing and validation, interactive input
  logger.py            JSON Lines event log with epoch timestamps
  size_schedule.py     which size limit applies to which sequence number
  emulation.py         sender-side loss and the delayed FIFO send queue
  congestion/
    base.py            the interface shared by both algorithms, and window-change logging
    cubic.py           CUBIC
    compound.py        Compound TCP
tests/                 unit and end-to-end tests (harness.py runs client and server in one process)
examples/              example input files and the files they send
docs/images/           the comparison graphs shown above
protocol.md            full specification and decision log
RECORDING_GUIDE.md     how to record the PCAP scenarios on macOS
```

Generated output (`logs/`, `received/`, `results/`, `captures/`) is not tracked by git.
