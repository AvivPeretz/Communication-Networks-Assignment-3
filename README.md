# Reliable file transfer over UDP, with CUBIC and Compound TCP

Assignment 3 (Communication Networks), Part 1. A client sends a file to a server over UDP,
using a TCP-like protocol built in the application layer:

- a three-way handshake (SYN, SYN-ACK, ACK), with retries when a message is lost;
- the server announces the maximum message size; optionally it changes the size during the transfer (dynamic message size);
- the file is split into byte segments, sent with a sliding window, and acknowledged with cumulative ACKs (the highest in-order segment);
- one retransmission timer, fast retransmit on three duplicate ACKs, and a FIN exchange with a SHA-256 check of the received file;
- congestion control: CUBIC, or Compound TCP (the bonus), chosen with `cc:` in the input file;
- loss and delay are emulated on the sender (`loss_prob`, `delay_ms`, `seed`), so both algorithms face identical conditions.

Client and server write JSON Lines logs, and every packet is one JSON object, so the
traffic can be read in Wireshark. The full specification, the log format and the decision
log are in [protocol.md](protocol.md).

## Requirements

- Python 3.11 or newer. Client, server and tests use the standard library only.
- `matplotlib` only for the comparison graphs: `pip install -r requirements.txt`.
- Tested on macOS. Written to also run on Linux and Windows; those were not tested.

## How to run

Run from the repository root. Start the server first, in its own terminal:

```bash
python server.py --config examples/no_loss.txt --once
python client.py --config examples/no_loss.txt
```

- Without `--config`, both programs ask for the values interactively.
- The received file goes to `received/`; logs go to `logs/` unless `--log <file>` is given.
- The client exits with 0 when the server confirmed the file's hash, 1 if the transfer failed, and 2 for an invalid configuration.

Input file format (section 10 of the assignment, plus the emulation keys):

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

The tests take 1–2 minutes:

```bash
python -m unittest discover -s tests -t . -v
```

To compare CUBIC and Compound (same file, same loss, delay and seed):

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python compare.py                 # runs both algorithms at loss 0.02 and 0.005
.venv/bin/python compare.py --from-logs     # the numbers and graphs again, from the saved logs
```

`compare.py` prints the five metrics (transfer time, throughput, retransmissions, timeouts
and window), and writes `results/window_loss_<p>.png` and `results/summary.json`.

How to record the five PCAP scenarios on macOS: [RECORDING_GUIDE.md](RECORDING_GUIDE.md).

## File structure

| Path | Content |
|---|---|
| `client.py` | the sender: handshake, sliding window, timer, retransmission, FIN |
| `server.py` | the receiver: buffering, cumulative ACKs, size announcements, reassembly and the hash check |
| `compare.py` | CUBIC against Compound: runs, metrics and window graphs |
| `rdt/packet.py` | the wire format (the seven message types) |
| `rdt/config.py` | reads and validates the input file, or asks interactively |
| `rdt/logger.py` | the JSON Lines event log |
| `rdt/size_schedule.py` | which maximum message size applies to which sequence number |
| `rdt/emulation.py` | sender-side loss and the delayed FIFO send queue |
| `rdt/congestion/` | `base.py` (the shared interface), `cubic.py`, `compound.py` |
| `tests/` | unit and end-to-end tests (`harness.py` runs a real client and server in one process) |
| `examples/` | example input files and the files they send |
| `protocol.md` | packet format, connection, rules, log format, run commands, decision log |
| `RECORDING_GUIDE.md` | step-by-step instructions for the PCAP recordings |

Generated output (`logs/`, `received/`, `results/`, `captures/`) is not tracked by git.
