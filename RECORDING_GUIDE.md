# Recording guide (macOS)

How to record the five PCAP scenarios of section 16, each with its client log and server
log. Every step below was run on macOS with Wireshark 4.6.9 (`tshark`) on 2026-12-22. The
"what you should see" numbers come from those trial runs.

## Before you start

- Run every command from the repository root, in Terminal.
- Capture interface: **`lo0`** (loopback). Client and server both use `127.0.0.1`, so the packets never reach Wi-Fi or Ethernet.
- Capture filter: **`udp port 5000`** (the default port of both programs).
- Capturing on macOS needs read access to `/dev/bpf*`. The Wireshark installer adds this ("ChmodBPF", group `access_bpf`). If you get "permission denied", run the capture command with `sudo`.
- If port 5000 is taken, add `--port 5001` to both the server and the client, and use `udp port 5001` as the capture filter.
- Use three Terminal windows: one for the capture, one for the server, and one for the client.
- Everything goes under `captures/`. Git ignores that folder.

`tshark` comes with Wireshark. To call it by name:

```bash
export PATH="/Applications/Wireshark.app/Contents/MacOS:$PATH"
```

You can also use the Wireshark window. Choose `Loopback: lo0`, type `udp port 5000` in the
capture filter field, start, and later use *File → Save As* with the file name given below.
Only the `tshark` route was tested.

## The same steps for every run

Replace `<config>`, `<folder>` and `<pcap>` with the values in the table of each run.

```bash
# 1. Terminal 1: start the capture, and wait until it prints "Capturing on 'Loopback: lo0'"
mkdir -p <folder>
tshark -i lo0 -f "udp port 5000" -w <folder>/<pcap>

# 2. Terminal 2: start the server (it exits by itself after one transfer)
python3 server.py --config <config> --once --output-dir <folder>/received --log <folder>/server.jsonl

# 3. Terminal 3: run the client
python3 client.py --config <config> --log <folder>/client.jsonl
```

4. The client ends with a line like `SUCCESS: 7500 bytes in 19 segments, 0.327 s`, and exits with code 0 (`echo $?`). Code 0 means the server confirmed the file's SHA-256.
5. Wait until the server prints `SERVER_STOP` and its prompt returns. After the FIN-ACK it waits 3 × timeout, in case a FIN is repeated.
6. Stop the capture in Terminal 1 with `Ctrl+C`.

The received file is in `<folder>/received/`.

## Reading the packets in Wireshark

Every packet is one JSON object. To see its fields as a tree, right-click a packet, choose
*Decode As…*, set `UDP port` 5000 to **JSON**, and click OK. Display filters that were
checked on the trial captures (with `tshark -d udp.port==5000,json`):

| Filter | Shows |
|---|---|
| `json.member_with_value == "type:DATA"` | all DATA packets |
| `json.member_with_value == "type:DATA-ACK"` | all acknowledgments |
| `json.member_with_value == "type:DATA" && json.member_with_value == "seq:17"` | every copy of segment 17 that reached the network |
| `json.member_with_value == "type:DATA-ACK" && json.member_with_value == "ack:8"` | ACK 8 and its duplicates |
| `frame contains "\"type\":\"DATA\""` | the same as the first row, without Decode As |

A DATA packet looks like this: `{"type":"DATA","seq":1,"ack":-1,"size":400,"payload":"eWVy..."}`.
The payload is base64; `size` is the number of payload bytes.

PCAP and log, side by side:

- A packet the emulator dropped appears only in the client log (`DROPPED`), never in the PCAP. This is the intended design of section 11.1.
- `DATA_SENT` in the client log has the same epoch time as the frame in the PCAP, a few tens of microseconds later, because it is logged right after `sendto`.
- `DATA_QUEUED` is the moment the packet entered the delay queue, about `delay_ms` earlier.
- In a `DATA_QUEUED` event, `in_flight` already counts the segment being queued.
- A new segment (`attempt` 1) always has `in_flight ≤ allowed_window`. This held for every new segment in all five trial runs.
- A retransmission (`attempt` ≥ 2, `reason` `timeout`, `fast_retransmit` or `partial_ack`) may show `in_flight > allowed_window` right after a reduction. It replaces data that is already counted in flight (protocol.md, rule 14). The dashboard's window check should count new segments only.

---

## Run 1: correct run without loss

| | |
|---|---|
| Config | `examples/no_loss.txt`: `input.txt` (7,500 B), size 400, window 4, `loss_prob:0`, delay 50 ms |
| Folder | `captures/01_no_loss` |
| PCAP | `captures/01_no_loss/01_no_loss.pcapng` |
| Logs | `captures/01_no_loss/client.jsonl`, `captures/01_no_loss/server.jsonl` |

What you should see:
- **PCAP:** 43 frames: SYN, SYN-ACK, ACK, then 19 DATA (seq 0 to 18) and 19 DATA-ACK (ack 0 to 18), then FIN and FIN-ACK. The sequence numbers only increase. There are no duplicates.
- **Client log:** 19 `DATA_SENT`, 0 `DROPPED`, 0 `RETRANSMIT`, 0 `TIMEOUT`. Every `CWND_CHANGE` has cause `slow_start`. The allowed window stays at 4 (`window_size`), however large `cwnd` grows. The transfer took about 0.3 s.
- **Result:** `captures/01_no_loss/received/input.txt`; the FIN-ACK has `"ok":true`.

## Run 2: controlled loss that leads to retransmission

| | |
|---|---|
| Config | `examples/controlled_loss.txt`: size 400, window 4, timeout 0.5 s, `loss_prob:0`, `drop_segments:0,9,17,17,18` |
| Folder | `captures/02_controlled_loss` |
| PCAP | `captures/02_controlled_loss/02_controlled_loss.pcapng` |
| Logs | `captures/02_controlled_loss/client.jsonl`, `captures/02_controlled_loss/server.jsonl` |

What you should see:
- **Client log:** 5 `DROPPED`, of seq 0, 9, 17, 17 and 18. Segment 17 is dropped on its first two attempts. There are 4 `TIMEOUT` events and 5 `RETRANSMIT` events: 4 with reason `timeout`, and 1 with reason `partial_ack`.
- **PCAP:** also 43 frames with 19 DATA, because the 5 dropped transmissions never reached the network and the 5 retransmissions took their place.
  - The first DATA frame is seq 1, not 0, since seq 0 was dropped.
  - The server answers it with ack −1 ("nothing in order yet"), and buffers it.
  - Segment 17 appears once, as attempt 3, about 1 s after its first drop. In the log, look for the two TIMEOUT events between them.
  - With the filter for `ack:8`, you see 2 frames: the ACK of segment 8 and its duplicate, caused by the missing segment 9.
- **Result:** the same file arrives and the hash matches. The transfer took about 2.6 s.

## Run 3: CUBIC

| | |
|---|---|
| Config | `examples/cubic_compare.txt`: `large.txt` (105,000 B, 1050 segments of 100 B), window 64, timeout 0.3 s, loss 0.005, delay 50 ms, seed 7 |
| Folder | `captures/03_04_compare/loss_0.005/cubic` |
| PCAP | `captures/03_04_compare/loss_0.005/cubic/03_cubic.pcapng` |
| Logs | `captures/03_04_compare/loss_0.005/cubic/client.jsonl`, `captures/03_04_compare/loss_0.005/cubic/server.jsonl` |

What you should see (trial run):
- **Client log:** 15 `DROPPED`, of seq 53, 65, 126, 208, 211, 265, 269, 384, 530, 611, 613, 706, 789, 823 and 940. There are 15 retransmissions: 11 fast retransmits (`LOSS_DETECTED` after 3 duplicate ACKs) and 4 partial-ACK retransmits. There are 0 timeouts.
- **Window changes:** 841 `CWND_CHANGE` events: 53 `slow_start`, 11 `loss` (cwnd × 0.7) and 777 `congestion_avoidance` (the W(t) curve). Total time about 5.6 s.
- **PCAP:** 2105 frames: 1050 DATA and 1050 DATA-ACK. Each dropped segment shows as a run of DATA-ACKs with the same `ack`, followed by the segment's single copy on the wire.

## Run 4: Compound TCP (bonus), same conditions as run 3

| | |
|---|---|
| Config | `examples/compound_compare.txt`: identical to run 3 except `cc:compound` |
| Folder | `captures/03_04_compare/loss_0.005/compound` |
| PCAP | `captures/03_04_compare/loss_0.005/compound/04_compound.pcapng` |
| Logs | `captures/03_04_compare/loss_0.005/compound/client.jsonl`, `captures/03_04_compare/loss_0.005/compound/server.jsonl` |

What you should see (trial run):
- **Client log:** the same 15 dropped seqs as in run 3 (same seed, same order of transmissions). The same 15 retransmissions (11 fast and 4 partial-ACK), and 0 timeouts.
- **Window changes:** 787 `CWND_CHANGE` events, among them 40 `dwnd_increase` and 12 `dwnd_decrease`. Each has `rtt_ms`, `base_rtt_ms`, `diff`, `cwnd` and `dwnd`. Total time about 3.8 s.
- **PCAP:** again 2105 frames.

Then make the comparison table and the window graph from the two saved logs, without
running anything again:

```bash
.venv/bin/python compare.py --from-logs --loss 0.005 --output-dir captures/03_04_compare
```

It prints the five metrics, and writes `captures/03_04_compare/window_loss_0.005.png` and
`captures/03_04_compare/summary.json`. Its same-seed check passed on the trial logs (1065
transmissions compared). In the graph:
- CUBIC drops at each loss, and then curves back up towards Wmax, slower as it gets closer;
- Compound's green `dwnd` rises while the RTT stays near BaseRTT, and falls when `diff` passes 5.

The times vary a little from run to run. Compound's counts can vary too, because its
`dwnd` follows the measured RTT (protocol.md, D-33).

## Run 5: small message size and small window

| | |
|---|---|
| Config | `examples/small_window.txt`: `hebrew.txt` (4,900 B of UTF-8 Hebrew), size 10, window 2, timeout 0.5 s, loss 0.02, delay 20 ms, seed 3 |
| Folder | `captures/05_small_window` |
| PCAP | `captures/05_small_window/05_small_window.pcapng` |
| Logs | `captures/05_small_window/client.jsonl`, `captures/05_small_window/server.jsonl` |

What you should see (trial run):
- **Size and window:** 490 segments of 10 bytes. A Hebrew letter is 2 bytes, so some segments cut a letter in half; the file still arrives identical, because the split is by bytes. Never more than 2 new segments in flight.
- **Losses:** 7 `DROPPED` (seq 3, 91, 103, 148, 207, 260 and 290), and every one is recovered by a **timeout** (7 timeouts, 0 fast retransmits). With only 2 segments in flight, 3 duplicate ACKs cannot happen.
- **PCAP:** 985 frames: 490 DATA and 490 DATA-ACK. Total time about 9.5 s.
