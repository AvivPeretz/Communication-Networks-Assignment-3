# protocol.md: Reliable transfer over UDP

This document defines the protocol that `client.py` and `server.py` speak, the rules
each side follows, the log format, how to run everything, and every design decision
taken during the implementation (section 6).

---

## 1. Packet format

Every message is **one JSON object in one UDP datagram**, encoded as UTF-8 (in practice
pure ASCII). JSON was chosen so that Wireshark, and the future dashboard, can read every
field of every packet directly from the PCAP (D-01).

### 1.1 Common fields (present in every packet, in this order)

| Field     | Type   | Meaning |
|-----------|--------|---------|
| `type`    | string | `SYN`, `SYN-ACK`, `ACK`, `DATA`, `DATA-ACK`, `FIN` or `FIN-ACK` |
| `seq`     | int    | DATA: segment number (0, 1, 2, ...). FIN: total number of segments. Every other type: `-1` |
| `ack`     | int    | DATA-ACK: highest **contiguous** segment received (`-1` = segment 0 not yet received). Every other type: `-1` |
| `size`    | int    | Number of payload bytes (before base64). `0` for every type except DATA |
| `payload` | string | The payload bytes in base64. `""` for every type except DATA |

Sequence numbers count **segments**, not bytes (D-03). "Message size" always means
payload bytes.

### 1.2 Extra fields per type (fixed: exactly these, no more, no less)

| Type | Direction | Extra fields |
|------|-----------|--------------|
| `SYN` | client → server | `window` (int, the client's window_size), `timeout` (float, the client's retransmission timeout in seconds), `file_name` (string, base name to save under) |
| `SYN-ACK` | server → client | `max_msg_size` (int), `limit_from_seq` (int), `rwnd` (int, receive window in segments), `dynamic` (bool) |
| `ACK` | client → server | none (handshake step 3) |
| `DATA` | client → server | none |
| `DATA-ACK` | server → client | `max_msg_size` (int), `limit_from_seq` (int), `rwnd` (int) |
| `FIN` | client → server | `total_segments` (int, equals `seq`), `total_bytes` (int), `sha256` (string, hex digest of the whole file) |
| `FIN-ACK` | server → client | `ok` (bool, the saved file matches size and SHA-256), `received_bytes` (int) |

`max_msg_size` + `limit_from_seq` together mean: "every segment numbered
`limit_from_seq` or above may carry at most `max_msg_size` payload bytes" (section 3).

### 1.3 One example of each type

```json
{"type":"SYN","seq":-1,"ack":-1,"size":0,"payload":"","window":4,"timeout":5.0,"file_name":"input.txt"}
{"type":"SYN-ACK","seq":-1,"ack":-1,"size":0,"payload":"","max_msg_size":400,"limit_from_seq":0,"rwnd":64,"dynamic":false}
{"type":"ACK","seq":-1,"ack":-1,"size":0,"payload":""}
{"type":"DATA","seq":0,"ack":-1,"size":5,"payload":"SGVsbG8="}
{"type":"DATA-ACK","seq":-1,"ack":0,"size":0,"payload":"","max_msg_size":400,"limit_from_seq":0,"rwnd":64}
{"type":"FIN","seq":19,"ack":-1,"size":0,"payload":"","total_segments":19,"total_bytes":7500,"sha256":"9f2c…"}
{"type":"FIN-ACK","seq":-1,"ack":-1,"size":0,"payload":"","ok":true,"received_bytes":7500}
```

(`SGVsbG8=` is base64 for the 5 bytes `Hello`. The SHA-256 is shortened here; on the wire
it is the full 64 hex characters.)

### 1.4 Size limit of a datagram

macOS limits a UDP datagram to 9216 bytes by default. The limit is checked on the
**encoded** packet, not the payload: base64 grows the payload by 4/3, and the JSON header
adds about 70 bytes. `rdt/packet.py` computes the largest payload whose worst-case DATA
packet (sequence number 999,999,999) still fits: **6861 bytes**. `maximum_msg_size` above
that is rejected by the configuration (D-04). A received datagram over 9216 bytes is
rejected by `decode`.

### 1.5 Invalid packets

`decode` rejects anything that is not valid JSON, has an unknown type, has missing or
extra fields, wrong value types, invalid base64, a `size` that does not match the
payload, or a payload on a non-DATA packet. The receiver logs `INVALID_PACKET` and ignores
the datagram.

---

## 2. The connection

The server serves **one client at a time** (D-15). A connection goes through three
phases.

### 2.1 Handshake

```text
client                                   server
  | SYN (window, timeout, file_name)  ---->  |  LISTEN -> SYN_RECEIVED
  | <---- SYN-ACK (max_msg_size, limit_from_seq=0, rwnd=64, dynamic)
  | ACK  ---->                                |  SYN_RECEIVED -> ESTABLISHED
  | DATA 0, DATA 1, ...                       |
```

- The client sends SYN and waits **one timeout** (`timeout` from its config) for the
  SYN-ACK. Without an answer it sends SYN again, at most **6 times** in total, then gives
  up with "no SYN-ACK after 6 attempts" (D-09).
- The SYN-ACK is where the client learns the maximum message size. The client never
  takes it from its own configuration (D-05, D-11).
- After sending the ACK the client starts sending DATA at once.

### 2.2 Transfer

DATA segments go from client to server, and every DATA is answered by one DATA-ACK
(section 3).

### 2.3 Closing

```text
client                                   server
  | (every DATA acknowledged)                 |
  | FIN (seq = total_segments, total_bytes, sha256)  ---->  saves the file, checks it
  | <---- FIN-ACK (ok, received_bytes)                       ESTABLISHED -> CLOSED (linger)
```

- The client sends FIN only when **every segment is acknowledged**, so the server already
  holds the whole file when FIN arrives (D-14).
- The server joins the segments, saves the file, compares size and SHA-256 with the FIN,
  and answers FIN-ACK with `ok`. The client reports success only if `ok` is true.
- The client waits one timeout for the FIN-ACK and resends FIN up to **8 times** in total.
- After the FIN-ACK the server stays in CLOSED for **3 client timeouts** (like TCP's
  TIME_WAIT) and answers every repeated FIN with the same FIN-ACK. Then it frees the
  connection.

### 2.4 What happens when each message is lost

| Lost message | Who notices | Recovery |
|---|---|---|
| SYN | client: no SYN-ACK within one timeout | client resends SYN (same SYN, attempt 2, 3, ...) |
| SYN-ACK | client: no SYN-ACK within one timeout | client resends SYN; the server is in SYN_RECEIVED, logs `DUPLICATE_SYN` and resends SYN-ACK **without resetting anything** |
| ACK (handshake) | nobody needs to wait for it | the server stays in SYN_RECEIVED until the first **DATA** (or, for an empty file, the FIN) arrives. Both prove the client got the SYN-ACK, so the server completes the handshake then (`HANDSHAKE_COMPLETE by=DATA`) (D-10) |
| DATA | client: timer or three duplicate ACKs | retransmission (section 3) |
| DATA-ACK | client: a later cumulative DATA-ACK covers it; otherwise the timer | an ACK is cumulative, so the next one replaces a lost one |
| FIN | client: no FIN-ACK within one timeout | client resends FIN |
| FIN-ACK | client: no FIN-ACK within one timeout | client resends FIN; the server (CLOSED, lingering) logs `DUPLICATE_FIN` and resends FIN-ACK |
| everything, for good | client: retry limit reached | client stops and reports why; the server drops a connection that stays silent for 25 client timeouts (at least 5 s) |

A **duplicate SYN** (from a lost SYN-ACK, or a SYN duplicated by the network) never resets
a connection: it only makes the server resend the SYN-ACK. A SYN from **another** client
while one is being served is logged as `SYN_IGNORED` and gets no answer, so that client
retries until the server is free.

---

## 3. The rules

### 3.1 Segmentation

- The file is read as **bytes** and split by bytes, never by characters, so Hebrew text and
  binary files arrive unchanged.
- A segment is cut **when it is first sent** (D-18): segment N gets the size limit in force
  for N (section 3.6), and the last segment may be shorter. A retransmission resends the
  same bytes.
- Example (section 7): 80 bytes at a limit of 20 give M0, M1, M2, M3 of 20 bytes each.

### 3.2 ACK meaning

- Every DATA-ACK carries `ack` = the **highest contiguous segment received**. Segments
  0..ack have all arrived. Before segment 0 arrives the value is **-1**.
- The server sends a DATA-ACK **immediately for every DATA**, including duplicates and
  out-of-order segments (D-20).
- A segment that arrives after a hole is **buffered**. The ACK stays below the hole until
  the missing segment arrives, then jumps over everything buffered (M0, M2 → ACK 0, ACK 0;
  then M1 → ACK 2).
- The client classifies each DATA-ACK (D-21):

| Case | Condition | Client action |
|---|---|---|
| new | `ack ≥ send_base` | segments send_base..ack are acknowledged; `send_base = ack + 1`; the window slides |
| duplicate | `ack = send_base − 1` | counted; three in a row trigger fast retransmit (section 3.5) |
| old | `ack < send_base − 1` | a late ACK already superseded: ignored |
| invalid | `ack ≥ next_seq` | acknowledges a segment never sent: ignored |

### 3.3 Windows

- `in_flight = next_seq − send_base`: segments sent and not yet acknowledged.
- `allowed = max(1, min(window_size, rwnd, floor(cwnd)))` (D-13; `cwnd` from milestone 5).
- **New** data may be sent only while `in_flight < allowed` (D-19). After a window
  reduction, `in_flight` may be above `allowed`. Then no new segment is sent until ACKs
  bring it below again. Retransmissions are not new data and are always allowed.
- `rwnd` is the server's receive window, a constant 64 segments, sent in SYN-ACK and every
  DATA-ACK. The server stores out-of-order segments only within `ack+1 .. ack+64` and logs
  anything beyond it as `outside_window` (a correct client never sends one).

### 3.4 Timer and retransmission

- There is **one** timer, for the oldest unacknowledged segment (`send_base`) (D-26).
- Its deadline is `last transmission time of send_base + timeout`, where `timeout` is the
  configured value in seconds. The transmission time is the moment the segment **entered
  the delayed queue** (section 3.7), not the later `sendto`.
- The timer **restarts** whenever send_base is (re)transmitted, so after a retransmission
  it runs a full timeout again. It **moves** whenever a new ACK advances send_base: it then
  times the new oldest segment, from that segment's own transmission time. With nothing in
  flight it stops.
- On expiry (`TIMEOUT`): retransmit **only send_base**. The server buffers out-of-order
  segments, so later ones need not be resent. Then enter loss recovery (3.5) and tell
  congestion control (3.8).
- After 15 timeouts in a row without any new ACK, the client gives up.

### 3.5 Loss detection (fast retransmit) and recovery

- **Three duplicate ACKs** in a row (`ack = send_base − 1`) mean send_base was lost:
  `LOSS_DETECTED`, immediate retransmission of send_base (`reason: fast_retransmit`)
  without waiting for the timer, and a congestion event for the algorithm (D-27).
- That starts **recovery** up to `recovery_point = next_seq − 1`, the highest segment sent
  at that moment. While recovering:
  - further duplicate ACKs start no new event: several losses in one window are **one**
    congestion event;
  - a **partial ACK** (new, but below the recovery point) shows that the next segment is
    missing as well, and it is retransmitted at once (`reason: partial_ack`);
  - an ACK at or above the recovery point ends recovery (`RECOVERY_END`).
- A timeout also starts recovery the same way, so the holes after a timeout are repaired
  by partial ACKs instead of one timeout each.
- **RTT samples** (D-28) are taken from a new ACK only if none of the segments it newly
  acknowledges was ever retransmitted (Karn's rule). That also excludes an ACK that jumped
  over a filled hole, because the hole was filled by a retransmission. The sample is
  `now − first transmission time of segment ack`, measured from queue entry, so it includes
  the emulated delay.

### 3.6 Dynamic message size

- With `dynamic message size:True` the server changes the limit during the transfer
  (D-12). Each new limit is announced as `(limit_from_seq, max_msg_size)` in every DATA-ACK
  and applies only to segments numbered `limit_from_seq` and above (D-11).
- `limit_from_seq = ack + 1 + min(client window, rwnd)`, so it is always above every
  segment the client has already cut. Retransmissions of older segments keep their older
  (possibly larger) limit, so they stay legal.
- The policy cycles through `maximum_msg_size × 1, 1/2, 1/4, 1/2, 1, ...`, switching once the
  current limit has been in force for 8 segments.
- The client logs `MSG_SIZE_UPDATE` when it learns a new limit. The server logs it when it
  announces one, and logs `DATA_REJECTED` if a segment ever exceeds the limit of its number
  (never seen in the tests).

### 3.7 Network emulation

Applied on the client to **every DATA transmission (new and retransmitted) and nothing
else**, before `sendto` (D-17):

1. Draw `r` in [0, 1) and a jitter `j`, uniform in ±min(10 ms, delay_ms), always both and in
   that order, from a dedicated `random.Random(seed)` (D-23, D-24).
2. If the segment is listed in `drop_segments` (controlled loss, D-25) or `r < loss_prob`,
   the packet is **dropped**: logged as `DROPPED` with its seq, never queued, never sent,
   and therefore absent from the PCAP.
3. Otherwise it enters a **delayed FIFO queue** with release time
   `max(now + delay_ms + j, release time of the previous packet)` (D-22). The max keeps the
   order, so jitter never reorders packets.
4. The main loop never sleeps for the delay. It waits in `select` only until the next
   release time or the timer deadline, whichever comes first, and sends every due packet
   (`DATA_SENT`). Many packets can wait in the queue at once.

The same seed and the same order of transmissions give the same drop decisions, so CUBIC
and Compound face the same network. `tx_index` (1, 2, 3, ... per DATA transmission) and
`draw` are logged to make that checkable.

### 3.8 Congestion control

The algorithm is chosen with `cc:cubic` or `cc:compound`. Both implement one interface
(`rdt/congestion/base.py`): `window()`, `on_ack(newly_acked, ack, rtt, now)`,
`on_loss(seq, now)` (three duplicate ACKs) and `on_timeout(seq, now)`. The client calls
these and never asks which algorithm is running (D-32).

- Windows are counted in segments and kept as **floats**. The client rounds down only in
  `allowed = max(1, min(window_size, rwnd, floor(window())))` (D-30).
- Both algorithms start with `cwnd = 2`, `ssthresh = 64` (section 11.2), and their window is
  capped at 64 (the receive window).
- `on_ack` is called for every **new** ACK (also partial ACKs during recovery),
  `on_loss` once per congestion event, and `on_timeout` on every timeout.
- In slow start one ACK adds at most **2** segments, however many it acknowledges, so an
  ACK that jumps over a filled hole cannot lift cwnd from 1 to ssthresh at once (D-37).
- A timeout while the window is already 1 (no new ACK since the previous timeout) is the
  same congestion event timed out again: it does not reduce `Wmax` or `ssthresh` again (D-38).
- Every change of the window is logged as `CWND_CHANGE` (section 4).

#### CUBIC (section 11.2), constants C = 0.4, β = 0.7

| Event | Update |
|---|---|
| new ACK, `cwnd < ssthresh` (slow start) | `cwnd = min(cwnd + min(newly_acked, 2), ssthresh)`: at most 2 segments per ACK (D-37) |
| new ACK, congestion avoidance | `cwnd = W(t) = C·(t − K)³ + W_origin`, where `t` = seconds since the epoch began (a new epoch starts if none is running) |
| loss (3 duplicate ACKs) | `Wmax = cwnd`; `cwnd = β·cwnd` (≥ 1); `ssthresh = cwnd` (≥ 2); new epoch now. Exception: if the new cwnd is below ssthresh (only when cwnd was under 2.86, so ssthresh was raised to its minimum of 2), the sender is in slow start and the epoch starts at the first ACK of congestion avoidance (D-38) |
| timeout | `Wmax = cwnd`; `ssthresh = β·cwnd` (≥ 2); `cwnd = 1`; no epoch until slow start ends |
| repeated timeout, window still 1 (no new ACK since the last timeout) | `Wmax` and `ssthresh` are kept; `cwnd` stays 1 (D-38) |

When an epoch starts (D-31): if `Wmax > cwnd`, then `W_origin = Wmax` and
`K = cbrt((Wmax − cwnd)/C)`. After a loss, `cwnd = β·Wmax`, so this is exactly
`K = cbrt(Wmax·(1 − β)/C)`. Otherwise (no congestion event yet, or already above Wmax),
`W_origin = cwnd` and `K = 0`. In both cases `W(0) = cwnd`, so the window never jumps.

#### Compound TCP (section 12, bonus)

The window is `wnd = cwnd + dwnd`, and the client uses `min(wnd, rwnd = 64, window_size)`.
`RTT` is the latest valid sample (Karn's rule, D-28). `BaseRTT` is the smallest sample so far.

| Event | `cwnd` (loss-based, Reno) | `dwnd` (delay-based) |
|---|---|---|
| new ACK, slow start | `cwnd = min(cwnd + min(newly_acked, 2), ssthresh)` (D-37) | unchanged |
| new ACK, congestion avoidance | `cwnd += newly_acked / wnd` (about +1 per RTT) | once per RTT, see below |
| loss (3 duplicate ACKs) | `cwnd = cwnd·(1 − β)`, `ssthresh = cwnd` | `dwnd = max(wnd·(1 − β) − cwnd_new, 0)` |
| timeout | `cwnd = 1`, `ssthresh = wnd·(1 − β)` | `dwnd = 0` |
| repeated timeout, window still 1 | `cwnd` stays 1, `ssthresh` is kept (D-38) | stays 0 |

The once-per-RTT step:

```text
diff = (wnd/BaseRTT − wnd/RTT) · BaseRTT        (segments waiting in queues)
diff <  γ:  dwnd = dwnd + max(α·wnd^k − 1, 0)
diff >= γ:  dwnd = max(dwnd − ζ·diff, 0)
```

The constants are `α = 0.5`, `k = 0.75`, `β = 0.5`, `ζ = 1`, `γ = 5` segments (D-33).
Each step is logged as `DWND_UPDATE`, and each window change as `CWND_CHANGE` with
`cwnd`, `dwnd`, `rtt_ms`, `base_rtt_ms` and `diff`.

---

## 4. Log format

Both programs write **JSON Lines**: one JSON object per line, flushed immediately
(D-07). Every line starts with the same three fields:

| Field   | Meaning |
|---------|---------|
| `ts`    | Epoch time in seconds with microseconds (`time.time()`), the same clock Wireshark shows, so log lines and PCAP frames can be matched |
| `role`  | `client` or `server` |
| `event` | The event name (list below) |

Default location: `logs/client-<date>-<time>-<micros>.jsonl` and
`logs/server-…jsonl`; `--log` chooses another file.

### 4.1 Client events

Every DATA event (`DATA_QUEUED`, `DROPPED`, `DATA_SENT`) carries `seq`, `attempt` (1 = first
transmission), `size` (payload bytes), `reason` (`new`, `timeout`, `fast_retransmit`,
`partial_ack`), `in_flight` (segments in flight including this one), `allowed_window`
(`min(window_size, rwnd, floor(window))`) and `tx_index` (the n-th DATA transmission, the
index of the emulator's random draws). A dashboard can check "did the client exceed the
window" with `in_flight <= allowed_window`, which holds for new data. A retransmission may
exceed it after a reduction (CLAUDE.md rule 14).

| Event | When | Main fields |
|---|---|---|
| `CLIENT_START` | program start | server, file, file_bytes, sha256, config |
| `SYN_SENT`, `ACK_SENT`, `FIN_SENT` | a control packet was handed to the socket (these match the PCAP frames; control packets are never emulated) | attempt, type, seq, ack, size, and the packet's extra fields (SYN: window, timeout, file_name; FIN: total_segments, total_bytes, sha256) |
| `HANDSHAKE_SYN_SENT` / `HANDSHAKE_TIMEOUT` | each SYN / no SYN-ACK in time (logged right after `SYN_SENT`) | attempt |
| `HANDSHAKE_SYN_ACK_RECEIVED` | SYN-ACK arrived | max_msg_size, limit_from_seq, rwnd, dynamic |
| `HANDSHAKE_COMPLETE` | ACK sent, data may start | attempts |
| `CWND_INIT` | start of the data phase | algorithm, window, cwnd, ssthresh (+ dwnd, rtt_ms, base_rtt_ms, diff for Compound) |
| `DATA_QUEUED` | a DATA packet entered the delayed send queue (timer and RTT start here) | DATA fields + delay_ms |
| `DROPPED` | the emulator dropped the packet; it never reaches the socket or the PCAP | DATA fields + draw, forced |
| `DATA_SENT` | the packet left the queue and `sendto` was called: matches the PCAP frame | DATA fields + queued_ms |
| `RETRANSMIT` | a segment is sent again | seq, attempt, reason |
| `TIMER_SET` / `TIMER_STOPPED` | the single timer was (re)started for `send_base` / nothing in flight | seq, reason, expires_in_ms |
| `TIMEOUT` | the timer expired | seq, consecutive (timeouts in a row without a new ACK), in_flight, allowed_window |
| `ACK_RECEIVED` | every DATA-ACK | ack, kind (`new`, `duplicate`, `old`, `invalid`), newly_acked, duplicate_count, rtt_ms (null under Karn's rule), send_base |
| `LOSS_DETECTED` | third duplicate ACK: one congestion event | seq, duplicate_acks, recovery_point |
| `LOSS_IN_RECOVERY` | three more duplicates inside the same recovery (not a new event) | seq, recovery_point |
| `RECOVERY_END` | an ACK covered the recovery point | ack, recovery_point |
| `MSG_SIZE_UPDATE` | a new size limit was learned | old_limit, new_limit, from_seq |
| `CWND_CHANGE` | **every** change of the send window | algorithm, old, new, cause (`slow_start`, `congestion_avoidance`, `loss`, `timeout`, `dwnd_increase`, `dwnd_decrease`), ack or seq, phase, cwnd, ssthresh; CUBIC: w_max, k, t; Compound: dwnd, rtt_ms, base_rtt_ms, diff |
| `CUBIC_EPOCH_START` | CUBIC starts a new W(t) curve | w_max, w_origin, k, cwnd |
| `DWND_UPDATE` | Compound's once-per-RTT delay-based step | action, diff, gamma, old_dwnd, dwnd, cwnd, rtt_ms, base_rtt_ms |
| `QUEUE_DISCARDED` | data phase ended with copies still queued (never sent) | count |
| `CLOSE_FIN_SENT` / `CLOSE_TIMEOUT` / `CLOSE_FIN_ACK_RECEIVED` | closing exchange | attempt, ok, received_bytes |
| `TRANSFER_END` | summary | success, algorithm, file_bytes, total_segments, sha256, server_hash_ok, handshake/data/total_seconds, throughput_bytes_per_second, data_transmissions, retransmissions (+ by reason), timeouts, fast_retransmits, dropped, acks_new/duplicate/old, rtt_samples |
| `TRANSFER_FAILED`, `INVALID_PACKET`, `UNEXPECTED_PACKET`, `IGNORED_PACKET`, `DUPLICATE_SYN_ACK`, `PROTOCOL_ERROR` | errors and ignored packets | reason |
| `SEND_ERROR` | `sendto` raised ConnectionResetError (Windows); the datagram counts as lost | error |

### 4.2 Server events

| Event | When | Main fields |
|---|---|---|
| `SERVER_START` / `SERVER_STOP` | program start / end | host, port, config, rwnd |
| `SYN-ACK_SENT`, `DATA-ACK_SENT`, `FIN-ACK_SENT` | a packet was handed to the socket (the server never emulates loss or delay, so each one is a PCAP frame) | type, seq, ack, size, and the packet's extra fields (SYN-ACK: max_msg_size, limit_from_seq, rwnd, dynamic; DATA-ACK: max_msg_size, limit_from_seq, rwnd; FIN-ACK: ok, received_bytes) |
| `HANDSHAKE_SYN_RECEIVED` | a new connection; SYN-ACK sent | client, client_window, client_timeout, file_name |
| `DUPLICATE_SYN` | SYN for the current connection: SYN-ACK resent, nothing reset | state, ack |
| `SYN_IGNORED` | SYN from another client while busy, or invalid | sender, reason |
| `HANDSHAKE_COMPLETE` | by the final ACK, or by the first DATA/FIN if that ACK was lost | by |
| `DUPLICATE_HANDSHAKE_ACK` | a repeated final ACK | state |
| `DATA_RECEIVED` | every DATA, followed at once by its DATA-ACK | seq, size, kind (`in_order`, `out_of_order`, `duplicate`, `outside_window`), ack (the value sent), buffered |
| `DATA_REJECTED` | DATA larger than the limit for its sequence number | seq, size, limit |
| `MSG_SIZE_UPDATE` | dynamic size: a new limit announced | old_limit, new_limit, from_seq |
| `FIN_RECEIVED` / `FIN_REJECTED` / `DUPLICATE_FIN` | closing | total_segments, sha256 |
| `FILE_SAVED` | the file was written and hashed | path, bytes, sha256, hash_matches |
| `TRANSFER_END` | summary | file_bytes, segments, hash_matches, size_limits, data_received, in_order, out_of_order, duplicate, rejected, acks_sent |
| `CONNECTION_RELEASED` / `CONNECTION_ABORTED` | after the linger period / idle too long | client, state |
| `INVALID_PACKET`, `UNEXPECTED_PACKET`, `SEND_ERROR` | errors | error, reason |

---

## 5. How to run

Python 3.11 or newer. The client and server need only the standard library. Run every
command from the repository root.

Server (its input file supplies `maximum_msg_size` and `dynamic message size`):

```bash
python server.py --config examples/section10.txt            # UDP port 5000 by default
python server.py --config examples/no_loss.txt --once       # exit after one transfer
python server.py                                            # ask for the values interactively
```

Client (in a second terminal):

```bash
python client.py --config examples/no_loss.txt
python client.py --config examples/controlled_loss.txt      # forced drops -> retransmissions
python client.py                                            # ask for the values interactively
```

Options for both: `--host`, `--port`, `--log <file>`, `--verbose` (print every event).
The server also takes `--output-dir` (default `received/`) and `--once`. The client exits
with 0 on success (file saved and hash verified by the server), 1 if the transfer failed,
and 2 for an invalid configuration.

Example input files in `examples/`:

| File | Purpose |
|---|---|
| `section10.txt` | the exact example of section 10 (the defaults `loss_prob` 0.02 and `delay_ms` 50 apply) |
| `no_loss.txt` | a correct run without loss (`loss_prob:0`) |
| `controlled_loss.txt` | `drop_segments` forces losses of the first, middle and last segments, and one segment twice |
| `small_window.txt` | Hebrew text, size 10, window 2 |
| `dynamic_size.txt` | dynamic message size enabled |
| `cubic_compare.txt`, `compound_compare.txt` | the CUBIC and Compound recording runs: identical except for `cc`; `large.txt` (105,000 bytes, 1050 segments), window 64, loss 0.005, seed 7 (D-41) |
| `input.txt`, `hebrew.txt`, `large.txt` | the files sent (7,500 B of text; 4,900 B of Hebrew; `input.txt` repeated 14 times) |

Tests (about 1–2 minutes, standard library only):

```bash
python -m unittest discover -s tests -t . -v
```

Comparison of CUBIC and Compound (needs matplotlib for the graphs):

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt        # Windows: .venv\Scripts\pip ...
.venv/bin/python compare.py                       # loss 0.02 and 0.005, 2 MB file, seed 7
.venv/bin/python compare.py --loss 0.01 --size-bytes 500000 --seed 3
```

It prints the five metrics for each loss level, writes `results/window_loss_<p>.png` and
`results/summary.json`, and keeps every log under `results/loss_<p>/<algorithm>/`.

The numbers and the graphs can be produced again from those saved logs, without running
any transfer (D-40):

```bash
.venv/bin/python compare.py --from-logs                         # reads results/loss_<p>/<algorithm>/
.venv/bin/python compare.py --from-logs --loss 0.005 --output-dir captures/compare
```

Each folder needs `client.jsonl`; if `received/` is there too, the saved file is hashed
again, otherwise the server's verdict from the FIN-ACK (`server_hash_ok`) is used.

How to make the PCAP recordings on macOS is in `RECORDING_GUIDE.md`.

---

## 6. Decision log

### D-01: JSON packets with a base64 payload
- **Milestone:** 1
- **Question:** What format do messages have on the wire?
- **Options:** a binary header packed with `struct`; JSON text; JSON with the payload as raw text.
- **Decision:** one JSON object per datagram, payload in base64.
- **Why:** the dashboard must read type, seq, ack and size from the PCAP alone; JSON is
  readable in Wireshark without a custom dissector. Base64 is needed because JSON cannot
  hold arbitrary bytes (binary files, and UTF-8 text cut in the middle of a character).
- **Effect:** `rdt/packet.py`, functions `encode` and `decode`.
- **Checked by:** `tests/test_packet.py` (round trip of every type, all 256 byte values, Hebrew).

### D-02: Seven message types; the data acknowledgment is called DATA-ACK
- **Milestone:** 1
- **Question:** The assignment calls both the handshake's third message and the data
  acknowledgment "ACK", but they carry different information. How are they told apart?
- **Options:** one ACK type with optional fields; two types.
- **Decision:** `ACK` is only the handshake's third message (no extra fields); the server's
  acknowledgment of DATA is `DATA-ACK`. Every type has a fixed set of fields.
- **Why:** section 4 asks for a fixed and clear format per message. Optional fields would
  make the same type mean two different things.
- **Effect:** `rdt/packet.py`, `EXTRA_FIELDS`.
- **Checked by:** `tests/test_packet.py`, `test_rejections` (missing or extra field is rejected).

### D-03: Sequence numbers count segments, from 0; -1 means "none"
- **Milestone:** 1
- **Question:** What do seq and ack count, and what is the ACK value before segment 0 arrives?
- **Options:** byte offsets (as in TCP); segment numbers.
- **Decision:** segment numbers M0, M1, M2, ... as in section 7. `ack` is the highest
  contiguous segment received, so before segment 0 arrives it is **-1**. Fields that do not
  apply to a type are also -1.
- **Why:** section 7 names segments M0..M3 and section 8 acknowledges "up to M0"; counting
  segments matches the text directly. Byte offsets would also break when the size limit
  changes in the middle of the transfer.
- **Effect:** `rdt/packet.py` (`NO_NUMBER`), client and server.
- **Checked by:** `tests/test_packet.py`; milestone 3 tests check M0..M3.

### D-04: maximum_msg_size is limited to 6861 bytes
- **Milestone:** 1
- **Question:** What is the largest valid maximum message size?
- **Options:** no limit; a round number; the exact value that fits one datagram.
- **Decision:** the largest payload whose encoded worst-case DATA packet is at most 9216
  bytes (the macOS default datagram limit). It is computed by `max_payload_for_datagram`
  and is 6861 bytes.
- **Why:** a larger value would make `sendto` fail on macOS with "Message too long". Counting
  the encoded packet (base64 + JSON header) is the only correct measure.
- **Effect:** `rdt/packet.py` (`MAX_PAYLOAD_BYTES`), `rdt/config.py` (range of `maximum_msg_size`).
- **Checked by:** `tests/test_packet.py`, `test_max_payload_fits`; `tests/test_config.py`.

### D-05: One input file format for both programs; each reads only its own keys
- **Milestone:** 1
- **Question:** Section 10 shows a single file with the client's keys (message, window)
  and the server's (maximum_msg_size). Who reads what?
- **Options:** two different file formats; one format, each program uses its keys.
- **Decision:** one format. The server uses `maximum_msg_size` and `dynamic message size`;
  the client uses `message`, `window_size`, `timeout`, `cc`, `loss_prob`, `delay_ms`,
  `seed` and `drop_segments`. Keys of the other side are accepted and ignored, so the same
  file drives both. The client **never** reads `maximum_msg_size`: it learns it from the
  SYN-ACK.
- **Why:** the maximum size belongs to the server (CLAUDE.md, requirement 3), and the
  assignment shows one file.
- **Effect:** `rdt/config.py` (`CLIENT_KEYS`, `SERVER_KEYS`), `client.py`, `server.py`.
- **Checked by:** `tests/test_config.py`; milestone 2 tests run the client with a config
  whose maximum_msg_size differs from the server's.

### D-06: Parsing rules, defaults and ranges
- **Milestone:** 1
- **Question:** How strict is the parser, and what are defaults and valid ranges?
- **Options:** lenient (ignore unknown keys); strict.
- **Decision:**
  - Keys are case-insensitive, runs of spaces count as one space, the value is split at the
    first colon only (Windows paths keep `C:`). One pair of quotes around the path is removed.
  - Unknown keys and repeated keys are errors, with file name and line number.
  - A relative `message` path is resolved against the **folder of the config file**
    (interactive input: the current folder).
  - Defaults are the section 10 example (400, 4, 5, False, cubic) and the table of 11.1
    (`loss_prob` 0.02, `delay_ms` 50). `seed` defaults to 0 (not stated in the assignment;
    a fixed value keeps runs repeatable).
  - Ranges: `maximum_msg_size` 1..6861, `window_size` 1..64 (the receive window, see D-13),
    `timeout` 0.01..60 **seconds**, `loss_prob` 0..0.1, `delay_ms` 0..10000,
    `cc` cubic|compound, booleans True/False (also yes/no, 1/0).
- **Why:** a typo in a key silently ignored would make a run use a default without anyone
  noticing. Resolving the path next to the config file lets `examples/*.txt` work from any folder.
- **Effect:** `rdt/config.py`.
- **Checked by:** `tests/test_config.py` (20 invalid lines, duplicates, defaults, spacing).

### D-07: JSON Lines logs with epoch timestamps
- **Milestone:** 1
- **Question:** What format do the logs have?
- **Options:** plain text; CSV; JSON Lines.
- **Decision:** JSON Lines, one event per line, flushed after every line, with `ts` (epoch
  seconds, microsecond precision), `role` and `event` first.
- **Why:** the dashboard must parse the logs and line them up with the PCAP; epoch time is
  what Wireshark shows. Flushing keeps the log complete if the program is interrupted.
- **Effect:** `rdt/logger.py`.
- **Checked by:** `tests/test_logger.py`.

### D-08: Interactive input asks only the keys of the program being run
- **Milestone:** 1
- **Question:** Section 4 asks for input "from the user and also from a text file". What
  does the interactive mode ask?
- **Options:** ask every key in both programs; ask each program its own keys.
- **Decision:** without `--config`, each program asks only its own keys, shows the default
  in brackets (Enter keeps it), and asks again after an invalid answer, using the same
  parser as the file.
- **Why:** asking the client for the server's maximum size would contradict D-05.
- **Effect:** `rdt/config.py`, `prompt_config`.
- **Checked by:** `tests/test_config.py`, `InteractiveInputTest`.

### D-09: Handshake retries: one timeout per attempt, at most 6 SYNs
- **Milestone:** 2
- **Question:** Section 5 asks to handle a handshake message that does not arrive in
  time, but does not say how long to wait or how often to retry.
- **Options:** wait forever; a separate handshake timeout; the configured `timeout`, with
  a retry limit.
- **Decision:** the client waits the configured `timeout` for the SYN-ACK and sends SYN at
  most `MAX_HANDSHAKE_ATTEMPTS = 6` times. The SYN carries the client's `window` and
  `timeout`: the server needs the window for dynamic sizes (D-12) and the timeout to know
  how long to linger after closing (D-14).
- **Why:** one timeout value for every retransmission keeps the configuration simple. Six
  attempts survive several losses in a row and still end in a clear error when no server
  is running.
- **Effect:** `client.py`, `_handshake`; `rdt/packet.py`, `make_syn`.
- **Checked by:** `tests/test_connection.py`: SYN lost, SYN-ACK lost, every SYN lost (gives up after 6).

### D-10: A lost handshake ACK is recovered by the first DATA or FIN; a duplicate SYN never resets
- **Milestone:** 2
- **Question:** If the third handshake message is lost, the server never sees it, while the
  client has already moved on to sending DATA.
- **Options:** the client waits for a confirmation of its ACK (a fourth message); the server
  accepts the first DATA as proof.
- **Decision:** the server stays in SYN_RECEIVED and completes the handshake when the first
  DATA, or the FIN of an empty file, arrives from the same address. A SYN from the current
  client before CLOSED makes the server resend SYN-ACK and nothing else: segments already
  received are kept.
- **Why:** the client sends DATA and FIN only after receiving the SYN-ACK, so either one
  proves the handshake succeeded. This is also what TCP does. Resetting on a duplicate SYN
  would throw away an active transfer (CLAUDE.md, requirement 8).
- **Effect:** `server.py`, `_handle_syn`, `_handle_data`, `_handle_fin`, `_complete_handshake`.
- **Checked by:** `tests/test_connection.py`: ACK lost (empty file, recovered by FIN),
  duplicated SYN; `tests/test_transfer.py`: ACK lost with data (recovered by DATA).

### D-11: The size limit is announced per sequence number (`limit_from_seq`)
- **Milestone:** 2
- **Question:** Where does the client learn the maximum message size, and how does a
  change of size stay correct when larger segments are still unacknowledged?
- **Options:** a size only in the SYN-ACK; "the newest size applies from now on"; a size
  bound to a first sequence number.
- **Decision:** every size announcement is the pair `(limit_from_seq, max_msg_size)`:
  "segments numbered `limit_from_seq` and above carry at most `max_msg_size` bytes". The
  SYN-ACK carries the first pair `(0, maximum_msg_size)`. Every DATA-ACK repeats the newest
  pair. Both sides keep the list of pairs (`SizeSchedule`). The client cuts segment N with
  the limit of N, only when N is first sent. A retransmission reuses the same bytes, and
  those bytes were legal for N. The server checks each DATA against the limit of its
  sequence number and logs `DATA_REJECTED` if it is larger.
- **Why:** "the newest size applies now" would make a retransmission of an older, larger
  segment illegal, and the segment could never be delivered. Binding the limit to sequence
  numbers gives every segment exactly one limit, forever.
- **Effect:** `rdt/size_schedule.py`; `server.py`, `_send_syn_ack`, `_send_data_ack`,
  `_handle_data`; `client.py`, `_handshake` (and the segment cutting of milestone 3).
- **Checked by:** `tests/test_connection.py`, `test_size_limit_comes_from_the_server`;
  `tests/test_size_schedule.py`; the dynamic size tests of milestone 4.

### D-12: Dynamic message size policy: a fixed cycle, announced ahead of the window
- **Milestone:** 2 (implemented with the server, exercised in milestone 4)
- **Question:** With `dynamic message size:True`, when and how does the server change the
  size, and which sequence number does a new size start at?
- **Options:** random sizes; sizes driven by load; a fixed, repeatable cycle.
- **Decision:**
  - Every time the newest limit has been in force for `DYNAMIC_HOLD_SEGMENTS = 8` segments
    (the cumulative ACK has reached `limit_from_seq + 8`), the server moves to the next
    value of the cycle `maximum_msg_size × (1, 1/2, 1/4, 1/2, 1, ...)`, rounded down and at least 1.
  - The new limit starts at `limit_from_seq = ack + 1 + W`, where
    `W = min(client window from the SYN, rwnd)`.
- **Why:** the client may only send segments below `send_base + W` (send_base ≤ ack + 1),
  so no segment numbered `ack + 1 + W` or above can have been cut yet. The new limit
  therefore never applies to a segment that already exists. The client can send segment
  `limit_from_seq` only after it has received a DATA-ACK with `ack ≥ limit_from_seq − W`,
  and every such DATA-ACK carries the new pair. Waiting until the previous limit's first
  segment has arrived means no announcement can be skipped. A fixed cycle shrinks and grows
  the size and is repeatable.
- **Effect:** `server.py`, `_maybe_change_size_limit`.
- **Checked by:** milestone 4 dynamic size test (the client never sends above the limit;
  the server logs no `DATA_REJECTED`; the hash matches).

### D-14: Closing: FIN after the last ACK, with size and SHA-256; FIN-ACK; server lingers
- **Milestone:** 2
- **Question:** The assignment does not define closing, but the server must know when the
  data ends, and the closing exchange must survive a lost message.
- **Options:** send the file size in the SYN; an "end" flag on the last DATA; a FIN exchange.
- **Decision:** after every DATA is acknowledged, the client sends FIN with
  `seq = total_segments`, `total_bytes` and `sha256`. The server saves the file, checks size
  and hash, and answers FIN-ACK with `ok`. The client resends FIN after one timeout, at most
  `MAX_FIN_ATTEMPTS = 8` times. After the FIN-ACK the server lingers for
  `3 × client timeout` (`LINGER_TIMEOUT_FACTOR`) and answers repeated FINs with the same
  FIN-ACK.
- **Why:** with dynamic sizes the number of segments is not known in advance, so the end
  must be announced after the fact. Sending FIN only after the last ACK means FIN never
  races with data. The hash in FIN lets the server verify the result itself
  (CLAUDE.md, requirement 7). The linger covers a lost FIN-ACK, because the client resends
  FIN after one timeout.
- **Effect:** `client.py`, `_close_connection`; `server.py`, `_handle_fin`.
- **Checked by:** `tests/test_connection.py`: FIN lost, FIN-ACK lost.

### D-15: One client at a time; `--once`; a silent client is dropped
- **Milestone:** 2
- **Question:** What does the server do with several clients, and with a client that
  disappears?
- **Options:** parallel connections; one at a time.
- **Decision:** one connection at a time. A SYN from another address while busy is logged
  (`SYN_IGNORED`) and not answered, so that client keeps retrying. A connection silent for
  `25 × client timeout` (at least 5 s) is aborted (`CONNECTION_ABORTED`). That is longer
  than the client's own give-up time of 15 consecutive timeouts. Without `--once` the server
  serves one client after another until Ctrl+C. With `--once` it exits after the first
  connection ends (used by tests and the comparison script).
- **Why:** CLAUDE.md excludes parallel clients. The idle limit keeps a crashed client from
  blocking the server forever.
- **Effect:** `server.py`, `_handle_syn`, `_check_timers`, `serve`.
- **Checked by:** `tests/test_connection.py` (every test uses `--once` behavior).

### D-16: Where the server saves the file
- **Milestone:** 2
- **Question:** Under which name and in which folder does the server save the file?
- **Options:** a fixed name; the name sent by the client.
- **Decision:** the SYN carries the source file's base name. The server keeps only the last
  path component, so a name like `../../x` cannot leave the folder, and saves under
  `received/<name>` (`--output-dir` changes the folder). `received/` is in `.gitignore`.
- **Why:** keeping the name makes it obvious which file arrived. The name comes from the
  network, so it is sanitized.
- **Effect:** `server.py`, `safe_file_name`, `_save_file`.
- **Checked by:** every transfer test reads the file back from the output folder.

### D-17: Control packets are never dropped or delayed by the emulation
- **Milestone:** 2
- **Question:** Does the emulated loss and delay apply to SYN, ACK, FIN and to the server's
  packets?
- **Options:** all packets; DATA only.
- **Decision:** DATA only, on the client, before `sendto` (section 11.1 says "each DATA
  packet"). Control packets and everything the server sends go straight to the socket. The
  loss of control packets is tested with a test-only proxy (`tests/harness.py`,
  `LossyProxy`), not with program features.
- **Why:** this follows the text of section 11.1 and keeps the comparison of the
  algorithms about DATA loss only.
- **Effect:** `client.py`, `_send_control`; `server.py`, `_send`.
- **Checked by:** `tests/test_connection.py` (control loss through the proxy); milestone 4
  emulation tests.

### D-13: The sending limit is min(window_size, rwnd, cwnd); rwnd is a fixed 64
- **Milestone:** 3
- **Question:** The assignment has a `window_size` in the input file, an `rwnd` "limited to
  64 packets" (section 12), and a congestion window. How do they combine?
- **Options:** use only window_size; use only the congestion window; the minimum of all.
- **Decision:** `allowed = max(1, min(window_size, rwnd, floor(cwnd)))`. `window_size` is
  the client's own sliding window. `rwnd` is the server's receive window: a constant 64,
  sent in every SYN-ACK and DATA-ACK. `cwnd` is the congestion window (from milestone 5).
  Since rwnd = 64, a `window_size` above 64 is rejected by the configuration.
- **Why:** section 12 writes `wnd = min(cwnd + dwnd, rwnd)`, and section 8 makes window_size
  the number of messages that may be sent. Taking the minimum respects all three. A
  constant rwnd is enough because the server buffers every in-window segment in memory.
- **Effect:** `client.py`, `allowed_window`; `server.py` (`RECEIVE_WINDOW_SEGMENTS`).
- **Checked by:** `tests/test_transfer.py`, `test_new_data_respects_the_window`.

### D-18: A segment is cut at its first transmission
- **Milestone:** 3
- **Question:** When is the file split into segments?
- **Options:** all at once before sending; one segment at a time, when it is first sent.
- **Decision:** lazily. `_cut_next_segment` takes `limit_for(next_seq)` bytes starting at
  `next_offset`, only when a new segment may be sent. The bytes of a segment never change
  after that.
- **Why:** with dynamic message size the allowed size changes during the transfer, so
  splitting in advance would use a stale limit (CLAUDE.md, requirement 5).
- **Effect:** `client.py`, `_send_new_segments`, `_cut_next_segment`.
- **Checked by:** `tests/test_transfer.py` (M0..M3, short last segment); milestone 4 dynamic size test.

### D-19: New data only while in_flight < allowed; in_flight counts every unacknowledged segment
- **Milestone:** 3
- **Question:** How is "the window" enforced, and what counts as in flight?
- **Options:** count only segments believed to be in the network; count every segment
  between send_base and next_seq.
- **Decision:** `in_flight = next_seq − send_base`, including segments that may have been
  lost (the sender cannot know). A new segment is cut and sent only while
  `in_flight < allowed`. Every DATA log event records `in_flight` (after the send) and
  `allowed_window`, so for every `reason: "new"` event `in_flight ≤ allowed_window` holds,
  which a log reader can check.
- **Why:** this is the standard sliding-window rule and the one CLAUDE.md requirement 14
  states. It also covers a window that shrank: nothing new is sent until in_flight drops.
- **Effect:** `client.py`, `in_flight`, `allowed_window`, `_send_new_segments`, `_transmit`.
- **Checked by:** `tests/test_transfer.py`, `test_new_data_respects_the_window`,
  `test_tiny_size_and_window` (window 1: in_flight is always 1).

### D-20: The receiver acknowledges every DATA, buffers out-of-order data, rejects oversize
- **Milestone:** 3
- **Question:** What does the server do with in-order, out-of-order, duplicate and too-large
  segments?
- **Options:** discard out-of-order segments (Go-Back-N); buffer them (Selective Repeat
  style); ACK only new data.
- **Decision:** buffer every segment within `ack+1 .. ack+64`; deliver contiguous runs; send
  a cumulative DATA-ACK for **every** DATA at once (duplicates and out-of-order included).
  A payload above the limit of its sequence number is not stored (`DATA_REJECTED`), but is
  still answered.
- **Why:** section 8 requires storing M2 while M1 is missing and acknowledging immediately.
  Acknowledging duplicates and out-of-order segments produces the duplicate ACKs that fast
  retransmit needs.
- **Effect:** `server.py`, `_handle_data`, `_deliver_in_order`.
- **Checked by:** `tests/test_receiver.py` (M0, M2, M2, M1, M0 → ACKs 0, 0, 0, 2, 2; ACK -1
  before M0; oversize rejected).

### D-21: Classification of DATA-ACKs at the client
- **Milestone:** 3
- **Question:** Section 8 asks to handle a duplicate ACK and an old ACK. What exactly are they?
- **Options:** see section 3.2.
- **Decision:** new if `ack ≥ send_base`, duplicate if `ack = send_base − 1`, old if smaller,
  invalid if `ack ≥ next_seq`. Each is logged as `ACK_RECEIVED` with `kind`. Old and
  invalid ACKs change nothing.
- **Why:** with cumulative ACKs, a value of `send_base − 1` means "the server received
  something, but still misses send_base": that is a duplicate. Anything below it was already
  overtaken by a newer ACK.
- **Effect:** `client.py`, `_handle_data_ack`.
- **Checked by:** `tests/test_transfer.py`; milestone 4 fast retransmit tests count duplicate ACKs.

### D-22: Delayed FIFO queue; the loop waits only until the next event
- **Milestone:** 4
- **Question:** How is a delay of `delay_ms ± 10 ms` applied without limiting the sender to
  one packet per delay?
- **Options:** `time.sleep` before each send; a thread per packet; a queue of
  (release time, datagram) drained by the main loop.
- **Decision:** a FIFO queue (`NetworkEmulator`). `submit` gives each surviving packet the
  release time `max(now + delay, previous release time)`. The main loop computes the time
  to the next event (first release time or timer deadline), waits in `select` at most that
  long, and sends everything due. DATA_QUEUED is logged at submit and DATA_SENT at `sendto`.
- **Why:** sleeping in the loop would allow one packet per delay whatever the window
  (CLAUDE.md rule 15). Threads would make the order and the logs nondeterministic. The `max`
  keeps the queue FIFO, because jitter must not reorder packets: reordering would cause false
  duplicate ACKs (rule 16).
- **Effect:** `rdt/emulation.py`, `submit`, `pop_due`; `client.py`, `_transfer_data`,
  `_seconds_until_next_event`, `_release_due_datagrams`.
- **Checked by:** `tests/test_emulation.py` (`test_fifo_release_times_never_decrease`);
  `tests/test_reliability.py` (`test_delay_pipelines_and_measures_rtt`: 8 packets queued
  within 20 ms, sent in the same order 40+ ms later).

### D-23: A dedicated random generator, always two draws per transmission
- **Milestone:** 4
- **Question:** How do both algorithms face the same losses, and how is a run repeated?
- **Options:** the global `random` module; a dedicated generator with a varying number
  of draws; a dedicated generator with a fixed number of draws.
- **Decision:** `random.Random(seed)` used only by the emulator. Every DATA transmission
  draws exactly two numbers, the loss draw and then the jitter, even when the packet is
  dropped and even when it is a controlled drop.
- **Why:** with a fixed number of draws per transmission, the n-th transmission always gets
  the same loss draw, whatever happened before. So the same seed and the same order of
  transmissions give the same decisions (CLAUDE.md rule 20, milestone 7 check).
- **Effect:** `rdt/emulation.py`, `NetworkEmulator.submit`.
- **Checked by:** `tests/test_emulation.py`, `test_same_seed_same_decisions`; milestone 7
  repeat test.

### D-24: Jitter amplitude is min(10 ms, delay_ms)
- **Milestone:** 4
- **Question:** Section 11.1 adds "a random jitter of ±10 ms". With `delay_ms` below 10 the
  delay could become negative, and with `delay_ms:0` there would still be a delay.
- **Options:** clamp negative delays to 0; scale the jitter down.
- **Decision:** the jitter is uniform in `±min(10, delay_ms)` ms. With the default 50 ms it
  is exactly ±10 ms. With `delay_ms:0` there is no delay at all.
- **Why:** clamping would pile many packets at exactly zero delay and skew the
  distribution. Scaling keeps the jitter symmetric and makes `delay_ms:0` mean "no delay",
  which the fast tests use.
- **Effect:** `rdt/emulation.py`, `NetworkEmulator.__init__`.
- **Checked by:** `tests/test_emulation.py`, `test_delay_range`, `test_zero_delay_is_immediate`.

### D-25: Controlled loss through `drop_segments`
- **Milestone:** 4
- **Question:** Section 9 asks for a controlled loss scenario. How are chosen segments
  dropped deterministically?
- **Options:** a test-only hook; a configuration key.
- **Decision:** the key `drop_segments:2,5,5` lists segment numbers. Each listing drops one
  transmission of that segment (5 listed twice: its first two transmissions). The drop goes
  through the same `DROPPED` path as random loss, before `sendto`.
- **Why:** the students must be able to record the controlled-loss PCAP with the real
  programs, so it has to be a configuration option. Using the same path as random loss
  means the log and the PCAP agree in both cases (CLAUDE.md rule 21).
- **Effect:** `rdt/config.py`, `parse_drop_segments`; `rdt/emulation.py`, `submit`.
- **Checked by:** `tests/test_reliability.py`, `ControlledLossTest`; `examples/controlled_loss.txt`.

### D-26: Timer policy: one fixed timer for send_base, moved with the window
- **Milestone:** 4
- **Question:** How long is the timeout, which segment does the timer cover, and what
  happens on expiry?
- **Options:** fixed timeout from the config, or an adaptive RTO (Jacobson/Karels); restart
  the timer from "now" when the window moves, or from the new oldest segment's send time;
  on expiry, resend all in-flight segments (Go-Back-N) or only the oldest.
- **Decision:**
  - The timeout is the configured `timeout` in seconds, fixed (no adaptive RTO, no backoff).
  - One timer for send_base. Deadline = that segment's last transmission time + timeout.
    It restarts after a retransmission of send_base and moves to the new send_base when a
    new ACK arrives (or stops when nothing is in flight).
  - On expiry, only send_base is retransmitted, and the client enters recovery
    (`recovery_point = next_seq − 1`). Each later partial ACK retransmits the next hole at once.
  - After `MAX_CONSECUTIVE_TIMEOUTS = 15` timeouts without a new ACK, the transfer fails.
- **Why:** the assignment gives `timeout` as an input value, so it is used as is. Section 9
  asks for a timer "for the oldest message", moved "to the next oldest" when the window
  advances, which is exactly the deadline rule. Retransmitting only the oldest is enough
  because the server buffers (CLAUDE.md rule 12). Entering recovery after a timeout avoids
  one full timeout per additional hole.
- **Effect:** `client.py`, `_restart_timer`, `_handle_timeout`, `_transmit`, `_handle_new_ack`.
- **Checked by:** `tests/test_reliability.py`, `TimerTest` (three timeouts one timeout
  apart; TIMER_SET after each retransmission; TIMER_SET for ack+1 after each new ACK),
  `test_last_segment_dropped`.

### D-27: Loss detection by three duplicate ACKs, NewReno-style recovery
- **Milestone:** 4
- **Question:** The assignment separates "packet loss" from "timeout" but does not say how
  loss is detected. What happens with several losses in one window?
- **Options:** timeout only; three duplicate ACKs; three duplicate ACKs with recovery.
- **Decision:** the third duplicate ACK in a row triggers fast retransmit of send_base and
  one congestion event (`LOSS_DETECTED`), and starts recovery up to the highest segment
  sent. During recovery, further duplicate ACKs cause no new event (`LOSS_IN_RECOVERY`), and
  a partial ACK retransmits the next missing segment at once (`reason: partial_ack`).
- **Why:** with timeouts only, CUBIC's β reduction would never run (CLAUDE.md rule 13).
  Recovery makes several losses of one window count as one congestion event. The
  partial-ACK retransmission repairs the second hole without waiting a full timeout.
- **Effect:** `client.py`, `_handle_duplicate_ack`, `_handle_new_ack`.
- **Checked by:** `tests/test_reliability.py`: first and middle segment dropped (fast
  retransmit, no timeout); segments 4 and 6 dropped in one window (one LOSS_DETECTED,
  second hole by partial ACK).

### D-28: RTT samples from queue entry, Karn's rule, no sample across a filled hole
- **Milestone:** 4
- **Question:** When is an RTT sample valid, and where is it measured from?
- **Options:** sample every new ACK; sample only clean ACKs.
- **Decision:** the sample is `now − first_sent` of segment `ack`, where `first_sent` is when
  the segment entered the delayed queue. It is taken only if **none** of the newly
  acknowledged segments was ever retransmitted. The value is logged as `rtt_ms` in
  `ACK_RECEIVED` (null when no sample was taken).
- **Why:** measuring from `sendto` would hide the emulated delay (CLAUDE.md rule 18). A
  retransmitted segment's ACK cannot be matched to one transmission (Karn). An ACK that
  jumps over a hole was delayed by the hole, not by the network. With a FIFO queue a hole is
  always filled by a retransmission, so one test covers both cases (rule 19). Wrong samples
  would corrupt Compound's RTT and BaseRTT.
- **Effect:** `client.py`, `_handle_new_ack`.
- **Checked by:** `tests/test_reliability.py`, `test_no_rtt_sample_from_retransmitted_segment`,
  `test_delay_pipelines_and_measures_rtt` (samples ≥ 35 ms with 50 ms delay).

### D-29: Copies still queued at the end are discarded
- **Milestone:** 4
- **Question:** When every segment is acknowledged, the delayed queue may still hold
  copies (for example a retransmission whose original was only late). Send them or not?
- **Options:** keep sending them before FIN; discard them.
- **Decision:** discard them and log `QUEUE_DISCARDED` with the count.
- **Why:** they carry nothing the server needs; sending them would only produce duplicates
  around the FIN.
- **Effect:** `client.py`, end of `_transfer_data`.
- **Checked by:** `tests/test_edge_cases.py`, `test_queued_copies_are_discarded_at_the_end`
  (added after the first review; before that this entry said "code review" only).

### D-30: Windows are floats, capped at 64, rounded down only by the client
- **Milestone:** 5
- **Question:** CUBIC's W(t) and Compound's increments are fractional. How is the window stored,
  and how many segments does it allow?
- **Options:** keep integer windows; keep floats and round when sending.
- **Decision:** `cwnd` (and `dwnd`) are floats. The allowed number of segments in flight is
  `max(1, min(window_size, rwnd, floor(window())))`. `cwnd` never goes below 1.0, and the
  total window never goes above 64 (the receive window).
- **Why:** rounding inside the algorithm would lose the small per-ACK growth of congestion
  avoidance (CLAUDE.md rule 23). Above 64 the window could never be used, but CUBIC's
  memory `Wmax` would remember an unreachable value and distort `K`.
- **Effect:** `client.py`, `allowed_window`; `rdt/congestion/base.py`, `_cap`.
- **Checked by:** `tests/test_cubic.py`, `test_window_never_below_one_or_above_cap`.

### D-31: CUBIC edge cases and how W(t) drives cwnd
- **Milestone:** 5
- **Question:** Section 11.2 defines W(t) after a loss, but not (a) what happens when
  congestion avoidance starts without any earlier loss (Wmax undefined), (b) how CUBIC
  resumes after a timeout, (c) whether cwnd jumps to W(t) or approaches it.
- **Options:** for (a), Wmax = ssthresh, or Wmax = 0 and K = 0. For (b), keep the old epoch,
  or start a new one when slow start ends. For (c), cwnd = W(t), or cwnd grows by
  (W(t) − cwnd)/cwnd per ACK as in Linux.
- **Decision:**
  - A new epoch starts at the first ACK in congestion avoidance (or at the loss itself).
    If `Wmax > cwnd`, the plateau is Wmax and `K = cbrt((Wmax − cwnd)/C)`. Otherwise
    (no loss yet) the plateau is the current cwnd and `K = 0`, so growth is convex from the
    start. This is the rule Linux CUBIC uses.
  - After a timeout: `Wmax = cwnd`, `ssthresh = β·cwnd`, `cwnd = 1`, epoch cleared. Slow start
    climbs to ssthresh, then a new epoch starts there with `K = cbrt((Wmax − ssthresh)/C)`,
    so the curve still aims at the window before the timeout.
  - In congestion avoidance each new ACK sets `cwnd = W(t)` directly (W(t) is non-decreasing
    in t, and W(0) = cwnd, so there is no jump).
  - Not implemented (not in the assignment): the TCP-friendly region and fast convergence.
- **Why:** these choices keep the assignment's formulas exact (after a loss, K is exactly
  the given formula) and give a window that is continuous at every phase change. Setting
  cwnd = W(t) directly is the simplest reading of "the target window is W(t)". The ACK clock
  updates it many times per RTT anyway.
- **Effect:** `rdt/congestion/cubic.py`, `start_epoch`, `on_ack`, `on_timeout`.
- **Checked by:** `tests/test_cubic.py`: `test_avoidance_without_earlier_loss`,
  `test_timeout`, `test_ack_follows_the_curve`, `test_w_of_t`.
- **Changed by D-37 and D-38 (milestone 7, final review).** The decision above is kept as
  written; three of its rules no longer hold exactly:
  - slow start adds at most 2 segments per ACK, not `newly_acked` (D-37);
  - a repeated timeout with the window still at 1 keeps `Wmax` and `ssthresh` (D-38);
  - a loss that leaves cwnd below ssthresh does not start the epoch at the loss; it starts
    at the first ACK of congestion avoidance (D-38).

### D-32: One interface for congestion control; when the client calls it
- **Milestone:** 5
- **Question:** How do CUBIC and Compound plug into the client without algorithm-specific
  code, and which events reach them?
- **Options:** if/else on the algorithm name in the client; an abstract base class.
- **Decision:** an abstract class `CongestionControl` with `window`, `on_ack`, `on_loss`,
  `on_timeout` and `state`, created by `congestion.create(cc)`. The client calls `on_ack` for
  every new ACK, partial ACKs during recovery included, with the RTT sample or None.
  `on_loss` is called once per congestion event (the third duplicate ACK outside recovery),
  and `on_timeout` on every timeout. Initial values for both: `cwnd = 2`, `ssthresh = 64`.
  Reductions never set ssthresh below 2.
- **Why:** CLAUDE.md asks for a small shared interface and no algorithm branches in the
  client. Calling `on_loss` once per recovery is what makes several losses in one window a
  single reduction.
- **Effect:** `rdt/congestion/base.py`, `rdt/congestion/__init__.py`; `client.py`,
  `_handle_new_ack`, `_handle_duplicate_ack`, `_handle_timeout`.
- **Checked by:** `tests/test_cubic.py`, `test_log_shows_all_phases`; `tests/test_reliability.py`
  (one LOSS_DETECTED for two losses in one window).

### D-33: Compound TCP constants (α, k, β, ζ, γ)
- **Milestone:** 6
- **Question:** Section 12 requires a `diff` threshold and an increase and decrease of
  `dwnd`, but gives no values. The literature (Tan et al. 2006, and the Windows
  implementation) uses α = 1/8, k = 0.75, β = 0.5, ζ = 1, γ = 30.
- **Options:** literature values; values adapted to this emulated network.
- **Decision:** α = 0.5, k = 0.75, β = 0.5, ζ = 1, **γ = 5 segments**.
- **Why:**
  - γ: RTT stays between about 40 and 60 ms and wnd ≤ 64, so
    `diff = wnd·(1 − BaseRTT/RTT)` cannot exceed about 21 and would never reach 30
    (CLAUDE.md rule 25). With 5, measured at 0.5% loss over 1000 segments, `diff` ranged
    from 0 to 8.4 and the delay-based step ran 38 increases and 13 decreases.
  - α: with α = 1/8 the increase `α·wnd^0.75 − 1` is zero for every wnd below 16, so `dwnd`
    would almost never grow at the small windows of this assignment. With α = 0.5 it is
    positive from wnd ≥ 3.
  - k, β, ζ: kept from the literature.
- **Effect:** `rdt/congestion/compound.py`, the `CTCP_*` constants.
- **Checked by:** `tests/test_compound.py`, `test_dwnd_grows_shrinks_and_resets` (a real
  transfer whose log has both `dwnd_increase` and `dwnd_decrease`, and dwnd = 0 after the
  timeout); the tuning run above.
- **Where the numbers above come from (added after the final review):** "diff from 0 to
  8.4, 38 increases and 13 decreases" were measured in **one** tuning run during
  milestone 6: a 1,000,000-byte file, segments of 1000 bytes, window 64, loss 0.005,
  delay 50 ms, timeout 0.3 s, seed 7. That run was made before D-37 and D-38 changed slow
  start and repeated timeouts, so it cannot be repeated with the current code.
- **Experiment: α = 1/8 against α = 0.5 (added after the final review).**
  - *Method:* two copies of the repository, identical except for the line
    `CTCP_ALPHA` in `rdt/congestion/compound.py` (checked with `diff -r`). Each copy ran
    `compare.py` with its defaults three times, one invocation after the other on the same
    Mac, never in parallel: a 2,000,000-byte file, segments of 1000 bytes (2000 segments),
    window 64, delay 50 ms, timeout 0.3 s, seed 7, loss 0.02 and 0.005. Every one of the
    24 transfers delivered an identical file, and the same-seed check passed in all 6
    invocations. "dwnd grew" counts `DWND_UPDATE` events with `dwnd > old_dwnd`.
  - *Results at loss 0.02* (49 segments dropped in every run):

    | Algorithm | α | Run | Time [s] | Throughput [KB/s] | Retransmissions | Timeouts | Avg window | dwnd grew / shrank | Max dwnd |
    |---|---|---|---|---|---|---|---|---|---|
    | Compound | 0.5 | 1 | 9.34 | 214.2 | 49 | 1 | 14.41 | 110 / 18 | 27.13 |
    | Compound | 0.5 | 2 | 9.78 | 204.6 | 49 | 2 | 14.01 | 113 / 18 | 24.14 |
    | Compound | 0.5 | 3 | 9.24 | 216.6 | 49 | 0 | 14.53 | 112 / 21 | 30.61 |
    | Compound | 1/8 | 1 | 14.89 | 134.3 | 49 | 4 | 9.11 | 4 / 2 | 0.13 |
    | Compound | 1/8 | 2 | 14.97 | 133.6 | 49 | 4 | 9.14 | 4 / 2 | 0.13 |
    | Compound | 1/8 | 3 | 14.94 | 133.9 | 49 | 4 | 9.12 | 2 / 0 | 0.05 |
    | CUBIC (6 runs) | – | 1–6 | 41.06 to 41.26 | 48.5 to 48.7 | 49 | 27 | 3.81 to 3.88 | – | – |

  - *Results at loss 0.005* (20 segments dropped in every run):

    | Algorithm | α | Run | Time [s] | Throughput [KB/s] | Retransmissions | Timeouts | Avg window | dwnd grew / shrank | Max dwnd |
    |---|---|---|---|---|---|---|---|---|---|
    | Compound | 0.5 | 1 | 6.48 | 308.8 | 20 | 0 | 19.44 | 68 / 25 | 21.75 |
    | Compound | 0.5 | 2 | 6.75 | 296.6 | 20 | 0 | 18.79 | 66 / 25 | 19.91 |
    | Compound | 0.5 | 3 | 7.04 | 284.5 | 20 | 0 | 18.09 | 68 / 27 | 18.87 |
    | Compound | 1/8 | 1 | 8.32 | 240.6 | 20 | 0 | 15.07 | 21 / 8 | 0.59 |
    | Compound | 1/8 | 2 | 8.32 | 240.5 | 20 | 0 | 15.09 | 22 / 8 | 0.45 |
    | Compound | 1/8 | 3 | 8.28 | 241.7 | 20 | 0 | 15.11 | 21 / 7 | 0.50 |
    | CUBIC (6 runs) | – | 1–6 | 13.14 to 13.25 | 151.0 to 152.3 | 20 | 0 | 9.93 to 10.01 | – | – |

  - *What it shows:*
    - With α = 1/8, dwnd stays below one segment (at most 0.59), as predicted above:
      the step `α·wnd^0.75 − 1` is zero below wnd 16. Of the roughly 205 `DWND_UPDATE`
      events per run at loss 0.02, 197 to 199 were "increases" with a step of 0. The log
      still names them `dwnd_increase` (the branch taken, `diff < γ`), with
      `old_dwnd == dwnd`. So the "dwnd steps: up" line of `compare.py` counts them; it
      is a count of decisions, not of real growth. With α = 0.5 every increase was real.
    - With α = 0.5 the delay-based part works: dwnd reaches 19 to 31 segments, and
      Compound needs less time than with α = 1/8: 37% less at loss 0.02 (mean 9.46 s
      against 14.93 s) and 19% less at loss 0.005 (mean 6.76 s against 8.31 s).
    - Compound with α = 1/8 is still much faster than CUBIC (14.9 s against 41.2 s at
      loss 0.02). With dwnd near 0, that difference comes from the loss-based part. A
      likely reason, from the formulas (not measured separately): after a reduction at a
      small window, CUBIC needs `K = cube_root(Wmax·(1 − β)/C)` seconds to return to
      `Wmax` (1.55 s, about 31 RTTs, for Wmax = 5), while Compound's Reno-style cwnd
      grows by about one segment per RTT. Real CUBIC has a "TCP-friendly" region for
      exactly this case; this implementation follows section 11.2, which does not ask
      for it (D-31).
    - Run-to-run variation: CUBIC repeats the same events every time (49 / 27 at 0.02,
      20 / 0 at 0.005); only its time moves, by at most 0.2 s. Compound with α = 0.5 varies
      more (0 to 2 timeouts; 9.24 to 9.78 s and 6.48 to 7.04 s), because its dwnd follows
      measured RTTs, which differ slightly between runs. The order of transmissions then
      differs, so the same loss decisions hit different segments.
  - *Decision kept:* α = 0.5 stays the default. With α = 1/8 the delay-based component,
    which is the point of section 12, has almost no effect in this network.

### D-34: Compound details: Reno cwnd, dwnd once per RTT and only in avoidance
- **Milestone:** 6
- **Question:** How does the loss-based part grow, how often does dwnd change, and what
  happens to dwnd in slow start and on loss?
- **Options:** dwnd on every ACK, or once per RTT. dwnd also in slow start, or only in
  avoidance. On loss, reset dwnd, or halve the total window.
- **Decision:**
  - `cwnd` is Reno: slow start +1 per ACKed segment, then `+newly_acked/wnd`. Dividing
    by the total window is the literature's choice: together the two parts grow by
    about one segment per RTT plus the dwnd step.
  - The dwnd step runs on the first new ACK at least one RTT (latest sample) after the
    previous step, and only in congestion avoidance. In slow start cwnd already doubles
    each RTT.
  - Loss halves the total window (cwnd halved, dwnd takes the rest of the half). A timeout
    sets cwnd = 1 and dwnd = 0, and restarts the once-per-RTT clock (section 12: "reset
    dwnd … return temporarily to more conservative behavior").
  - RTT samples come from the client under Karn's rule. BaseRTT is never reset during a
    transfer (a transfer here lasts seconds, so no route change is expected).
- **Why:** this follows the Compound TCP paper. One step per RTT means `diff` is measured
  for a window that was actually in flight, instead of reacting many times to one queue.
- **Effect:** `rdt/congestion/compound.py`: `on_ack`, `_round_trip_passed`, `_update_dwnd`,
  `on_loss`, `on_timeout`.
- **Checked by:** `tests/test_compound.py`: `test_dwnd_once_per_rtt`,
  `test_dwnd_frozen_in_slow_start`, `test_loss_halves_both`, `test_timeout_resets_dwnd`.

### D-35: Comparison setup
- **Milestone:** 7
- **Question:** Which file and conditions make the CUBIC and Compound comparison fair and
  meaningful, and how is "same conditions" verified?
- **Options:** a small text file at the section 10 values; a large file with window 64 at
  two loss levels.
- **Decision:**
  - Conditions: a 2,000,000-byte pseudo-random file (fixed content seed), segments of
    1000 bytes (2000 segments), `window_size:64`, `timeout:0.3`, `delay_ms:50`, `seed:7`.
  - Loss levels: `loss_prob` 0.02 (the default) and 0.005.
  - Process: each algorithm runs as real server and client processes on a free port.
    Only `cc` differs between the two configs of one loss level.
  - Same conditions: `compare.py` checks that every transmission index present in both
    runs got the same loss decision.
  - Output: metrics from the client's `TRANSFER_END`. The window series comes from
    `CWND_INIT` and `CWND_CHANGE`. "Average window" is time-weighted over the data phase.
- **Why:**
  - The window: with window 4 the congestion window has no visible effect (rule 22).
  - The two loss levels: at 2% loss timeouts dominate (rule 26), and 0.5% shows the
    algorithms' normal behavior.
  - The file: 2000 segments give hundreds of round trips. Binary content also checks
    byte-exact transfer.
  - The timeout: 0.3 s is a few RTTs (about 40–70 ms). The protocol has no adaptive RTO
    (D-26), so a larger timeout would only stretch every timeout-recovered loss.
- **Effect:** `compare.py`; `examples/cubic_compare.txt` and `examples/compound_compare.txt`
  for manual runs.
- **Checked by:** `python compare.py`, where all four files arrive intact and both same-seed
  checks print PASS; `tests/test_compare.py`.

### D-36: CUBIC without a TCP-friendly region regrows slowly at small windows (observed)
- **Milestone:** 7
- **Question:** In the comparison at 2% loss, CUBIC averaged 3.85 segments and had 27
  timeouts, against Compound's 15.4 segments and 1 timeout. Is this a bug?
- **Options:** add Linux CUBIC's TCP-friendly region; keep the section 11.2 algorithm
  and explain the result.
- **Decision:** keep the section 11.2 algorithm (D-31). No TCP-friendly region.
- **Why:**
  - The log shows the expected mechanism, not a bug. W(t) grows with wall-clock time:
    after a loss at Wmax = 3.6 (typical in that run), K = cbrt(3.6·0.3/0.4) ≈ 1.39 s, while one RTT is about 50 ms.
    So CUBIC needs about 28 RTTs to return to Wmax. Reno (Compound's cwnd) adds one
    segment per RTT, and dwnd adds more while queues are short.
  - With windows of 2–4 segments, three duplicate ACKs are often impossible, so losses
    end in timeouts (rule 26). Each timeout sets cwnd = 1, which keeps the window small.
  - Real CUBIC adds the TCP-friendly region for exactly this short-RTT case. The
    assignment does not ask for it, and CLAUDE.md forbids extra algorithms.
  - At 0.5% loss both runs had 0 timeouts. Compound still finished in half the time
    (6.35 s against 13.25 s), mainly through dwnd.
- **Effect:** none in code. This explains the comparison results.
- **Checked by:** `results/window_loss_0.02.png` and `results/loss_0.02/cubic/client.jsonl`
  (41 `CUBIC_EPOCH_START` events; with Wmax at 2.0–3.9 segments, K was 0.4–1.4 s, up to
  about 28 RTTs; the shorter K values are epochs starting at ssthresh after a timeout).

### D-37: Slow start grows by at most 2 segments per ACK (Appropriate Byte Counting)
- **Milestone:** 7 (found in the final code review)
- **Question:** After a timeout, the retransmission fills a hole and one cumulative ACK
  may acknowledge dozens of segments. Should slow start add all of them to cwnd?
- **Options:** `cwnd += newly_acked`; `cwnd += min(newly_acked, 2)` (RFC 3465, L = 2).
- **Decision:** at most 2 segments per ACK in slow start, for both algorithms
  (`CongestionControl.slow_start_increase`).
- **Why:** with the unlimited rule, one ACK lifted cwnd from 1 straight to ssthresh. A
  timeout then had no real "return to cwnd = 1" (section 11.2), and the sender burst
  dozens of segments at once. The limit keeps slow start's normal doubling per RTT,
  because ACKs normally cover 1–2 segments each.
- **Effect:** `rdt/congestion/base.py`, `slow_start_increase` and `SLOW_START_ACK_LIMIT`;
  `on_ack` in `cubic.py` and `compound.py`.
- **Checked by:** `test_slow_start_growth_per_ack_is_limited` in `tests/test_cubic.py`
  and `tests/test_compound.py`.

### D-38: Repeated timeouts and losses at tiny windows (refines D-31 and D-34)
- **Milestone:** 7 (found in the final code review)
- **Question:**
  - (a) When the same loss times out again (cwnd is still 1), should Wmax and ssthresh be
    reduced again?
  - (b) CUBIC: if a loss at cwnd < 2.86 leaves cwnd below the minimum ssthresh of 2, the
    sender is back in slow start. When does the W(t) epoch start?
- **Options:**
  - For (a): reduce on every timeout; reduce only on the first timeout without progress.
  - For (b): start the epoch at the loss anyway; start it when avoidance starts.
- **Decision:**
  - (a) A timeout while the window is already 1 (`is_backed_off`) keeps Wmax and ssthresh.
    Only cwnd is set to 1 again (it already is), and Compound's dwnd stays 0. This matches
    Linux, which does not recompute ssthresh for repeated timeouts of the same data.
  - (b) In that case, CUBIC clears the epoch. A new one starts on the first ACK in
    congestion avoidance, as D-31 says.
- **Why:**
  - (a) Without this, a cascade of timeouts set Wmax = 1 and ssthresh = 2. That erased
    the memory of the window before the congestion, so K and the plateau became
    meaningless. A window of 1 that has not grown means no ACK arrived, so this is the
    same congestion event, not a new one.
  - (b) Otherwise, when slow start ended, `t` was measured from an old loss.
- **Effect:** `rdt/congestion/base.py`, `is_backed_off`; `cubic.py`, `on_loss` and `on_timeout`;
  `compound.py`, `on_timeout`.
- **Checked by:** `test_repeated_timeout_keeps_w_max_and_ssthresh`,
  `test_loss_into_slow_start_starts_no_epoch` (`tests/test_cubic.py`), and
  `test_repeated_timeout_keeps_ssthresh` (`tests/test_compound.py`).

### D-39: Code review findings not acted on
- **Milestone:** 7
- **Question:** The final review also flagged four further points. Do they need changes?
- **Decision and why:**
  - *A partial ACK after a timeout might retransmit a segment that is only delayed.* It
    cannot: the delayed queue is FIFO (D-22), and every segment queued before the
    retransmission is released before it. So when the retransmission's ACK arrives,
    every earlier copy has already reached the server, and a partial ACK means a real
    hole.
  - *An ACK that jumps over a filled hole gives an inflated RTT.* Without reordering
    (FIFO), a hole is filled only by a retransmission. The acknowledged range then
    contains a retransmitted segment, and Karn's rule already discards the sample (D-28).
  - *The server ignores a FIN that arrives before all data.* The client sends FIN only
    after every segment is acknowledged, so this cannot happen in a correct run.
  - *A SYN-ACK with `limit_from_seq` other than 0.* The server always sends 0 in a
    SYN-ACK (D-11), so this is unreachable.
  - Also fixed in the same review: the client's `sendto` now survives a Windows
    `ConnectionResetError` (`client.py`, `_sendto`).
- **Effect:** none, except `_sendto`.
- **Checked by:** reasoning above; `tests/test_reliability.py` (partial ACK test).

### D-40: Numbers and graphs can be rebuilt from saved logs (`compare.py --from-logs`)
- **Milestone:** 7 (after the final review)
- **Question:** Can the five metrics and the window graphs be produced again from the saved
  logs (for example the logs of a recorded run), without running the transfer again?
- **Options:** a separate analysis script; a flag in `compare.py` that skips the transfers.
- **Decision:** a `--from-logs` flag. It reads `<output-dir>/loss_<p>/<algorithm>/client.jsonl`
  for every loss level and algorithm, and then uses the same `analyse`, table, same-seed
  check, graph and `summary.json` code as a normal run. No test file is created.
  Whether the file is intact is checked by hashing the saved file in `received/` against
  the `sha256` the client logged in TRANSFER_END. If `received/` was not kept, the server's
  own check from the FIN-ACK (`server_hash_ok`) is used.
- **Why:** every metric already comes only from the client log (`analyse` never looked at
  the running processes), so the smallest change was to skip the transfer step. One code
  path for both modes means the rebuilt numbers cannot drift from the original ones.
- **Effect:** `compare.py`: `parse_arguments`, new `analyse_saved_run`,
  `compare_loss_level`, `main`.
- **Checked by:** `tests/test_compare.py`, `test_rebuilds_numbers_from_saved_logs` (two
  saved runs give exit code 0 and a `summary.json` with both; a corrupted received file
  then gives exit code 1). Also run by hand on `results/`: the rebuilt table matched the
  table of the original run digit for digit.

### D-41: A larger, shared file for the CUBIC and Compound recordings
- **Milestone:** 7 (after the final review)
- **Question:** `cubic_compare.txt` and `compound_compare.txt` sent `input.txt`: 7,500 bytes
  at 100 bytes per segment, only 75 segments. That is a few round trips, too few to show
  slow start, avoidance and several reductions in a recording.
- **Options:** a bigger segment count with the same file (smaller `maximum_msg_size`); a
  bigger file.
- **Decision:** a new `examples/large.txt`, `input.txt` repeated 14 times (105,000 bytes,
  1050 segments at 100 bytes; SHA-256 `c4666150…38b0b1`). Both configs point at it and
  differ only in `cc`. Everything else is unchanged (window 64, timeout 0.3, loss 0.005,
  delay 50, seed 7).
- **Why:** the user asked for at least 500 segments and the same file for both runs. A
  plain-text file built from the existing example stays readable in Wireshark, and is
  deterministic, so anyone can rebuild it. Keeping segment size 100 keeps each frame small.
- **Effect:** `examples/large.txt`, `examples/cubic_compare.txt`, `examples/compound_compare.txt`.
- **Checked by:** both configs run end to end (results in `RECORDING_GUIDE.md`, "what you
  should see").
