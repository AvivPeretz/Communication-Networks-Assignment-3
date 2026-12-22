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

*(Filled in at milestone 4.)*

### 3.5 Loss detection

*(Filled in at milestone 4.)*

### 3.6 Dynamic message size

*(Filled in at milestone 4.)*

### 3.7 Network emulation

*(Filled in at milestone 4.)*

### 3.8 Congestion control

*(Filled in at milestones 5 and 6.)*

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

*(The list of events is completed as each milestone adds events.)*

---

## 5. How to run

*(Filled in as the programs are written.)*

Tests:

```bash
python -m unittest discover -s tests -t . -v
```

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
