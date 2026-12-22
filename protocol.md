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

*(Filled in at milestone 2.)*

---

## 3. The rules

*(Filled in at milestones 3 to 6.)*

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
