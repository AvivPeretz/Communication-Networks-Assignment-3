# CLAUDE.md: Assignment 3, Part 1

You are the sole engineer implementing Part 1 of this assignment: a reliable transfer protocol over UDP, CUBIC, and the Compound TCP bonus.

The full assignment, translated to English, is imported here. Read it before writing code:

@ASSIGNMENT.md

If this file and `ASSIGNMENT.md` disagree about what the course requires, `ASSIGNMENT.md` wins.

## 1. Scope

**Build:** everything in sections 3 to 13 of `ASSIGNMENT.md`, including the bonus.

**Do not build:**
- Anything for the dashboard (sections 14 and 15). It lives in another repository. Your only duty to it is a packet format and logs it can read later (section 6 below).
- Submission files: the PDF or any draft of its text, screenshots, the ZIP, `README.md`, and the PCAP recordings to submit. The students prepare these.
- Features the assignment does not ask for: no GUI, encryption, parallel clients, extra algorithms or CLI frameworks. If a mechanism is needed to make a requirement work, it is in scope. Log why.

`protocol.md`, example input files, tests and the comparison script are part of the implementation, so do create them. Everything a run generates (logs, received files, graphs, trial captures) goes in folders listed in `.gitignore`.

## 2. Working autonomously

- Work from start to finish without waiting for the students. Do not ask questions, offer options or stop for approval between milestones. They review everything together after the bonus is done.
- When something is ambiguous, choose the reading closest to the assignment's text, then the simplest one. Log the decision and continue.
- If something cannot be done on this machine (for example, capturing needs admin rights), log it, do the rest, and report it at the end.
- Commit locally after each milestone, with a short English message. **Do not push.** The course forbids publishing solutions online, so the students decide when and where to push.
- Never write personal data, ID numbers or keys into any file.

## 3. Language and dependencies

- Python 3.11+. Client, server and algorithms use the standard library only. `matplotlib` is allowed only in the comparison script, listed in `requirements.txt`.
- The code must run on macOS, Linux and Windows. On Windows, a UDP socket can raise `ConnectionResetError` when the other side is not listening. On macOS, a UDP datagram is limited to 9216 bytes by default. Validate `maximum_msg_size` with this in mind, counting the encoded packet and not only the payload.
- `client.py` and `server.py` sit at the repository root. Keep separate modules for the packet format, configuration, network emulation, congestion control and logging. CUBIC and Compound share one small interface, so the client has no algorithm-specific branches.

## 4. Code documentation (40% of the grade)

The students must be able to explain every line in an oral defense. All code, comments, docstrings, output, logs and commits are in **English only**.

- Every module starts with a docstring: its responsibility and how it fits in the system.
- Every function has type hints and a docstring with: what it does, **How it works** (short numbered steps), and an explanation of any non-trivial **Python syntax** it uses, such as `struct`, `select`, dataclasses, comprehensions, `with`, generators or lambdas.
- Inline comments explain *why*, or the transport-layer idea behind a line. Do not restate the code.
- Name the TCP concept wherever one is implemented ("cumulative ACK", "fast retransmit", "slow start").
- Prefer plain code over clever code. Named constants, no magic numbers.

Not enough:

```python
def is_new_ack(ack, base):
    # check ack
    return ack >= base
```

Expected:

```python
def is_new_ack(ack_number: int, send_base: int) -> bool:
    """Return True if this ACK acknowledges data that was still unacknowledged.

    How it works:
    1. ACKs are cumulative: ACK 5 means "segments 0 to 5 all arrived".
    2. send_base is the oldest unacknowledged segment, so any ACK at or above it is new.
       An ACK of send_base - 1 is a duplicate, and anything lower is an old ACK.

    Syntax: "-> bool" is a type hint. Python does not enforce it. It tells the reader what
    the function returns.
    """
    return ack_number >= send_base
```

## 5. Technical requirements that are easy to get wrong

These are binding. Each one is a known way for this assignment to look correct and still be wrong.

**Configuration**
1. Accept the exact format of section 10, including the quotes around the path and the spaces in `dynamic message size`. Add `loss_prob`, `delay_ms` and `seed`. Also support entering the values interactively. Reject invalid values with a clear message.
2. The default `loss_prob` is 0.02, so a "no loss" example file must state `loss_prob:0` explicitly.
3. The maximum message size belongs to the **server**. The client learns it from the server through the protocol, never from its own configuration.

**Data**
4. Split the file as **bytes**, not characters, so that Hebrew text and binary files survive. "Message size" means payload bytes.
5. Cut a segment only when it is first sent, because the allowed size can change during the transfer.
6. With dynamic size, a smaller limit can arrive while larger segments are still unacknowledged. Define in the protocol exactly which limit applies to each sequence number, so that a retransmission never breaks the rule and the server can always reassemble. One option: the server announces the new limit together with the first sequence number it applies to.
7. The server saves the received file, and the program verifies it is identical to the source with a hash.

**Handshake and closing**
8. Handle the loss of each of the three handshake messages, with a retry limit. If the final ACK is lost, the server must still recover when DATA arrives. A duplicate SYN must not reset an active transfer.
9. The assignment does not define closing, but the server must know when the data ends. Define an end-of-transfer exchange that also survives a lost message.

**ACKs and timer**
10. The ACK number is the **highest contiguous sequence number received**, not the next expected one. Define the value used before segment 0 arrives.
11. The server acknowledges every DATA message immediately, including duplicates and out-of-order ones.
12. There is one timer, for the oldest unacknowledged segment. Test that it restarts after a retransmission and moves when the window advances. On timeout, retransmit the oldest segment only, since the server buffers out-of-order data.
13. The assignment separates "packet loss" from "timeout". Detect loss by **three duplicate ACKs** (fast retransmit). Without it, CUBIC's `β` reduction would never happen. Several losses in one window count as **one** congestion event.
14. New data is allowed only while segments in flight are fewer than `min(window_size, rwnd, congestion window)`. After a reduction, in-flight data may legitimately exceed the window. Then send no new data until it drops below.

**Network emulation**
15. Never sleep inside the send loop. That limits the sender to one packet per delay, whatever the window is. Use a delayed send queue holding many packets at once, while ACKs and the timer are still processed.
16. The queue is **FIFO**: jitter must not reorder packets. A packet's release time is at least that of the packet before it. Otherwise jitter creates false duplicate ACKs and needless retransmissions.
17. Loss and delay apply to every DATA transmission, including retransmissions, and to nothing else.
18. Measure the RTT and start the timer from the moment the packet **enters** the delayed queue. The delay is applied before `send`, so measuring from the socket call would give microseconds.
19. Take no RTT sample from a retransmitted segment (Karn's rule), or from an ACK that jumped forward because a hole was filled. Both would corrupt `RTT` and `BaseRTT`.
20. Use a dedicated random generator for the emulation, seeded from `seed`, so that both algorithms face the same conditions and a run can be repeated.
21. Provide a deterministic way to drop chosen segments, for the controlled loss scenario. It uses the same `DROPPED` path as random loss.

**Congestion control**
22. With `window_size:4` the congestion window has no visible effect. Comparison configurations need `window_size:64`.
23. Keep `cwnd` as a float and round down only when deciding how many segments to send. The allowed window is never below 1.
24. Define CUBIC's behavior when congestion avoidance starts with no earlier loss, and when it resumes after a timeout.
25. The Compound literature uses a `diff` threshold of 30 packets. Here RTT stays between about 40 and 60 ms and the window is at most 64, so `diff` can reach only about 21 and would never cross it. Choose a much smaller threshold and confirm in the log that `dwnd` both grows and shrinks.
26. At the default 2% loss, CUBIC's average window is only a few packets. Three duplicate ACKs are then often impossible and timeouts dominate the run. This is expected behavior, not a bug. Provide a default-loss comparison and also a lower-loss one (around 0.005), so that the difference between the algorithms is visible. Choose a file large enough for many round trips.

## 6. Logs and packets (contract with the future dashboard)

- A reader with only the PCAP must be able to get, for every packet: type, sequence number, ACK number and payload size. JSON is recommended, since it is readable in Wireshark. If you use it, encode the payload safely (for example base64).
- Client and server each write a JSON Lines log, one event per line. Every event has an **epoch timestamp**, comparable with the PCAP, and an event name.
- Log at least: handshake steps, packet queued, packet sent, `DROPPED`, retransmission and its reason, ACK received (new, duplicate, old), timeout, message size update, and transfer end with a summary.
- "Queued" and "sent" are separate events with separate times. "Sent" is the one that matches the PCAP.
- Every DATA event records the sequence number, attempt number, segments in flight and allowed window. This lets the dashboard check "did the client exceed the window".
- Every window change records the time, old value, new value, cause, and the sequence or ACK number. Compound also records `RTT`, `BaseRTT`, `diff`, `cwnd` and `dwnd`.

## 7. `protocol.md`

Write it as you go, in English. It contains:

1. The packet format: every message type, every field, its type and meaning, and one example of each.
2. The connection: handshake, transfer, closing, and what happens when each message is lost.
3. The rules: ACK meaning, windows, timer, retransmission, dynamic size, congestion control, emulation.
4. The log format.
5. Exact commands to run the server, the client, the tests and the comparison.
6. **Decision log:** every decision you made on your own, from the first milestone to the end of the bonus. Add each entry when you decide, not at the end.

Decision log entry format:

```markdown
### D-07: Fast retransmit after three duplicate ACKs
- **Milestone:** 4
- **Question:** The assignment separates "packet loss" from "timeout" but does not say how loss is detected.
- **Options:** timeout only; three duplicate ACKs.
- **Decision:** three duplicate ACKs, as in TCP.
- **Why:** with timeouts only, CUBIC's β reduction would never run.
- **Effect:** `client.py`, function `handle_duplicate_ack`.
- **Checked by:** the controlled loss test.
```

Log at least: packet format, where the size limit is sent, dynamic size policy, closing, handshake retries, relation between `window_size` and `rwnd`, timer policy, loss detection, delayed queue model, use of the random generator, CUBIC edge cases, and every Compound constant. If you change a decision, keep the old entry and mark it as replaced.

## 8. Milestones

Finish each one, run its check, update `protocol.md` and commit before starting the next.

| # | Build | Check |
|---|---|---|
| 1 | Configuration, packet format, logging | Example file parses; bad values are rejected; every packet type survives encode and decode |
| 2 | Handshake, size limit, closing | Works normally and when each control message is lost once |
| 3 | Segmentation, sliding window, cumulative ACK, reassembly | 80 bytes at size 20 gives M0 to M3; tiny size and window; empty file; Hebrew text; binary file |
| 4 | Timer, retransmission, fast retransmit, dynamic size, emulation | Controlled drops of a first, middle and last segment, and of the same segment twice; output hash always matches |
| 5 | CUBIC | Unit tests of `K`, `W(t)`, reduction and timeout; the log shows slow start, avoidance and reductions |
| 6 | Bonus: Compound | `dwnd` grows and shrinks in the log; a timeout resets it |
| 7 | Comparison script: runs both algorithms on the same file and conditions, prints the five metrics of section 13, draws the window graphs | Both files arrive intact; repeating a run with the same seed gives the same loss decisions for the same order of transmissions |

If a check fails, find the cause and fix it. Never weaken a check to make it pass.

## 9. When you finish

Go over sections 4 to 13 of `ASSIGNMENT.md` line by line and confirm that each requirement is met by code you actually ran. Then report to the students, in chat only:

- What works, and the results of the checks.
- The comparison numbers for both loss levels, exactly as measured.
- The decisions most worth reviewing, by their number in the log.
- Anything unfinished, uncertain or not tested. State it plainly.
