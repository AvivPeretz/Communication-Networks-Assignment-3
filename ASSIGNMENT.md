# Assignment 3: The Transport Layer (Communication Networks, 2026-2027)

English translation of the course's Hebrew assignment PDF. This file is the reference for **what the course requires**. Instructions on **how to work** in this repository are in `CLAUDE.md`.

## How this assignment is split

| Part | Sections in this file | Where it is built |
|---|---|---|
| **Part 1: protocol, congestion control and bonus** | 3 to 13 | This repository |
| **Part 2: Dashboard Version 3** | 14 and 15 | A separate repository (`Communication-Networks-Assignment-1`), later |
| **Submission material** | 1, 2, 16, 17 and 18 | Prepared by the students, at the end |

The split is the students' own. Sections 1 to 18 translate the assignment. Text marked **[Note]** is not in the original and explains an unclear point in the PDF.

---

## 1. Submission rules

The assignment is submitted in pairs, unless stated otherwise, as a ZIP file named with the students' ID numbers, in the Moodle submission box. Late submission is possible for up to 4 days, with 5 points deducted per day.

Submit: code files, pcap files, and a PDF containing screenshots with explanations. For every step in which you performed an action, take a screenshot and explain how you reached the conclusion. Screenshots without an explanation will not be accepted.

1. Submit by the date shown in the Moodle submission box.
2. Submit all assignment files (code, traffic recordings, PDF with explanations) compressed into one ZIP. File name: the submitters' ID numbers separated by an underscore, for example `123456789_987654321.zip`.
3. Submission is only through the course Moodle, not by email.
4. Follow code design rules: clear output, comments in the code, meaningful variable names. **Code that only runs and works can receive at most 60 points.** The other 40 points are given for explanations, clarity and code readability.
5. You may submit as many times as you like. Each new submission overwrites the previous one.
6. The work is the pair's own. Getting help from people outside the course is forbidden. For help, contact the course staff in office hours or ask in the forum.
7. Passing code between students is forbidden, and so is uploading solutions (full or partial) to the internet, forums or chat groups.
8. Copying leads to a grade of 0 in all course assignments and a report to the disciplinary committee.

> **Important:** treat this document as the specification of the system. The staff cannot list every possible edge case in advance. If there is a reasonable situation your code may run into, you are expected to handle it sensibly.

## 2. Use of AI tools

AI tools may be used for understanding, planning, writing pieces of code and checking ideas. Responsibility for the result stays with the students. Sometimes the assignment itself directs you to use AI, so it is then a component to implement and test, not only a helper. Whenever you use an AI tool:

- Attach the main prompts you used to the submission document.
- Do not settle for the tool's answer. Check it against the run, the PCAP, the documentation or another test.
- You must be able to explain every piece of code and every conclusion you submit.
- Do not upload API keys, passwords or personal information.

---

# Part 1: Protocol, congestion control and bonus

## 3. Goal

Implement a reliable, ordered transfer protocol based on the central ideas of TCP: handshake, splitting data into segments, sliding window, ACK and timeout. Then compare CUBIC with Compound. Finally, Dashboard Version 3 reads the PCAP and checks whether the actual behavior matches what you defined.

> **Important:** the goal is to understand the logic of the transport layer. You are not replacing the existing TCP. You are building your own version in the application layer, on top of **UDP**.

## 4. Client and server expectations

- Write a Client and a Server according to the requirements.
- The code must support input from the user and also from a text file.
- Every message you define must keep a fixed and clear format. If you use JSON, document the fields in `protocol.md`.

## 5. Opening the connection

Before any data transfer, perform a three-way handshake:

1. The client sends `SYN`.
2. The server returns `SYN/ACK`.
3. The client returns `ACK`, and only then does data transfer begin.

Also handle the case where one of the handshake messages does not arrive in time.

## 6. Maximum message size

After the connection is established, the client must know the maximum size the server is willing to receive in one Data message.

- The value can come from the user or from the input file.
- If Dynamic Message Size is enabled, the server may update the size in its ACK messages.
- The client must respect the updated size and must not send a message larger than allowed.

## 7. Splitting the message

Suppose the server allows messages of 20 bytes and the file contains 80 bytes. The client then splits the data into segments M0, M1, M2 and M3. Every segment has a sequence number.

- The implementation must also work when the maximum size is very small relative to the file.
- At the end of the transfer, the server must be able to reassemble the data exactly in order.
- Check that the received result is identical to the source, not only that the number of packets looks right.

## 8. Sliding window and ACKs

The client may send several messages without waiting for an ACK after each one. The window determines how many messages may be sent.

- The server sends an ACK immediately after receiving a message.
- The ACK states the highest **contiguous** sequence number received.
- If M0 arrived and then M2, but M1 is missing, the server cannot acknowledge M2 as a complete sequence. It stores M2 and keeps acknowledging only up to M0.
- As soon as M1 arrives, the server can advance the ACK to include M2 as well.
- The client advances the window only according to ACKs it received.
- Also handle a duplicate message, a duplicate ACK and an old ACK.

## 9. Timeout and retransmission

The client has a timer for the oldest message that has not been acknowledged yet.

- When the timer expires, perform a retransmission.
- After a retransmission, restart the timer correctly.
- When an ACK advances the window, move the timer to the next oldest unacknowledged message.
- Create a controlled loss scenario, to verify that the mechanism really works and not only under perfect conditions.

## 10. Input file

The system must support an input file with a structure similar to this:

```text
message:"./input.txt"
maximum_msg_size:400
window_size:4
timeout:5
dynamic message size:False
cc:cubic
```

> **Important:** the values may be small. Do not assume that the whole file fits in one message or in one window. The implementation must keep advancing according to the ACKs until all the data has been sent.

## 11. Congestion control (10 points)

A congestion control mechanism is added to the system. At run time the user chooses whether to work with CUBIC or with the bonus, Compound TCP. The purpose of congestion control is to limit the amount of data that may be sent and has not yet been acknowledged, according to the state of the network. For this, keep a congestion window, or equivalent variables, according to the chosen algorithm.

### 11.1 Emulating loss and delay

On loopback the RTT is tens of microseconds and there is no packet loss at all, so the system emulates network conditions in a defined way. Three parameters are added to the input file:

| Parameter | Meaning | Default | Range |
|---|---|---|---|
| `loss_prob` | Loss probability of each DATA packet | 0.02 | 0 to 0.1 |
| `delay_ms` | Delay added to each packet before it is sent, with a random jitter of ±10 ms | 50 ms | not stated |
| `seed` | See the note | not stated | not stated |

**[Note]** The PDF says "three parameters" but its list ends after `delay_ms`. The third is understood to be `seed`, because the next paragraphs require both algorithms to run with the same `loss_prob`, `delay_ms` and `seed`.

Both the loss and the delay are performed **on the sender side, before the call to `send`**:

- For each DATA packet, the sender draws a number in the range [0, 1).
- If the number is smaller than `loss_prob`, the packet is not sent at all, but it is recorded in the log as `DROPPED` with its sequence number.
- Otherwise, the packet is delayed by `delay_ms` plus the jitter, and only then sent.

Dropping at the sender and not at the receiver is deliberate. A packet dropped in the receiver's code would still appear in the PCAP, and the PCAP and the log would contradict each other. When the loss happens before sending, the packet does not appear in the PCAP, and both sources describe the same reality.

The dashboard relies on the **log** as the source of truth for loss events, and on the **PCAP** for independent verification of what actually crossed the network. The two algorithms, CUBIC and (bonus) Compound, run with the same `loss_prob`, `delay_ms` and `seed`, so that they are compared under identical network conditions.

**Note on Compound TCP (from the assignment):** a constant delay is not enough to activate the delay-based component, because then the RTT equals baseRTT and `diff` stays zero. The jitter, and the accumulation of packets in the delayed send queue, are what raise the RTT above baseRTT and let `dwnd` respond.

**Alternative (from the assignment):** on Linux the emulation can be moved to the operating system with the command below, where the `rate` parameter creates a real queue. In that case the loss happens outside the code and the packet appears in the PCAP on the sender side only. This must be stated in the document.

```bash
tc qdisc add dev lo root netem delay 50ms 10ms loss 2% rate 1mbit
```

### 11.2 CUBIC

In CUBIC the send window changes mainly according to the time that has passed since the last congestion event. Unlike algorithms in which the window grows linearly, CUBIC uses a cubic function (x³).

Keep at least these variables:

| Variable | Meaning |
|---|---|
| `cwnd` | Current congestion window size. Example initial size: 2 packets |
| `Wmax` | Window size before the last congestion event |
| `t` | Time passed since the last congestion event |
| `C` | Constant that sets the growth rate of the cubic function. `C = 0.4` may be used |
| `β` | Factor by which the window is reduced after congestion is detected. `β = 0.7` may be used |

There is also **slow start**. Define an arbitrarily high initial `ssthresh`, so that it goes down only when packets are lost and no ceiling is reached for no reason (say 64 packets).

In **congestion avoidance**, the target window is:

```text
W(t) = C * (t - K)^3 + Wmax
```

`K` is the time at which the window is expected to return to `Wmax`:

```text
K = cube_root(Wmax * (1 - β) / C)
```

After a packet loss is detected, save the window size before the reduction in `Wmax`, and reduce the window using β:

```text
cwnd = β * cwnd        (for β = 0.7: cwnd = 0.7 * cwnd)
```

So after congestion is detected the window shrinks to 70% of its previous size. The cubic function then grows the window towards `Wmax`. The closer the window is to `Wmax`, the more moderate the growth. If no further congestion event happens, the window passes `Wmax` and starts growing again at an increasing rate.

A **timeout** is a significant indication of congestion and returns the sender to a more conservative state (`cwnd = 1`).

## 12. Bonus: Compound TCP

Compound TCP combines two ways of detecting congestion:

1. Loss-based detection.
2. Delay-based detection, using changes in the RTT.

Two components are kept:

- `cwnd`: the loss-based component.
- `dwnd`: the delay-based component.

The total send window is:

```text
wnd = cwnd + dwnd
```

If there is also a receiver window, use the formula below. `rwnd` is the size of the receive window. Limit it to 64 packets, to keep it reasonable.

```text
wnd = min(cwnd + dwnd, rwnd)
```

The `cwnd` component behaves like a regular congestion window. The `dwnd` component allows the sending rate to increase when the network seems free, and to decrease when queueing starts to build up, even if no packet has been lost yet.

To estimate the state of the network, keep:

- `BaseRTT`: the lowest round-trip time measured so far. It estimates the network transit time when there is almost no load or queueing.
- `RTT`: the round-trip time measured for the last packet, that is, the time from sending the packet until receiving its ACK.

The larger the current RTT is relative to BaseRTT, the more packets can be assumed to be waiting in queues. Estimate the load with:

```text
Expected = wnd / BaseRTT
Actual   = wnd / RTT
diff     = (Expected - Actual) * BaseRTT
```

- When `diff` is small, assume there is no significant queueing, so `dwnd` may be increased.
- When `diff` passes a defined threshold, decrease `dwnd`, even if no packet has been lost yet.
- On a timeout, reset `dwnd` or reduce it significantly, and return temporarily to more conservative behavior.

## 13. Implementation and comparison requirements

- Keep the variables required for the chosen algorithm.
- Update the window following an ACK, a packet loss or a timeout, according to the algorithm.
- Log **every** window change. Each record includes at least: time, previous value, new value, the event that caused the change, and the relevant sequence number or ACK.
- For Compound TCP, also save the RTT values, and `cwnd` and `dwnd` separately.
- Run CUBIC and Compound TCP under conditions as identical as possible: same file, same network conditions, same loss and delay parameters. Otherwise a fair comparison is impossible.
- Compare the algorithms by: total transfer time, throughput, number of retransmissions, number of timeouts, and the development of the send window over time.
- Show a graph of the window size over time for each algorithm.
- In addition to the graph, explain the behavior you see: where the window grows, where it shrinks, which event caused it, and how CUBIC's behavior differs from Compound TCP's.

Presenting only graphs or numbers is not enough. The results must be connected to how the two congestion control mechanisms work.

---

# Part 2: Dashboard Version 3 (separate repository, not built here)

## 14. Dashboard extension

Extend Dashboard Version 2 so that it does not only show features, but also reconstructs the message flow from the PCAP.

- For each message show: timestamp, message type, sequence number, ACK, size and frame, when the information exists.
- Mark retransmissions, duplicate messages, duplicate ACKs and gaps in the sequence.
- If some information is not directly in the PCAP but is in the program's log, the log may be used, but the event must be linked to the matching time or packet.

## 15. Automatic check of the implementation

One of the dashboard's roles is to tell you whether the run looks correct according to the specification. For each check show `PASS`, `WARNING` or `FAIL`, and a short explanation.

- Do the sequence numbers advance as they should?
- Did the client send more than the window allows?
- Did a timeout lead to a retransmission as required?

When a check fails, show the frame or event that made the system decide there is a problem. The goal is that the dashboard also helps you debug the protocol.

---

# Submission material (prepared by the students)

## 16. Recordings to submit

- A correct run without deliberate loss.
- A run with controlled loss that leads to a retransmission.
- A CUBIC run.
- **(Bonus)** A Compound run under conditions as identical as possible to the CUBIC run.
- Recommended: also a run with a small maximum message size and a small window, to verify that the logic is really correct.

## 17. What to submit

- Full code of the client, the server and all helper files.
- `README`, `protocol.md` and an example input file.
- PCAP or PCAPNG files of the scenarios.
- Log files used for the analysis, if any.
- Dashboard Version 3 code.
- A PDF with an explanation of the implementation, test scenarios, CUBIC and Compound graphs, the automatic check results and AI documentation.

## 18. The submission document (PDF)

The PDF should be a document that can be read from start to end and makes clear what you did. Do not attach a collection of images without context.

- For every screenshot, write what is seen and why it is relevant.
- When you draw a conclusion from Wireshark, state which frame or field you used, when relevant.
- If something did not work exactly as expected, write what happened and how you investigated it. There is no need to hide faults.
- At the end of the document, attach the main prompts and every significant external source you used.
