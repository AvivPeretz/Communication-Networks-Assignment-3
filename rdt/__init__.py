"""Reliable data transfer (rdt) over UDP: the shared building blocks.

The package holds everything that the client (``client.py``) and the server
(``server.py``) have in common:

- ``packet``: the wire format of every message (JSON inside one UDP datagram).
- ``config``: reading and validating the input file or interactive answers.
- ``logger``: the JSON Lines event log that both programs write.
- ``size_schedule``: which maximum message size applies to which sequence number.
- ``emulation``: sender-side loss and delay of DATA packets (a delayed FIFO queue).
- ``congestion``: the congestion control algorithms (CUBIC and Compound TCP).
"""
