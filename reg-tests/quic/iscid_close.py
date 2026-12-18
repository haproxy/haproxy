#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

"""Check the CONNECTION_CLOSE sent on an initial_source_connection_id mismatch.

RFC 9000 18.2 requires a connection error of type TRANSPORT_PARAMETER_ERROR
when the initial_source_connection_id transport parameter does not match the
Source Connection ID of the first Initial packet.  Before the fix, such a
connection was killed without any packet sent to the peer.

Prints "READY", then "RESULT OK" (or "RESULT <reason>").
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "qclient"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from qclient import QClient, client_hello, tp_encode
from qcrypto import varint

TP_INITIAL_SCID = 0x0f
ERR_TRANSPORT_PARAMETER_ERROR = 0x08


class QClientDbg(QClient):
    """Client which records the received datagrams for diagnostics."""

    def __init__(self, addr, timeout):
        super().__init__(addr, timeout)
        self.raw = []

    def on_datagram(self, d):
        self.raw.append(d)
        super().on_datagram(d)


def crypto_frame(offset, data):
    return b"\x06" + varint(offset) + varint(len(data)) + data


def transport_params(iscid):
    return [
        (TP_INITIAL_SCID, iscid),
        (0x01, varint(30000)),
        (0x03, varint(1500)),
        (0x04, varint(1 << 20)),
        (0x05, varint(1 << 18)),
        (0x06, varint(1 << 18)),
        (0x07, varint(1 << 18)),
        (0x08, varint(100)),
        (0x09, varint(100)),
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--port", type=int, required=True)
    args = ap.parse_args()

    print("READY", flush=True)

    c = QClientDbg((args.addr, args.port), timeout=2.0)
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)
    # ISCID which does not match the SCID carried in the ClientHello.
    wrong_iscid = bytes(b ^ 0xff for b in c.scid)
    ch = client_hello(pub, c.scid, tp=tp_encode(transport_params(wrong_iscid)))

    # Retransmit the ClientHello until the close is received: it may be
    # emitted at the next connection wakeup after the handshake returned.
    for _ in range(4):
        c.send_long(0, crypto_frame(0, ch), pad_to=1200, dcid=c.dcid)
        c.recv_all(wait=0.5, until=lambda: c.closed is not None)
        if c.closed is not None:
            break

    if c.closed is None:
        print("RESULT no CONNECTION_CLOSE received", flush=True)
        print("client DCID %s SCID %s, ClientHello %d bytes"
              % (c.dcid.hex(), c.scid.hex(), len(ch)), flush=True)
        print("%d datagram(s) received" % len(c.raw), flush=True)
        for d in c.raw:
            print("  %d bytes: %s" % (len(d), d[:24].hex()), flush=True)
        print("events: %r" % (c.events,), flush=True)
        return 0
    err, _reason = c.closed
    if err != ERR_TRANSPORT_PARAMETER_ERROR:
        print("RESULT error code 0x%x, expected 0x%x"
              % (err, ERR_TRANSPORT_PARAMETER_ERROR), flush=True)
        print("events: %r" % (c.events,), flush=True)
        return 0

    print("RESULT OK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
