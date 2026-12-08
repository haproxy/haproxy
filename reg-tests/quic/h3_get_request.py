#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

"""Minimal QUIC/TLS 1.3 + HTTP/3 GET over the qclient helper.

Performs one handshake and one request, then checks the response body.
The client does not depend on the TLS stack used by the server: it also
works against listeners enabled through USE_QUIC_OPENSSL_COMPAT.
Prints "RESULT OK" on success, "RESULT <reason>" otherwise.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "qclient"))

from qclient import QClient

BODY = b"H3_OK"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--port", type=int, required=True)
    args = ap.parse_args()

    c = QClient((args.addr, args.port), timeout=1.0)
    print("READY", flush=True)

    if not c.handshake(wait=2.0):
        print("RESULT handshake failed events=%r closed=%r"
              % (c.events, c.closed), flush=True)
        return

    c.h3_setup()
    data, fin = c.request(0, path=b"/", wait=2.0)
    if BODY not in data:
        print("RESULT body not received (fin=%r len=%d data=%r)"
              % (fin, len(data), data[:80]), flush=True)
        return
    if not fin:
        print("RESULT response stream not terminated", flush=True)
        return

    print("RESULT OK", flush=True)


if __name__ == "__main__":
    main()
