#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

"""Stress reproducer for frontend MUX creation before session accept.

An error notified for a frontend quic_conn between quic_sock_accept_conn()
and session_accept_fd() used to call conn_create_mux(). The connection has
no session yet, so conn_complete_session() dereferenced conn->owner == NULL.

A first connection retrieves a NEW_TOKEN and a TLS session ticket. Each
following connection resumes with these, sends a resumed ClientHello with
early_data, then a CONNECTION_CLOSE in an Initial packet. When the listener
runs on several threads, the connection may be queued for accept on another
thread when the close is parsed.

This is a stress reproducer: it relies on the accept queue not having run
yet. A successful run does not prove that the bug is absent.

Prints "READY", "PREPARED", then "RESULT OK" or "RESULT <reason>".
"""

import argparse
import hashlib
import hmac
import os
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "qclient"))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from qclient import QClient, ext, tls_hs, tp_encode
from qcrypto import hkdf_extract, hkdf_label, initial_keys, varint

H = hashlib.sha256
ZERO = b"\x00" * 32
TP_INITIAL_SCID = 0x0f


class TicketClient(QClient):
    """QClient which records NEW_TOKEN frames."""

    def __init__(self, addr, timeout=1.0):
        super().__init__(addr, timeout)
        self.new_token = None

    def on_frames(self, space, frames):
        for t, info in frames:
            if t == 0x07:
                self.new_token = info
        super().on_frames(space, frames)


def crypto_frame(offset, data):
    return b"\x06" + varint(offset) + varint(len(data)) + data


def transport_params(scid):
    return tp_encode([
        (TP_INITIAL_SCID, scid),
        (0x01, varint(30000)),
        (0x03, varint(1500)),
        (0x04, varint(1 << 20)),
        (0x05, varint(1 << 18)),
        (0x06, varint(1 << 18)),
        (0x07, varint(1 << 18)),
        (0x08, varint(100)),
        (0x09, varint(100)),
    ])


def client_hello_psk(pub, scid, psk, ticket, age_add):
    """Build a resumed ClientHello with pre_shared_key and early_data."""
    sni = b"localhost"
    alpn = b"h3"
    prefix = (ext(0, struct.pack(">HBH", len(sni) + 3, 0, len(sni)) + sni) +
              ext(10, b"\x00\x02\x00\x1d") +
              ext(13, b"\x00\x08\x04\x03\x08\x04\x04\x01\x05\x03") +
              ext(16, struct.pack(">HB", len(alpn) + 1, len(alpn)) + alpn) +
              ext(43, b"\x02\x03\x04") +
              ext(51, struct.pack(">HHH", 36, 0x1d, 32) + pub) +
              ext(0x39, transport_params(scid)) +
              ext(45, b"\x01\x01") +
              ext(42, b""))
    identity = (struct.pack(">H", len(ticket)) + ticket +
                struct.pack(">I", age_add & 0xffffffff))
    identities = struct.pack(">H", len(identity)) + identity
    # pre_shared_key must be the last extension (RFC 8446 4.2.11).
    psk_header = struct.pack(">HH", 41, len(identities) + 2 + 1 + 32)
    binders = struct.pack(">H", 1 + 32) + b"\x20" + ZERO
    exts = prefix + psk_header + identities + binders
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" +
            b"\x00\x02\x13\x01" + b"\x01\x00" +
            struct.pack(">H", len(exts)) + exts)
    full = tls_hs(1, body)

    # The binder covers the ClientHello up to the binders vector, whose
    # length and placeholder are not hashed (RFC 8446 4.2.11.2).
    truncated = full[:len(full) - 32 - 3]
    early_secret = hkdf_extract(ZERO, psk)
    binder_key = hkdf_label(early_secret, b"res binder", H(b"").digest(), 32)
    finished_key = hkdf_label(binder_key, b"finished", b"", 32)
    binder = hmac.new(finished_key, H(truncated).digest(), H).digest()
    return full[:-32] + binder


def parse_session_ticket(buf):
    """Return the first NewSessionTicket found in <buf>."""
    i = 0
    while i + 4 <= len(buf):
        msg_type = buf[i]
        msg_len = struct.unpack(">I", b"\x00" + buf[i + 1:i + 4])[0]
        if i + 4 + msg_len > len(buf):
            return None
        if msg_type == 4:
            body = buf[i + 4:i + 4 + msg_len]
            if len(body) < 9:
                return None
            age_add = struct.unpack(">I", body[4:8])[0]
            nonce_len = body[8]
            nonce = body[9:9 + nonce_len]
            p = 9 + nonce_len
            if p + 2 > len(body):
                return None
            ticket_len = struct.unpack(">H", body[p:p + 2])[0]
            ticket = body[p + 2:p + 2 + ticket_len]
            p += 2 + ticket_len
            if p + 2 > len(body):
                return None
            ext_len = struct.unpack(">H", body[p:p + 2])[0]
            exts = body[p + 2:p + 2 + ext_len]
            early = 0
            q = 0
            while q + 4 <= len(exts):
                ext_type, ext_len = struct.unpack(">HH", exts[q:q + 4])
                q += 4
                if q + ext_len > len(exts):
                    break
                if ext_type == 42 and ext_len == 4:
                    early = struct.unpack(">I", exts[q:q + 4])[0]
                q += ext_len
            return {"age_add": age_add, "nonce": nonce,
                    "ticket": ticket, "early": early}
        i += 4 + msg_len
    return None


def resumption_master(c):
    """Derive the resumption_master_secret of a completed handshake."""
    finished_key = hkdf_label(c.c_hs, b"finished", b"", 32)
    verify_data = hmac.new(finished_key, c.th_sfin, H).digest()
    client_finished = tls_hs(20, verify_data)
    transcript = c.transcript + client_finished
    return hkdf_label(c.master, b"res master", H(transcript).digest(), 32)


def prepare(addr, port):
    """Create the initial connection, return its ticket and token."""
    c = TicketClient((addr, port), timeout=2.0)
    if not c.handshake(wait=2.0):
        raise RuntimeError("initial handshake failed events=%r" % (c.events,))

    master = resumption_master(c)
    deadline = time.monotonic() + 2.0
    ticket = None
    while time.monotonic() < deadline:
        c.recv_all(0.2, until=lambda: c.new_token is not None and
                   parse_session_ticket(c.crypto_stream(3)) is not None)
        ticket = parse_session_ticket(c.crypto_stream(3))
        if ticket is not None and c.new_token is not None:
            break
    if ticket is None:
        raise RuntimeError("no session ticket events=%r" % (c.events,))
    if c.new_token is None:
        raise RuntimeError("no NEW_TOKEN events=%r" % (c.events,))
    if not ticket["early"]:
        raise RuntimeError("ticket has no early_data extension")

    psk = hkdf_label(master, b"resumption", ticket["nonce"], 32)
    return c, psk, ticket, c.new_token


def attempt(addr, token, psk, ticket, delay):
    c = QClient(addr, timeout=None)
    try:
        c.dcid = os.urandom(8)
        c.scid = os.urandom(8)
        c.ck_init, c.sk_init = initial_keys(c.dcid)
        c.pn[0] = 0

        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)
        ch = client_hello_psk(pub, c.scid, psk, ticket["ticket"],
                              ticket["age_add"])
        c.send_long(0, crypto_frame(0, ch), pad_to=1200,
                    token=token, dcid=c.dcid)
        if delay:
            time.sleep(delay)
        # CONNECTION_CLOSE, error code 0, frame type 0, empty reason.
        c.send_long(0, b"\x1c" + varint(0) + varint(0) + varint(0),
                    pad_to=1200)
    finally:
        c.sock.close()


def worker(addr, token, psk, ticket, count, errors, lock, attempts):
    delays = (0.0, 0.0005, 0.001, 0.002, 0.005)
    for i in range(count):
        try:
            attempt(addr, token, psk, ticket, delays[i % len(delays)])
        except OSError as e:
            with lock:
                errors.append("%s: %s" % (type(e).__name__, e))
            return
        with lock:
            attempts[0] += 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--attempts", type=int, default=500)
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    print("READY", flush=True)
    try:
        initial, psk, ticket, token = prepare(args.addr, args.port)
    except Exception as e:
        print("RESULT preparation failed: %s" % e, flush=True)
        return 0

    print("PREPARED", flush=True)

    errors = []
    lock = threading.Lock()
    attempts = [0]
    threads = []
    per_worker, extra = divmod(args.attempts, args.workers)
    for i in range(args.workers):
        count = per_worker + (1 if i < extra else 0)
        t = threading.Thread(target=worker,
                             args=((args.addr, args.port), token, psk, ticket,
                                   count, errors, lock, attempts),
                             daemon=True)
        threads.append(t)
        t.start()
    for t in threads:
        t.join()

    initial.sock.close()

    if errors:
        print("RESULT %s after %d attempts" % (errors[0], attempts[0]),
              flush=True)
    else:
        print("RESULT OK (%d attempts)" % attempts[0], flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
