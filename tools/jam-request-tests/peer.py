"""Loopback-only QUIC and WebTransport transports for the same recording JAM peer."""

import argparse
import asyncio
from collections import deque
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import threading
import time

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, WebTransportStreamDataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from vectors import fixture, frame, header_hash, hexstr


def encode_id(prefix, key):
    bits = int.from_bytes(key, "little")
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    return prefix + "".join(alphabet[(bits >> shift) & 31] for shift in range(0, 256, 5))


def test_certificate(webtransport):
    if webtransport:
        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_numbers()
        identity = encode_id("o" if public.y & 1 else "v", public.x.to_bytes(32, "big"))
        period = int(time.time()) // 864000
        start = datetime.fromtimestamp(period * 864000, tz=timezone.utc)
        serial, signer = period, ed25519.Ed25519PrivateKey.generate()
        before, after = start - timedelta(days=1), start + timedelta(days=11)
    else:
        key = ed25519.Ed25519PrivateKey.generate()
        identity = encode_id("e", key.public_key().public_bytes_raw())
        serial, signer = x509.random_serial_number(), key
        now = datetime.now(timezone.utc)
        before, after = now - timedelta(minutes=5), now + timedelta(hours=1)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, identity)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(before).not_valid_after(after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(identity)]), critical=False)
            .sign(signer, algorithm=None))
    if webtransport:
        # PolkaJam's deterministic per-key certificate fingerprint; TLS proves key possession.
        der = cert.public_bytes(serialization.Encoding.DER)
        cert = x509.load_der_x509_certificate(der[:-64] + bytes(64))
    return key, cert, identity


class RecordingPeer:
    def __init__(self, version, journal=None):
        self.spec, self.hello, self.cases = fixture(version)
        self.genesis = header_hash(bytes.fromhex(self.spec["genesis_header"]))
        self.pending = deque(case for case in self.cases if case.wire is not None)
        self.started, self.records, self.errors = [], [], []
        self.handshakes, self.journal = 0, journal
        self.publish()

    def publish(self):
        if self.journal:
            data = dict(started=self.started, records=self.records, handshakes=self.handshakes, errors=self.errors)
            tmp = self.journal.with_suffix(".partial")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            tmp.replace(self.journal)

    def finish(self):
        if self.pending or self.errors or len(self.started) != len(self.records):
            raise AssertionError(f"unserved {[x.name for x in self.pending]}, errors {self.errors}")

    async def start(self, webtransport):
        key, cert, identity = test_certificate(webtransport)
        config = QuicConfiguration(
            is_client=False, private_key=key, certificate=cert,
            alpn_protocols=H3_ALPN if webtransport else ["jamnp-s/1/" + self.genesis[:4].hex()],
            max_datagram_frame_size=65536 if webtransport else None,
        )
        self.server = await serve("127.0.0.1", 0, configuration=config,
                                  create_protocol=lambda *a, **k: Transport(*a, peer=self, web=webtransport, **k))
        self.port = self.server._transport.get_extra_info("sockname")[1]
        self.identity, self.key = identity, key


class Transport(QuicConnectionProtocol):
    def __init__(self, *args, peer, web, **kwargs):
        super().__init__(*args, **kwargs)
        self.peer, self.web = peer, web
        self.http = None
        self.sessions, self.up0, self.buffers = set(), set(), {}

    def quic_event_received(self, event):
        if not self.web:
            if isinstance(event, StreamDataReceived):
                self.receive(event.stream_id, event.data, event.end_stream)
            return
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic, enable_webtransport=True)
        if not self.http:
            return
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived):
                headers = dict(item.headers)
                ok = (headers.get(b":method"), headers.get(b":protocol"), headers.get(b":path")) == (
                    b"CONNECT", b"webtransport", b"/")
                if ok:
                    self.sessions.add(item.stream_id)
                self.http.send_headers(item.stream_id, [
                    (b":status", b"200" if ok else b"404"), (b"sec-webtransport-http3-draft", b"draft02"),
                ], end_stream=not ok)
            elif isinstance(item, WebTransportStreamDataReceived) and item.session_id in self.sessions:
                self.receive(item.stream_id, item.data, item.stream_ended)

    def receive(self, stream, data, fin):
        if stream in self.up0:
            return
        buf = self.buffers.setdefault(stream, bytearray())
        if not buf and data and data[0] != 0:
            # Record a CE opening even when its initiator never finishes sending a request.
            self.peer.started.append(data[0])
            self.peer.publish()
        # Permit only enough input for the scripted CE or the small UP0 handshake.
        max_request = max(1024, len(self.peer.pending[0].wire) if self.peer.pending else 0)
        if len(buf) + len(data) > max_request:
            self.fail(stream, "oversized fixture request")
            return
        buf.extend(data)
        if not fin and (len(buf) < 5 or buf[0] != 0 or len(buf) != 5 + int.from_bytes(buf[1:5], "little")):
            return
        del self.buffers[stream]
        if buf and buf[0] == 0:
            if len(buf) < 42 or fin:
                self.fail(stream, "invalid UP0 opening")
                return
            self.up0.add(stream)
            self.peer.handshakes += 1
            self.peer.publish()
            self._quic.send_stream_data(stream, frame(self.peer.hello))
            return
        actual = bytes(buf)
        self.peer.records.append(hexstr(actual))
        expected = self.peer.pending.popleft() if self.peer.pending else None
        if expected is None or actual != expected.wire:
            name = expected.name if expected else "no more requests"
            self.fail(stream, f"unexpected stream {actual.hex()} while expecting {name}")
            return
        self.peer.publish()
        if expected.stall:
            return
        if expected.response is None:
            self.reset(stream)
            return
        # Split the length prefix across two distinct network writes on each viable reply.
        reply = expected.response
        self._quic.send_stream_data(stream, reply[:2])
        self.transmit()
        def finish():
            if self._quic._close_event is None:
                self._quic.send_stream_data(stream, reply[2:], end_stream=True)
                self.transmit()
        asyncio.get_running_loop().call_later(0.008, finish)

    def reset(self, stream):
        self._quic.reset_stream(stream, error_code=0x52E4A40FA8DB if self.web else 6)

    def fail(self, stream, message):
        self.peer.errors.append(message)
        self.peer.publish()
        self.reset(stream)


async def browser_peer(args):
    peer = RecordingPeer(args.profile, args.journal)
    await peer.start(True)
    try:
        spec = dict(peer.spec, announcement_only=True, pin_bootnode=True,
                    bootnodes_p256=[f"{peer.identity}@127.0.0.1:{peer.port}"])
        data = dict(port=peer.port, chainSpec=spec, cases=[x.public() for x in peer.cases])
        tmp = args.ready.with_suffix(".partial")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        tmp.replace(args.ready)
        stopped = asyncio.Event()
        loop = asyncio.get_running_loop()
        def wait_for_owner():
            sys.stdin.buffer.read()
            loop.call_soon_threadsafe(stopped.set)
        threading.Thread(target=wait_for_owner, daemon=True).start()
        await stopped.wait()
    finally:
        peer.server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=["0.8.0", "0.8.1"])
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    asyncio.run(browser_peer(parser.parse_args()))
