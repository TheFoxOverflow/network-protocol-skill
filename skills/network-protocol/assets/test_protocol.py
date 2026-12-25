#!/usr/bin/env python3
"""Test suite for framed_protocol.py.

Runs under pytest (`pytest test_protocol.py`) and also standalone with no dependencies
(`python3 test_protocol.py`) via the runner at the bottom; the TLS tests are skipped if
`cryptography` is missing. The tests deliberately *provoke* the failures that naive framing
code hides (testing §2): byte-at-a-time chunking, several frames in one buffer, oversized
lengths, arbitrary garbage, short reads and writes, truncated frames, peers that stall or
trickle, and full loopback round-trips including version negotiation, shedding and drain.
"""

from __future__ import annotations

import contextlib
import os
import random
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

import framed_protocol as fp
from framed_protocol import (
    Connection,
    ConnectionClosed,
    Frame,
    FrameReader,
    FramingError,
    HandshakeError,
    MsgType,
    PayloadTooLarge,
    ProtocolTimeout,
    ReservedBitsError,
    Server,
    ServerConfig,
    connect,
    echo_handler,
    encode_frame,
)


# --------------------------------------------------------------------------------------
# Small helper so the file needs no pytest import to run.
# --------------------------------------------------------------------------------------
@contextlib.contextmanager
def expect(exc_type):
    try:
        yield
    except exc_type:
        return
    raise AssertionError(f"expected {exc_type.__name__} to be raised")


# ======================================================================================
# Framing: the core correctness properties
# ======================================================================================
def test_round_trip():
    r = FrameReader()
    r.feed(encode_frame(MsgType.DATA, b"hello world"))
    frames = list(r.read_frames())
    assert len(frames) == 1
    assert frames[0] == Frame(int(MsgType.DATA), 0, b"hello world")


def test_one_byte_at_a_time():
    # The test naive "one recv == one message" code fails (§1.1).
    r = FrameReader()
    out = []
    for b in encode_frame(MsgType.DATA, b"split me"):
        r.feed(bytes([b]))
        out.extend(r.read_frames())
    assert [f.payload for f in out] == [b"split me"]


def test_two_messages_in_one_buffer():
    r = FrameReader()
    r.feed(encode_frame(MsgType.DATA, b"a") + encode_frame(MsgType.PING, b""))
    out = list(r.read_frames())
    assert [f.payload for f in out] == [b"a", b""]
    assert [f.msg_type for f in out] == [int(MsgType.DATA), int(MsgType.PING)]


def test_message_split_across_two_feeds():
    blob = encode_frame(MsgType.DATA, b"abcdefghij")
    cut = 7
    r = FrameReader()
    r.feed(blob[:cut])
    assert list(r.read_frames()) == []          # nothing complete yet
    r.feed(blob[cut:])
    assert [f.payload for f in r.read_frames()] == [b"abcdefghij"]


def test_zero_length_payload():
    r = FrameReader()
    r.feed(encode_frame(MsgType.PING, b""))
    assert list(r.read_frames())[0].payload == b""


def test_many_frames_streamed_in_random_chunks():
    payloads = [bytes([i]) * (i * 3) for i in range(40)]
    blob = b"".join(encode_frame(MsgType.DATA, p) for p in payloads)
    rng = random.Random(1234)
    r = FrameReader()
    out = []
    i = 0
    while i < len(blob):
        step = rng.randint(1, 50)
        r.feed(blob[i:i + step])
        out.extend(r.read_frames())
        i += step
    assert [f.payload for f in out] == payloads


# ======================================================================================
# Bounds and rejection of hostile input
# ======================================================================================
def test_oversized_length_rejected_before_body():
    r = FrameReader()
    # Just the header, claiming a body one byte over the cap. Must reject immediately,
    # before waiting for or allocating the body (§4.1).
    r.feed(fp.HEADER.pack(fp.MAGIC, fp.PROTOCOL_VERSION, MsgType.DATA, 0, fp.MAX_PAYLOAD + 1))
    with expect(PayloadTooLarge):
        list(r.read_frames())


def test_bad_magic_rejected():
    r = FrameReader()
    r.feed(fp.HEADER.pack(b"XXXX", fp.PROTOCOL_VERSION, MsgType.DATA, 0, 0))
    with expect(FramingError):
        list(r.read_frames())


def test_reserved_flags_rejected():
    r = FrameReader()
    r.feed(fp.HEADER.pack(fp.MAGIC, fp.PROTOCOL_VERSION, MsgType.DATA, 0x0001, 0))
    with expect(ReservedBitsError):
        list(r.read_frames())


def test_version_is_enforced_once_negotiated():
    frame = encode_frame(MsgType.DATA, b"x", version=2)
    r = FrameReader()
    r.feed(frame)
    assert len(list(r.read_frames())) == 1      # before negotiation HELLO must stay readable
    r.version = 1
    r.feed(frame)
    with expect(FramingError):
        list(r.read_frames())


def test_feed_backstop_overflow():
    # A caller that feeds far past the ceiling without draining is stopped (§9.1).
    r = FrameReader(max_payload=1024)
    with expect(PayloadTooLarge):
        r.feed(b"\x00" * (fp.HEADER.size + 1024 + fp.RECV_CHUNK + 1))


def test_encode_rejects_oversized_payload():
    with expect(PayloadTooLarge):
        encode_frame(MsgType.DATA, b"\x00" * (fp.MAX_PAYLOAD + 1))


# ======================================================================================
# Golden wire-format vectors — pin the byte layout so it can't change silently (§3, testing §3)
# ======================================================================================
def test_golden_vectors():
    # magic 4E5052 4F = "NPRO", version 01, type 03 (DATA), flags 0000, length 00000005,
    # payload "hello".
    expected = bytes.fromhex("4e50524f0103000000000005") + b"hello"
    assert encode_frame(MsgType.DATA, b"hello") == expected

    # Empty PING: type 04, length 0.
    expected_ping = bytes.fromhex("4e50524f0104000000000000")
    assert encode_frame(MsgType.PING, b"") == expected_ping


# ======================================================================================
# Property / fuzz: arbitrary bytes must never crash the parser with an unexpected
# exception — only the declared protocol errors are allowed (testing §4-5).
# ======================================================================================
def test_arbitrary_bytes_never_crash():
    rng = random.Random(99)
    for _ in range(2000):
        n = rng.randint(0, 64)
        data = bytes(rng.getrandbits(8) for _ in range(n))
        r = FrameReader(max_payload=4096)
        try:
            r.feed(data)
            list(r.read_frames())
        except (FramingError, PayloadTooLarge, ReservedBitsError):
            pass                                # acceptable, declared failures
        # any other exception propagates and fails the test


def test_round_trip_property_random_frames():
    rng = random.Random(7)
    types = [MsgType.DATA, MsgType.PING, MsgType.PONG, MsgType.HELLO]
    for _ in range(500):
        mt = rng.choice(types)
        payload = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 300)))
        r = FrameReader()
        r.feed(encode_frame(mt, payload))
        frames = list(r.read_frames())
        assert len(frames) == 1
        assert frames[0].msg_type == int(mt)
        assert frames[0].payload == payload


# ======================================================================================
# Fault injection: a socket that dribbles bytes a few at a time must still assemble whole
# frames correctly (§2.1, testing §6).
# ======================================================================================
class DribbleSocket:
    """A fake socket that returns at most `step` bytes per recv and records sends."""

    def __init__(self, inbound: bytes, step: int = 3):
        self._in = inbound
        self._pos = 0
        self._step = step
        self.sent = bytearray()

    def settimeout(self, _t):   # noqa: D401 - fake
        pass

    def setsockopt(self, *_a):
        pass

    def recv(self, n):
        if self._pos >= len(self._in):
            return b""                          # EOF
        end = min(self._pos + min(n, self._step), len(self._in))
        chunk = self._in[self._pos:end]
        self._pos = end
        return chunk

    def sendall(self, data):
        self.sent.extend(data)

    def shutdown(self, _how):
        pass

    def close(self):
        pass

    def getpeername(self):
        return ("fake", 0)


def test_connection_assembles_across_short_reads():
    inbound = (encode_frame(MsgType.DATA, b"abcdef")
               + encode_frame(MsgType.PING, b"\x09\x09"))
    conn = Connection(DribbleSocket(inbound, step=1))   # one byte per recv: worst case
    f1 = conn.recv()
    f2 = conn.recv()
    assert f1.payload == b"abcdef" and f1.msg_type == int(MsgType.DATA)
    assert f2.payload == b"\x09\x09" and f2.msg_type == int(MsgType.PING)
    with expect(ConnectionClosed):
        conn.recv()                                     # EOF after the two frames


def test_truncated_frame_is_not_a_clean_close():
    # EOF in the middle of a frame is data loss, not a goodbye (§2.3).
    conn = Connection(DribbleSocket(encode_frame(MsgType.DATA, b"abcdef")[:-1]))
    with expect(FramingError):
        conn.recv()


# ======================================================================================
# Handshake / version negotiation (no sockets needed: drive both sides over a pair).
# ======================================================================================
@contextlib.contextmanager
def _socketpair_conns(**kwargs):
    conns = [Connection(s, **kwargs) for s in socket.socketpair()]
    try:
        yield conns
    finally:
        for c in conns:
            c.abort()                                   # so that close() has nothing to wait for
        for c in conns:
            c.close()


def test_handshake_negotiates_version():
    with _socketpair_conns() as (cli_sock, srv_sock):
        result = {}

        def server_side():
            result["srv"] = fp.perform_server_handshake(srv_sock)

        t = threading.Thread(target=server_side)
        t.start()
        chosen = fp.perform_client_handshake(cli_sock)
        t.join(2.0)
        assert chosen == fp.PROTOCOL_VERSION
        assert result["srv"] == fp.PROTOCOL_VERSION
        for conn in (cli_sock, srv_sock):               # from here on both insist on it
            assert conn.peer_version == conn._reader.version == chosen


def test_handshake_rejects_non_hello_first_frame():
    with _socketpair_conns() as (cli_sock, srv_sock):
        # Client sends DATA instead of HELLO; server must reject.
        cli_sock.send(MsgType.DATA, b"surprise")
        with expect(HandshakeError):
            fp.perform_server_handshake(srv_sock)


def test_handshake_without_common_version_fails_on_both_sides():
    with _socketpair_conns() as (cli_sock, srv_sock):
        cli_sock.send(MsgType.HELLO, bytes([8, 9]))
        with expect(HandshakeError):
            fp.perform_server_handshake(srv_sock)
        assert cli_sock.recv().msg_type == MsgType.ERROR


# ======================================================================================
# Connection: what happens when the peer stalls, trickles, or stops reading.
# ======================================================================================
def test_idle_peer_is_judged_by_the_idle_timeout_alone():
    # The message deadline starts with the first byte, not with the call to recv().
    with _socketpair_conns(idle_timeout=0.4, message_timeout=0.05) as (conn, _peer):
        start = time.monotonic()
        with expect(ProtocolTimeout):
            conn.recv()
        assert time.monotonic() - start > 0.3


def test_large_frame_survives_short_writes():
    # Far larger than the socket buffers, so one write() cannot take all of it (§2.2).
    payload = random.Random(5).randbytes(4 * 1024 * 1024)
    with _socketpair_conns(idle_timeout=5.0) as (a, b):
        t = threading.Thread(target=a.send, args=(MsgType.DATA, payload))
        t.start()
        assert b.recv().payload == payload
        t.join(5.0)


def test_failed_send_poisons_the_connection():
    # After a timed-out send, part of a frame may be on the wire. A second frame would be
    # spliced into the middle of the first one (§2.4).
    with _socketpair_conns(idle_timeout=0.2) as (conn, peer):       # the peer never reads
        with expect(ProtocolTimeout):
            while True:
                conn.send(MsgType.DATA, b"x" * 65536)
        with expect(ConnectionClosed):
            conn.send(MsgType.PING)
        peer.abort()
        conn.close()
        assert conn._sock.fileno() == -1                # the descriptor is not leaked
        with expect(ConnectionClosed):
            conn.recv()


def test_close_is_bounded_when_the_peer_trickles():
    # A deadline per read is not enough: every byte would restart it (§5.2).
    a, b = socket.socketpair()
    stop = threading.Event()

    def trickle():
        with b, contextlib.suppress(OSError):
            for _ in range(150):                        # 3 s, so a regression fails, not hangs
                if stop.wait(0.02):
                    break
                b.sendall(b".")

    t = threading.Thread(target=trickle)
    t.start()
    start = time.monotonic()
    with mock.patch.object(fp, "CLOSE_TIMEOUT", 0.3):
        Connection(a).close()
    elapsed = time.monotonic() - start
    stop.set()
    t.join(2.0)
    assert 0.2 < elapsed < 1.5, elapsed


# ======================================================================================
# Integration: a real loopback server, echo + ping + graceful close, and load shedding.
# ======================================================================================
@contextlib.contextmanager
def running_server(handler=echo_handler, host="127.0.0.1", **cfg):
    server = Server(ServerConfig(host=host, port=0, **cfg), handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    for _ in range(100):
        if server.address[1]:
            break
        time.sleep(0.02)
    try:
        yield server
    finally:
        server.shutdown()
        t.join(5.0)
        assert not t.is_alive(), "serve_forever() did not return"


def test_loopback_echo_ping_close():
    with running_server(max_connections=8) as server:
        host, port = server.address
        client = connect(host, port)
        assert client.peer_version == fp.PROTOCOL_VERSION
        client.send(MsgType.DATA, b"roundtrip")
        assert client.recv().payload == b"roundtrip"
        client.send(MsgType.PING, b"zz")
        pong = client.recv()
        assert pong.msg_type == int(MsgType.PONG) and pong.payload == b"zz"
        client.send(MsgType.BYE)
        client.close()
        time.sleep(0.1)
        assert server.metrics.accepted >= 1


def test_load_shedding_over_cap():
    # Cap of 1: the second concurrent client should be shed with an ERROR, not queued.
    with running_server(max_connections=1) as server:
        host, port = server.address
        first = connect(host, port)                     # holds the only slot
        first.send(MsgType.DATA, b"hold")
        assert first.recv().payload == b"hold"
        # The server sheds us with an ERROR, or, as it does not wait to read our HELLO, with
        # a reset that overtakes the ERROR (§5.2).
        with expect((HandshakeError, ConnectionClosed)):
            connect(host, port, connect_timeout=2.0, idle_timeout=2.0)
        assert server.metrics.rejected_over_cap >= 1
        first.send(MsgType.BYE)
        first.close()


def test_per_ip_cap_sheds_second_connection():
    # One IP must not consume every slot: cap per-IP at 1, both from 127.0.0.1.
    with running_server(max_connections=8, max_connections_per_ip=1) as server:
        host, port = server.address
        first = connect(host, port)
        first.send(MsgType.DATA, b"x")
        assert first.recv().payload == b"x"
        with expect((HandshakeError, ConnectionClosed)):
            connect(host, port, connect_timeout=2.0, idle_timeout=2.0)
        assert server.metrics.rejected_per_ip >= 1
        first.send(MsgType.BYE)
        first.close()


def test_out_of_threads_sheds_instead_of_killing_the_accept_loop():
    real_start = threading.Thread.start

    def failing_start(thread):
        if thread._target.__name__ == "_serve_conn":
            raise RuntimeError("can't start new thread")
        real_start(thread)

    with running_server(max_connections=1) as server:
        with (
            mock.patch.object(threading.Thread, "start", failing_start),
            expect((HandshakeError, ConnectionClosed)),
        ):
            connect(*server.address, idle_timeout=2.0)
        client = connect(*server.address)               # works again: the only slot was returned
        client.send(MsgType.BYE)
        client.close()


def test_default_host_serves_ipv6_and_ipv4():
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
    except OSError as exc:
        raise unittest.SkipTest("no IPv6 on this machine") from exc
    with running_server(host=ServerConfig.host) as server:
        for host in ("::1", "127.0.0.1"):
            client = connect(host, server.address[1])
            client.send(MsgType.DATA, host.encode())
            assert client.recv().payload == host.encode()
            client.send(MsgType.BYE)
            client.close()


def test_source_key_groups_addresses_one_peer_controls():
    key = fp._source_key
    assert key("192.0.2.1") == key("::ffff:192.0.2.1") != key("192.0.2.2")
    assert key("2001:db8:0:1::1") == key("2001:db8:0:1:ffff::9") != key("2001:db8:0:2::1")
    assert key("fe80::1%1") == key("fe80::2")


# ======================================================================================
# Graceful drain: idle peers are sent away, work in progress finishes, stragglers are cut.
# ======================================================================================
def _reply_only_after_shutdown(server_box):
    """A handler that is still working on a request when shutdown() is called."""

    def handler(conn):
        while True:
            frame = conn.recv()
            server_box[0].shutdown()
            time.sleep(0.2)
            conn.send(MsgType.DATA, frame.payload)

    return handler


def _assert_drain_finishes_the_request(connect_kwargs=None, **cfg):
    box = []
    with running_server(_reply_only_after_shutdown(box), **cfg) as server:
        box.append(server)
        client = connect("127.0.0.1", server.address[1], **(connect_kwargs or {}))
        client.send(MsgType.DATA, b"in flight")
        assert client.recv().payload == b"in flight"
        assert client.recv().msg_type == MsgType.BYE
        client.close()


def test_drain_finishes_the_request_in_progress():
    _assert_drain_finishes_the_request()


def test_drain_does_not_wait_for_idle_clients():
    with running_server(drain_timeout=30.0) as server:
        client = connect(*server.address, idle_timeout=5.0)
        server.shutdown()
        assert client.recv().msg_type == MsgType.BYE    # a planned goodbye, not a crash
        client.close()
        # leaving running_server fails unless serve_forever() returns long before 30 s


def test_drain_cuts_off_stragglers():
    release = threading.Event()
    with running_server(lambda _conn: release.wait(10.0), drain_timeout=0.2) as server:
        client = connect(*server.address, idle_timeout=5.0)
        server.shutdown()
        with expect(ConnectionClosed):
            client.recv()
        client.close()
        release.set()


# ======================================================================================
# Configuration: refuse to start on values that would only misbehave later.
# ======================================================================================
def test_config_rejects_useless_limits():
    for bad in ({"max_connections": 0}, {"idle_timeout": -1.0}, {"drain_timeout": float("nan")}):
        with expect(ValueError):
            ServerConfig(**bad)


def test_config_from_env():
    def load(**env):
        with mock.patch.dict(os.environ, env, clear=True):
            return fp.config_from_env()

    assert load() == ServerConfig(port=9000)
    cfg = load(NPRO_HOST="127.0.0.1", NPRO_MAX_CONNECTIONS="7", NPRO_IDLE_TIMEOUT="1.5")
    assert (cfg.host, cfg.max_connections, cfg.idle_timeout) == ("127.0.0.1", 7, 1.5)
    with expect(ValueError):
        load(NPRO_MAX_CONNECTIONS="many")
    with expect(KeyError):
        load(NPRO_TLS_CLIENT_CA="ca.pem")               # must not fall back to plaintext


# ======================================================================================
# Slow-body slowloris: the overall message deadline must fire even though each byte
# arrives within the idle window (the idle timeout alone can't catch this).
# ======================================================================================
class SlowSocket:
    """Returns the header one byte at a time after a small delay, then trickles body
    bytes forever — a frame that never completes in time."""

    def __init__(self, header: bytes, delay: float = 0.01):
        self._pending = bytearray(header)
        self._delay = delay

    def settimeout(self, _t):
        pass

    def setsockopt(self, *_a):
        pass

    def recv(self, _n):
        time.sleep(self._delay)
        if self._pending:
            b = bytes(self._pending[:1])
            del self._pending[:1]
            return b
        return b"\x00"                                   # endless trickle

    def shutdown(self, _how):
        pass

    def close(self):
        pass

    def getpeername(self):
        return ("slow", 0)


def test_message_deadline_fires_on_slow_body():
    # Declare a 1000-byte body but never deliver it in time.
    header = fp.HEADER.pack(fp.MAGIC, fp.PROTOCOL_VERSION, MsgType.DATA, 0, 1000)
    conn = Connection(SlowSocket(header, delay=0.01),
                      idle_timeout=5.0, message_timeout=0.15)
    with expect(ProtocolTimeout):
        conn.recv()


# ======================================================================================
# Cursor parser stays correct (and O(n)) with very many tiny frames in one buffer.
# ======================================================================================
def test_many_tiny_frames_in_one_buffer():
    n = 20000
    blob = encode_frame(MsgType.PING, b"") * n
    r = FrameReader()
    r.feed(blob)
    count = sum(1 for _ in r.read_frames())
    assert count == n
    assert r.buffered_bytes == 0


# ======================================================================================
# TLS — encryption + server authentication, and mutual TLS (client authentication).
# Certificates are generated on the fly with `cryptography`; skipped if it's unavailable.
# ======================================================================================
def _make_tls_materials(tmp):
    """Generate a CA, a server cert (SAN: localhost), and a client cert; return paths."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def write(name, key_obj, cert_obj):
        kp = f"{tmp}/{name}-key.pem"
        cp = f"{tmp}/{name}-cert.pem"
        with open(kp, "wb") as f:
            f.write(key_obj.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
        with open(cp, "wb") as f:
            f.write(cert_obj.public_bytes(serialization.Encoding.PEM))
        return cp, kp

    def key_usage(**on):
        off = dict.fromkeys(("digital_signature", "content_commitment", "key_encipherment",
                             "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
                             "encipher_only", "decipher_only"), False)
        return x509.KeyUsage(**(off | on))

    # Python 3.13+ verifies in strict RFC 5280 mode, which rejects certificates without the
    # key identifiers and a CA without KeyUsage. Your own test CA needs them too.
    ca_key = key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "npframe Test CA")])
    ca_cert = (x509.CertificateBuilder()
               .subject_name(ca_name).issuer_name(ca_name)
               .public_key(ca_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
               .add_extension(key_usage(key_cert_sign=True, crl_sign=True), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                              critical=False)
               .sign(ca_key, hashes.SHA256()))
    ca_path, _ = write("ca", ca_key, ca_cert)

    def signed(name, common, san=None):
        k = key()
        b = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)]))
             .issuer_name(ca_cert.subject)
             .public_key(k.public_key())
             .serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1))
             .not_valid_after(now + datetime.timedelta(days=1))
             .add_extension(key_usage(digital_signature=True), critical=True)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 ca_key.public_key()), critical=False))
        if san:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
        return write(name, k, b.sign(ca_key, hashes.SHA256()))

    server_cert, server_key = signed("server", "localhost", san="localhost")
    client_cert, client_key = signed("client", "test-client")
    return {
        "ca": ca_path,
        "server_cert": server_cert, "server_key": server_key,
        "client_cert": client_cert, "client_key": client_key,
    }


_TLS = None
_TLS_DIR = None                                         # deletes itself, keys included, at exit


def _tls():
    global _TLS, _TLS_DIR
    if _TLS is None:
        try:
            import cryptography  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest("cryptography is not installed") from exc
        _TLS_DIR = tempfile.TemporaryDirectory(prefix="npframe-tls-")
        _TLS = _make_tls_materials(_TLS_DIR.name)
    return _TLS


def test_tls_round_trip():
    mat = _tls()
    server_ctx = fp.make_server_tls_context(mat["server_cert"], mat["server_key"])
    with running_server(max_connections=8, tls=server_ctx) as server:
        _host, port = server.address
        client_ctx = fp.make_client_tls_context(ca_file=mat["ca"])
        client = connect("127.0.0.1", port, tls=client_ctx, server_hostname="localhost")
        client.send(MsgType.DATA, b"secret")
        assert client.recv().payload == b"secret"
        client.send(MsgType.BYE)
        client.close()


def test_tls_client_rejects_untrusted_server():
    mat = _tls()
    server_ctx = fp.make_server_tls_context(mat["server_cert"], mat["server_key"])
    with running_server(max_connections=8, tls=server_ctx) as server:
        _host, port = server.address
        # A client that does NOT trust our private CA must refuse the server cert.
        empty_ctx = ssl.create_default_context()        # system trust only
        with expect(ssl.SSLCertVerificationError):
            connect("127.0.0.1", port, tls=empty_ctx, server_hostname="localhost",
                    connect_timeout=3.0, idle_timeout=3.0)


def test_mtls_round_trip_with_client_cert():
    mat = _tls()
    server_ctx = fp.make_server_tls_context(
        mat["server_cert"], mat["server_key"],
        require_client_cert=True, ca_file=mat["ca"])
    with running_server(max_connections=8, tls=server_ctx) as server:
        _host, port = server.address
        client_ctx = fp.make_client_tls_context(
            ca_file=mat["ca"], client_cert=mat["client_cert"], client_key=mat["client_key"])
        client = connect("127.0.0.1", port, tls=client_ctx, server_hostname="localhost")
        client.send(MsgType.DATA, b"authed")
        assert client.recv().payload == b"authed"
        client.send(MsgType.BYE)
        client.close()


def test_mtls_rejects_client_without_cert():
    mat = _tls()
    server_ctx = fp.make_server_tls_context(
        mat["server_cert"], mat["server_key"],
        require_client_cert=True, ca_file=mat["ca"])
    with running_server(max_connections=8, tls=server_ctx) as server:
        _host, port = server.address
        # No client cert presented: the TLS handshake itself must reject us before any
        # protocol byte is exchanged.
        client_ctx = fp.make_client_tls_context(ca_file=mat["ca"])
        with expect((ConnectionClosed, OSError)):
            client = connect("127.0.0.1", port, tls=client_ctx,
                             server_hostname="localhost",
                             connect_timeout=3.0, idle_timeout=3.0)
            # Some stacks surface the rejection only on first use:
            client.send(MsgType.DATA, b"x")
            client.recv()
        # The server records the failure in its handler thread; the client can observe the
        # TLS alert before that runs, so poll briefly rather than reading instantly.
        deadline = time.monotonic() + 2.0
        while server.metrics.handshake_failures < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.metrics.handshake_failures >= 1


def test_tls_close_sends_close_notify():
    # Without close_notify the peer cannot tell a finished stream from a truncated one, and
    # strict TLS stacks report an error (security §1).
    mat = _tls()
    server_ctx = fp.make_server_tls_context(mat["server_cert"], mat["server_key"])
    with running_server(tls=server_ctx) as server:
        raw = socket.create_connection(server.address, timeout=5.0)
        client_ctx = fp.make_client_tls_context(ca_file=mat["ca"])
        tls_sock = client_ctx.wrap_socket(raw, server_hostname="localhost",
                                          suppress_ragged_eofs=False)
        client = Connection(tls_sock)
        fp.perform_client_handshake(client)
        client.send(MsgType.BYE)
        assert tls_sock.recv(1) == b""                  # SSLEOFError if close_notify is missing
        client.close()


def test_tls_drain_finishes_the_request_in_progress():
    mat = _tls()
    _assert_drain_finishes_the_request(
        {"tls": fp.make_client_tls_context(ca_file=mat["ca"]), "server_hostname": "localhost"},
        tls=fp.make_server_tls_context(mat["server_cert"], mat["server_key"]))


# ======================================================================================
# Standalone runner (no pytest required).
# ======================================================================================
def _run_all():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed = skipped = 0
    for t in tests:
        try:
            t()
        except unittest.SkipTest as exc:
            skipped += 1
            print(f"skip  {t.__name__}: {exc}")
        except Exception as exc:                         # report and continue
            print(f"FAIL  {t.__name__}: {type(exc).__name__}: {exc}")
        else:
            passed += 1
            print(f"ok    {t.__name__}")
    print(f"\n{passed}/{len(tests)} tests passed, {skipped} skipped")
    return passed + skipped == len(tests)


if __name__ == "__main__":
    import sys
    sys.exit(0 if _run_all() else 1)
