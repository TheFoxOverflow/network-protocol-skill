# Transport & I/O patterns

The socket/OS layer. These are the correct mechanics that the rules in SKILL.md and the
bugs in `references/pitfalls.md` refer to. Examples are Python/pseudocode;
`assets/cross-language-notes.md` maps them to Go/Rust/C/Node, and
`assets/framed_protocol.py` is a complete runnable version.

## Table of contents

1. [The two essential loops: read_exactly and write_all](#1-the-two-essential-loops)
2. [Connection lifecycle (client & server)](#2-connection-lifecycle)
3. [Blocking vs non-blocking vs async](#3-blocking-vs-non-blocking-vs-async)
4. [Event loops: select/poll/epoll/kqueue](#4-event-loops)
5. [Timeouts and deadlines](#5-timeouts-and-deadlines)
6. [Graceful shutdown](#6-graceful-shutdown)
7. [TCP tuning](#7-tcp-tuning)
8. [UDP specifics](#8-udp-specifics)
9. [Concurrency models](#9-concurrency-models)
10. [Resource management](#10-resource-management)
11. [Platform differences](#11-platform-differences)
12. [IPv6, dual-stack, and name resolution](#12-ipv6-dual-stack-and-name-resolution)
13. [QUIC, WebSocket, Unix domain and raw sockets](#13-quic-websocket-unix-domain-and-raw-sockets)

---

## 1. The two essential loops

Because `recv` returns *up to* N bytes (0 = EOF) and `send` may take fewer than offered,
**every** stream protocol needs these two helpers (pitfalls §2).

```python
def read_exactly(sock, n):
    """Read exactly n bytes or raise. b"" from recv means the peer closed (EOF)."""
    chunks, remaining = [], n
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("peer closed mid-message")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

def write_all(sock, data):
    """Write all bytes, looping over short writes. (Python: sock.sendall does this.)"""
    view, total = memoryview(data), 0
    while total < len(data):
        sent = sock.send(view[total:])
        if sent == 0:
            raise ConnectionError("connection broken (send returned 0)")
        total += sent
```

For non-blocking/async sockets you don't loop synchronously — instead you keep a buffer and
resume when the OS signals readiness (§3–4), but the same "up to N / fewer than offered"
truths hold. The incremental parser in `assets/framed_protocol.py` is written so the *same*
parsing code works for blocking and async.

## 2. Connection lifecycle

**Server:**
```python
# socket + SO_REUSEADDR (Unix only, pitfalls §5.3) + IPV6_V6ONLY=0 (§12) + bind + listen
ls = socket.create_server(("::", port), family=socket.AF_INET6, backlog=backlog,
                          dualstack_ipv6=True)
while running:
    try:
        conn, addr = ls.accept()
    except OSError as e:
        if e.errno in (EMFILE, ENFILE):      # fd exhaustion: back off, don't spin
            time.sleep(0.05); continue
        if e.errno in (ECONNABORTED, EINTR):
            continue                         # transient; keep the loop alive
        raise
    handle_in_new_task(conn)                 # never block the accept loop (pitfalls §6.1)
```

**Client:**
```python
# Resolves the name and tries every address, v6 and v4 (§12). connect needs its own timeout
# (pitfalls §8.1), here per address, and may need retry-with-backoff at startup (pitfalls §5.5).
sock = socket.create_connection((host, port), timeout=connect_timeout)
sock.settimeout(io_timeout)
```

Set `TCP_NODELAY` for latency-sensitive request/response (pitfalls §7.3), and a per-call
or deadline-based timeout for all subsequent I/O.

## 3. Blocking vs non-blocking vs async

- **Blocking + a thread/goroutine per connection:** simplest to reason about; each
  connection's read/write loop blocks independently. Scales to thousands of connections
  with goroutines (Go) or OS threads (heavier). Use `read_exactly`/`write_all` directly.
- **Non-blocking + event loop:** one thread multiplexes many sockets via select/poll/epoll.
  Calls return immediately; `EAGAIN`/`EWOULDBLOCK` means "not ready, try later" — **not** an
  error (pitfalls §6.2). You maintain per-connection read/write buffers and parser state.
- **Async runtime** (asyncio, tokio, Node, Go's runtime): the runtime hides the event loop;
  you write near-sequential code with `await`. Backpressure is expressed through the API
  (await the write/`drain`).

Rule: **never do a blocking call on the event-loop thread** (I/O, DNS, `connect`, disk).
Offload to a thread pool or use the async variant.

The same rules in asyncio, with the I/O-free parser from `assets/framed_protocol.py`:

```python
async def handle(reader, writer):
    frames = FrameReader(max_payload=64 * 1024)
    try:
        while data := await asyncio.wait_for(reader.read(64 * 1024), timeout=60):  # b"" = EOF
            frames.feed(data)
            for frame in frames.read_frames():
                writer.write(encode_frame(MsgType.DATA, frame.payload))
                await asyncio.wait_for(writer.drain(), timeout=60)  # backpressure
        if frames.buffered_bytes:
            raise FramingError("peer closed in the middle of a frame")
    except (ProtocolError, asyncio.TimeoutError, OSError) as exc:
        log.info("dropping connection: %r", exc)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2)
        except (asyncio.TimeoutError, OSError):
            writer.transport.abort()                # a peer that won't read can't pin us
```
A real server also needs the handshake and the connection caps that `Server` shows.

## 4. Event loops

- **`select`:** portable but limited by `FD_SETSIZE` (~1024) and O(n) scans. Avoid for many
  connections (pitfalls §6.4).
- **`poll`:** no fd-count limit; still O(n). Fine for moderate counts.
- **`epoll` (Linux) / `kqueue` (BSD/macOS) / IOCP (Windows):** scalable to many thousands of
  connections.
- **Level-triggered (default, recommended):** you're notified while a socket is ready;
  forgiving.
- **Edge-triggered (`EPOLLET`):** notified only on a readiness *transition* — you **must**
  drain `recv`/`send` until `EAGAIN`, or you'll stall (pitfalls §6.3).
- **Writability:** only register for "writable" when you have queued outbound data, and
  unregister when the queue drains — otherwise the loop spins at 100% CPU.

## 5. Timeouts and deadlines

Three distinct knobs (pitfalls §8.1, §8.4):
- **Connect timeout:** bound how long `connect` waits.
- **Per-read idle timeout:** if no bytes arrive within T, the peer is likely dead.
- **Total operation deadline:** bound the whole request/response, independent of per-read
  timeouts (otherwise many small reads each under the idle timeout can run forever).

Mechanisms: socket `SO_RCVTIMEO`/`SO_SNDTIMEO` or `settimeout`; an event loop's timer; an
async `deadline`/`timeout` wrapper. On timeout, fail the operation and clean up the
connection. Coordinate the idle timeout with the heartbeat interval (idle ≈ 2–3× heartbeat).

## 6. Graceful shutdown

To avoid losing the final bytes (pitfalls §5.2):

```python
def graceful_close(sock, limit=2.0):
    # One deadline for ALL reads: a timeout per read restarts with every byte that a
    # trickling peer sends, and never ends.
    deadline = time.monotonic() + limit
    try:
        sock.shutdown(socket.SHUT_WR)   # send FIN: "I'm done writing"
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            if not sock.recv(4096):     # EOF: the peer has read everything
                break
    except OSError:
        pass
    finally:
        sock.close()                    # always close, even on error paths (rule 10)
```

Over TLS, send `close_notify` before the FIN (Python: `sock.unwrap()`; security §1).

Avoid `SO_LINGER` with timeout 0 unless you intend an abortive reset (RST). Decide and
document who closes first (that side pays the `TIME_WAIT`, pitfalls §5.3).

**Stopping a whole server** also means waking the readers that sit on idle connections. Don't
rely on `shutdown()` from another thread for that: it wakes a blocked `recv` on Linux but not
on Windows. And never `close()` a socket another thread is using: its fd number may be reused
at once. Let every reader wait for two things, its socket and a wake-up signal (a socketpair
or eventfd; in async runtimes, cancel the task). `Server` in the reference library does this.

## 7. TCP tuning

- **`TCP_NODELAY`:** disable Nagle for latency-sensitive small messages (pitfalls §7.3).
  Leave Nagle on for bulk throughput. Best of all: send each message in one `write`.
- **`SO_KEEPALIVE` + `TCP_KEEPIDLE`/`KEEPINTVL`/`KEEPCNT`:** OS-level dead-peer detection;
  defaults are often hours, so tune them or use app heartbeats (pitfalls §5.1).
- **`TCP_USER_TIMEOUT` (Linux):** how long sent data may stay unacknowledged before the
  connection fails. Without it, writing to a vanished peer takes about 15 minutes to report
  an error (pitfalls §5.4).
- **`SO_REUSEADDR`:** Unix servers, to rebind through `TIME_WAIT`. On Windows the flag means
  something else and is unsafe (pitfalls §5.3). **`SO_REUSEPORT`:** to spread accepts across
  processes (different purpose).
- **`SO_RCVBUF`/`SO_SNDBUF`:** socket buffer sizes; the OS usually auto-tunes — change only
  with evidence.
- **`SO_NOSIGPIPE` (macOS/BSD)** or `MSG_NOSIGNAL` per send (Linux): avoid `SIGPIPE`
  (pitfalls §7.1).

## 8. UDP specifics

```python
us = socket.socket(AF_INET, SOCK_DGRAM)
us.bind((host, port))
data, peer = us.recvfrom(65535)          # one call = one datagram (boundaries preserved)
```
- Size the receive buffer for the **maximum** datagram (up to 65507 bytes IPv4) or you'll
  truncate (pitfalls §11.2); check `MSG_TRUNC`.
- Keep sent datagrams ≲1200 bytes to avoid fragmentation on the public internet (pitfalls
  §11.3).
- `connect()` on a UDP socket sets a default peer and enables receiving ICMP errors and
  source filtering — it does not create a connection.
- Track peers yourself; UDP is connectionless (pitfalls §11.5).
- Don't reply larger than the request to unverified sources (amplification, pitfalls §11.4).

## 9. Concurrency models

- **Thread/goroutine per connection:** each connection owned by one task; blocking loops are
  fine. Simple; watch total thread count with OS threads.
- **Single-threaded event loop:** one thread, many sockets; no per-connection locking needed
  but one slow handler blocks all — keep handlers non-blocking.
- **Worker pool / sharded loops:** N event loops across cores, each owning a subset of
  connections.
- **Never share one socket across threads without synchronization** (pitfalls §6.6): give
  each socket a single owner, or serialize writes through a queue/lock. Keep per-connection
  parser state owned by exactly one task. Over TLS, separate reader and writer threads are
  not safe either, unless the TLS library says so.

## 10. Resource management

- **Close every fd on every path** — success, error, exception (rule 10). Use RAII
  (C++/Rust), `defer` (Go), `with`/context managers (Python), try/finally.
- **Bound everything the peer can grow:** receive buffer, outbound queue, number of
  concurrent connections, in-flight requests (pitfalls §9). A peer must not be able to make
  you allocate without limit.
- **Watch the fd limit** (`ulimit -n`): under load you can hit `EMFILE`; back off and shed,
  don't crash (pitfalls §5.5).
- **Set `O_CLOEXEC`/`SOCK_CLOEXEC`** so child processes don't inherit your sockets
  (pitfalls §7.4).

## 11. Platform differences

- **Errors:** POSIX uses `errno`/`EAGAIN`/`EWOULDBLOCK`/`EINTR`/`EPIPE`; **Windows/Winsock**
  uses `WSAGetLastError`/`WSAEWOULDBLOCK` and requires `WSAStartup`. Don't hard-code POSIX
  constants on Windows.
- **Signals:** `SIGPIPE`/`EINTR` are POSIX concepts; Windows has neither.
- **Readiness APIs:** epoll (Linux), kqueue (BSD/macOS), IOCP/completion-based (Windows).
  IOCP is *completion*-based (the OS tells you an op finished), not *readiness*-based.
- **Recommendation:** use a cross-platform async runtime/library (tokio, asyncio, libuv,
  Boost.Asio, Go runtime) rather than coding to one OS's primitives, unless you have a
  specific reason.

## 12. IPv6, dual-stack, and name resolution

A protocol that only works over IPv4 is incomplete in 2026; a client that assumes one
address per hostname hangs on real networks. The rules:

- **Never assume an address family.** Resolve with `getaddrinfo` (Python:
  `socket.getaddrinfo`; Go: the resolver inside `net.Dial`; C: `getaddrinfo(3)`) and
  iterate over *all* returned addresses — v6 and v4 — attempting connections until one
  succeeds. A hostname commonly resolves to several addresses, and the first may be
  unreachable while the rest are fine; connecting only to the first is a classic
  "works for me" bug. Python's `socket.create_connection` and Go's `net.Dial` already do
  this iteration for you.
- **Servers: bind dual-stack deliberately.** An `AF_INET6` socket bound to `::` can accept
  both v6 and v4 clients (v4 arrives as v4-mapped `::ffff:a.b.c.d` addresses), controlled
  by the `IPV6_V6ONLY` socket option — whose *default differs by OS* (Linux usually off =
  dual-stack; Windows and some BSDs on = v6-only). Set it explicitly rather than
  inheriting the platform default, or bind two sockets (one per family) for full control.
- **Normalize peer addresses before comparing or rate-limiting.** The same v4 client can
  appear as `1.2.3.4` on a v4 socket and `::ffff:1.2.3.4` on a dual-stack socket. If you
  key per-IP limits, logs, or ACLs on the raw string, map v4-mapped v6 addresses back to
  plain v4 first — otherwise limits silently split across two keys.
- **Rate-limit IPv6 by /64, not by address.** One host usually controls a whole /64 and can
  use a new address for every connection, so a per-address limit never triggers. (The
  reference server's per-IP cap does both, see `_source_key`.)
- **Don't parse or store addresses in v4-shaped fields.** Wire formats, logs, and configs
  need to hold both `a.b.c.d` and full v6 forms (and v6 literals in URLs need brackets:
  `[2001:db8::1]:9000`). Reserving 4 bytes for "the IP" is a versioning trap (design §5).
- **Connect concurrently when latency matters ("happy eyeballs").** Broken or slow IPv6
  paths exist; serial v6-then-v4 attempts add seconds. The Happy Eyeballs approach (RFC
  8305) races v6 with a slightly delayed v4 attempt and keeps whichever wins — browsers
  and modern runtimes do this; long-lived clients with strict connect budgets should too,
  or at least keep per-attempt connect timeouts short so fallback is fast (§5).
- **Test both families.** Loopback tests on `127.0.0.1` alone never exercise the v6 path;
  run the suite against `::1` too, and against a hostname that resolves to both. The MTU
  differs as well (v6 minimum is 1280 bytes, and there is no on-path fragmentation), which
  is one more reason for the ≲1200-byte UDP guidance (pitfalls §11.3).

## 13. QUIC, WebSocket, Unix domain and raw sockets

What is different from plain TCP/UDP. Everything not listed (bounds, timeouts, validation)
applies unchanged.

**QUIC** — always a library (quic-go, quinn, msquic, aioquic), never hand-rolled.
- A stream is a byte stream: frame inside it, or use one stream per message. There is no
  ordering *between* streams.
- The peer learns of a new stream only when data arrives on it. If the side that opened it
  waits for the other to speak first, both wait forever.
- TLS 1.3 is built in, so you need a certificate, and an ALPN name is mandatory.
- NATs forget idle UDP flows quickly: send a keepalive about every 30 seconds.
- Some networks block UDP. Decide whether you need a TCP+TLS fallback.
- A load balancer that hashes addresses breaks connection migration; it has to route by
  connection ID.

**WebSocket** — a message protocol over HTTP infrastructure.
- Message boundaries are preserved, but set the maximum message size yourself: library
  defaults range from 1 MiB to unlimited.
- Check the `Origin` header during the handshake. CORS does not cover WebSockets, so any web
  page can open one to your server with the visitor's cookies.
- Browser code can't set an `Authorization` header or send pings. Send a short-lived token
  as the first message (URLs end up in logs), and let the server send the pings, more often
  than the proxy's idle timeout (often 60 s).
- `send()` in the browser never blocks: watch `bufferedAmount` for backpressure.

**Unix domain socket** — same host only, no TLS needed, stream sockets need framing as usual.
- The socket file outlives the process, and `bind` then fails with `EADDRINUSE`. Remove it
  before `bind`, but only after a `connect` to it was refused; otherwise you cut off a server
  that is still running. `SO_REUSEADDR` does not help here.
- Access control is file permissions. Put the socket into a directory only the right users
  can enter: a `chmod` after `bind` leaves a gap. The kernel can tell you who connected:
  `SO_PEERCRED` (Linux), `getpeereid` (BSD/macOS).
- The path is limited to about 100 bytes. Linux abstract sockets (leading NUL) have no
  permissions at all.

**Raw socket** — ICMP, custom IP protocols, packet tools; only on networks you may test.
- Needs root or `CAP_NET_RAW`: open it first, then drop the privilege. Windows does not send
  TCP over raw sockets at all.
- You receive every matching packet of the host, not only your replies, so filter by address
  and ID. On IPv4 the data starts with the IP header, whose length varies; on IPv6 it doesn't.
- The kernel knows nothing of a TCP connection you build by hand and answers the peer with
  `RST` (packet-analysis §5).
