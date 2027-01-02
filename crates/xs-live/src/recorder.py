"""The part of `exposure-live` that sees traffic: an add-on for mitmproxy.

`exposure-live run` starts mitmdump with this file, for one app and one run.
Each request is searched here, in memory, for the run's fake secrets, and
what goes on to `exposure-live` is a count: a host, a path (which
`exposure-live` cuts down to its shape before it shows or writes it), the
bytes that were sent, and which secret was found where. No header, no body
and no piece of either leaves this process or reaches the disk.

It talks to `exposure-live` over its own standard input and output, one JSON
value a line:

    in   {"secrets": {NAME: VALUE}, "folder": PATH}   first
         {"app": PROCESS_GROUP}                       once the app runs
         {"helpers": [PROCESS, ...]}                  those outside that group
         {"finish": true}                             at the end
    out  {"ready": {...}}, then a line for each event, then {"end": null}

When standard input ends without `finish`, `exposure-live` itself was killed.
Then this process stops the app and removes the run's folder.
"""

import asyncio
import base64
import binascii
import hashlib
import json
import math
import os
import re
import shutil
import signal
import sys
import threading
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import unquote_to_bytes

import brotli
from cryptography.hazmat.primitives import serialization
from mitmproxy import ctx

if sys.version_info >= (3, 14):
    from compression import zstd
else:
    from backports import zstd

# What one request may cost. Past a limit the rest is passed on to its
# server and counted, but not searched, and the report says so.
MAX_BODY = 32 << 20
MAX_DECODED = 64 << 20
MAX_DEPTH = 8
# Starts of a compressed part that are tried in one piece of data.
MAX_STARTS = 1000
# A run of encoded text shorter than this cannot hold half a secret.
MIN_ENCODED = 16
# A part this long that no decoder opens, and that holds next to no text, is
# reported as not understood.
MIN_OPAQUE = 257

BASE64 = re.compile(rb"(?:[A-Za-z0-9+/_-]{4,}(?:\r?\n)?)+")
HEX = re.compile(rb"(?:[0-9a-fA-F]{2}){%d,}" % MIN_ENCODED)
# Begins only where a run of backslashes does, or a long one costs its square.
ESCAPE = re.compile(rb"(?<!\\)\\++(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([/nr]))")
TEXT = re.compile(rb"[\t\r\n\x20-\x7e]{6,}")
GZIP = b"\x1f\x8b\x08"
ZSTD = b"\x28\xb5\x2f\xfd"


def unescape(data):
    def one(match):
        code = match[1] or match[2]
        if code:
            return chr(int(code, 16)).encode("utf-8", "replace")
        return {b"/": b"/", b"n": b"\n", b"r": b"\r"}[match[3]]

    return ESCAPE.sub(one, data)


def inflate(data, limit, bits):
    opener = zlib.decompressobj(bits)
    opened = opener.decompress(data, limit)
    return opened, bool(opener.unconsumed_tail)


def unzstd(data, limit):
    opener = zstd.ZstdDecompressor()
    opened = opener.decompress(data, limit)
    return opened, not opener.eof and not opener.needs_input


def unbrotli(data, limit):
    opener = brotli.Decompressor()
    try:
        opened = opener.process(data, output_buffer_limit=limit)
    except TypeError:  # brotli before 1.2 has no limit to give
        opened = opener.process(data)
    return opened[:limit], len(opened) >= limit


def sample(data):
    """All of `data`, or 64 kB taken from sixteen places all over it."""
    if len(data) <= 1 << 16:
        return data
    step = len(data) // 16
    return b"".join(data[at * step : at * step + 4096] for at in range(16))


def text_share(data):
    """How much of `data` is in runs of readable text, in percent."""
    data = sample(data)
    return 100 * sum(len(run) for run in TEXT.findall(data)) // max(len(data), 1)


def looks_random(data):
    """Whether `data` is as even as encrypted or compressed bytes are."""
    data = sample(data)
    shares = [n / len(data) for n in Counter(data).values()]
    entropy = -sum(share * math.log2(share) for share in shares)
    # 257 random bytes measure about 7.2 bits a byte, more measure closer to 8.
    return entropy > (6.9 if len(data) < 1024 else 7.5)


class Search:
    """Looks for the secrets in one part of a request, through its encodings."""

    def __init__(self, secrets):
        # Each secret whole, and its two halves: a part that was cut, or
        # split over two messages, still holds one of them.
        self.needles = []
        for name, value in secrets.items():
            value = value.lower().encode()
            half = len(value) // 2
            self.needles.append((name, value, (value[-half:], value[-2 * half : -half])))
        self.found = {}
        self.unread = set()
        self.left = MAX_DECODED
        self.known = set()

    def look(self, data, place, chain):
        seen = False
        data = data.lower()
        for name, value, halves in self.needles:
            whole = value in data
            if whole or any(half in data for half in halves):
                seen = True
                known = self.found.get((name, place))
                # The whole secret beats a part; then the shortest way to it.
                if known is None or (not whole, len(chain)) < (not known[0], len(known[1])):
                    self.found[(name, place)] = (whole, chain)
        return seen

    def search(self, data, place, encodings=(), chain=()):
        """Searches `data`; returns whether anything in it was understood."""
        # Two encodings undone in either order give the same bytes.
        if (data, place) in self.known:
            return True
        self.known.add((data, place))
        self.left -= len(data)
        if self.left < 0 or len(chain) > MAX_DEPTH:
            self.unread.add("too_large")
            return True
        understood = self.look(data, place, chain)
        if b"\0" in data:
            understood |= self.look(data.replace(b"\0", b""), place, (*chain, "utf-16"))
        # Encodings the request names are opened in turn, last one first.
        if encodings:
            *rest, last = encodings
            opened = self.open(last, data)
            if opened is None:
                self.unread.add("unknown_encoding")
                return True
            return self.search(opened, place, rest, (*chain, last))
        for name, opened in self.openings(data):
            understood |= self.search(opened, place, (), (*chain, name))
        if text_share(data) >= 10:
            return True
        if not understood and len(data) >= MIN_OPAQUE and looks_random(data):
            opened = self.open("br", data)
            if opened and text_share(opened) >= 50:
                return self.search(opened, place, (), (*chain, "br"))
            if place in ("body", "message", "raw"):
                self.unread.add("not_understood")
        return understood

    def open(self, name, data):
        """`data` with one named encoding undone, or None."""
        limit = max(self.left, 1)
        if name in ("gzip", "x-gzip"):
            ways = [lambda: inflate(data, limit, 31)]
        elif name == "deflate":
            ways = [lambda: inflate(data, limit, 15), lambda: inflate(data, limit, -15)]
        elif name == "zstd":
            ways = [lambda: unzstd(data, limit)]
        elif name == "br":
            ways = [lambda: unbrotli(data, limit)]
        else:
            return None
        for way in ways:
            try:
                opened, more = way()
            except (zlib.error, zstd.ZstdError, brotli.error, EOFError):
                continue
            if more:
                self.unread.add("too_large")
            return opened
        return None

    def openings(self, data):
        """Every encoding `data` shows by itself, undone."""
        starts = 0
        for name, magic in (("gzip", GZIP), ("zstd", ZSTD)):
            at = data.find(magic)
            while at != -1:
                starts += 1
                if starts > MAX_STARTS:
                    self.unread.add("too_large")
                    break
                opened = self.open(name, memoryview(data)[at:])
                if opened:
                    yield name, opened
                at = data.find(magic, at + 1)
        if data[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
            opened = self.open("deflate", data)
            if opened:
                yield "deflate", opened
        # Undone in text only: in other bytes these are chance.
        text = text_share(data) >= 10
        if text and b"\\" in data:
            plain = unescape(data)
            if plain != data:
                yield "escapes", plain
        if text and b"%" in data:
            plain = unquote_to_bytes(data)
            if plain != data:
                yield "percent", plain
        for run in HEX.findall(data):
            plain = binascii.unhexlify(run)
            if self.worth(plain):
                yield "hex", plain
        for run in BASE64.findall(data):
            run = run.translate(None, b"\r\n").replace(b"-", b"+").replace(b"_", b"/")
            if len(run) < MIN_ENCODED:
                continue
            opened = False
            # A letter before the run, such as the length byte of a protobuf
            # field, shifts it: every start is tried.
            for start in range(4):
                part = run[start:]
                plain = base64.b64decode(part[: len(part) // 4 * 4] + tail(part))
                if self.worth(plain):
                    opened = True
                    yield "base64", plain
            if not opened and len(run) * 3 // 4 >= MIN_OPAQUE:
                if looks_random(base64.b64decode(run[: len(run) // 4 * 4])):
                    self.unread.add("not_understood")

    def worth(self, plain):
        """Whether decoded bytes are something, and not chance."""
        return (
            GZIP in plain
            or ZSTD in plain
            or text_share(plain) >= 50
            or any(
                part in plain.lower()
                for _, whole, halves in self.needles
                for part in (whole, *halves)
            )
        )


def tail(part):
    """The last, unfinished group of a base64 run, filled up."""
    rest = part[len(part) // 4 * 4 :]
    return rest + b"=" * (4 - len(rest)) if len(rest) > 1 else b""


class Exchange:
    """One request, or one side of a connection, while it is open."""

    def __init__(self, kind, flow):
        self.kind = kind
        self.flow = flow
        self.size = 0
        self.count = 1
        self.kept = bytearray()
        self.sent_all = False
        self.answered = False

    def add(self, data):
        self.size += len(data)
        self.kept += data[: max(MAX_BODY - len(self.kept), 0)]


class Recorder:
    def load(self, loader):
        # Nothing mitmproxy prints may reach a terminal or a file: a message
        # of its log can quote a request. The pipe to exposure-live gets a
        # descriptor of its own, and standard output leads nowhere.
        self.out = os.fdopen(os.dup(1), "w", encoding="utf-8")
        self.nowhere = os.open(os.devnull, os.O_WRONLY)
        os.dup2(self.nowhere, 1)
        first = json.loads(sys.stdin.readline())
        self.secrets = first["secrets"]
        self.folder = Path(first["folder"])
        self.app = None
        self.helpers = []
        self.open = {}
        self.clients = {}
        # Searching a large body takes seconds, and the app's traffic must
        # not wait for it: one thread does it, in the order things ended.
        self.worker = ThreadPoolExecutor(1)

    def running(self):
        self.task = asyncio.create_task(self.begin())

    async def begin(self):
        while not (addresses := ctx.master.addons.get("proxyserver").listen_addrs()):
            await asyncio.sleep(0.05)
        certificate = await self.forget_key()
        (self.folder / "certificate.pem").write_bytes(certificate.to_pem())
        public = certificate.to_cryptography().public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.loop = asyncio.get_running_loop()
        threading.Thread(target=self.listen, daemon=True).start()
        self.say(
            "ready",
            {
                "port": addresses[0][1],
                "key": base64.b64encode(hashlib.sha256(public).digest()).decode(),
            },
        )
        os.dup2(self.nowhere, 2)

    async def forget_key(self):
        """Deletes the run's key from the disk, where mitmproxy has no more use
        for it, and returns its certificate, which is public.

        mitmproxy reads the folder again while it starts, and makes another
        key when there is none. So this is done until nothing comes back.
        """
        keys = Path(ctx.options.confdir)
        tls = ctx.master.addons.get("tlsconfig")
        while True:
            certificate = tls.certstore.default_ca
            shutil.rmtree(keys, ignore_errors=True)
            await asyncio.sleep(0.25)
            if not keys.exists() and tls.certstore.default_ca is certificate:
                return certificate

    def listen(self):
        for line in sys.stdin:
            message = json.loads(line)
            if "app" in message:
                self.app = message["app"]
            if "helpers" in message:
                self.helpers = message["helpers"]
            if "finish" in message:
                self.loop.call_soon_threadsafe(self.finish)
                return
        self.abandon()

    def abandon(self):
        """exposure-live is gone: leave nothing of the run behind."""
        for how in (signal.SIGTERM, signal.SIGKILL):
            reached = False
            for stop, of in [(os.killpg, self.app)] + [(os.kill, one) for one in self.helpers]:
                try:
                    if of:
                        stop(of, how)
                        reached = True
                except OSError:
                    pass
            if not reached:
                break
            threading.Event().wait(1)
        shutil.rmtree(self.folder, ignore_errors=True)
        os._exit(1)

    def finish(self):
        for exchange in list(self.open.values()):
            self.close(exchange)
        self.later(self.say, "end", None)
        self.later(self.loop.call_soon_threadsafe, ctx.master.shutdown)

    def later(self, work, *values):
        """Does `work` in the worker. If it fails the run says so: a request
        that was lost must not look like one that held nothing."""

        def guarded():
            try:
                work(*values)
            except Exception:
                self.say("lost", None)

        self.worker.submit(guarded)

    def say(self, what, value):
        try:
            print(json.dumps({what: value}), file=self.out, flush=True)
        except OSError:
            pass  # exposure-live is gone; `listen` sees that and cleans up

    # Requests

    def requestheaders(self, flow):
        exchange = Exchange("http", flow)
        self.open[flow.id] = exchange
        self.used(flow.client_conn)

        def pass_on(data):
            if data:
                exchange.add(data)
            else:
                exchange.sent_all = True
                self.close_if_done(exchange)
            return data

        # Streamed, so that the app sees the timing it would see without a
        # proxy and a call that never ends is still passed on.
        flow.request.stream = pass_on

    def request(self, flow):
        # A request without a body never calls `pass_on`.
        if exchange := self.open.get(flow.id):
            exchange.sent_all = True
            self.close_if_done(exchange)

    def responseheaders(self, flow):
        # What comes back is not looked at and not kept.
        flow.response.stream = True

    def response(self, flow):
        if exchange := self.open.get(flow.id):
            exchange.answered = True
            self.close_if_done(exchange)

    def error(self, flow):
        if exchange := self.open.get(flow.id):
            self.close(exchange)

    def close_if_done(self, exchange):
        if exchange.sent_all and exchange.answered:
            self.close(exchange)

    # WebSocket, and connections that speak neither HTTP nor TLS

    def websocket_start(self, flow):
        self.open[flow.id, "socket"] = socket = Exchange("websocket", flow)
        socket.count = 0
        socket.search = Search(self.secrets)

    def websocket_message(self, flow):
        message = flow.websocket.messages[-1]
        flow.websocket.messages.clear()
        socket = self.open.get((flow.id, "socket"))
        if socket and message.from_client:
            socket.count += 1
            socket.add(message.content)
            # Each message may be encoded by itself.
            self.later(socket.search.search, message.content, "message")

    def websocket_end(self, flow):
        if socket := self.open.get((flow.id, "socket")):
            self.close(socket)

    def tcp_start(self, flow):
        self.open[flow.id] = Exchange("raw", flow)
        self.used(flow.client_conn)

    def tcp_message(self, flow):
        message = flow.messages[-1]
        flow.messages.clear()
        if message.from_client and (exchange := self.open.get(flow.id)):
            exchange.add(message.content)

    def tcp_end(self, flow):
        if exchange := self.open.get(flow.id):
            self.close(exchange)

    tcp_error = tcp_end

    # Connections nothing could be read from

    def client_connected(self, client):
        self.clients[client.id] = None

    def used(self, client):
        self.clients.pop(client.id, None)

    def tls_established_client(self, data):
        if data.conn.id in self.clients:
            self.clients[data.conn.id] = self.target(data.context)

    def tls_failed_client(self, data):
        self.used(data.conn)
        self.say("refused", self.target(data.context))

    def http_connect_error(self, flow):
        self.used(flow.client_conn)
        self.say("unreachable", {"host": flow.request.host})

    def client_disconnected(self, client):
        # The app accepted the certificate and then sent nothing: it changed
        # its mind, or it looked at the certificate and left.
        if target := self.clients.pop(client.id, None):
            self.say("silent", target)

    def target(self, context):
        address = context.server.address
        return {"host": address[0] if address else context.client.sni or ""}

    def close(self, exchange):
        flow = exchange.flow
        key = flow.id if exchange.kind != "websocket" else (flow.id, "socket")
        if self.open.pop(key, None) is not None:
            self.later(self.report, exchange)

    def report(self, exchange):
        """The one place where what was sent turns into what is reported."""
        flow = exchange.flow
        search = getattr(exchange, "search", None) or Search(self.secrets)
        if exchange.size > len(exchange.kept):
            search.unread.add("too_large")
        server = flow.server_conn
        if exchange.kind == "raw":
            host, path, encodings = server.address[0], "", ()
            search.search(bytes(exchange.kept), "raw")
        else:
            request = flow.request
            host, path = request.host, request.path
            if exchange.kind == "websocket":
                # A secret split over two messages.
                search.look(bytes(exchange.kept), "message", ())
            else:
                headers = b"\n".join(
                    name + b": " + value
                    for fields in (request.headers, request.trailers or None)
                    if fields is not None
                    for name, value in fields.fields
                    if name.lower() != b"host"  # looked at below, as the host
                )
                encodings = [
                    name.strip().lower()
                    for name in request.headers.get("content-encoding", "").split(",")
                    if name.strip().lower() not in ("", "identity")
                ]
                search.search(headers, "header")
                search.search(path.encode("utf-8", "surrogateescape"), "address")
                search.search(bytes(exchange.kept), "body", encodings)
            # The name the app asked for, when the address is a number.
            if re.fullmatch(r"[0-9.]+|.*:.*", host):
                host = server.sni or request.pretty_host or host
        search.look(host.encode("utf-8", "replace"), "host", ())
        # A connection to the server was up, so what was sent left the Mac.
        up = server.timestamp_tls_setup if server.tls else server.timestamp_tcp_setup
        self.say(
            "sent",
            {
                "host": host,
                "path": path.split("?")[0],
                "kind": exchange.kind,
                "requests": exchange.count,
                "bytes": exchange.size,
                "delivered": bool(up),
                "found": [
                    {"secret": name, "place": place, "whole": whole, "through": list(chain)}
                    for (name, place), (whole, chain) in sorted(search.found.items())
                ],
                "unread": sorted(search.unread),
            },
        )


addons = [Recorder()]
