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
         {"finish": true}                             once the app is stopped
    out  {"ready": {...}}, then a line for each event, then {"end": null}

It ends when its standard input does, also when that is because
`exposure-live` itself was killed. Then it first stops the app, if that still
runs, and removes the run's folder, if that is still there.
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
from array import array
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
# reported as not understood. Shorter ones are ids, keys and signatures.
MIN_OPAQUE = 257
# Such a part is looked for in windows of this size, each half over the last.
WINDOW = 512

BASE64 = re.compile(rb"(?:[A-Za-z0-9+/_-]{4,}(?:\r?\n)?)+")
HEX = re.compile(rb"[0-9a-fA-F]{%d,}" % (2 * MIN_ENCODED))
# One level of them: a text inside a text is undone in turn.
ESCAPE = re.compile(rb"""\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(["'\\/bfnrt]))""")
ESCAPED = {b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t"}
TEXT = re.compile(rb"[\t\r\n\x20-\x7e]{6,}")
# As long as half a secret in base64, and too long to be there by chance.
LONG_TEXT = re.compile(rb"[\t\r\n\x20-\x7e]{22,}")
# Text with letters of any language. In bytes that were taken for text a run
# as long as this is rare: what they hold below a space ends it.
MIN_LETTERS = 64
UTF8 = re.compile(
    rb"(?:[\t\r\n\x20-\x7f]++|[\xc2-\xdf][\x80-\xbf]"
    rb"|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})++"
)
# UTF-8 of characters that each stand for a byte, as a program makes of bytes
# it takes for text. Begins only where a run does, like the one below.
NARROW = re.compile(rb"(?<![\x00-\x7f])[\x00-\x7f]*+(?:[\xc2\xc3][\x80-\xbf][\x00-\x7f]*+){4,}+")
# UTF-16 of such characters, in either byte order: in the other one the last
# has no zero after it.
WIDE = re.compile(rb"(?:.\0){%d,}.?" % (MIN_ENCODED - 1), re.DOTALL)
# Bytes as a list of numbers, also signed, or by their place: {"0":31,"1":139}.
NUMBER = rb"""(?:"\d{1,9}"\s*+:\s*+)?-?\d{1,3}"""
NUMBERS = re.compile(
    rb"(?<![\d.\-])(?:%b\s*+,\s*+){%d,}%b(?![\d.])" % (NUMBER, MIN_ENCODED - 1, NUMBER)
)
PLACE = re.compile(rb"""\"\d+"\s*:""")
# How compressed data begins.
MARK = re.compile(rb"\x1f\x8b\x08|\x28\xb5\x2f\xfd|\x78[\x01\x5e\x9c\xda]")
MARKED = {b"\x1f": "gzip", b"\x28": "zstd", b"\x78": "deflate"}


def unescape(data):
    def one(match):
        code = match[1] or match[2]
        if code:
            return chr(int(code, 16)).encode("utf-8", "replace")
        return ESCAPED.get(match[3], match[3])

    return ESCAPE.sub(one, data)


def listed(run):
    """The bytes a list of numbers stands for, or None."""
    numbers = array("h", (int(number[0]) for number in re.finditer(rb"-?\d+", PLACE.sub(b"", run))))
    if min(numbers) < -128 or max(numbers) > 255:
        return None
    return bytes(number & 255 for number in numbers)


# Each opener gives what it opened, whether it stopped at the limit, and what
# follows the end of the compressed data.


def inflate(data, limit, bits):
    opener = zlib.decompressobj(bits)
    opened = opener.decompress(data, limit)
    return opened, bool(opener.unconsumed_tail), opener.unused_data


def unzstd(data, limit):
    opener = zstd.ZstdDecompressor()
    opened = opener.decompress(data, limit)
    return opened, not opener.eof and not opener.needs_input, opener.unused_data


def unbrotli(data, limit):
    opener = brotli.Decompressor()
    try:
        opened = opener.process(data, output_buffer_limit=limit)
    except TypeError:  # brotli before 1.2 has no limit to give
        opened = opener.process(data)
    return opened[:limit], len(opened) >= limit, b""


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
    """Whether a window of data is as even as encrypted or compressed bytes."""
    shares = [n / len(data) for n in Counter(data).values()]
    # 257 random bytes measure about 7.2 bits a byte, more measure closer to 8.
    return -sum(share * math.log2(share) for share in shares) > 6.9


def is_opaque(data):
    """Whether `data` has a part, between its text, that looks random."""
    for part in LONG_TEXT.split(data):
        for at in range(0, max(len(part) - WINDOW // 2, 1), WINDOW // 2):
            window = part[at : at + WINDOW]
            if len(window) >= MIN_OPAQUE and looks_random(window):
                return True
    return False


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
        data = data.lower()
        for name, value, halves in self.needles:
            whole = value in data
            if whole or any(half in data for half in halves):
                known = self.found.get((name, place))
                # The whole secret beats a part; then the shortest way to it.
                if known is None or (not whole, len(chain)) < (not known[0], len(known[1])):
                    self.found[(name, place)] = (whole, chain)

    def search(self, data, place, encodings=(), chain=()):
        """Searches `data`, and everything that can be decoded from it."""
        # Two encodings undone in either order give the same bytes.
        if (data, place) in self.known:
            return
        self.known.add((data, place))
        self.left -= len(data)
        if self.left < 0 or len(chain) > MAX_DEPTH:
            self.unread.add("too_large")
            return
        self.look(data, place, chain)
        # Encodings the request names are opened in turn, last one first.
        if encodings:
            *rest, last = encodings
            opened, after = self.open(last, data)
            if opened is None:
                self.unread.add("unknown_encoding")
                return
            self.search(opened, place, rest, (*chain, last))
            # Such as the next of several gzip files in one body.
            if after:
                self.search(after, place, (), chain)
            return
        if plain := self.unbrotlied(data):
            self.search(plain, place, (), (*chain, "br"))
            return
        # What is left of `data` without the compressed parts that opened.
        left, end = [], 0
        for name, opened, start, stop in self.compressed(data):
            self.search(opened, place, (), (*chain, name))
            left.append(data[end:start])
            end = stop
        left.append(data[end:])
        if any(is_opaque(part) for part in left):
            self.unread.add("not_understood")
        for name, plain in self.decoded(data):
            self.search(plain, place, (), (*chain, name))

    def open(self, name, data):
        """`data` with one named encoding undone, or None, and what follows
        the end of it."""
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
            return None, b""
        for way in ways:
            try:
                opened, more, after = way()
            except (zlib.error, zstd.ZstdError, brotli.error, EOFError):
                continue
            if more:
                self.unread.add("too_large")
            return opened, after
        return None, b""

    def compressed(self, data):
        """The compressed parts of `data` that open, and where each is."""
        starts, end = 0, 0
        for mark in MARK.finditer(data):
            if mark.start() < end:
                continue  # chance, inside the part before
            starts += 1
            if starts > MAX_STARTS:
                self.unread.add("too_large")
                return
            name = MARKED[mark[0][:1]]
            opened, after = self.open(name, memoryview(data)[mark.start() :])
            if opened:
                end = len(data) - len(after)
                yield name, opened, mark.start(), end

    def unbrotlied(self, data):
        """`data` without brotli, which has no mark to know it by, or None."""
        if text_share(data) >= 50:
            return None
        opened, _ = self.open("br", data)
        return opened if opened and text_share(opened) >= 50 else None

    def decoded(self, data):
        """What the text in `data` stands for, in every encoding it shows."""
        halves = (run[::2] for run in WIDE.findall(data))
        # Mostly zeros are not text but room that was left empty.
        wide = b"\n".join(half for half in halves if half.count(0) * 2 < len(half))
        if wide:
            yield "utf-16", wide
        narrow = b"\n".join(run.decode().encode("latin-1") for run in NARROW.findall(data))
        if narrow:
            yield "latin-1", narrow
        # A letter before a run, such as the length byte of a protobuf field,
        # shifts it: every start is tried.
        for run in HEX.findall(data):
            parts = [run[start:] for start in range(2)]
            plains = [binascii.unhexlify(part[: len(part) // 2 * 2]) for part in parts]
            for plain in self.worth(plains):
                yield "hex", plain
        for run in BASE64.findall(data):
            run = run.translate(None, b"\r\n").replace(b"-", b"+").replace(b"_", b"/")
            if len(run) < MIN_ENCODED:
                continue
            parts = [run[start:] for start in range(4)]
            plains = [
                base64.b64decode(part[: len(part) // 4 * 4] + tail(part)) for part in parts
            ]
            for plain in self.worth(plains):
                yield "base64", plain
        # Undone in text only: in other bytes these are chance.
        text = b"\n".join(TEXT.findall(data))
        for run in NUMBERS.findall(text):
            plain = listed(run)
            if plain and self.worth([plain]):
                yield "numbers", plain
        if b"%" in text:
            plain = unquote_to_bytes(text)
            if plain != text:
                yield "percent", plain
        letters = b"\n".join(
            run if len(run) >= MIN_LETTERS else b"\n".join(TEXT.findall(run))
            for run in UTF8.findall(data)
        )
        if b"\\" in letters:
            plain = unescape(letters)
            if plain != letters:
                yield "escapes", plain

    def worth(self, plains):
        """Those of `plains`, one run decoded from each start, that are
        something and not chance. When none is, a long run is not readable."""
        something = [plain for plain in plains if self.is_something(plain)]
        if not something and is_opaque(plains[0]):
            self.unread.add("not_understood")
        return something

    def is_something(self, plain):
        """Whether a search of `plain` could find more than chance."""
        lower = plain.lower()
        return (
            LONG_TEXT.search(plain) is not None
            or WIDE.search(plain) is not None
            or NARROW.search(plain) is not None
            or any(half in lower for _, _, halves in self.needles for half in halves)
            or next(self.compressed(plain), None) is not None
            or self.unbrotlied(plain) is not None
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
                self.app, self.helpers = None, []
                self.loop.call_soon_threadsafe(self.finish)
        self.leave()

    def leave(self):
        """exposure-live is done or gone: leave nothing of the run behind."""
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
        os._exit(0)

    def finish(self):
        for exchange in list(self.open.values()):
            self.close(exchange)
        self.later(self.say, "end", None)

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
        search.search(host.encode("utf-8", "replace"), "host")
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
