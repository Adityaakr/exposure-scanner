"""The made-up servers of the tests, on the loopback address.

`servers.py FOLDER` writes `ca.pem`, `ports.json` and, for each request that
arrived, a line of `received.jsonl`: what a server saw, to compare with what
`exposure-live` reports. It answers every request with a cookie and a body
that no report may hold.
"""

import asyncio
import datetime
import json
import ssl
import sys
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import wsproto
import wsproto.events as ws
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

FOLDER = Path(sys.argv[1])
ANSWER = b'{"account":"CANARY-answer"}'
COOKIE = "session=CANARY-set-cookie"


def received(host, path, size, kind):
    with open(FOLDER / "received.jsonl", "a", encoding="utf-8") as log:
        log.write(json.dumps({"host": host, "path": path, "bytes": size, "kind": kind}) + "\n")


def certificates():
    now = datetime.datetime.now(datetime.timezone.utc)

    def made(name, issuer, key, signer, extension):
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(extension, critical=False)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
                critical=False,
            )
            .sign(signer, hashes.SHA256())
        )

    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Made-up servers")])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    ca = made(ca_name, ca_name, ca_key, ca_key, x509.BasicConstraints(True, None))
    names = [x509.DNSName(name) for name in ("*.example.com", "*.drop.example.com")]
    leaf = made(name, ca_name, key, ca_key, x509.SubjectAlternativeName(names))
    (FOLDER / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (FOLDER / "leaf.pem").write_bytes(
        leaf.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


async def web(reader, writer):
    try:
        protocol = writer.get_extra_info("ssl_object").selected_alpn_protocol()
        await (http2 if protocol == "h2" else http1)(reader, writer)
    except (OSError, EOFError):
        pass
    finally:
        writer.close()


async def http1(reader, writer):
    while True:
        head = await reader.readuntil(b"\r\n\r\n")
        line, *fields = head.decode("latin-1").split("\r\n")
        path = line.split(" ")[1]
        headers = {k.lower(): v.strip() for k, _, v in (f.partition(":") for f in fields if f)}
        if headers.get("upgrade") == "websocket":
            return await socket(reader, writer, head, headers["host"], path)
        body = await reader.readexactly(int(headers.get("content-length", 0)))
        received(headers["host"], path, len(body), "http/1.1")
        writer.write(
            b"HTTP/1.1 200 OK\r\nset-cookie: %s\r\ncontent-length: %d\r\n\r\n%s"
            % (COOKIE.encode(), len(ANSWER), ANSWER)
        )
        await writer.drain()


async def socket(reader, writer, head, host, path):
    server = wsproto.WSConnection(wsproto.ConnectionType.SERVER)
    server.receive_data(head)
    size = 0
    while True:
        for event in server.events():
            if isinstance(event, ws.Request):
                offered = [wsproto.extensions.PerMessageDeflate()]
                writer.write(server.send(ws.AcceptConnection(extensions=offered)))
            elif isinstance(event, ws.Message):
                size += len(event.data)
            elif isinstance(event, ws.CloseConnection):
                writer.write(server.send(event.response()))
                received(host, path, size, "websocket")
                return
        data = await reader.read(65536)
        if not data:
            return
        server.receive_data(data)


async def http2(reader, writer):
    server = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
    server.initiate_connection()
    streams = {}
    while True:
        writer.write(server.data_to_send())
        await writer.drain()
        data = await reader.read(65536)
        if not data:
            return
        for event in server.receive_data(data):
            if isinstance(event, h2.events.RequestReceived):
                fields = {bytes(k): bytes(v).decode() for k, v in
                          ((k.encode() if isinstance(k, str) else k,
                            v.encode() if isinstance(v, str) else v) for k, v in event.headers)}
                streams[event.stream_id] = [fields[b":authority"], fields[b":path"], 0]
            elif isinstance(event, h2.events.DataReceived):
                streams[event.stream_id][2] += len(event.data)
                server.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded):
                received(*streams.pop(event.stream_id), "h2")
                fields = [(":status", "200"), ("set-cookie", COOKIE)]
                server.send_headers(event.stream_id, fields)
                server.send_data(event.stream_id, ANSWER, end_stream=True)


async def raw(reader, writer):
    data = await reader.read()
    received("raw.example.com", "", len(data), "raw")
    writer.close()


async def main():
    certificates()
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.load_cert_chain(FOLDER / "leaf.pem")
    tls.set_alpn_protocols(["h2", "http/1.1"])
    servers = {
        "web": await asyncio.start_server(web, "127.0.0.1", 0, ssl=tls),
        "raw": await asyncio.start_server(raw, "127.0.0.1", 0),
    }
    ports = {name: server.sockets[0].getsockname()[1] for name, server in servers.items()}
    (FOLDER / "ports.json.part").write_text(json.dumps(ports))
    (FOLDER / "ports.json.part").rename(FOLDER / "ports.json")
    await asyncio.to_thread(sys.stdin.read)  # until the test lets go of it


asyncio.run(main())
