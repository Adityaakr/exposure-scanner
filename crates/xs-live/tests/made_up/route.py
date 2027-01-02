"""Loaded beside the recorder in the tests only: every `example.com` name is
one of the made-up servers on this machine, and no other name leads
anywhere, so a test cannot reach the internet."""

import asyncio
import json
import os

PORTS = json.loads(os.environ["MADE_UP_PORTS"])
real = asyncio.open_connection


async def open_connection(host, port, **options):
    if not host.endswith("example.com"):
        raise OSError("not a made-up server")
    if host == "down.example.com":
        raise OSError("this server is down")
    return await real("127.0.0.1", PORTS["raw" if port == 7000 else "web"], **options)


asyncio.open_connection = open_connection
