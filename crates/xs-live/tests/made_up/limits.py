"""Bodies made to keep the recorder's search busy must cost it seconds at
most, and what it gave up on must be said. `python limits.py`"""

import base64
import gzip
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "src"))
import recorder

SECRETS = {name: "xs" + digit * 30 for name, digit in (("env", "a"), ("source", "b"), ("prompt", "c"))}
NOISE = os.urandom(2_000_000).decode("latin-1")

for name, body, encodings, unread in (
    ("backslashes", b"\\" * 3_000_000, [], None),
    ("starts of gzip", b"\x1f\x8b\x08" * 300_000, [], "too_large"),
    ("starts of zstd", b"\x28\xb5\x2f\xfd" * 300_000, [], "too_large"),
    ("starts of zlib", b"x^" * 2_000_000, [], "too_large"),
    ("gzip files in a row", gzip.compress(b"") * 100_000, ["gzip"], "too_large"),
    ("words that look encoded", b"src/components/Button.tsx: 1\n" * 150_000, [], None),
    ("a bomb", gzip.compress(bytes(300_000_000), 1), ["gzip"], "too_large"),
    ("noise", os.urandom(5_000_000), [], "not_understood"),
    ("noise as letters", NOISE.encode(), [], "not_understood"),
    ("noise in JSON", json.dumps({"a": NOISE}, ensure_ascii=False).encode(), [], "not_understood"),
    ("noise in JSON, escaped", json.dumps({"a": NOISE}).encode(), [], "not_understood"),
    ("noise as numbers", json.dumps(list(NOISE.encode("latin-1"))).encode(), [], "not_understood"),
    ("short lists", b"1,2,3,4,5,6,7,8,9,10;" * 300_000, [], None),
    ("accents", "d\u00e9j\u00e0 vu \u4e2d ".encode() * 400_000, [], None),
    ("zeros", bytes(10_000_000), [], None),
    ("noise in base64", base64.b64encode(os.urandom(15_000_000)), [], "not_understood"),
):
    search = recorder.Search(SECRETS)
    begun = time.monotonic()
    search.search(body, "body", encodings)
    took = time.monotonic() - begun
    # Far more than it takes, and far less than a search that is not bounded.
    assert took < 20, f"{name}: {took:.1f} s"
    assert unread is None or unread in search.unread, f"{name}: {search.unread}"
