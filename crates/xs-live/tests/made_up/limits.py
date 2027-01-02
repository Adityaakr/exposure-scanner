"""Bodies made to keep the recorder's search busy must cost it seconds at
most, and what it gave up on must be said. `python limits.py`"""

import gzip
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[2] / "src"))
import recorder

SECRETS = {name: "xs" + digit * 30 for name, digit in (("env", "a"), ("source", "b"), ("prompt", "c"))}

for name, body, encodings, unread in (
    ("backslashes", b"\\" * 3_000_000, [], None),
    ("starts of gzip", recorder.GZIP * 300_000, [], "too_large"),
    ("starts of zstd", recorder.ZSTD * 300_000, [], "too_large"),
    ("a bomb", gzip.compress(bytes(300_000_000), 1), ["gzip"], "too_large"),
    ("noise", os.urandom(5_000_000), [], "not_understood"),
):
    search = recorder.Search(SECRETS)
    begun = time.monotonic()
    search.search(body, "body", encodings)
    took = time.monotonic() - begun
    # Far more than it takes, and far less than a search that is not bounded.
    assert took < 20, f"{name}: {took:.1f} s"
    assert unread is None or unread in search.unread, f"{name}: {search.unread}"
