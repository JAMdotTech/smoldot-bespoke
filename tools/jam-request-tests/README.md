# Packaged JAM request checks

Run these checks from a standalone fork checkout. Use a fresh CPython 3.12+
virtual environment, Node 24, and an installed Chrome or Chromium browser.
Replace `WHEEL` with the exact path to the just-built platform wheel.

```sh
python -m pip install -r tools/jam-request-tests/requirements.txt
python -m pip install --no-index --no-deps WHEEL
python -I tools/jam-request-tests/check-wheel.py WHEEL
node tools/jam-request-tests/check-browser.mjs --bundle target/browser --peer-python /path/to/venv/python
```

`CHROME_BIN` selects a browser executable explicitly. The wheel runner checks
the installed facade and native extension against the given archive. The browser
runner checks `client.version` against the JavaScript and WASM it serves. Both
use a loopback peer with ephemeral credentials. Python uses Ed25519 QUIC,
Chromium uses HTTP/3 WebTransport with the fork's P-256 certificate format.
Each host is checked independently against the same vectors.

The peer records the stream kind and every length-prefixed request message.
Each positive request must match the complete expected stream through FIN. Each malformed
argument and each placeholder must leave the CE transcript unchanged. Fragmented
responses, malformed payloads, unexpected FIN, explicit reset and timeout use
the same connection code as successful reads. Browser tests select a single
passive peer and also start a separate offline client for placeholder checks.

CE131–152 exercise every public method on both protocol profiles. The peer
checks the exact bytes supplied by the caller, including empty messages, multiple
work-package frames, one CE140 proof message per shard, and a GRANDPA round
above the JavaScript safe-integer range. CE143 returns a preimage larger than
one MiB and the harness checks its length and SHA-256 digest. The fixture
uses synthetic package blobs and signatures on loopback.
The wheel test also exercises the existing proof-verified method with a captured
posterior root and a deliberately incorrect root.

## Fixture provenance

- GP 0.8.0 uses the fork's five-block PolkaJam capture. Its last two blocks
  have different body lengths and its first header contains an epoch marker.
  [CE128 capture](../../lib/src/jam/finality/fixtures/polkajam-ce128.json)
- GP 0.8.1 uses the captured genesis, its epoch-marked child and a later
  captured block with tickets. The later block's parent field is replaced
  with the child's hash to provide a consecutive structural test vector.
  The new header hash is calculated from those exact bytes. This synthetic
  block is used only for raw range and header extraction.
  [GP 0.8.1 capture](../../lib/src/jam/verify/fixtures/gp081-dev-genesis-child.json)
- CE129 replays PolkaJam's ordered C(4)–C(11) range, an early-stopping range,
  a singleton and an absent key. Some cases vary the requested maximum to
  test the unchanged u32 field and single-entry size exception.
  [State captures](../../lib/src/jam/trie/fixtures/README.md)
