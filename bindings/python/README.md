# JAM Client

This package is the reusable native chain-transport boundary for JAM Explorer.
It provides an authenticated UP0 finality-anchor receipt, a compatibility
method for one *raw*, deframed CE128 block-response payload, a bounded
session-batch method for ordered exact block payloads, bounded directional
range methods that retain each original header byte span without re-encoding
it, and bounded locally proof-verified CE129 state ranges.

Applications own finality policy and persistence. A collector must authenticate
the original header byte span against a trusted hash with BLAKE2b-256 before
storing it.

## Outbound exchanges in v0.1.2

Each method from `client.request_ce131(messages)` through
`client.request_ce152(messages)` takes a list or tuple of encoded message
bodies. Supply each body as `bytes`. The client frames them, sends them in one
stream, and returns an `ExchangeResult` with a tuple of original peer messages.
[Message layouts and Python examples](../../V0.1.2.md)

## Exact requests introduced in v0.1.1

Configure `Ce128Client` with the chain's `protocol_version="0.8.0"` or
`"0.8.1"` and the connection deadline in `request_timeout_ms` (default
10,000). Existing callers default to GP 0.8.0. ALPN identifies the transport.
The configured Gray Paper profile determines how the client reads header bytes.

| Method | Result |
| --- | --- |
| `client.request_ce128(block_hash, direction, max_blocks)` | One kind-128 exchange. `payload` contains the exact deframed sequence and `blocks` holds complete original block spans, including extrinsic bodies. |
| `client.request_ce129(block_hash, start_key, end_key, max_size)` | One kind-129 exchange. `payload` contains the two deframed messages in order. `nodes` and `entries` contain the decoded peer-reported state data. The existing verified range method additionally checks a trusted posterior root. |
| `client.request_ce154(block_hash, direction, max_headers)` | One kind-128 exchange. `headers` holds ordered original header spans and `payload` is their concatenation. |
| `request_ce130(block_hash)` and `request_ce153(set_id)` | Local placeholders callable without a client. Both return the four bytes `DE AD BE EF`. |

Use 32-byte hashes, 31-byte inclusive state keys, and unsigned 32-bit maxima
and set IDs. Direction 0 walks from a child upwards in slot order. Direction
1 starts at the anchor and walks towards its parents. Results carry
`requested_kind`, `wire_kind` and `origin`. The latter is `peer`,
`derived-from-ce128` or `placeholder`. Placeholders have `wire_kind=None`.
`request_capabilities()` returns the origin for each method without a connection.

An empty block/header result includes `empty_reason`. A zero maximum yields
`zero-maximum`. A positive descending request can yield `unavailable`. For
positive ascending requests, `known-tip` means the same peer advertised the
anchor as a leaf, or as its finalized block with no leaves. An empty reply without that evidence is
`indeterminate`. A stream reset raises an exception.

## Layout

```text
native/                         Rust workspace, locked independently
  crates/jam-ce128-core/        QUIC/TLS/UP0 lifecycle and raw CE128 framing
  crates/jam-client-py/         PyO3 extension module
python/jam_explorer_jam_client/ Small typed Python facade
```

The native adapter compiles the fork's [Rust core](../../lib/) with the `std`
feature. Its workspace and Cargo lockfile live under `native/`. Maturin packages
the PyO3 module and the typed Python facade together. The Python distribution
is `jam-explorer-jam-client` and the import is `jam_explorer_jam_client`.
`protocol_version` selects the header rules for the supplied protocol
parameters. `alpn_version` separately selects the QUIC protocol name.

## Python API

```python
from jam_explorer_jam_client import Ce128Client

client = Ce128Client(
    endpoint="quic://203.0.113.8:40000",
    genesis_hash=genesis_hash,
    peer_public_key=peer_ed25519_public_key,
    local_finalized_hash=known_finalized_hash,
    local_finalized_slot=known_finalized_slot,
    protocol_parameters=encoded_protocol_parameters,
    # Required by the selected network profile; current dev is 1.
    alpn_version=1,
    # Optional hard pin, if the deployment maintains one:
    peer_certificate_der=None,
    # Omit both for a new in-memory Ed25519 client identity, or supply both
    # to use a persistent PKCS#8 identity:
    local_certificate_der=None,
    local_private_key_der=None,
)
# Open direct QUIC/TLS + UP0 and preserve the remote peer's asserted
# `Final = header_hash ++ slot` as source evidence. This does not verify
# GRANDPA finality and does not use HTTP or WebSocket RPC.
anchor = client.observe_up0_finality_anchor(timeout_ms=20_000)
assert len(anchor.peer_finalized_hash) == 32
assert anchor.peer_finalized_slot >= 0
# `handshake_wire` is the exact framed remote UP0 message. Persist it with
# `peer_public_key`, `configured_endpoint`, `connected_endpoint`, `alpn`,
# observed certificate, and certificate-pin metadata.
handshake_wire = anchor.handshake_wire

payload = client.fetch_block_raw(expected_hash, timeout_ms=20_000)
# Or share one authenticated QUIC/UP0 session across up to 32 exact raw block
# requests. An explicit peer retention boundary can return a non-empty prefix.
payloads = client.fetch_blocks_raw([expected_hash, parent_hash], timeout_ms=20_000)
# Or discover a descending CE128 range and retrieve up to 32 matching complete
# raw blocks over the same QUIC/UP0 session. This avoids a second connection
# between header discovery and body retrieval.
payloads = client.fetch_descending_blocks_raw(
    expected_hash, max_blocks=32, timeout_ms=20_000
)
# Or synchronize forward after a retained parent (for example, the chainspec
# genesis header). The first returned child names this hash as its parent.
payloads = client.fetch_ascending_blocks_raw(
    expected_parent_hash, max_blocks=32, timeout_ms=20_000
)
# For an initial capture, retain the UP0 receipt and its first descending
# batch without opening a second connection. With `None`, the range starts at
# this receipt's peer-finalized hash. Pass a durable cursor instead when
# resuming a stable target.
anchor, payloads = client.observe_up0_and_fetch_descending_blocks_raw(
    None, max_blocks=32, timeout_ms=20_000
)
# Preserve the UP0 receipt with a same-session genesis-up batch as well.
anchor, payloads = client.observe_up0_and_fetch_ascending_blocks_raw(
    expected_parent_hash, max_blocks=32, timeout_ms=20_000
)
# Or request up to 64 descending headers. A non-empty short prefix is valid.
headers = client.fetch_block_headers_raw(
    expected_hash, max_blocks=64, timeout_ms=20_000
)
# A narrow proof-verified CE129 state range. `state_block_hash` names the
# block whose posterior state is requested; `posterior_root` must come from
# that block's direct child's authenticated `prior_state_root`.
from jam_explorer_jam_client import Ce129StateRequest

request = Ce129StateRequest(
    state_block_hash,
    start_key,
    end_key,
    posterior_root,
    max_size=800_000,
)
anchor, state_responses = client.observe_up0_and_fetch_verified_state_ranges(
    [request], timeout_ms=20_000
)
# Each result retains ordered key/value entries and ordered 64-byte proof
# nodes, verified by the native client against `posterior_root`.
response = state_responses[0]
assert start_key <= response.complete_to <= end_key
# For a newly observed peer UP0 target, avoid a second connection between
# CE128 and CE129: fetch that exact child and bounded singleton keys for its
# parent on the one authenticated session. The native layer derives the
# requested parent and its posterior root from the decoded child header.
fixed_keys = [bytes((index,)) + bytes(30) for index in range(1, 17)]
anchor, child_payload, state_responses = (
    client.observe_up0_and_fetch_tip_parent_state_singletons(
        fixed_keys, max_size=800_000, timeout_ms=20_000
    )
)
client.close()
```

`Up0FinalityAnchorReceipt` records the profile genesis hash, the local
advertised final, the peer's advertised final and leaf count, exact framed UP0
message, configured profile endpoint, actually connected QUIC socket address,
configured Ed25519 peer key, verified negotiated ALPN, actual peer TLS leaf
certificate, and whether an explicit certificate pin was configured. A peer's
UP0 `Final` is an authenticated source assertion under the operator's
configured peer-trust policy. It is not a GRANDPA proof. Future
finality-protocol support can attach stronger evidence to the same collector
anchor without rewriting raw ancestry records.

The endpoint is explicit; an HTTP/WS RPC URL is not inferred or transformed.
`alpn_version` is profile data, not a client default to assume: it determines
the negotiated `jamnp-s/<version>/<genesis-prefix>` protocol name and is
checked after TLS before any JAMNP stream is opened.
The peer's configured Ed25519 public key is always required. If
`peer_certificate_der` is supplied, it is additionally pinned. Otherwise the
runtime-presented leaf must have that exact Ed25519 key, exactly one JAMNP-S
DNS SAN derived from it, no critical X.509 extensions, and current certificate
validity; rustls still
cryptographically verifies TLS `CertificateVerify` with that leaf key. This
avoids accepting a certificate solely because its contents claim a peer ID.

For an MVP peer that accepts unregistered client identities, omitting both
local identity parameters generates a new self-signed Ed25519 identity in
memory. Its sole JAMNP-S DNS SAN is calculated from its generated public key;
the minimal certificate intentionally avoids optional critical X.509 usage
extensions so it remains interoperable with JAMNP-S peers that validate only
the protocol's Ed25519 key/SAN profile. The key is never written to disk and
dies with the client. Supply both a local
certificate and its PKCS#8 private key when the deployment requires a stable,
authorized identity. Supplying only one is rejected. The client uses the
profile-selected ALPN derived from the configured genesis hash. Only one
request is in flight per client, all bytes are bounded by
`max_response_bytes`, and `close()` cancels a live request.

The compatibility and header-range APIs open a clean QUIC session per call.
The supplied-hash session-batch API opens sequential CE128 streams within one
clean session per batch. `fetch_descending_blocks_raw` first discovers the
authenticated descending header range, then opens up to four bounded raw-body
CE128 streams at once on that same session; it still returns only an ordered,
exact-header-bound contiguous prefix. `fetch_ascending_blocks_raw` applies
the same bounded range/body procedure in ascending-exclusive direction from a
locally retained parent; its first header must name that parent and each
following header must name its predecessor. Both preserve original complete
`Header ++ Extrinsic` payloads and never re-encode them.
`observe_up0_and_fetch_descending_blocks_raw` additionally keeps
the initial UP0 observation and first descending CE128 batch on that same
session: omitted `start_hash` means the receipt's UP0 final is the range
start; an explicit hash retains a stable local cursor.
`observe_up0_and_fetch_ascending_blocks_raw` keeps the same source receipt
with a required parent-anchored forward range. Persist either returned
anchor receipt before storing the independently authenticated raw blocks or
advancing a cursor. If CE128 fails after an authenticated UP0, the method
raises the normal CE128 exception with its `up0_anchor` attribute set to the
immutable receipt, so a Collector can retain that source evidence before
recording the fetch failure. If the fresh UP0 final is the configured genesis,
the method returns an allowed empty batch and does not request genesis through
CE128. The descending APIs have Smoldot verify the range's header hashes and
linkage, then prefix-bind each full body response to the
corresponding exact ranged header. A peer's explicit later unavailability
yields only the already received non-empty exact prefix. This avoids
connection-admission limits without carrying a remote session across batches.
Each deployment should demonstrate the configured UDP endpoint, TLS identity,
ALPN, UP0 handshake, and CE128 response behaviour; the public RPC port is not
a fallback.

## Bounded CE129 state ranges

`Ce129StateRequest` accepts an exact 32-byte named block hash, 31-byte start
and end keys, a 32-byte **posterior** state root, and a `max_size` no greater
than 800,000 bytes. A client call accepts from one through sixteen requests
and executes them serially after one authenticated UP0 handshake on one direct
QUIC session. It retains the UP0 receipt even when a later CE129 request
fails; the raised exception then carries it as `up0_anchor`, matching the
combined CE128 methods.

The state root is deliberately supplied by the caller. A JAM header's
`prior_state_root` describes state before that header's block executes, so the
posterior state at block `H` is anchored by its direct child `C`:

```text
CE129 request block = H.header_hash
verified posterior root = C.prior_state_root
```

The native extension uses Smoldot's bounded CE129 state machine, then verifies
the proof's ordered entries, inclusion, and range completeness against that
supplied root before it returns `Ce129StateResponse`. Its `proof_nodes` are
the exact ordered decoded 64-byte boundary nodes and `entries` are the ordered
decoded key/value pairs; the extension does not claim to reproduce a separate
authoritative framed-wire transcript. The caller still has to authenticate
the child header and decide finality policy. CE129 proof verification is not
GRANDPA verification.

`observe_up0_and_fetch_tip_parent_state_singletons` is the deliberately
narrow companion for a fresh peer target: it observes UP0, retrieves exactly
the advertised CE128 child, checks that child's header hash against the UP0
target, derives `child.parent_hash` and `child.prior_state_root`, and runs one
through sixteen distinct singleton CE129 requests on that same connection.
It returns the original child payload and proof-verified responses. This is
useful for short-retention diagnostic reads. The native layer checks the
decoded child-header hash against the UP0 target; callers still parse and
fully validate the original `Header ++ Extrinsic` payload and make the
finality decision themselves.

## Build and test

Run these commands from `bindings/python` in a checkout of this fork. Use Rust
1.93.0, a native linker, and a CPython 3.12 build environment. Set `python`
to that environment's interpreter, for example by activating its virtual
environment first. The wheel uses the CPython 3.12 stable ABI and is suitable
for ordinary GIL-enabled CPython 3.12, 3.13 and 3.14 on the same platform and
architecture. Each target OS and architecture needs its own wheel.

```sh
python -m pip install maturin==1.16.0
cargo test --locked --workspace --manifest-path native/Cargo.toml
python -m maturin build --release --locked --interpreter python --out ../../target/wheels
```

The native tests use the fork's [CE128 vectors](../../contracts/jam-ce128/v1/)
and [recorded CE129 exchange](../../lib/src/jam/trie/fixtures/polkajam-ce129.json).
The authenticated peer fixture binds UDP on loopback. The release wheel is under
`target/wheels/` at the fork root. For example, a Windows x64 build produces
`jam_explorer_jam_client-0.1.3-cp312-abi3-win_amd64.whl`.

From `bindings/python`, run the fork's installed-wheel check with a supported
interpreter. Replace `<wheel-name>` with the filename printed by Maturin.
The helper creates a fresh virtual environment, installs the wheel offline,
checks the extension and license bytes, and runs the Python tests.

```sh
python -I ../../tools/check-python-wheel.py ../../target/wheels/<wheel-name>
```

The wheel includes the fork's [license and Classpath exception](../../LICENSE).
