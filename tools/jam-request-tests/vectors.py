"""Independent expected bytes for the two packaged JAM hosts."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

JAM = Path(__file__).resolve().parents[2] / "lib/src/jam"
U32_MAX = 2**32 - 1
UNKNOWN = b"\x42" * 32


def load(relative):
    return json.loads((JAM / relative).read_bytes())


def header_hash(header):
    return hashlib.blake2b(header, digest_size=32).digest()


def hexstr(data):
    return "0x" + data.hex()


def frame(payload):
    return len(payload).to_bytes(4, "little") + payload


def unframe(data):
    if len(data) < 4:
        raise ValueError("short fixture frame prefix")
    size = int.from_bytes(data[:4], "little")
    if len(data) < 4 + size:
        raise ValueError("short fixture frame payload")
    return data[4:4 + size], data[4 + size:]


def block_request(anchor, direction, maximum):
    return anchor + bytes([direction]) + maximum.to_bytes(4, "little")


def state_request(anchor, start, end, maximum):
    return anchor + start + end + maximum.to_bytes(4, "little")


def chain_data(version):
    if version == "0.8.0":
        spec = load("fixtures/polkajam/chain-spec.polkajam.json")
        captured = load("finality/fixtures/polkajam-ce128.json")
        payload, tail = unframe(bytes.fromhex(captured["response_frame_hex"]))
        assert not tail
        blocks = []
        for item in captured["blocks"]:
            header = payload[item["start"]:item["body_start"]]
            assert header_hash(header).hex() == item["header_hash"]
            blocks.append((header, payload[item["start"]:item["end"]]))
        # #3 and #4 of this live range have different body lengths. #0 has an epoch marker.
        walk = blocks[2:5]
        marked = blocks[0]
    else:
        captured = load("verify/fixtures/gp081-dev-genesis-child.json")
        spec = captured["spec"]
        genesis = bytes.fromhex(spec["genesis_header"])
        first = bytes.fromhex(captured["ce128_payload"])
        recent = bytes.fromhex(captured["ce128_recent_payload"])
        assert header_hash(first[:746]).hex() == "94f8033f49c8fe2be45733735475207da75aee9977dc0d190bab496d6286084d"
        assert header_hash(recent[:297]).hex() == "3165f61fa5d87c1c070a9df93bf17951f048f856c0c3b340f7d88aa00e3de6ac"
        # The captures aren't consecutive. Change only the second block's parent to
        # build a structural range fixture. Its signature is deliberately not a finality oracle.
        second = header_hash(first[:746]) + recent[32:]
        walk = [(genesis, genesis + bytes(7)), (first[:746], first), (second[:297], second)]
        marked = walk[1]
    assert all(header_hash(a[0]) == b[0][:32] for a, b in zip(walk, walk[1:]))
    assert len({len(block) - len(header) for header, block in walk}) > 1
    assert marked[0][100] == 1
    return dict(spec, protocol_version=version, bootnodes=[], bootnodes_p256=[]), walk, marked


@dataclass
class Case:
    name: str
    kind: int
    args: list
    result: dict | None
    wire: bytes | None = None  # Whole request including kind and framing
    response: bytes | None = None  # None means explicitly reset the stream
    stall: bool = False

    def public(self):
        return dict(name=self.name, kind=self.kind, args=self.args, expected=self.result,
                    wire=None if self.wire is None else hexstr(self.wire))


def placeholder(kind, argument, name):
    return Case(name, kind, [argument], {
        "origin": "placeholder", "requestedKind": kind, "wireKind": None, "payload": "0xDEADBEEF",
    })


def range_case(name, kind, anchor, direction, count, rows=(), empty=None):
    headers = [header for header, _ in rows]
    blocks = [block for _, block in rows]
    items = headers if kind == 154 else blocks
    expected = dict(
        origin="derived-from-ce128" if kind == 154 else "peer", requestedKind=kind, wireKind=128,
        payload=hexstr(b"".join(items)), emptyReason=empty,
    )
    expected["headers" if kind == 154 else "blocks"] = list(map(hexstr, items))
    return Case(name, kind, [hexstr(anchor), direction, count], expected,
                b"\x80" + frame(block_request(anchor, direction, count)), frame(b"".join(blocks)))


def decode_entries(payload):
    """Decode GP appendix C length of each value independently of either client."""
    entries = []
    while payload:
        key, rest = payload[:31], payload[31:]
        first = rest[0]
        extra = 8 - (255 ^ first).bit_length()
        high = first & (127 >> extra)
        size = (high << (8 * extra)) + int.from_bytes(rest[1:1 + extra], "little")
        value = rest[1 + extra:1 + extra + size]
        assert len(value) == size
        entries.append(dict(key=hexstr(key), value=hexstr(value)))
        payload = rest[1 + extra + size:]
    return entries


def state_case(name, request, response):
    nodes, rest = unframe(response)
    entries, tail = unframe(rest)
    assert len(request) == 98 and len(nodes) % 64 == 0 and not tail
    args = [hexstr(request[:32]), hexstr(request[32:63]), hexstr(request[63:94]),
            int.from_bytes(request[94:], "little")]
    expected = dict(origin="peer", requestedKind=129, wireKind=129,
                    payload=[hexstr(nodes), hexstr(entries)], entries=decode_entries(entries),
                    nodes=[hexstr(nodes[i:i + 64]) for i in range(0, len(nodes), 64)])
    return Case(name, 129, args, expected, b"\x81" + frame(request), response)


def exchange_cases(core_count):
    """Caller-supplied protocol messages. Both hosts see these same wire vectors."""
    root = bytes(range(32))
    signature = bytes(range(64))  # Distinct fixed-width bytes for transport tests.
    core = b"\x01\x00"
    slot = (0x1234ABCD).to_bytes(4, "little")
    epoch = (0xAABBCCDD).to_bytes(4, "little")
    request_round = (2**64 - 2).to_bytes(8, "little")
    set_id = U32_MAX.to_bytes(4, "little")
    # Proof data, abstract GP package/bundle blobs and report data are never executed.
    ticket = epoch + b"\x01" + bytes(range(196)) * 4
    package = b"fixture work-package"
    bundle = b"fixture work-package bundle"
    # Availability specification, refinement context, empty dependencies,
    # core index, authorizer, gas and empty output, lookup entries and results.
    report = bytes(104 + 168) + b"\x00\x01" + root + b"\x07\x00\x00\x00"
    guarantees = b"\x02" + b"\x01\x00" + signature + b"\x02\x00" + signature
    shard_request = root + core
    # R=3 for the six-validator set in the main JAMNP specification.
    shard = bytes([0xBE]) * (4104 // 3)
    segments = bytes([0x39]) * 4104
    segment_indices = b"\x02\x01\x00\x07\x00"
    shard_query = shard_request + segment_indices
    co_path = b"\x00" + root
    path_with_leaf = b"\x02" + shard + b"\x01" + root * 2
    target = root + bytes(reversed(root))
    signed_vote = target + slot + signature + root
    commit = target + slot + b"\x01" + signed_vote
    catchup = request_round + b"\x01" + signed_vote + b"\x01" + signed_vote + target + slot
    preimage = b"a public CE143 fixture"
    h = header_hash(preimage)
    cases = []

    def exchange(kind, name, request, replies):
        args = [list(map(hexstr, request))]
        expected = dict(origin="peer", requestedKind=kind, wireKind=kind,
                        messages=list(map(hexstr, replies)))
        wire = bytes([kind]) + b"".join(map(frame, request))
        case = Case(f"ce{kind}-{name}", kind, args, expected, wire, b"".join(map(frame, replies)))
        cases.append(case)
        return case

    exchange(131, "ticket-proxy", [ticket], [])
    exchange(132, "ticket-distribution", [ticket], [])
    exchange(133, "package", [core + package, b""], [])
    mappings = b"\x01" + root * 2
    exchange(134, "share", [core + b"\x06\x00" + mappings, bundle], [root + signature])
    exchange(135, "report-distribution", [report + slot + guarantees], [])
    exchange(136, "report", [header_hash(report)], [report])
    exchange(137, "distribute-shards", [shard_request], [b"bundle shard", shard, co_path])
    exchange(138, "audit-shard", [shard_request], [b"bundle shard", co_path])
    exchange(139, "segment-shards", [shard_query], [shard * 2])
    exchange(140, "two-justifications", [shard_query], [shard * 2, co_path, path_with_leaf])
    exchange(141, "assurance", [root + bytes([1]) + bytes((core_count + 7) // 8 - 1) + signature], [])
    exchange(142, "announce-preimage", [epoch + h + len(preimage).to_bytes(4, "little")], [])
    exchange(143, "preimage", [h], [preimage])
    exchange(143, "empty-preimage", [header_hash(b"")], [b""])
    # Avoid shipping the expected megabyte twice through the browser's fixture JSON.
    # The independent digest covers every byte returned by the client.
    large = b"large-preimage\0" * 70_000
    case = exchange(143, "over-one-mib", [header_hash(large)], [])
    case.result.pop("messages")
    case.result["messageChecks"] = [[len(large), hashlib.sha256(large).hexdigest()]]
    case.response = frame(large)
    assurance_sig = bytes(range(96))
    exchange(144, "audit-intents", [root + core + b"\0" + assurance_sig
                                  + root + core + b"\1" + core + assurance_sig], [])
    exchange(145, "judgments", [epoch + core + b"\0" + slot + guarantees + root + signature
                              + epoch + core + b"\1" + root + signature], [])
    exchange(146, "bundle-submission", [core + mappings, package, b"extra", segments, b"\x01" + root], [])
    exchange(147, "bundle", [root], [bundle])
    exchange(148, "two-segments", [root + segment_indices], [segments * 2, b"\x00\x01" + root])
    exchange(149, "vote", [request_round + set_id + b"\x01" + signed_vote], [])
    exchange(150, "commit", [request_round + set_id + commit], [])
    exchange(151, "state", [request_round + set_id + slot], [])
    exchange(152, "catch-up", [request_round + set_id], [catchup])
    for kind in range(131, 153):
        # Invalid locally, even for an acknowledgment-only exchange.
        cases.append(Case(f"ce{kind}-missing-request-frame", kind, [[]], None))

    for kind, name, request, invalid in (
        (140, "missing-last-proof", [shard_query], frame(shard * 2) + frame(co_path)),
        (143, "wrong-preimage", [h], frame(b"other")),
        (136, "truncated-report", [header_hash(report)], frame(report[:-1])),
        (138, "reset", [shard_request], None),
        (151, "unexpected-ack-frame", [request_round + set_id + slot], frame(b"")),
        (152, "partial-catch-up", [request_round + set_id], frame(catchup)[:-1]),
    ):
        case = exchange(kind, name, request, [])
        case.result, case.response = None, invalid
    return cases


def fixture(version):
    spec, walk, marked = chain_data(version)
    anchor, _, tip = [header_hash(header) for header, _ in walk]
    cases = [placeholder(130, hexstr(anchor), "local-justification"),
             placeholder(153, 0, "local-genesis-set"), placeholder(153, U32_MAX, "local-largest-set")]
    for kind in (128, 154):
        def append(name, origin, direction, count, rows=(), empty=None):
            case = range_case(f"ce{kind}-{name}", kind, origin, direction, count, rows, empty)
            cases.append(case)
            return case

        append("ascending-two", anchor, 0, 2, walk[1:])
        append("descending-three", tip, 1, 3, walk[::-1])
        append("short-u32-max", anchor, 0, U32_MAX, walk[1:2])
        append("marked-header", header_hash(marked[0]), 1, 1, [marked])
        append("zero", tip, 1, 0, empty="zero-maximum")
        append("known-tip", tip, 0, 1, empty="known-tip")
        append("indeterminate", UNKNOWN, 0, 1, empty="indeterminate")
        append("empty-descending", UNKNOWN, 1, 1, empty="unavailable")
        for name, response in (
            ("unknown-reset", None),
            ("wrong-anchor", frame(walk[0][1])),
            ("broken-link", frame(walk[1][1] * 2)),
            ("too-many", frame(walk[1][1] + walk[2][1])),
            ("truncated-body", frame(walk[1][1][:-1])),
            ("early-fin", b"\x07\0"),
            ("trailing-frame", frame(walk[1][1]) + frame(b"")),
            ("receive-limit", U32_MAX.to_bytes(4, "little")),
        ):
            start = UNKNOWN if name == "unknown-reset" else anchor
            case = append(name, start, 0, 1 if name == "too-many" else 2)
            case.response, case.result = response, None
    capture = load("trie/fixtures/polkajam-ce129.json")
    join = load("trie/fixtures/polkajam-join.json")
    multi = next(x for x in join["exchanges"] if x["name"] == "join-range-c4-c11")
    single, partial, absent, _ = capture["exchanges"]
    for name, record, max_size in (("ordered-range", multi, 39071), ("max-u32", multi, U32_MAX),
                                   ("partial-single-oversized", partial, 1),
                                   ("zero-single-oversized", single, 0),
                                   ("absent", absent, absent["max_size"])):
        req, tail = unframe(bytes.fromhex(record["request_frame_hex"]))
        assert not tail
        response = bytes.fromhex(record["response_frame_hex"])
        cases.append(state_case("ce129-" + name, req[:-4] + max_size.to_bytes(4, "little"), response))
    request, _ = unframe(bytes.fromhex(multi["request_frame_hex"]))
    response = bytes.fromhex(multi["response_frame_hex"])
    nodes, entries_frame = unframe(response)
    entries, _ = unframe(entries_frame)
    for name, bad_request, reply in (
        ("bad-order", request, frame(nodes) + frame(entries + entries)),
        ("out-of-range", request[:63] + request[32:63] + request[94:], response),
        ("oversize-multiple", request[:-4] + (1).to_bytes(4, "little"), response),
        ("malformed-node", request, frame(nodes[:-1]) + entries_frame),
        ("truncated-entry", request, frame(nodes) + frame(entries[:-1])),
        ("missing-entries", request, frame(nodes)),
        ("trailing", request, response + b"\x00"),
        ("reset", request, None),
    ):
        base = state_case("ce129-" + name, bad_request, response)
        base.response, base.result = reply, None
        cases.append(base)
    for kind in (128, 154):
        cases.extend([Case(f"ce{kind}-bad-hash", kind, ["0x12", 0, 1], None),
                      Case(f"ce{kind}-bad-direction", kind, [hexstr(anchor), 2, 1], None),
                      Case(f"ce{kind}-overflow", kind, [hexstr(anchor), 0, 2**32], None)])
    key = hexstr(bytes(31))
    cases.extend([Case("ce129-bad-width", 129, [hexstr(tip), "0x12", key, 1], None),
                  Case("ce129-reversed", 129, [hexstr(tip), hexstr(b"\xff" * 31), key, 1], None),
                  Case("ce129-negative", 129, [hexstr(tip), key, key, -1], None),
                  Case("ce130-bad-width", 130, ["0x12"], None),
                  Case("ce153-overflow", 153, [2**32], None),
                  Case("ce153-negative", 153, [-1], None)])
    # Core count is the fourth field of the 122-byte protocol parameters (u16 LE).
    core_count = int.from_bytes(bytes.fromhex(spec["protocol_parameters"])[24:26], "little")
    cases.extend(exchange_cases(core_count))
    cases.append(Case("ce128-timeout", 128, [hexstr(tip), 1, 1], None,
                      b"\x80" + frame(block_request(tip, 1, 1)), stall=True))
    return spec, tip + walk[-1][0][96:100] + b"\0", cases
