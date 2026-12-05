"""Verify an installed release wheel against a real Ed25519 QUIC recording peer."""

import argparse
import asyncio
import hashlib
from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path
import sys
from zipfile import ZipFile

import jam_explorer_jam_client as api
from jam_explorer_jam_client import _native, requests

# Isolated Python deliberately excludes the script directory; admit only fixture helpers.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from peer import RecordingPeer
from vectors import hexstr, load, state_case, unframe


def verify_installation(wheel):
    if not _native.__file__.endswith(tuple(EXTENSION_SUFFIXES)):
        raise AssertionError(f"Expected a compiled Python extension, got {_native.__file__}")
    with ZipFile(wheel) as archive:
        for module in (api, requests, _native):
            installed = Path(module.__file__).resolve(strict=True)
            assert installed.is_relative_to(Path(sys.prefix).resolve()), installed
            assert installed.read_bytes() == archive.read(f"jam_explorer_jam_client/{installed.name}")


def json_bytes(value):
    if isinstance(value, bytes):
        return hexstr(value)
    if isinstance(value, (tuple, list)):
        return [json_bytes(item) for item in value]
    return value


def check_result(result, case):
    expected = case.result
    fields = dict(origin=result.origin, requestedKind=result.requested_kind,
                  wireKind=result.wire_kind)
    if 131 <= case.kind <= 152:
        if "messageChecks" in expected:
            fields["messageChecks"] = [[len(message), hashlib.sha256(message).hexdigest()] for message in result.messages]
        else:
            fields["messages"] = json_bytes(result.messages)
        assert fields == expected, f"{case.name}: wrong peer exchange or message boundaries"
        return
    fields["payload"] = json_bytes(result.payload)
    if case.kind in (128, 154):
        field = "blocks" if case.kind == 128 else "headers"
        fields[field] = json_bytes(getattr(result, field))
        fields["emptyReason"] = result.empty_reason
    elif case.kind == 129:
        fields.update(nodes=json_bytes(result.nodes),
                      entries=[dict(key=hexstr(k), value=hexstr(v)) for k, v in result.entries])
    else:
        assert result.payload == bytes.fromhex("deadbeef")
        assert getattr(result, "peer_id", None) is None
        fields["payload"] = fields["payload"].upper().replace("0X", "0x")
    for field in expected:
        assert fields[field] == expected[field], f"{case.name}: mismatch in {field}"


def run_case(owner, case):
    operation = getattr(owner, f"request_ce{case.kind}")
    if 131 <= case.kind <= 152:
        args = [[bytes.fromhex(x[2:]) for x in case.args[0]]]
    else:
        args = [bytes.fromhex(x[2:]) if isinstance(x, str) else x for x in case.args]
    try:
        result = operation(*args)
    except (ValueError, TypeError, OverflowError, TimeoutError, api.Ce128UnavailableError, api.Ce128FramingError):
        if case.result is not None:
            raise
    else:
        assert case.result is not None, f"{case.name}: accepted invalid input or response"
        check_result(result, case)


async def compatibility(client, peer):
    capture = load("trie/fixtures/polkajam-ce129.json")["exchanges"][0]
    request, tail = unframe(bytes.fromhex(capture["request_frame_hex"]))
    assert not tail
    case = state_case("legacy-verified", request, bytes.fromhex(capture["response_frame_hex"]))
    for correct in (True, False):
        peer.pending.append(case)
        root = bytes.fromhex(capture["root"]) if correct else bytes(32)
        arg = api.Ce129StateRequest(request[:32], request[32:63], request[63:94], root,
                                    max_size=int.from_bytes(request[94:], "little"))
        start = len(peer.records)
        try:
            _, responses = await asyncio.to_thread(client.observe_up0_and_fetch_verified_state_ranges,
                                                   [arg], timeout_ms=10000)
        except (api.Ce128UnavailableError, api.Ce128FramingError, ValueError):
            if correct:
                raise
        else:
            assert correct, "The verified read accepted a wrong posterior state root"
            assert len(responses) == 1
            assert [(hexstr(k), hexstr(v)) for k, v in responses[0].entries] == [
                (entry["key"], entry["value"]) for entry in case.result["entries"]]
        assert peer.records[start:] == [hexstr(case.wire)] and not peer.errors


async def check(version):
    peer = RecordingPeer(version)
    # These methods work without constructing a transport or even starting the peer.
    for case in peer.cases:
        if case.kind in (130, 153):
            run_case(api.Ce128Client, case)
    assert api.request_capabilities() == {
        **dict.fromkeys(range(131, 153), "peer"),
        128: "peer", 129: "peer", 130: "placeholder", 153: "placeholder", 154: "derived-from-ce128",
    }

    await peer.start(False)
    client = api.Ce128Client(endpoint=f"127.0.0.1:{peer.port}", genesis_hash=peer.genesis,
                             peer_public_key=peer.key.public_key().public_bytes_raw(),
                             local_finalized_hash=peer.genesis, local_finalized_slot=0,
                             protocol_parameters=bytes.fromhex(peer.spec["protocol_parameters"]),
                             protocol_version=version, request_timeout_ms=3000, max_response_bytes=2 * 1024 * 1024)
    try:
        for case in peer.cases:
            before, opened, handshakes = len(peer.records), len(peer.started), peer.handshakes
            try:
                await asyncio.to_thread(run_case, client, case)
            except Exception as error:
                raise AssertionError(f"GP {version} {case.name}; peer errors {peer.errors}") from error
            assert not peer.errors, peer.errors
            expected = [] if case.wire is None else [hexstr(case.wire)]
            assert peer.records[before:] == expected, f"{case.name}: wrong stream count or bytes"
            assert peer.started[opened:] == ([] if case.wire is None else [case.wire[0]]), case.name
            if case.wire is None:
                assert peer.handshakes == handshakes, f"{case.name}: unexpected UP0 handshake"
        peer.finish()
        await compatibility(client, peer)
        peer.finish()
        print(f"GP {version}: {len(peer.cases)} cases, {len(peer.records)} exact CE streams; verified CE129 correct/wrong roots")
    finally:
        client.close()
        peer.server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    verify_installation(args.wheel)
    for profile in ("0.8.0", "0.8.1"):
        asyncio.run(check(profile))
