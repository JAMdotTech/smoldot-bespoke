"""Black-box lifecycle checks for the installed PyO3 extension.

Run after installing the built wheel. This test uses the native ephemeral
local identity path and closes before it can open a network connection.
"""

from __future__ import annotations

import base64
import unittest

from jam_explorer_jam_client import (
    Ce128Client,
    Ce128ClosedError,
    Ce129StateRequest,
    Up0FinalityAnchorReceipt,
    request_capabilities,
    request_ce130,
    request_ce153,
)


# A configured runtime peer identity. No captured peer certificate is needed
# for the native client to build its dynamic identity verifier.
PEER_PUBLIC_KEY = base64.b64decode("aZOwC1D5n6I5OCGDyq1PoyQzAw0fmGDQ8wIHl/6yvQg=")
PROTOCOL_PARAMETERS = bytes.fromhex(
    "0a00000000000000010000000000000064000000000000000200200000000c000000"
    "809698000000000080f0fa020000000000ca9a3b00000000002d310100000000080010"
    "00080003001800000008000600500004008000050000fa00008070d20000093d00000c"
    "000000c0000080000000000c00000a000000"
)


class Ce128ClientTerminationTest(unittest.TestCase):
    def make_client(self) -> Ce128Client:
        return Ce128Client(
            endpoint="127.0.0.1:40000",
            genesis_hash=bytes(32),
            peer_public_key=PEER_PUBLIC_KEY,
            local_finalized_hash=bytes(32),
            local_finalized_slot=0,
            protocol_parameters=PROTOCOL_PARAMETERS,
            max_response_bytes=37,
            max_handshake_leaves=0,
        )

    def test_close_cancels_before_any_network_work(self) -> None:
        client = self.make_client()
        self.assertFalse(client.closed)
        client.close()
        self.assertTrue(client.closed)
        with self.assertRaises(Ce128ClosedError):
            client.fetch_block_raw(bytes(32), timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.fetch_blocks_raw([bytes(32)], timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.fetch_descending_blocks_raw(bytes(32), max_blocks=1, timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.fetch_ascending_blocks_raw(bytes(32), max_blocks=1, timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.observe_up0_and_fetch_descending_blocks_raw(max_blocks=1, timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.observe_up0_and_fetch_ascending_blocks_raw(
                bytes(32), max_blocks=1, timeout_ms=1
            )
        with self.assertRaises(Ce128ClosedError):
            client.fetch_block_headers_raw(bytes(32), max_blocks=1, timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.observe_up0_finality_anchor(timeout_ms=1)

    def test_exact_methods_keep_timeouts_and_profile_out_of_the_request(self) -> None:
        for version in ("0.8.0", "0.8.1"):
            client = Ce128Client(
                "127.0.0.1:1", bytes(32), PEER_PUBLIC_KEY, bytes(32), 0,
                PROTOCOL_PARAMETERS, protocol_version=version, request_timeout_ms=50,
            )
            client.close()
            for maximum in (0, 0xFFFFFFFF):
                for direction in (0, 1):
                    with self.assertRaises(Ce128ClosedError):
                        client.request_ce128(bytes(32), direction, maximum)
                    with self.assertRaises(Ce128ClosedError):
                        client.request_ce154(bytes(32), direction, maximum)
                with self.assertRaises(Ce128ClosedError):
                    client.request_ce129(bytes(32), bytes(31), bytes(31), maximum)
        with self.assertRaises(ValueError):
            Ce128Client("127.0.0.1:1", bytes(32), PEER_PUBLIC_KEY, bytes(32), 0,
                        PROTOCOL_PARAMETERS, protocol_version="1.0")

    def test_exact_methods_reject_invalid_fields_before_connecting(self) -> None:
        client = self.make_client()
        try:
            for method in (client.request_ce128, client.request_ce154):
                for args in ((b"x", 0, 1), (bytes(32), 2, 1), (bytes(32), 0, -1),
                             (bytes(32), 0, 0x100000000), (bytes(32), True, 1)):
                    with self.assertRaises((ValueError, TypeError)):
                        method(*args)
            for args in ((b"x", bytes(31), bytes(31), 10),
                         (bytes(32), bytes(1), bytes(31), 10),
                         (bytes(32), bytes(31), bytes(32), 10),
                         (bytes(32), b"\xff" * 31, bytes(31), 10),
                         (bytes(32), bytes(31), bytes(31), 0x100000000)):
                with self.assertRaises((ValueError, TypeError)):
                    client.request_ce129(*args)
        finally:
            client.close()

    def test_placeholders_work_without_a_client(self) -> None:
        self.assertEqual(request_capabilities(), {
            128: "peer", 129: "peer", 130: "placeholder",
            **dict.fromkeys(range(131, 153), "peer"), 153: "placeholder", 154: "derived-from-ce128",
        })
        for function, value, kind in ((request_ce130, bytes(32), 130),
                                      (Ce128Client.request_ce153, 0, 153),
                                      (request_ce153, 0xFFFFFFFF, 153)):
            result = function(value)
            self.assertEqual(result.requested_kind, kind)
            self.assertIsNone(result.wire_kind)
            self.assertEqual(result.origin, "placeholder")
            self.assertEqual(result.payload, bytes.fromhex("deadbeef"))
        for value in (None, b"", bytes(33), 32):
            with self.assertRaises((ValueError, TypeError)):
                request_ce130(value)
        for value in (True, -1, 0x100000000):
            with self.assertRaises((ValueError, TypeError)):
                request_ce153(value)

    def test_range_count_is_rejected_before_network_work(self) -> None:
        client = self.make_client()
        with self.assertRaises(ValueError):
            client.fetch_block_headers_raw(bytes(32), max_blocks=0, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.fetch_block_headers_raw(bytes(32), max_blocks=257, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.fetch_descending_blocks_raw(bytes(32), max_blocks=0, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.fetch_descending_blocks_raw(bytes(32), max_blocks=33, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.fetch_ascending_blocks_raw(bytes(32), max_blocks=0, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.fetch_ascending_blocks_raw(bytes(32), max_blocks=33, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_descending_blocks_raw(max_blocks=0, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_descending_blocks_raw(bytes(31), max_blocks=1, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_descending_blocks_raw(max_blocks=33, timeout_ms=1)
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_ascending_blocks_raw(
                bytes(31), max_blocks=1, timeout_ms=1
            )
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_ascending_blocks_raw(
                bytes(32), max_blocks=33, timeout_ms=1
            )
        client.close()

    def test_up0_anchor_receipt_surface_and_timeout_are_available(self) -> None:
        expected_properties = {
            "genesis_hash",
            "local_finalized_hash",
            "local_finalized_slot",
            "peer_finalized_hash",
            "peer_finalized_slot",
            "peer_leaf_count",
            "handshake_wire",
            "configured_endpoint",
            "connected_endpoint",
            "peer_public_key",
            "alpn",
            "peer_certificate_der",
            "peer_certificate_pinned",
        }
        self.assertTrue(
            all(
                hasattr(Up0FinalityAnchorReceipt, property_name)
                for property_name in expected_properties
            )
        )
        client = self.make_client()
        with self.assertRaises(ValueError):
            client.observe_up0_finality_anchor(timeout_ms=0)
        client.close()

    def test_raw_session_batch_shape_is_rejected_before_network_work(self) -> None:
        client = self.make_client()
        with self.assertRaises(ValueError):
            client.fetch_blocks_raw([], timeout_ms=1)
        with self.assertRaises(ValueError):
            client.fetch_blocks_raw([bytes(32)] * 33, timeout_ms=1)
        client.close()

    def test_response_limit_is_rejected_before_identity_parsing(self) -> None:
        with self.assertRaises(ValueError):
            Ce128Client(
                endpoint="127.0.0.1:40000",
                genesis_hash=bytes(32),
                peer_public_key=bytes(32),
                local_finalized_hash=bytes(32),
                local_finalized_slot=0,
                protocol_parameters=b"not read when cap is invalid",
                max_response_bytes=36,
            )

    def test_bounded_ce129_surface_validates_request_and_respects_close(self) -> None:
        key = bytes((11,)) + bytes(30)
        request = Ce129StateRequest(
            bytes(32),
            key,
            key,
            bytes(32),
            max_size=800_000,
        )
        self.assertEqual(request.start_key, key)
        self.assertEqual(request.end_key, key)
        self.assertEqual(request.max_size, 800_000)
        with self.assertRaises(ValueError):
            Ce129StateRequest(bytes(32), key, key, bytes(32), max_size=800_001)
        with self.assertRaises(ValueError):
            Ce129StateRequest(bytes(32), bytes((12,)) + bytes(30), key, bytes(32))

        client = self.make_client()
        client.close()
        with self.assertRaises(Ce128ClosedError):
            client.observe_up0_and_fetch_verified_state_ranges([request], timeout_ms=1)
        with self.assertRaises(Ce128ClosedError):
            client.observe_up0_and_fetch_tip_parent_state_singletons([key], timeout_ms=1)

    def test_tip_parent_ce129_singletons_are_rejected_before_network_work(self) -> None:
        key = bytes((11,)) + bytes(30)
        other_key = bytes((12,)) + bytes(30)
        client = self.make_client()
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_tip_parent_state_singletons([], timeout_ms=1)
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_tip_parent_state_singletons(
                [key] * 17, timeout_ms=1
            )
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_tip_parent_state_singletons(
                [bytes(30)], timeout_ms=1
            )
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_tip_parent_state_singletons(
                [key, key], timeout_ms=1
            )
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_tip_parent_state_singletons(
                [key, other_key], max_size=0, timeout_ms=1
            )
        with self.assertRaises(ValueError):
            client.observe_up0_and_fetch_tip_parent_state_singletons(
                [key, other_key], max_size=800_001, timeout_ms=1
            )
        client.close()


if __name__ == "__main__":
    unittest.main()
