"""Exact JAM request fields and immutable, source-labelled results."""

from typing import Literal, NamedTuple

from . import _native


class Ce128Result(NamedTuple):
    requested_kind: Literal[128]
    wire_kind: Literal[128]
    origin: Literal["peer"]
    payload: bytes
    blocks: tuple[bytes, ...]
    empty_reason: str | None


class Ce129Result(NamedTuple):
    requested_kind: Literal[129]
    wire_kind: Literal[129]
    origin: Literal["peer"]
    payload: tuple[bytes, bytes]
    nodes: tuple[bytes, ...]
    entries: tuple[tuple[bytes, bytes], ...]


class Ce154Result(NamedTuple):
    requested_kind: Literal[154]
    wire_kind: Literal[128]
    origin: Literal["derived-from-ce128"]
    payload: bytes
    headers: tuple[bytes, ...]
    empty_reason: str | None


class PlaceholderResult(NamedTuple):
    requested_kind: Literal[130, 153]
    wire_kind: None
    origin: Literal["placeholder"]
    payload: bytes


def _uint(value: int, maximum: int, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")
    if not 0 <= value <= maximum:
        raise ValueError(f"{name} must be between 0 and {maximum}")
    return value


def request_ce130(block_hash: bytes) -> PlaceholderResult:
    """Return the local CE130 placeholder for a well-formed hash."""
    if not isinstance(block_hash, bytes):
        raise TypeError("block_hash must be bytes")
    if len(block_hash) != 32:
        raise ValueError("block_hash must be 32 bytes")
    return PlaceholderResult(130, None, "placeholder", _native._PLACEHOLDER)


def request_ce153(set_id: int) -> PlaceholderResult:
    """Return the local CE153 placeholder for a starting validator set ID."""
    _uint(set_id, 0xFFFFFFFF, "set_id")
    return PlaceholderResult(153, None, "placeholder", _native._PLACEHOLDER)


def request_capabilities() -> dict[int, str]:
    """Map each exact request to the source of its result, without I/O."""
    return {128: "peer", 129: "peer", 130: "placeholder",
            153: "placeholder", 154: "derived-from-ce128"}


class Ce128Client(_native.Ce128Client):
    """Authenticated native JAM client, including the v0.1.0 convenience methods."""

    __slots__ = ()
    request_ce130 = staticmethod(request_ce130)
    request_ce153 = staticmethod(request_ce153)
    request_capabilities = staticmethod(request_capabilities)

    def request_ce128(self, block_hash: bytes, direction: int, max_blocks: int) -> Ce128Result:
        """Return full original blocks from one directional CE128 stream."""
        payload, blocks, reason = self._request_range(
            block_hash, _uint(direction, 1, "direction"), _uint(max_blocks, 0xFFFFFFFF, "max_blocks"), False
        )
        return Ce128Result(128, 128, "peer", payload, tuple(blocks), reason)

    def request_ce129(self, block_hash: bytes, start_key: bytes, end_key: bytes, max_size: int) -> Ce129Result:
        """Return the peer's two deframed messages and their unverified state data."""
        payload, nodes, entries = self._request_state(
            block_hash, start_key, end_key, _uint(max_size, 0xFFFFFFFF, "max_size")
        )
        return Ce129Result(129, 129, "peer", payload, tuple(nodes), tuple(entries))

    def request_ce154(self, block_hash: bytes, direction: int, max_headers: int) -> Ce154Result:
        """Extract original ordered header spans from one CE128 block request."""
        payload, headers, reason = self._request_range(
            block_hash, _uint(direction, 1, "direction"), _uint(max_headers, 0xFFFFFFFF, "max_headers"), True
        )
        return Ce154Result(154, 128, "derived-from-ce128", payload, tuple(headers), reason)
