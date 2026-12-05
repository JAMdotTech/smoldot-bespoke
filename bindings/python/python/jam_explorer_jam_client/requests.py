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


class ExchangeResult(NamedTuple):
    """Original peer messages in wire order. An empty tuple means the peer sent only FIN."""
    requested_kind: int
    wire_kind: int
    origin: Literal["peer"]
    messages: tuple[bytes, ...]


def _exchange_method(kind: int, operation: str):
    def request(self, messages: list[bytes] | tuple[bytes, ...]) -> ExchangeResult:
        if not isinstance(messages, (tuple, list)):
            raise TypeError("messages must be a list or tuple of bytes")
        return ExchangeResult(kind, kind, "peer", tuple(self._request_exchange(kind, messages)))

    request.__name__ = f"request_ce{kind}"
    request.__qualname__ = f"Ce128Client.{request.__name__}"
    request.__doc__ = f"{operation}. Supply the ordered, deframed JAMNP message bodies."
    return request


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
            **dict.fromkeys(range(131, 153), "peer"), 153: "placeholder", 154: "derived-from-ce128"}


class Ce128Client(_native.Ce128Client):
    """Authenticated native JAM client, including the v0.1.0 convenience methods."""

    __slots__ = ()
    request_ce130 = staticmethod(request_ce130)
    request_ce153 = staticmethod(request_ce153)
    request_capabilities = staticmethod(request_capabilities)
    request_ce131 = _exchange_method(131, "Send a Safrole ticket to a proxy")
    request_ce132 = _exchange_method(132, "Forward a Safrole ticket to a validator")
    request_ce133 = _exchange_method(133, "Submit a work package")
    request_ce134 = _exchange_method(134, "Share a work package with a guarantor")
    request_ce135 = _exchange_method(135, "Distribute a guaranteed work report")
    request_ce136 = _exchange_method(136, "Request a work report")
    request_ce137 = _exchange_method(137, "Request bundle and segment shards")
    request_ce138 = _exchange_method(138, "Request an audit shard")
    request_ce139 = _exchange_method(139, "Request segment shards")
    request_ce140 = _exchange_method(140, "Request segment shards with justifications")
    request_ce141 = _exchange_method(141, "Distribute an assurance")
    request_ce142 = _exchange_method(142, "Announce a preimage")
    request_ce143 = _exchange_method(143, "Request a preimage")
    request_ce144 = _exchange_method(144, "Announce audit intents")
    request_ce145 = _exchange_method(145, "Publish judgments")
    request_ce146 = _exchange_method(146, "Submit a work-package bundle")
    request_ce147 = _exchange_method(147, "Request a work-package bundle")
    request_ce148 = _exchange_method(148, "Request exported segments and import proofs")
    request_ce149 = _exchange_method(149, "Send a GRANDPA vote")
    request_ce150 = _exchange_method(150, "Send a GRANDPA commit")
    request_ce151 = _exchange_method(151, "Announce GRANDPA state")
    request_ce152 = _exchange_method(152, "Request GRANDPA catch-up")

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
