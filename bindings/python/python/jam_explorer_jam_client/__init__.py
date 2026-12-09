"""Public Python interface for the bounded native JAMNP-S client.

The compatibility API returns one original deframed CE128 payload. A bounded
session-batch API returns a non-empty ordered prefix of such original payloads
after one UP0 handshake; it opens one single-block CE128 stream per supplied
trusted hash and may stop at a peer's explicit retention boundary.
``fetch_descending_blocks_raw`` first obtains a checked CE128 header range and
then retrieves matching full blocks through a bounded concurrent raw-body
window on those same authenticated QUIC and UP0 session streams, avoiding a
second connection between range discovery and body retrieval.
``fetch_ascending_blocks_raw`` does the equivalent after a retained parent:
its first header must name that parent and each later header must name the
previous response header. It returns exact complete blocks in ascending order.
``observe_up0_and_fetch_descending_blocks_raw`` also retains the fresh UP0
receipt and first descending batch on that one session; it starts at the
receipt final when no stable cursor hash is supplied.
``observe_up0_and_fetch_ascending_blocks_raw`` retains the corresponding UP0
receipt for a parent-anchored ascending batch on one session.
The range API returns structurally separated, original header byte spans while
leaving block bodies unretained. ``observe_up0_finality_anchor`` returns an
authenticated peer's UP0 finality assertion and exact framed handshake as a
source-provenance receipt. Neither path authenticates an encoded header or
verifies GRANDPA finality for the caller; compare each returned header byte
span's BLAKE2b-256 digest to a trusted hash before persisting it.

``observe_up0_and_fetch_verified_state_ranges`` performs a small bounded
group of CE129 state reads after one authenticated UP0 handshake. Each
``Ce129StateRequest`` must supply the direct child's authenticated posterior
state root for the named state block; returned ``Ce129StateResponse`` objects
have their ordered entries and proof nodes verified against that root. This is
not a GRANDPA proof and does not authenticate the caller-supplied root.

``observe_up0_and_fetch_tip_parent_state_singletons`` is the narrow fresh-tip
companion: one UP0 session retrieves the advertised CE128 child, derives its
parent/posterior-root relation, then performs one through sixteen distinct
singleton CE129 reads without opening a second connection.
"""

from ._native import (
    Ce128ClosedError,
    Ce128FramingError,
    Ce128UnavailableError,
    Ce129StateRequest,
    Ce129StateResponse,
    Up0FinalityAnchorReceipt,
)

__all__ = (
    "Ce128Client",
    "Ce128ClosedError",
    "Ce128FramingError",
    "Ce128UnavailableError",
    "Ce129StateRequest",
    "Ce129StateResponse",
    "Up0FinalityAnchorReceipt",
)

from .requests import (
    Ce128Client,
    Ce128Result,
    Ce129Result,
    Ce154Result,
    ExchangeResult,
    PlaceholderResult,
    request_capabilities,
    request_ce130,
    request_ce153,
)

__all__ += (
    "Ce128Result", "Ce129Result", "Ce154Result", "ExchangeResult", "PlaceholderResult",
    "request_capabilities", "request_ce130", "request_ce153",
)
