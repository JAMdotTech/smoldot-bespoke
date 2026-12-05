// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Bounded, sans-io JAMNP-S UP0 and CE128–153 initiator.
//!
//! The transport supplies authenticated bidirectional streams. Only their opener
//! sends a kind byte. Call [`Connection::desired_outgoing_substreams`], then report
//! either opening success or failure exactly once. Stream IDs are caller tokens,
//! not QUIC IDs: never reuse an ID while a callback for its old stream can arrive.
//! Duplicate UP0 streams retain the first, deliberately differing from JAMNP-S's
//! greatest-QUIC-ID rule because platform streams don't expose QUIC IDs.
//! A reserved local UP0 already counts as the first; later incoming UP0s are reset.
//!
//! [`Connection::read_write`] consumes borrowed input and fills bounded output.
//! Deliver its output in order; commit `finish_write` after those bytes, before
//! calling again. `peer_fin` means FIN follows the entire supplied input, and must
//! remain set when re-presenting unconsumed bytes. Poll again after events, even
//! with empty input, to observe FIN. Reset streams when `reset` is returned.
//! There is no event queue. An [`Event::ProtocolError`] is terminal: drop the
//! transport and fail all outstanding requests in the caller. [`Error::Protocol`]
//! reports a local API failure and does not close the connection. Returned headers
//! are structurally decoded, NOT consensus-verified. Extrinsics are structurally
//! delimited and retained as opaque bodies; their commitments are not checked.
//!
//! Memory holds at most `max_streams` frames, each bounded by the larger of
//! `max_message_size` and `max_warp_message_size`, plus `max_pending_requests`
//! request records and decoded objects bounded by the frame and Params.
//! Each CE131–152 exchange has separate bounds for total payload and frame
//! count in each direction. Its payload limit defaults to `max_message_size`
//! and is always capped at [`crate::jam::exchange::MAX_EXCHANGE_BYTES`].
//! A pending exchange owns its bounded request.
//! Output backpressure retains only the unsent request buffer per stream. The
//! caller must bound transport buffers and event retention, and enforce open,
//! handshake, response and idle deadlines via cancellation/reset APIs or
//! dropping the connection. No I/O or clock is owned.

mod ce128;
mod ce129;
mod ce130;
mod ce153;
mod diagnostic_finality;
mod exchange;
mod framing;
pub mod raw;
mod up0;

use crate::jam::{
    codec::{DecodeError, RawBlockHeader},
    params::Params,
    trie::{StateRequest, StateResponse},
    types::{Announcement, Block, BlockRequest, Direction, Handshake, Hash},
};
use alloc::{boxed::Box, vec::Vec};

/// Caller-assigned transport token.
pub type SubstreamId = u64;

/// Monotonic, connection-local request token; never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestId(u64);

/// A manually requested CE130 or CE153 exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinalityRequest {
    Justification(Hash),
    Warp(u32),
}

/// Hard local budgets, including streams waiting for their kind byte.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Maximum payload bytes, excluding kind and LE32 prefix, in either direction.
    pub max_message_size: usize,
    /// Separate CE153 payload budget; does not enlarge other streams' frames.
    pub max_warp_message_size: usize,
    /// Maximum aggregate opaque body bytes retained in a decoded block sequence.
    /// Raw header ranges skip bodies inside the bounded message frame.
    pub max_body_bytes: usize,
    /// Maximum local or remote handshake leaves.
    pub max_leaves_in_handshake: usize,
    /// Counts queued, opening and active requests together.
    pub max_pending_requests: usize,
    /// Counts incoming, active and reserved outgoing streams together.
    pub max_streams: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// An opening reservation issued by the connection, not a wire message.
pub enum SubstreamKind {
    Up0,
    Ce128 { request_id: RequestId },
    RawCe128 { request_id: RequestId },
    Ce129 { request_id: RequestId },
    Ce130 { request_id: RequestId },
    Exchange { request_id: RequestId, kind: u8 },
    Ce153 { request_id: RequestId },
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Protocol, codec or frame-allocation failure. Terminal when delivered as
/// [`Event::ProtocolError`]: drop the whole connection. When returned through
/// [`Error::Protocol`], this is a local API failure and the connection stays open.
pub enum ProtocolError {
    MessageTooLarge,
    AllocationFailed,
    Decode(DecodeError),
    UnexpectedFin,
    TrailingResponse,
    ResponseMismatch,
    Up0Lost,
}

/// Local API errors do not poison the connection or consume reservations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Closed,
    Limit,
    InvalidRequest,
    InvalidState,
    IdExhausted,
    Protocol(ProtocolError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Request termination without a response. Timeouts are decided by the caller.
pub enum RequestError {
    /// The peer returned a valid empty block sequence and cleanly finished.
    NoBlocks,
    /// The response exceeded the local frame budget for an isolated request.
    ResponseTooLarge,
    /// The peer sent an incomplete or invalid CE131–152 response.
    InvalidResponse,
    /// The peer reset the stream with JAMNP-S `NoData`: it does not hold what was asked for.
    NoData,
    /// The peer reset the stream with a transient code (busy, concurrency, rate limit,
    /// timeout). The same request may succeed later.
    Transient,
    /// The peer reset the stream with another code.
    Rejected,
    /// The stream was reset, but the platform reported no reason, as Firefox does.
    ResetWithoutCode,
    Cancelled,
    OpenFailed,
    Timeout,
}

#[derive(Debug, PartialEq, Eq)]
/// One owned notification; no internal event backlog is retained.
// UP0 announcements stay inline to avoid an allocation per header.
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// Original deframed messages from one successful exchange, after peer FIN.
    /// An acknowledgment-only stream returns an empty list.
    ExchangeResponse {
        request_id: RequestId,
        kind: u8,
        messages: Vec<Vec<u8>>,
    },
    /// Decoded but unverified state proof, emitted only after both messages and FIN.
    /// `request_wire` and `response_wire` are the exact JAM CE application
    /// substream bytes, not WebTransport, QUIC, or TLS packets.
    StateResponse {
        request_id: RequestId,
        response: StateResponse,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    },
    /// An explicit CE129 diagnostic completed with peer FIN, including the
    /// exact JAM application stream bytes of any bounded malformed response.
    /// A decoded range remains unverified.
    DiagnosticStateResponse {
        request_id: RequestId,
        response: Result<StateResponse, ProtocolError>,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    },
    HandshakeReceived(Handshake),
    Announcement(Announcement),
    BlockResponse {
        request_id: RequestId,
        blocks: Vec<Block>,
    },
    /// A CE128 diagnostic exchange completed with peer FIN. The wire fields
    /// contain the exact JAM application stream bytes, including any bounded
    /// malformed response. Neither decoded nor raw data is consensus-verified.
    DiagnosticBlockResponse {
        request_id: RequestId,
        blocks: Result<Vec<Block>, ProtocolError>,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    },
    /// One complete, deframed CE128 payload. It has not been decoded or
    /// re-encoded; callers must authenticate any header prefix themselves.
    RawBlockResponse {
        request_id: RequestId,
        payload: Vec<u8>,
    },
    /// Exact original header byte spans from a directional CE128 range. Bodies
    /// were structurally skipped to find each boundary but are not retained or
    /// re-encoded.
    RawBlockHeadersResponse {
        request_id: RequestId,
        headers: Vec<RawBlockHeader>,
    },
    /// Raw CE130 proof bytes, emitted only after the response FIN. This is not
    /// evidence of finality. Verify the proof against `target` and trusted authorities.
    JustificationResponse {
        request_id: RequestId,
        target: Hash,
        justification: Vec<u8>,
    },
    /// Raw, untrusted CE153 bytes, emitted only after FIN.
    WarpResponse {
        request_id: RequestId,
        start_set_id: u32,
        fragments: Vec<u8>,
    },
    /// Exact application-stream bytes for a bounded diagnostic CE130 or CE153
    /// exchange. The framing may be malformed. A decoded payload is unverified.
    DiagnosticFinalityResponse {
        request_id: RequestId,
        payload: Result<Vec<u8>, ProtocolError>,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    },
    RequestFailed {
        request_id: RequestId,
        reason: RequestError,
    },
    ProtocolError(ProtocolError),
}

/// Result of one bounded drive operation. At most one event is produced.
#[derive(Default, Debug)]
#[must_use]
pub struct Progress {
    /// Prefix of the supplied input consumed by this call.
    pub read: usize,
    /// Prefix of the supplied output initialized with outgoing bytes.
    pub written: usize,
    /// Send FIN after this call's output; reported exactly once per CE stream.
    pub finish_write: bool,
    /// Abort both stream halves. No further callbacks are required.
    pub reset: bool,
    pub event: Option<Event>,
}

struct Pending {
    id: RequestId,
    request: Request,
    opening: bool,
}

/// A CE128 request using the raw stream path. `return_header_spans` keeps the
/// legacy complete-payload API distinct from the range API even when the
/// caller asks the range API for exactly one block.
struct RawBlockRequest {
    request: BlockRequest,
    return_header_spans: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StateResponseMode {
    Standard,
    Diagnostic,
    Exact,
}

enum Request {
    Exchange(Box<exchange::Exchange>),
    State {
        request: StateRequest,
        mode: StateResponseMode,
    },
    Block {
        request: BlockRequest,
        diagnostic: bool,
    },
    RawBlock(RawBlockRequest),
    Justification(Hash),
    Warp(u32),
    DiagnosticFinality(FinalityRequest),
}

impl Request {
    fn kind(&self, request_id: RequestId) -> SubstreamKind {
        match self {
            Self::Exchange(exchange) => SubstreamKind::Exchange {
                request_id,
                kind: exchange.kind.id(),
            },
            Self::State { .. } => SubstreamKind::Ce129 { request_id },
            Self::Block { .. } => SubstreamKind::Ce128 { request_id },
            Self::RawBlock(_) => SubstreamKind::RawCe128 { request_id },
            Self::Justification(_)
            | Self::DiagnosticFinality(FinalityRequest::Justification(_)) => {
                SubstreamKind::Ce130 { request_id }
            }
            Self::Warp(_) | Self::DiagnosticFinality(FinalityRequest::Warp(_)) => {
                SubstreamKind::Ce153 { request_id }
            }
        }
    }
}

enum Stream {
    Exchange {
        id: RequestId,
        exchange: Box<exchange::Exchange>,
    },
    Ce129(Box<ce129::Ce129>),
    Incoming,
    Up0(up0::Up0),
    Ce128(Box<ce128::Ce128>),
    RawCe128(Box<raw::RawCe128>),
    Ce130(Box<ce130::Ce130>),
    Ce153(Box<ce153::Ce153>),
    DiagnosticFinality(Box<diagnostic_finality::Exchange>),
}
#[derive(PartialEq, Eq)]
enum UpState {
    Needed,
    Opening,
    Active,
}

/// One connection. Construction validates the local handshake against budgets.
pub struct Connection {
    params: Params,
    limits: Limits,
    handshake: Vec<u8>,
    up: UpState,
    streams: Vec<(SubstreamId, Stream)>,
    pending: Vec<Pending>,
    next_request: u64,
    closed: bool,
}

/// One full UP0 application frame observed on its actual sender's byte stream.
pub struct Up0Capture<'a> {
    pub send: bool,
    pub handshake: bool,
    pub includes_kind: bool,
    pub wire: &'a [u8],
}

impl Connection {
    /// Creates a connection ready to reserve UP0. Requires at least one stream
    /// slot and a message budget of at least 37 bytes (the CE128 request size).
    /// Zero pending-request capacity disables requests. Parameters are assumed
    /// to have been validated by chain configuration.
    pub fn new(params: Params, handshake: Handshake, limits: Limits) -> Result<Self, Error> {
        if limits.max_streams == 0
            || limits.max_message_size < 37
            || handshake.leaves.len() > limits.max_leaves_in_handshake
            || handshake
                .leaves
                .len()
                .checked_mul(36)
                .and_then(|n| n.checked_add(36))
                .is_none_or(|n| n > limits.max_message_size)
        {
            return Err(Error::Limit);
        }
        let handshake = handshake.encode();
        if handshake.len() > limits.max_message_size || u32::try_from(handshake.len()).is_err() {
            return Err(Error::Limit);
        }
        Ok(Self {
            params,
            limits,
            handshake,
            up: UpState::Needed,
            streams: Vec::new(),
            pending: Vec::new(),
            next_request: 0,
            closed: false,
        })
    }

    fn occupied(&self) -> usize {
        self.streams
            .len()
            .saturating_add(self.pending.iter().filter(|p| p.opening).count())
            .saturating_add(usize::from(self.up == UpState::Opening))
    }

    /// Reserves an outgoing stream slot. Always resolve returned reservations,
    /// including platform opening errors, or they continue to consume capacity.
    pub fn desired_outgoing_substreams(&mut self) -> Option<SubstreamKind> {
        if self.closed || self.occupied() >= self.limits.max_streams {
            return None;
        }
        if self.up == UpState::Needed {
            self.up = UpState::Opening;
            return Some(SubstreamKind::Up0);
        }
        let pending = self.pending.iter_mut().find(|p| !p.opening)?;
        pending.opening = true;
        Some(pending.request.kind(pending.id))
    }

    /// Registers an outgoing stream. On API error, reset the unregistered stream
    /// and resolve its reservation with `outgoing_open_failed` if still pending.
    pub fn substream_opened(&mut self, id: SubstreamId, kind: SubstreamKind) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.streams.iter().any(|(other, _)| *other == id) {
            return Err(Error::InvalidState);
        }
        self.streams.try_reserve(1).map_err(|_| Error::Limit)?;
        let stream = match kind {
            SubstreamKind::Exchange { request_id, .. } => {
                let position = self.opening_position(request_id, kind)?;
                let Request::Exchange(exchange) = self.pending.remove(position).request else {
                    unreachable!("reserved kind checked above");
                };
                Stream::Exchange {
                    id: request_id,
                    exchange,
                }
            }
            SubstreamKind::Up0 => {
                if self.up != UpState::Opening {
                    return Err(Error::InvalidState);
                }
                let stream = up0::Up0::new(&self.handshake, None, self.limits.max_message_size)
                    .map_err(Error::Protocol)?;
                self.up = UpState::Active;
                Stream::Up0(stream)
            }
            SubstreamKind::Ce128 { request_id }
            | SubstreamKind::RawCe128 { request_id }
            | SubstreamKind::Ce129 { request_id }
            | SubstreamKind::Ce130 { request_id }
            | SubstreamKind::Ce153 { request_id } => {
                let position = self.opening_position(request_id, kind)?;
                let stream = match &self.pending[position].request {
                    Request::Exchange(_) => unreachable!("reserved kind checked above"),
                    Request::State { request, mode } => Stream::Ce129(Box::new(
                        ce129::Ce129::new(request_id, request, self.limits.max_message_size, *mode)
                            .map_err(Error::Protocol)?,
                    )),
                    Request::Block {
                        request,
                        diagnostic,
                    } => Stream::Ce128(Box::new(
                        ce128::Ce128::new(
                            request_id,
                            request.clone(),
                            self.limits.max_message_size,
                            *diagnostic,
                        )
                        .map_err(Error::Protocol)?,
                    )),
                    Request::RawBlock(request) => Stream::RawCe128(Box::new(
                        raw::RawCe128::new(
                            request_id,
                            request.request.clone(),
                            request.return_header_spans,
                            self.limits.max_message_size,
                        )
                        .map_err(Error::Protocol)?,
                    )),
                    Request::Justification(target) => Stream::Ce130(Box::new(
                        ce130::Ce130::new(request_id, *target, self.limits.max_message_size)
                            .map_err(Error::Protocol)?,
                    )),
                    Request::Warp(start) => Stream::Ce153(Box::new(
                        ce153::Ce153::new(request_id, *start, self.limits.max_warp_message_size)
                            .map_err(Error::Protocol)?,
                    )),
                    Request::DiagnosticFinality(request) => Stream::DiagnosticFinality(Box::new(
                        diagnostic_finality::Exchange::new(request_id, request, &self.limits)
                            .map_err(Error::Protocol)?,
                    )),
                };
                self.pending.remove(position);
                stream
            }
        };
        self.streams.push((id, stream));
        Ok(())
    }

    fn opening_position(&self, id: RequestId, kind: SubstreamKind) -> Result<usize, Error> {
        self.pending
            .iter()
            .position(|p| p.id == id && p.opening && p.request.kind(p.id) == kind)
            .ok_or(Error::InvalidState)
    }

    /// Opening UP0 failure is terminal; CE failure frees its request and slot.
    pub fn outgoing_open_failed(&mut self, kind: SubstreamKind) -> Result<Event, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        match kind {
            SubstreamKind::Up0 if self.up == UpState::Opening => {
                Ok(self.fail(ProtocolError::Up0Lost))
            }
            SubstreamKind::Exchange { request_id, .. }
            | SubstreamKind::Ce128 { request_id }
            | SubstreamKind::RawCe128 { request_id }
            | SubstreamKind::Ce129 { request_id }
            | SubstreamKind::Ce130 { request_id }
            | SubstreamKind::Ce153 { request_id } => {
                let position = self.opening_position(request_id, kind)?;
                self.pending.remove(position);
                Ok(Event::RequestFailed {
                    request_id,
                    reason: RequestError::OpenFailed,
                })
            }
            _ => Err(Error::InvalidState),
        }
    }

    /// Registers a peer stream awaiting its kind. On error reset it immediately.
    pub fn substream_incoming(&mut self, id: SubstreamId) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.streams.iter().any(|(other, _)| *other == id) {
            return Err(Error::InvalidState);
        }
        if self.occupied() >= self.limits.max_streams {
            return Err(Error::Limit);
        }
        self.streams.try_reserve(1).map_err(|_| Error::Limit)?;
        self.streams.push((id, Stream::Incoming));
        Ok(())
    }

    /// Queues a non-empty bounded block request. Responses may stop early.
    /// Peer NoData resets are reported through `substream_reset`, as for CE130.
    pub fn request_blocks(&mut self, request: BlockRequest) -> Result<RequestId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if request.max_blocks == 0 {
            return Err(Error::InvalidRequest);
        }
        self.queue_request(Request::Block {
            request,
            diagnostic: false,
        })
    }

    /// Queues a CE128 diagnostic within the ordinary stream and byte budgets.
    /// A zero maximum is allowed. Bounded malformed results remain local to
    /// the request and are delivered with the peer's original response bytes.
    pub fn request_diagnostic_blocks(&mut self, request: BlockRequest) -> Result<RequestId, Error> {
        self.queue_request(Request::Block {
            request,
            diagnostic: true,
        })
    }

    /// Queues a descending-inclusive CE128 request for exactly one raw block.
    ///
    /// The returned [`Event::RawBlockResponse`] contains the original deframed
    /// payload only after a clean peer FIN. Unlike [`Self::request_blocks`],
    /// this branch does not decode a block or re-encode its header.
    pub fn request_raw_block(&mut self, expected_hash: Hash) -> Result<RequestId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        self.queue_request(Request::RawBlock(RawBlockRequest {
            request: BlockRequest {
                hash: expected_hash,
                direction: Direction::DescendingInclusive,
                max_blocks: 1,
            },
            return_header_spans: false,
        }))
    }

    /// Queues a bounded descending-inclusive CE128 range while retaining the
    /// exact original header span of each returned block.
    ///
    /// A successful response may contain fewer than `max_blocks`. The caller
    /// receives each header's original bytes, hash, and decoded parent so it
    /// can independently authenticate the bytes and decide whether another
    /// request is required. No opaque block body is retained or re-encoded.
    pub fn request_raw_blocks(
        &mut self,
        expected_hash: Hash,
        max_blocks: u32,
    ) -> Result<RequestId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if max_blocks == 0 {
            return Err(Error::InvalidRequest);
        }
        self.queue_request(Request::RawBlock(RawBlockRequest {
            request: BlockRequest {
                hash: expected_hash,
                direction: Direction::DescendingInclusive,
                max_blocks,
            },
            return_header_spans: true,
        }))
    }

    /// Queues a bounded ascending-exclusive CE128 range while retaining the
    /// exact original header span of each returned block.
    ///
    /// The first returned block must name `expected_parent_hash` as its
    /// parent, and each later block must name the prior returned block as its
    /// parent. A successful response may contain fewer than `max_blocks`.
    /// The returned headers are exact wire spans; callers still authenticate
    /// and persist complete block bodies independently.
    pub fn request_raw_blocks_ascending_exclusive(
        &mut self,
        expected_parent_hash: Hash,
        max_blocks: u32,
    ) -> Result<RequestId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if max_blocks == 0 {
            return Err(Error::InvalidRequest);
        }
        self.queue_request(Request::RawBlock(RawBlockRequest {
            request: BlockRequest {
                hash: expected_parent_hash,
                direction: Direction::AscendingExclusive,
                max_blocks,
            },
            return_header_spans: true,
        }))
    }

    /// Queues a CE130 proof request. The caller must first retain and authenticate
    /// the target header, deduplicate requests across peers, and verify the returned
    /// bytes before advancing finality. Shares all CE128 stream/request budgets.
    /// A peer with no proof resets the stream with `NoData` rather than sending
    /// an empty response. Report that through `substream_reset`.
    pub fn request_justification(&mut self, target: Hash) -> Result<RequestId, Error> {
        self.queue_request(Request::Justification(target))
    }

    /// Queues a bounded CE129 exchange sharing the CE128/130 pending budget.
    /// The server may exceed max_size for its first entry; the hard frame and
    /// aggregate response budget still apply independently.
    pub fn request_state(&mut self, mut request: StateRequest) -> Result<RequestId, Error> {
        if request.start > request.end || request.max_size == 0 {
            return Err(Error::InvalidRequest);
        }
        if self.limits.max_message_size < 98 {
            return Err(Error::Limit);
        }
        // Server size excludes natural prefixes. Every entry costs at least 31
        // server-counted bytes, and its prefix is at most nine bytes.
        let budget = self.limits.max_message_size.min(1024 * 1024) / 40 * 31;
        request.max_size = request
            .max_size
            .min(u32::try_from(budget).map_err(|_| Error::Limit)?);
        if request.max_size == 0 {
            return Err(Error::Limit);
        }
        self.queue_request(Request::State {
            request,
            mode: StateResponseMode::Standard,
        })
    }

    /// Queues an exact CE129 diagnostic request. Its maximum size is preserved
    /// on the wire, including zero, while local frame and allocation limits
    /// continue to bound the response.
    pub fn request_diagnostic_state(&mut self, request: StateRequest) -> Result<RequestId, Error> {
        self.queue_state_capture(request, StateResponseMode::Diagnostic)
    }

    /// Preserves the peer-facing maximum independently of the local aggregate cap.
    /// Both deframed response messages together must fit `Limits::max_message_size`.
    pub fn request_exact_state(&mut self, request: StateRequest) -> Result<RequestId, Error> {
        self.queue_state_capture(request, StateResponseMode::Exact)
    }

    fn queue_state_capture(
        &mut self,
        request: StateRequest,
        mode: StateResponseMode,
    ) -> Result<RequestId, Error> {
        if request.start > request.end {
            return Err(Error::InvalidRequest);
        }
        if self.limits.max_message_size < 98 {
            return Err(Error::Limit);
        }
        self.queue_request(Request::State { request, mode })
    }

    /// Queues a CE153 request sharing the pending-request budget with CE128/129/130.
    pub fn request_warp(&mut self, start_set_id: u32) -> Result<RequestId, Error> {
        self.queue_request(Request::Warp(start_set_id))
    }

    /// Queues a manual CE130 or CE153 exchange with a one-MiB response cap
    /// and exact wire capture. All requests share the same stream budget.
    pub fn request_diagnostic_finality(
        &mut self,
        request: FinalityRequest,
    ) -> Result<RequestId, Error> {
        self.queue_request(Request::DiagnosticFinality(request))
    }

    /// Starts one explicit CE131–152 exchange. The caller supplies the original
    /// messages without lengths or kind. Validation precedes stream reservation.
    pub fn request_exchange(
        &mut self,
        kind: u8,
        messages: Vec<Vec<u8>>,
    ) -> Result<RequestId, Error> {
        self.request_exchange_with_byte_limit(
            kind,
            messages,
            self.limits
                .max_message_size
                .min(crate::jam::exchange::MAX_EXCHANGE_BYTES),
        )
    }

    /// Like [`Self::request_exchange`] with an explicit aggregate budget per
    /// direction. This supports bundles and segment data on light-client
    /// connections that use smaller frame limits for automatic sync.
    pub fn request_exchange_with_byte_limit(
        &mut self,
        kind: u8,
        messages: Vec<Vec<u8>>,
        max_bytes: usize,
    ) -> Result<RequestId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if max_bytes > crate::jam::exchange::MAX_EXCHANGE_BYTES {
            return Err(Error::Limit);
        }
        let exchange = exchange::Exchange::new(kind, &messages, &self.params, max_bytes)?;
        self.queue_request(Request::Exchange(Box::new(exchange)))
    }

    fn queue_request(&mut self, request: Request) -> Result<RequestId, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let active = self
            .streams
            .iter()
            .filter(|(_, s)| {
                matches!(
                    s,
                    Stream::Ce128(_)
                        | Stream::Exchange { .. }
                        | Stream::RawCe128(_)
                        | Stream::Ce129(_)
                        | Stream::Ce130(_)
                        | Stream::Ce153(_)
                        | Stream::DiagnosticFinality(_)
                )
            })
            .count();
        if active.saturating_add(self.pending.len()) >= self.limits.max_pending_requests {
            return Err(Error::Limit);
        }
        let next = self.next_request.checked_add(1).ok_or(Error::IdExhausted)?;
        self.pending.try_reserve(1).map_err(|_| Error::Limit)?;
        let id = RequestId(self.next_request);
        self.next_request = next;
        self.pending.push(Pending {
            id,
            request,
            opening: false,
        });
        Ok(id)
    }

    /// Queues one encoded announcement, validating it before sending. Busy UP0
    /// returns `InvalidState`, providing backpressure instead of an unbounded queue.
    #[cfg(test)]
    pub fn send_announcement(&mut self, payload: &[u8]) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if payload.len() > self.limits.max_message_size {
            return Err(Error::Limit);
        }
        Announcement::decode(&self.params, payload)
            .map_err(|e| Error::Protocol(ProtocolError::Decode(e)))?;
        let up = self
            .streams
            .iter_mut()
            .find_map(|(_, s)| match s {
                Stream::Up0(up) => Some(up),
                _ => None,
            })
            .ok_or(Error::InvalidState)?;
        if !up.writer.is_empty() {
            return Err(Error::InvalidState);
        }
        up.writer = framing::Writer::new(None, payload, self.limits.max_message_size)
            .map_err(Error::Protocol)?;
        Ok(())
    }

    /// Removes queued/opening/active requests. Reset the returned transport ID;
    /// cancel any opening operation (reset a late successful opening yourself).
    pub fn cancel_request(
        &mut self,
        request_id: RequestId,
        reason: RequestError,
    ) -> Result<(Option<SubstreamId>, Event), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if let Some(position) = self.pending.iter().position(|p| p.id == request_id) {
            self.pending.remove(position);
            return Ok((None, Event::RequestFailed { request_id, reason }));
        }
        let position = self
            .streams
            .iter()
            .position(|(_, s)| match s {
                Stream::Exchange { id, .. } => *id == request_id,
                Stream::Ce129(c) => c.id == request_id,
                Stream::Ce128(c) => c.id == request_id,
                Stream::RawCe128(c) => c.id == request_id,
                Stream::Ce130(c) => c.id == request_id,
                Stream::Ce153(c) => c.id == request_id,
                Stream::DiagnosticFinality(c) => c.id == request_id,
                _ => false,
            })
            .ok_or(Error::InvalidState)?;
        let (id, _) = self.streams.remove(position);
        Ok((Some(id), Event::RequestFailed { request_id, reason }))
    }

    /// Reports peer reset, or caller timeout/abort (caller resets the transport).
    /// Unknown/retired IDs are harmless. UP0 loss is connection-fatal.
    pub fn substream_reset(&mut self, id: SubstreamId, reason: RequestError) -> Option<Event> {
        let position = self.streams.iter().position(|(other, _)| *other == id)?;
        match self.streams.remove(position).1 {
            Stream::Exchange { id, .. } => Some(Event::RequestFailed {
                request_id: id,
                reason,
            }),
            Stream::Ce129(c) => Some(Event::RequestFailed {
                request_id: c.id,
                reason,
            }),
            Stream::Incoming => None,
            Stream::Up0(_) => Some(self.fail(ProtocolError::Up0Lost)),
            Stream::Ce130(c) => Some(Event::RequestFailed {
                request_id: c.id,
                reason,
            }),
            Stream::Ce153(c) => Some(Event::RequestFailed {
                request_id: c.id,
                reason,
            }),
            Stream::DiagnosticFinality(c) => Some(Event::RequestFailed {
                request_id: c.id,
                reason,
            }),
            Stream::Ce128(c) => Some(Event::RequestFailed {
                request_id: c.id,
                reason,
            }),
            Stream::RawCe128(c) => Some(Event::RequestFailed {
                request_id: c.id,
                reason,
            }),
        }
    }

    fn fail(&mut self, error: ProtocolError) -> Event {
        self.closed = true;
        self.streams.clear();
        self.pending.clear();
        Event::ProtocolError(error)
    }

    /// Drives one stream with at most one decoded event. Unknown/retired IDs
    /// request reset without allocating state. See module-level FIN obligations.
    pub fn read_write(
        &mut self,
        id: SubstreamId,
        input: &[u8],
        peer_fin: bool,
        output: &mut [u8],
    ) -> Progress {
        self.read_write_inner(id, input, peer_fin, output, &mut None)
    }

    /// Drives the same protocol state machine, reporting complete UP0 frames synchronously.
    pub fn read_write_capturing_up0(
        &mut self,
        id: SubstreamId,
        input: &[u8],
        peer_fin: bool,
        output: &mut [u8],
        mut capture: impl FnMut(Up0Capture<'_>),
    ) -> Progress {
        self.read_write_inner(id, input, peer_fin, output, &mut Some(&mut capture))
    }

    fn read_write_inner(
        &mut self,
        id: SubstreamId,
        input: &[u8],
        peer_fin: bool,
        output: &mut [u8],
        capture: &mut Option<&mut dyn FnMut(Up0Capture<'_>)>,
    ) -> Progress {
        let mut progress = Progress::default();
        let Some(position) = self.streams.iter().position(|(other, _)| *other == id) else {
            progress.reset = true;
            return progress;
        };
        let mut remaining = input;
        if matches!(self.streams[position].1, Stream::Incoming) {
            let Some((&kind, rest)) = remaining.split_first() else {
                if peer_fin {
                    self.streams.remove(position);
                    progress.reset = true;
                }
                return progress;
            };
            remaining = rest;
            progress.read = 1;
            if kind != 0 || self.up != UpState::Needed {
                self.streams.remove(position);
                progress.reset = true;
                return progress;
            }
            match up0::Up0::new(&self.handshake, Some(kind), self.limits.max_message_size) {
                Ok(up) => {
                    self.streams[position].1 = Stream::Up0(up);
                    self.up = UpState::Active;
                }
                Err(error) => {
                    progress.event = Some(self.fail(error));
                    progress.reset = true;
                    return progress;
                }
            }
        }
        let result = match &mut self.streams[position].1 {
            Stream::Exchange { id, exchange } => exchange.drive(
                *id,
                &self.params,
                &mut remaining,
                peer_fin,
                output,
                &mut progress,
            ),
            Stream::Ce129(ce) => {
                progress.written = ce.writer.write(output);
                if ce.writer.is_empty() && !ce.fin_sent {
                    ce.fin_sent = true;
                    progress.finish_write = true;
                    Ok(None)
                } else {
                    ce.read(&mut remaining, peer_fin, self.limits.max_message_size)
                }
            }
            Stream::Incoming => Ok(None),
            Stream::Up0(up) => {
                progress.written = up.write(output, capture);
                up.read(
                    &mut remaining,
                    peer_fin,
                    &self.params,
                    &self.limits,
                    capture,
                )
            }
            Stream::Ce130(ce) => {
                progress.written = ce.writer.write(output);
                if ce.writer.is_empty() && !ce.fin_sent {
                    ce.fin_sent = true;
                    progress.finish_write = true;
                    Ok(None)
                } else {
                    ce.read(&mut remaining, peer_fin, self.limits.max_message_size)
                }
            }
            Stream::Ce153(ce) => {
                progress.written = ce.writer.write(output);
                if ce.writer.is_empty() && !ce.fin_sent {
                    ce.fin_sent = true;
                    progress.finish_write = true;
                    Ok(None)
                } else {
                    ce.read(&mut remaining, peer_fin, self.limits.max_warp_message_size)
                }
            }
            Stream::DiagnosticFinality(ce) => {
                progress.written = ce.writer.write(output);
                if ce.writer.is_empty() && !ce.fin_sent {
                    ce.fin_sent = true;
                    progress.finish_write = true;
                    Ok(None)
                } else {
                    ce.read(&mut remaining, peer_fin)
                }
            }
            Stream::Ce128(ce) => {
                progress.written = ce.writer.write(output);
                if ce.writer.is_empty() && !ce.fin_sent {
                    ce.fin_sent = true;
                    progress.finish_write = true;
                    // Wait until the caller has committed FIN before reporting success.
                    Ok(None)
                } else {
                    ce.read(&mut remaining, peer_fin, &self.params, &self.limits)
                }
            }
            Stream::RawCe128(ce) => {
                progress.written = ce.writer.write(output);
                if ce.writer.is_empty() && !ce.fin_sent {
                    ce.fin_sent = true;
                    progress.finish_write = true;
                    // Wait until the caller has committed FIN before accepting
                    // any response bytes, matching the typed CE128 branch.
                    Ok(None)
                } else {
                    ce.read(
                        &mut remaining,
                        peer_fin,
                        &self.params,
                        self.limits.max_message_size,
                    )
                }
            }
        };
        progress.read = input.len() - remaining.len();
        match result {
            Ok(event) => {
                if matches!(
                    event,
                    Some(
                        Event::BlockResponse { .. }
                            | Event::ExchangeResponse { .. }
                            | Event::DiagnosticBlockResponse { .. }
                            | Event::RawBlockResponse { .. }
                            | Event::RawBlockHeadersResponse { .. }
                            | Event::StateResponse { .. }
                            | Event::DiagnosticStateResponse { .. }
                            | Event::JustificationResponse { .. }
                            | Event::WarpResponse { .. }
                            | Event::DiagnosticFinalityResponse { .. }
                            | Event::RequestFailed { .. }
                    )
                ) {
                    self.streams.remove(position);
                }
                progress.event = event;
            }
            Err(ProtocolError::MessageTooLarge)
                if matches!(
                    &self.streams[position].1,
                    Stream::Ce128(_) | Stream::DiagnosticFinality(_) | Stream::Exchange { .. }
                ) || matches!(&self.streams[position].1, Stream::Ce129(ce) if ce.is_diagnostic()) =>
            {
                // A response can exceed our local byte budget. Drop only its stream.
                progress.event = self.substream_reset(id, RequestError::ResponseTooLarge);
                progress.reset = true;
            }
            Err(
                ProtocolError::UnexpectedFin
                | ProtocolError::TrailingResponse
                | ProtocolError::ResponseMismatch
                | ProtocolError::Decode(_),
            ) if matches!(self.streams[position].1, Stream::Exchange { .. }) => {
                progress.event = self.substream_reset(id, RequestError::InvalidResponse);
                progress.reset = true;
            }
            Err(error) => {
                progress.event = Some(self.fail(error));
                progress.reset = true;
            }
        }
        progress
    }
}

#[cfg(test)]
mod tests;
