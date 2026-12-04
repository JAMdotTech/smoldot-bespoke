// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Raw CE128 framing with exact original-header retention.
//!
//! A one-block request retains the complete response payload exactly as it
//! arrived after the JAMNP message frame. A bounded range request structurally
//! finds each `Header ++ Extrinsic` boundary but retains only the exact original
//! header spans; it never re-encodes a header.

use super::{Event, ProtocolError, RequestError, RequestId, framing};
use crate::jam::{
    codec::decode_block_header_sequence,
    params::Params,
    types::{BlockRequest, Direction, Hash},
};
use alloc::vec::Vec;

/// CE128's stream-kind byte.
pub const STREAM_KIND: u8 = 128;

/// A raw CE128 request whose headers remain exact wire spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawCe128Request {
    start_hash: Hash,
    direction: Direction,
    max_blocks: u32,
}

impl RawCe128Request {
    /// Builds the legacy raw request form for exactly one complete block.
    pub fn descending_inclusive(expected_hash: Hash) -> Self {
        Self::descending_inclusive_range(expected_hash, 1)
    }

    /// Builds a descending-inclusive request for up to `max_blocks` blocks.
    ///
    /// The connection API rejects a zero maximum before the request reaches
    /// the wire. This public wire helper preserves the supplied value so test
    /// vectors can exercise exact CE128 encoding independently.
    pub fn descending_inclusive_range(expected_hash: Hash, max_blocks: u32) -> Self {
        Self {
            start_hash: expected_hash,
            direction: Direction::DescendingInclusive,
            max_blocks,
        }
    }

    /// Builds an ascending-exclusive request for up to `max_blocks` children
    /// of `expected_parent_hash`.
    pub fn ascending_exclusive_range(expected_parent_hash: Hash, max_blocks: u32) -> Self {
        Self {
            start_hash: expected_parent_hash,
            direction: Direction::AscendingExclusive,
            max_blocks,
        }
    }

    /// Returns the stream-kind byte followed by a framed 37-byte CE128 request.
    pub fn encode(&self, max_message_size: usize) -> Result<Vec<u8>, ProtocolError> {
        let request = BlockRequest {
            hash: self.start_hash,
            direction: self.direction.clone(),
            max_blocks: self.max_blocks,
        };
        let payload = request.encode();
        let mut writer = framing::Writer::new(Some(STREAM_KIND), &payload, max_message_size)?;
        let mut wire = Vec::new();
        wire.try_reserve_exact(payload.len().saturating_add(5))
            .map_err(|_| ProtocolError::AllocationFailed)?;
        wire.resize(payload.len().saturating_add(5), 0);
        let written = writer.write(&mut wire);
        debug_assert!(writer.is_empty());
        debug_assert_eq!(written, wire.len());
        Ok(wire)
    }
}

/// Error reported while reading a raw CE128 response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawCe128Error {
    /// The regular bounded JAMNP frame reader rejected the response.
    Protocol(ProtocolError),
    /// A complete response frame contained no blocks.
    EmptyResponse,
}

/// Incremental reader for one deframed CE128 payload.
///
/// Call [`Self::push`] with arbitrary transport fragments and call
/// [`Self::finish`] only after a clean peer FIN.  The payload is unavailable
/// before FIN, even after all frame bytes have arrived.
pub struct RawCe128Response {
    reader: framing::Reader,
    payload: Option<Vec<u8>>,
    max_response_bytes: usize,
}

impl RawCe128Response {
    /// Creates a response reader with a hard payload limit.
    pub fn new(max_response_bytes: usize) -> Self {
        Self {
            reader: framing::Reader::default(),
            payload: None,
            max_response_bytes,
        }
    }

    /// Adds a potentially fragmented response segment.
    ///
    /// The reader rejects a second frame or any bytes after the completed frame.
    pub fn push(&mut self, input: &[u8]) -> Result<(), RawCe128Error> {
        if self.payload.is_some() {
            return if input.is_empty() {
                Ok(())
            } else {
                Err(RawCe128Error::Protocol(ProtocolError::TrailingResponse))
            };
        }
        let mut remaining = input;
        if let Some(payload) = self
            .reader
            .read(&mut remaining, self.max_response_bytes)
            .map_err(RawCe128Error::Protocol)?
        {
            if !remaining.is_empty() {
                return Err(RawCe128Error::Protocol(ProtocolError::TrailingResponse));
            }
            self.payload = Some(payload);
        }
        Ok(())
    }

    /// Completes the exchange after a clean peer FIN.
    pub fn finish(&mut self) -> Result<Vec<u8>, RawCe128Error> {
        let payload = self
            .payload
            .take()
            .ok_or(RawCe128Error::Protocol(ProtocolError::UnexpectedFin))?;
        if payload.is_empty() {
            return Err(RawCe128Error::EmptyResponse);
        }
        Ok(payload)
    }
}

/// The raw branch used by the `Connection::request_raw_*` methods.
pub(super) struct RawCe128 {
    pub(super) id: RequestId,
    request: BlockRequest,
    return_header_spans: bool,
    pub(super) writer: framing::Writer,
    response: RawCe128Response,
    pub(super) fin_sent: bool,
}

impl RawCe128 {
    pub(super) fn new(
        id: RequestId,
        request: BlockRequest,
        return_header_spans: bool,
        max_message_size: usize,
    ) -> Result<Self, ProtocolError> {
        let payload = request.encode();
        Ok(Self {
            id,
            request,
            return_header_spans,
            writer: framing::Writer::new(Some(STREAM_KIND), &payload, max_message_size)?,
            response: RawCe128Response::new(max_message_size),
            fin_sent: false,
        })
    }

    pub(super) fn read(
        &mut self,
        input: &mut &[u8],
        fin: bool,
        params: &Params,
        max_body_bytes: usize,
    ) -> Result<Option<Event>, ProtocolError> {
        if !self.fin_sent {
            return Ok(None);
        }
        self.response.push(*input).map_err(|error| match error {
            RawCe128Error::Protocol(error) => error,
            // `push` never returns this variant, but keep the conversion total
            // if the reader grows additional validation in the future.
            RawCe128Error::EmptyResponse => ProtocolError::UnexpectedFin,
        })?;
        *input = &[];
        if !fin {
            return Ok(None);
        }
        match self.response.finish() {
            Ok(payload) if !self.return_header_spans => Ok(Some(Event::RawBlockResponse {
                request_id: self.id,
                payload,
            })),
            Ok(payload) => {
                let headers = decode_block_header_sequence(
                    params,
                    &payload,
                    max_body_bytes,
                    usize::try_from(self.request.max_blocks).map_err(|_| {
                        ProtocolError::Decode(crate::jam::codec::DecodeError::LengthLimit)
                    })?,
                )
                .map_err(ProtocolError::Decode)?;
                let mut expected = self.request.hash;
                for header in &headers {
                    let bound = match self.request.direction {
                        Direction::AscendingExclusive => header.parent == expected,
                        Direction::DescendingInclusive => header.hash == expected,
                    };
                    if !bound {
                        return Err(ProtocolError::ResponseMismatch);
                    }
                    expected = match self.request.direction {
                        Direction::AscendingExclusive => header.hash,
                        Direction::DescendingInclusive => header.parent,
                    };
                }
                Ok(Some(Event::RawBlockHeadersResponse {
                    request_id: self.id,
                    headers,
                }))
            }
            Err(RawCe128Error::EmptyResponse) => Ok(Some(Event::RequestFailed {
                request_id: self.id,
                reason: RequestError::NoBlocks,
            })),
            Err(RawCe128Error::Protocol(error)) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn descending_single_block_request_has_exact_wire_shape() {
        let hash = [0x42; 32];
        let wire = RawCe128Request::descending_inclusive(hash)
            .encode(37)
            .unwrap();
        assert_eq!(wire[0], STREAM_KIND);
        assert_eq!(u32::from_le_bytes(wire[1..5].try_into().unwrap()), 37);
        assert_eq!(&wire[5..37], hash);
        assert_eq!(wire[37], 1);
        assert_eq!(&wire[38..], &1u32.to_le_bytes());
    }

    #[test]
    fn descending_range_request_preserves_requested_maximum() {
        let hash = [0x42; 32];
        let wire = RawCe128Request::descending_inclusive_range(hash, 17)
            .encode(37)
            .unwrap();
        assert_eq!(wire[0], STREAM_KIND);
        assert_eq!(u32::from_le_bytes(wire[1..5].try_into().unwrap()), 37);
        assert_eq!(&wire[5..37], hash);
        assert_eq!(wire[37], 1);
        assert_eq!(&wire[38..], &17u32.to_le_bytes());
    }

    #[test]
    fn ascending_range_request_has_exact_wire_shape() {
        let parent = [0x24; 32];
        let wire = RawCe128Request::ascending_exclusive_range(parent, 64)
            .encode(37)
            .unwrap();
        assert_eq!(wire[0], STREAM_KIND);
        assert_eq!(u32::from_le_bytes(wire[1..5].try_into().unwrap()), 37);
        assert_eq!(&wire[5..37], parent);
        assert_eq!(wire[37], 0);
        assert_eq!(&wire[38..], &64u32.to_le_bytes());
    }

    #[test]
    fn fragmented_response_requires_clean_fin() {
        let payload = vec![1, 2, 3, 4, 5];
        let wire = frame(&payload);
        let mut response = RawCe128Response::new(32);
        for byte in wire {
            response.push(&[byte]).unwrap();
        }
        assert_eq!(response.finish().unwrap(), payload);
    }

    #[test]
    fn response_rejects_premature_fin_oversize_and_trailing_data() {
        assert_eq!(
            RawCe128Response::new(8).finish(),
            Err(RawCe128Error::Protocol(ProtocolError::UnexpectedFin))
        );
        let mut oversize = RawCe128Response::new(1);
        assert_eq!(
            oversize.push(&2u32.to_le_bytes()),
            Err(RawCe128Error::Protocol(ProtocolError::MessageTooLarge))
        );
        let mut trailing = RawCe128Response::new(8);
        assert_eq!(
            trailing.push(&[frame(&[9]), vec![0]].concat()),
            Err(RawCe128Error::Protocol(ProtocolError::TrailingResponse))
        );
    }

    #[test]
    fn empty_frame_is_an_explicit_unavailable_outcome() {
        let mut response = RawCe128Response::new(8);
        response.push(&frame(&[])).unwrap();
        assert_eq!(response.finish(), Err(RawCe128Error::EmptyResponse));
    }
}
