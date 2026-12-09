// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Validation and exact byte projection shared by the public JAM request bindings.

use super::{
    codec::{DecodeError, Decoder, read_block_span},
    net::ProtocolError,
    params::Params,
    trie::{StateRequest, StateResponse},
    types::{BlockRequest, Direction, Hash},
};
use alloc::{collections::BTreeSet, vec::Vec};

pub use super::codec::BlockSpan;

/// Local CE130/153 development payload. It is never a proof or a peer reply.
pub const PLACEHOLDER: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

/// Split one deframed CE128 reply, verifying linkage against the original header bytes.
pub fn block_spans<'a>(
    params: &Params,
    request: &BlockRequest,
    payload: &'a [u8],
    max_body_bytes: usize,
) -> Result<Vec<BlockSpan<'a>>, ProtocolError> {
    let mut input = Decoder::new(payload);
    let mut budget = max_body_bytes;
    let mut expected = request.hash;
    let mut spans = Vec::new();
    while !input.remaining().is_empty() {
        if spans.len() >= request.max_blocks as usize {
            return Err(ProtocolError::Decode(DecodeError::BlockCountLimit));
        }
        let span =
            read_block_span(params, &mut input, &mut budget).map_err(ProtocolError::Decode)?;
        expected = match request.direction {
            Direction::AscendingExclusive if span.parent == expected => span.hash,
            Direction::DescendingInclusive if span.hash == expected => span.parent,
            _ => return Err(ProtocolError::ResponseMismatch),
        };
        spans
            .try_reserve(1)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        spans.push(span);
    }
    Ok(spans)
}

/// A finalized anchor with advertised descendants is known, but is not a tip.
/// All evidence here must belong to the same responding connection.
pub fn advertised_tip(anchor: &Hash, finalized: Option<&Hash>, leaves: &[Hash]) -> bool {
    leaves.contains(anchor) || (leaves.is_empty() && finalized == Some(anchor))
}

/// Describe an empty range using independent tip evidence from the responding peer.
pub fn empty_reason(
    request: &BlockRequest,
    count: usize,
    peer_knows_anchor: bool,
) -> Option<&'static str> {
    if count != 0 {
        return None;
    }
    Some(
        match (request.max_blocks, &request.direction, peer_knows_anchor) {
            (0, _, _) => "zero-maximum",
            (_, Direction::AscendingExclusive, true) => "known-tip",
            (_, Direction::AscendingExclusive, false) => "indeterminate",
            (_, Direction::DescendingInclusive, _) => "unavailable",
        },
    )
}

/// Validate a peer-reported range after bounded decoding of the two messages.
/// `encoded_size` is the sum of their payload lengths, excluding frame prefixes.
/// This checks range structure and does not authenticate a posterior-state root.
pub fn validate_state(
    request: &StateRequest,
    response: &StateResponse,
    encoded_size: usize,
) -> Result<(), ProtocolError> {
    if response.entries.len() != 1 && encoded_size > request.max_size as usize {
        return Err(ProtocolError::MessageTooLarge);
    }
    if request.start > request.end
        || response.entries.windows(2).any(|p| p[0].0 >= p[1].0)
        || response
            .entries
            .iter()
            .any(|(key, _)| *key < request.start || *key > request.end)
    {
        return Err(ProtocolError::ResponseMismatch);
    }
    let mut nodes = BTreeSet::new();
    if response.nodes.iter().any(|node| !nodes.insert(node)) {
        return Err(ProtocolError::ResponseMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jam::{
        codec::header_hash,
        test_support::{header, tiny_params},
    };
    use alloc::vec;

    #[test]
    fn finalized_ancestor_of_a_leaf_is_not_an_advertised_tip() {
        let finalized = [1; 32];
        let leaf = [2; 32];
        assert!(advertised_tip(&finalized, Some(&finalized), &[]));
        assert!(!advertised_tip(&finalized, Some(&finalized), &[leaf]));
        assert!(advertised_tip(&leaf, Some(&finalized), &[leaf]));
        assert!(!advertised_tip(&leaf, None, &[]));
    }

    #[test]
    fn original_blocks_and_headers_share_a_bounded_cursor() {
        let params = tiny_params();
        let anchor = [0x42; 32];
        let first = header(anchor, 1).encode(&params);
        let second = header(header_hash(&first), 2).encode(&params);
        let empty_body = [0; 7];
        // One preimage for service 5; the remaining groups are empty.
        let preimage_body = [0, 1, 5, 0, 0, 0, 2, 0xab, 0xcd, 0, 0, 0, 0, 0];
        let ascending = [&first[..], &empty_body, &second, &preimage_body].concat();
        let descending = [&second[..], &preimage_body, &first, &empty_body].concat();
        let mut req = BlockRequest {
            hash: anchor,
            direction: Direction::AscendingExclusive,
            max_blocks: u32::MAX,
        };
        let spans = block_spans(&params, &req, &ascending, 21).unwrap();
        assert_eq!(spans[0].header, first);
        assert_eq!(spans[1].header, second);
        assert_eq!(spans[1].block, [&second[..], &preimage_body].concat());
        assert!(block_spans(&params, &req, &ascending, 20).is_err());
        assert!(block_spans(&params, &req, &ascending[..ascending.len() - 1], 21).is_err());
        req.max_blocks = 1;
        assert!(block_spans(&params, &req, &ascending, 21).is_err());
        req.max_blocks = 2;
        req.direction = Direction::DescendingInclusive;
        assert_eq!(
            block_spans(&params, &req, &descending, 21),
            Err(ProtocolError::ResponseMismatch)
        );
        req.hash = header_hash(&second);
        let spans = block_spans(&params, &req, &descending, 21).unwrap();
        assert_eq!(spans[0].header, second);
        assert_eq!(spans[1].header, first);
        assert_eq!(empty_reason(&req, 2, true), None);
        assert_eq!(empty_reason(&req, 0, false), Some("unavailable"));
        req.direction = Direction::AscendingExclusive;
        assert_eq!(empty_reason(&req, 0, false), Some("indeterminate"));
        assert_eq!(empty_reason(&req, 0, true), Some("known-tip"));
        req.max_blocks = 0;
        assert_eq!(empty_reason(&req, 0, true), Some("zero-maximum"));
        assert!(block_spans(&params, &req, &[], 0).unwrap().is_empty());
    }

    #[test]
    fn state_range_limits_and_single_entry_exception() {
        let mut req = StateRequest {
            block: [0; 32],
            start: [1; 31],
            end: [3; 31],
            max_size: 1,
        };
        let mut response = StateResponse {
            nodes: vec![[1; 64]],
            entries: vec![([2; 31], vec![8])],
        };
        assert_eq!(validate_state(&req, &response, 97), Ok(()));
        response.entries.push(([3; 31], vec![]));
        assert_eq!(
            validate_state(&req, &response, 129),
            Err(ProtocolError::MessageTooLarge)
        );
        req.max_size = 129;
        assert_eq!(validate_state(&req, &response, 129), Ok(()));
        response.entries.swap(0, 1);
        assert_eq!(
            validate_state(&req, &response, 129),
            Err(ProtocolError::ResponseMismatch)
        );
        response.entries.pop();
        req.end = [2; 31];
        assert_eq!(
            validate_state(&req, &response, 97),
            Err(ProtocolError::ResponseMismatch)
        );
        response.entries.clear();
        response.nodes.push([1; 64]);
        assert_eq!(
            validate_state(&req, &response, 128),
            Err(ProtocolError::ResponseMismatch)
        );
    }
}
