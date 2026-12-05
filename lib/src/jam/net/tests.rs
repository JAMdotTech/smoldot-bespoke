// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::*;
use crate::jam::codec::fixtures::{Ce128, Corruption, captured_ce128};
use crate::jam::test_support::{self, tiny_params};
use crate::jam::types::{
    Direction::{self, AscendingExclusive, DescendingInclusive},
    Final, Header,
};
use alloc::vec;
use rstest::rstest;

fn sent_exchange(c: &mut Connection, kind: u8, messages: Vec<Vec<u8>>) -> RequestId {
    let mut expected = vec![kind];
    for msg in &messages {
        expected.extend(frame(msg));
    }
    let id = c.request_exchange(kind, messages).unwrap();
    let reservation = SubstreamKind::Exchange {
        request_id: id,
        kind,
    };
    assert_eq!(c.desired_outgoing_substreams(), Some(reservation));
    c.substream_opened(2, reservation).unwrap();
    assert_eq!(drain(c, 2, 1), (expected, true));
    id
}

#[test]
fn exchange_ack_requires_clean_fin_without_a_message() {
    let mut c = connected();
    let request_id = sent_exchange(&mut c, 142, vec![vec![0; 40]]);
    assert!(c.read_write(2, &[], false, &mut []).event.is_none());
    assert_eq!(
        c.read_write(2, &[], true, &mut []).event,
        Some(Event::ExchangeResponse {
            request_id,
            kind: 142,
            messages: vec![]
        })
    );

    let request_id = sent_exchange(&mut c, 142, vec![vec![0; 40]]);
    let extra = c.read_write(2, &frame(&[]), true, &mut []);
    assert!(extra.reset);
    assert_eq!(
        extra.event,
        Some(Event::RequestFailed {
            request_id,
            reason: RequestError::InvalidResponse
        })
    );
    assert_eq!(c.streams.len(), 1);
}

#[test]
fn exchange_all_frames_then_fin_even_when_fragmented() {
    let shard = vec![0x31; 32];
    let proof = [vec![0], vec![0xa1; 32]].concat();
    let wire = [frame(&shard), frame(&proof)].concat();
    for width in [1, 3, 5, wire.len()] {
        let mut c = connected();
        let request_id = sent_exchange(&mut c, 138, vec![vec![0; 34]]);
        assert!(feed(&mut c, 2, &wire, width).is_empty());
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::ExchangeResponse {
                request_id,
                kind: 138,
                messages: vec![shard.clone(), proof.clone()]
            })
        );
    }
}

#[test]
fn exchange_does_not_send_or_accept_a_malformed_response_as_success() {
    let mut c = connected();
    for kind in [130, 153] {
        assert_eq!(
            c.request_exchange(kind, vec![vec![]]),
            Err(Error::InvalidRequest)
        );
    }
    assert_eq!(
        c.request_exchange(143, vec![vec![0; 31]]),
        Err(Error::InvalidRequest)
    );
    assert!(c.desired_outgoing_substreams().is_none());
    for (wire, fin, reason) in [
        (vec![8, 0, 0], true, RequestError::InvalidResponse),
        (frame(&[0x01]), true, RequestError::InvalidResponse),
        (
            [frame(&[0x01]), vec![1, 0, 0, 0]].concat(),
            true,
            RequestError::InvalidResponse,
        ),
        // Frame #1 exactly fills the budget: reject #2 on its prefix.
        (
            [frame(&vec![0; limits().max_message_size]), vec![1, 0, 0, 0]].concat(),
            false,
            RequestError::ResponseTooLarge,
        ),
    ] {
        let request_id = sent_exchange(&mut c, 138, vec![vec![0; 34]]);
        let reply = c.read_write(2, &wire, fin, &mut []);
        assert!(reply.reset);
        assert_eq!(
            reply.event,
            Some(Event::RequestFailed { request_id, reason })
        );
        assert_eq!(c.streams.len(), 1);
    }
}

#[test]
fn exchange_reservations_cancellation_and_reset_are_isolated() {
    let mut c = connected();
    let id = c.request_exchange(151, vec![vec![0; 16]]).unwrap();
    let reservation = c.desired_outgoing_substreams().unwrap();
    assert_eq!(
        c.substream_opened(
            2,
            SubstreamKind::Exchange {
                request_id: id,
                kind: 152
            }
        ),
        Err(Error::InvalidState)
    );
    assert_eq!(
        c.outgoing_open_failed(reservation).unwrap(),
        Event::RequestFailed {
            request_id: id,
            reason: RequestError::OpenFailed
        }
    );
    let id = sent_exchange(&mut c, 151, vec![vec![0; 16]]);
    let id2 = c.request_blocks(request()).unwrap();
    assert_eq!(
        c.request_exchange(151, vec![vec![0; 16]]),
        Err(Error::Limit)
    );
    assert_eq!(
        c.cancel_request(id, RequestError::Timeout),
        Ok((
            Some(2),
            Event::RequestFailed {
                request_id: id,
                reason: RequestError::Timeout
            }
        ))
    );
    c.cancel_request(id2, RequestError::Cancelled).unwrap();
    let id = sent_exchange(&mut c, 151, vec![vec![0; 16]]);
    assert_eq!(
        c.substream_reset(2, RequestError::NoData),
        Some(Event::RequestFailed {
            request_id: id,
            reason: RequestError::NoData
        })
    );
    assert_eq!(c.streams.len(), 1);
}

#[test]
fn exchange_writer_preserves_order_and_zero_length_frames_under_backpressure() {
    let mut writer = framing::Writer::messages(146, &[vec![0xa1], vec![], vec![0xb2]], 2).unwrap();
    let mut got = Vec::new();
    let mut out = [0; 1];
    while writer.write(&mut out) == 1 {
        got.extend(out);
    }
    assert_eq!(
        got,
        [vec![146], frame(&[0xa1]), frame(&[]), frame(&[0xb2])].concat()
    );
    assert!(matches!(
        framing::Writer::messages(146, &[vec![0; 2], vec![0; 2]], 3),
        Err(ProtocolError::MessageTooLarge)
    ));
}

#[test]
fn exchange_explicit_budget_accepts_large_preimage_and_is_scoped_to_one_request() {
    let payload = vec![0x7e; 1024 * 1024 + 17];
    let hash = crate::jam::codec::header_hash(&payload).to_vec();
    let mut c = connected();
    assert_eq!(
        c.request_exchange_with_byte_limit(
            143,
            vec![hash.clone()],
            crate::jam::exchange::MAX_EXCHANGE_BYTES + 1
        ),
        Err(Error::Limit)
    );
    let id = c
        .request_exchange_with_byte_limit(143, vec![hash.clone()], payload.len())
        .unwrap();
    let kind = c.desired_outgoing_substreams().unwrap();
    c.substream_opened(2, kind).unwrap();
    assert_eq!(
        drain(&mut c, 2, 64),
        ([vec![143], frame(&hash)].concat(), true)
    );
    let wire = frame(&payload);
    assert!(feed(&mut c, 2, &wire, 4093).is_empty());
    assert_eq!(
        c.read_write(2, &[], true, &mut []).event,
        Some(Event::ExchangeResponse {
            request_id: id,
            kind: 143,
            messages: vec![payload]
        })
    );
    let next = sent_exchange(&mut c, 143, vec![hash]);
    let reply = c.read_write(2, &wire[..4], false, &mut []);
    assert!(reply.reset);
    assert_eq!(
        reply.event,
        Some(Event::RequestFailed {
            request_id: next,
            reason: RequestError::ResponseTooLarge
        })
    );
}

fn sent_finality_diagnostic(c: &mut Connection, request: FinalityRequest) -> (RequestId, Vec<u8>) {
    let wire = match &request {
        FinalityRequest::Justification(hash) => Req::Justification(*hash).wire(),
        FinalityRequest::Warp(start) => Req::Warp(*start).wire(),
    };
    let id = c.request_diagnostic_finality(request).unwrap();
    let kind = match wire[0] {
        130 => SubstreamKind::Ce130 { request_id: id },
        153 => SubstreamKind::Ce153 { request_id: id },
        _ => unreachable!(),
    };
    assert_eq!(c.desired_outgoing_substreams(), Some(kind));
    c.substream_opened(2, kind).unwrap();
    assert_eq!(drain(c, 2, 3), (wire.clone(), true));
    (id, wire)
}

#[test]
fn diagnostic_finality_captures_both_message_kinds_after_peer_fin() {
    for (request, request_bytes, payload) in [
        (
            FinalityRequest::Justification([19; 32]),
            [vec![130, 32, 0, 0, 0], vec![19; 32]].concat(),
            vec![1, 2, 3, 4],
        ),
        (
            FinalityRequest::Warp(0x0403_0201),
            vec![153, 4, 0, 0, 0, 1, 2, 3, 4],
            vec![0],
        ),
    ] {
        let mut c = connected();
        let (request_id, request_wire) = sent_finality_diagnostic(&mut c, request);
        assert_eq!(request_wire, request_bytes);
        let response_wire = frame(&payload);
        assert!(feed(&mut c, 2, &response_wire, 1).is_empty());
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::DiagnosticFinalityResponse {
                request_id,
                payload: Ok(payload),
                request_wire,
                response_wire,
            })
        );
        assert_eq!(c.streams.len(), 1);
    }
}

#[test]
fn diagnostic_finality_retains_bounded_malformed_response_bytes() {
    for diagnostic in [
        FinalityRequest::Justification([19; 32]),
        FinalityRequest::Warp(5),
    ] {
        for (response_wire, error) in [
            (Vec::new(), ProtocolError::UnexpectedFin),
            (vec![2, 0], ProtocolError::UnexpectedFin),
            (vec![2, 0, 0, 0, 9], ProtocolError::UnexpectedFin),
            (
                [frame(&[9]), frame(&[])].concat(),
                ProtocolError::TrailingResponse,
            ),
        ] {
            let mut c = connected();
            let (request_id, request_wire) = sent_finality_diagnostic(&mut c, diagnostic.clone());
            assert!(feed(&mut c, 2, &response_wire, 1).is_empty());
            let fin = c.read_write(2, &[], true, &mut []);
            assert!(!fin.reset);
            assert_eq!(
                fin.event,
                Some(Event::DiagnosticFinalityResponse {
                    request_id,
                    payload: Err(error),
                    request_wire,
                    response_wire,
                })
            );
            assert_eq!(c.streams.len(), 1);
            assert!(c.request_blocks(request()).is_ok());
        }
    }
}

#[test]
fn diagnostic_finality_caps_both_protocols_and_preserves_up0() {
    let max = 1024 * 1024;
    for diagnostic in [
        FinalityRequest::Justification([19; 32]),
        FinalityRequest::Warp(5),
    ] {
        let mut c = connection_with(|limits| {
            limits.max_message_size = 2 * max;
            limits.max_warp_message_size = 8 * max;
        })
        .unwrap();
        open_up(&mut c);
        let (request_id, request_wire) = sent_finality_diagnostic(&mut c, diagnostic.clone());
        let payload = vec![0; max];
        let response_wire = frame(&payload);
        assert_eq!(
            c.read_write(2, &response_wire, true, &mut []).event,
            Some(Event::DiagnosticFinalityResponse {
                request_id,
                payload: Ok(payload),
                request_wire,
                response_wire,
            })
        );
        let (request_id, _) = sent_finality_diagnostic(&mut c, diagnostic);
        let oversize = u32::try_from(max + 1).unwrap().to_le_bytes();
        let progress = c.read_write(2, &oversize, false, &mut []);
        assert!(progress.reset);
        assert_eq!(
            progress.event,
            Some(Event::RequestFailed {
                request_id,
                reason: RequestError::ResponseTooLarge
            })
        );
        assert_eq!(c.streams.len(), 1);
        assert!(c.request_blocks(request()).is_ok());
    }
}

#[test]
fn diagnostic_finality_shares_pending_budget_and_releases_cancelled_or_reset_streams() {
    let mut c = connected();
    let (request_id, _) = sent_finality_diagnostic(&mut c, FinalityRequest::Warp(0));
    c.request_blocks(request()).unwrap();
    assert_eq!(
        c.request_diagnostic_finality(FinalityRequest::Justification([19; 32])),
        Err(Error::Limit)
    );
    assert_eq!(
        c.cancel_request(request_id, RequestError::Cancelled),
        Ok((
            Some(2),
            Event::RequestFailed {
                request_id,
                reason: RequestError::Cancelled
            }
        ))
    );
    assert!(c.substream_reset(2, RequestError::NoData).is_none());
    let mut c = connected();
    let (request_id, _) =
        sent_finality_diagnostic(&mut c, FinalityRequest::Justification([19; 32]));
    assert_eq!(
        c.substream_reset(2, RequestError::NoData),
        Some(Event::RequestFailed {
            request_id,
            reason: RequestError::NoData
        })
    );
    assert_eq!(c.streams.len(), 1);
    assert!(c.request_warp(0).is_ok());
}

#[test]
fn ce153_wire_fin_fragmentation_and_separate_budget() {
    for chunk in [1, 3, 17, 8192] {
        let mut c = connected();
        let id = sent(&mut c, Req::Warp(0x04030201));
        // Larger than the ordinary stream budget; raw bytes remain unverified.
        let payload = vec![42; 6000];
        for part in frame(&payload).chunks(chunk) {
            let progress = c.read_write(2, part, false, &mut []);
            assert_eq!(progress.read, part.len());
            assert!(progress.event.is_none());
        }
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::WarpResponse {
                request_id: id,
                start_set_id: 0x04030201,
                fragments: payload,
            })
        );
        assert!(c.substream_reset(2, RequestError::Rejected).is_none());
    }
    for (wire, error) in [
        (
            8193u32.to_le_bytes().to_vec(),
            ProtocolError::MessageTooLarge,
        ),
        (vec![1, 0, 0, 0], ProtocolError::UnexpectedFin),
        (
            [frame(&[0]), vec![0]].concat(),
            ProtocolError::TrailingResponse,
        ),
    ] {
        let mut c = connected();
        sent(&mut c, Req::Warp(0));
        assert_eq!(
            c.read_write(2, &wire, true, &mut []).event,
            Some(Event::ProtocolError(error))
        );
    }
    let mut c = connected();
    sent(&mut c, Req::Justification([42; 32]));
    assert_eq!(
        c.read_write(2, &4097u32.to_le_bytes(), false, &mut [])
            .event,
        Some(Event::ProtocolError(ProtocolError::MessageTooLarge))
    );
}

#[test]
fn ce153_reset_cancel_open_failure_and_shared_pending_budget() {
    let mut c = connected();
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../finality/fixtures/polkajam-warp.json")).unwrap();
    assert_eq!(vector["no_data"]["streamErrorCode"], 6);
    let frame = test_support::json_bytes(&vector["no_data"]["request_frame_hex"]);
    let id = sent(
        &mut c,
        Req::Warp(u32::from_le_bytes(frame[4..].try_into().unwrap())),
    );
    let proof = c.request_justification([1; 32]).unwrap();
    assert_eq!(c.request_warp(4), Err(Error::Limit));
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    assert_eq!(
        c.substream_reset(2, RequestError::NoData),
        Some(Event::RequestFailed {
            request_id: id,
            reason: RequestError::NoData
        })
    );
    c.cancel_request(proof, RequestError::Cancelled).unwrap();
    let id = c.request_warp(9).unwrap();
    let kind = c.desired_outgoing_substreams().unwrap();
    assert_eq!(
        c.outgoing_open_failed(kind),
        Ok(Event::RequestFailed {
            request_id: id,
            reason: RequestError::OpenFailed
        })
    );
    let id = sent(&mut c, Req::Warp(9));
    assert_eq!(
        c.cancel_request(id, RequestError::Timeout).unwrap(),
        (
            Some(2),
            Event::RequestFailed {
                request_id: id,
                reason: RequestError::Timeout
            }
        )
    );
}

fn limits() -> Limits {
    Limits {
        max_message_size: 4096,
        max_warp_message_size: 8192,
        max_body_bytes: 32,
        max_leaves_in_handshake: 2,
        max_pending_requests: 2,
        max_streams: 4,
    }
}

fn handshake() -> Handshake {
    Handshake {
        final_: Final {
            hash: [4; 32],
            slot: 3,
        },
        leaves: vec![],
    }
}

fn block() -> Block {
    Block {
        header: Header {
            prior_state_root: [8; 32],
            extrinsic_hash: [9; 32],
            ..test_support::header([7; 32], 4)
        },
        body: vec![0; 7],
    }
}

fn request() -> BlockRequest {
    BlockRequest {
        hash: block().header.hash(&tiny_params()),
        direction: Direction::DescendingInclusive,
        max_blocks: 1,
    }
}

fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_le_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// [`block`] as a framed response.
fn block_frame() -> Vec<u8> {
    frame(&block().encode(&tiny_params()))
}

fn connection() -> Connection {
    Connection::new(tiny_params(), handshake(), limits()).unwrap()
}

/// A connection with `limits()` changed by `change`.
fn connection_with(change: impl FnOnce(&mut Limits)) -> Result<Connection, Error> {
    let mut l = limits();
    change(&mut l);
    Connection::new(tiny_params(), handshake(), l)
}

/// A connection whose UP 0 stream is open as stream 1.
fn connected() -> Connection {
    let mut c = connection();
    open_up(&mut c);
    c
}

fn state_request() -> StateRequest {
    StateRequest {
        block: [1; 32],
        start: [0; 31],
        end: [255; 31],
        max_size: 2000,
    }
}

#[test]
fn state_two_messages_then_fin_fragmented() {
    for width in [1, 3, 64, 1024] {
        let mut c = connected();
        let id = sent(&mut c, Req::State(state_request()));
        let mut wire = frame(&[]);
        wire.extend(frame(&[]));
        for chunk in wire.chunks(width) {
            let progress = c.read_write(2, chunk, false, &mut []);
            assert_eq!(progress.read, chunk.len());
            assert!(progress.event.is_none());
        }
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::StateResponse {
                request_id: id,
                response: StateResponse {
                    nodes: vec![],
                    entries: vec![]
                },
                request_wire: Req::State(state_request()).wire(),
                response_wire: [frame(&[]), frame(&[])].concat(),
            })
        );
    }
}

#[test]
fn state_framing_failures_and_shared_budget() {
    for wire in [
        vec![],
        frame(&[]),
        [frame(&[]), frame(&[]), frame(&[])].concat(),
        [frame(&[0]), frame(&[])].concat(),
    ] {
        let mut c = connected();
        sent(&mut c, Req::State(state_request()));
        assert!(matches!(
            c.read_write(2, &wire, true, &mut []).event,
            Some(Event::ProtocolError(_))
        ));
    }
    let mut c = connected();
    let id = sent(&mut c, Req::State(state_request()));
    c.request_justification([2; 32]).unwrap();
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    assert_eq!(
        c.substream_reset(2, RequestError::NoData),
        Some(Event::RequestFailed {
            request_id: id,
            reason: RequestError::NoData
        })
    );
    assert!(c.request_blocks(request()).is_ok());
    let mut c = connected();
    sent(&mut c, Req::State(state_request()));
    assert!(matches!(
        c.read_write(2, &4097u32.to_le_bytes(), false, &mut [])
            .event,
        Some(Event::ProtocolError(ProtocolError::MessageTooLarge))
    ));
}

#[test]
fn state_each_message_has_its_own_budget_and_fin_is_mandatory() {
    let mut c = connected();
    let id = sent(&mut c, Req::State(state_request()));
    let mut node = [0; 64];
    node[0] = 0xc0;
    let mut entries = vec![0; 31];
    entries.extend(crate::jam::codec::encode_natural(4000));
    entries.extend(vec![7; 4000]);
    let wire = [frame(&node), frame(&entries)].concat();
    assert!(c.read_write(2, &wire, false, &mut []).event.is_none());
    assert!(
        matches!(c.read_write(2, &[], true, &mut []).event, Some(Event::StateResponse { request_id, .. }) if request_id == id)
    );
}

#[test]
fn captured_ce129_frames_and_no_data_reset() {
    let capture: serde_json::Value =
        serde_json::from_str(include_str!("../trie/fixtures/polkajam-ce129.json")).unwrap();
    for item in capture["exchanges"].as_array().unwrap() {
        for width in [1, 7, 1024] {
            let request = test_support::json_bytes(&item["request_frame_hex"]);
            let request = StateRequest {
                block: request[4..36].try_into().unwrap(),
                start: request[36..67].try_into().unwrap(),
                end: request[67..98].try_into().unwrap(),
                max_size: u32::from_le_bytes(request[98..102].try_into().unwrap()),
            };
            let mut c = connection_with(|l| l.max_message_size = 1024 * 1024).unwrap();
            open_up(&mut c);
            let id = open(&mut c, Req::State(request.clone()));
            let (sent, fin) = drain(&mut c, 2, width);
            assert!(fin);
            assert_eq!(sent, Req::State(request.clone()).wire());
            assert_eq!(hex::encode(&sent[1..]), item["request_frame_hex"]);
            if item["reset"] == true {
                assert_eq!(item["streamErrorCode"], 6);
                assert!(item.get("response_frame_hex").is_none());
                assert_eq!(
                    c.substream_reset(2, RequestError::NoData),
                    Some(Event::RequestFailed {
                        request_id: id,
                        reason: RequestError::NoData
                    })
                );
                assert!(c.request_state(request).is_ok());
            } else {
                let wire = test_support::json_bytes(&item["response_frame_hex"]);
                assert!(feed(&mut c, 2, &wire, width).is_empty());
                let Some(Event::StateResponse {
                    request_id,
                    response,
                    request_wire,
                    response_wire,
                }) = c.read_write(2, &[], true, &mut []).event
                else {
                    panic!("missing CE129 response on FIN")
                };
                assert_eq!(request_id, id);
                assert_eq!(request_wire, sent);
                assert_eq!(response_wire, wire);
                let root = test_support::json_array(&item["root"]);
                let verified = crate::jam::trie::verify_range(&root, &request, &response).unwrap();
                assert_eq!(hex::encode(verified.complete_to), item["complete_to"]);
            }
        }
    }
}

fn sent_state_diagnostic(c: &mut Connection, request: StateRequest) -> (RequestId, Vec<u8>) {
    let wire = Req::State(request.clone()).wire();
    let id = c.request_diagnostic_state(request).unwrap();
    let kind = SubstreamKind::Ce129 { request_id: id };
    assert_eq!(c.desired_outgoing_substreams(), Some(kind));
    c.substream_opened(2, kind).unwrap();
    assert_eq!(drain(c, 2, 7), (wire.clone(), true));
    (id, wire)
}

#[test]
fn diagnostic_ce129_preserves_exact_max_size_and_both_empty_frames() {
    let mut c = connected();
    let mut request = state_request();
    request.max_size = 0;
    assert_eq!(c.request_state(request.clone()), Err(Error::InvalidRequest));
    let mut invalid = request.clone();
    core::mem::swap(&mut invalid.start, &mut invalid.end);
    assert_eq!(
        c.request_diagnostic_state(invalid),
        Err(Error::InvalidRequest)
    );

    for max_size in [0, u32::MAX] {
        let request = StateRequest {
            max_size,
            ..request.clone()
        };
        let (request_id, request_wire) = sent_state_diagnostic(&mut c, request);
        assert_eq!(request_wire.len(), 103);
        assert_eq!(&request_wire[99..], &max_size.to_le_bytes());
        let response_wire = [frame(&[]), frame(&[])].concat();
        assert!(feed(&mut c, 2, &response_wire, 1).is_empty());
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::DiagnosticStateResponse {
                request_id,
                response: Ok(StateResponse {
                    nodes: Vec::new(),
                    entries: Vec::new()
                }),
                request_wire,
                response_wire,
            })
        );
        assert_eq!(c.streams.len(), 1);
    }
}

#[test]
fn diagnostic_ce129_captures_real_two_frame_response_after_fin() {
    let capture: serde_json::Value =
        serde_json::from_str(include_str!("../trie/fixtures/polkajam-ce129.json")).unwrap();
    let item = capture["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item.get("response_frame_hex").is_some())
        .unwrap();
    let request_frame = test_support::json_bytes(&item["request_frame_hex"]);
    let request = StateRequest {
        block: request_frame[4..36].try_into().unwrap(),
        start: request_frame[36..67].try_into().unwrap(),
        end: request_frame[67..98].try_into().unwrap(),
        max_size: u32::from_le_bytes(request_frame[98..102].try_into().unwrap()),
    };
    let mut c = connection_with(|limits| limits.max_message_size = 1024 * 1024).unwrap();
    open_up(&mut c);
    let (id, sent_wire) = sent_state_diagnostic(&mut c, request.clone());
    assert_eq!(sent_wire, [&[129], request_frame.as_slice()].concat());
    let captured_response = test_support::json_bytes(&item["response_frame_hex"]);
    assert!(feed(&mut c, 2, &captured_response, 3).is_empty());
    let Some(Event::DiagnosticStateResponse {
        request_id,
        response: Ok(response),
        request_wire,
        response_wire,
    }) = c.read_write(2, &[], true, &mut []).event
    else {
        panic!("diagnostic state response did not complete successfully on FIN");
    };
    assert_eq!(request_id, id);
    assert_eq!(request_wire, sent_wire);
    assert_eq!(response_wire, captured_response);
    let root = test_support::json_array(&item["root"]);
    let verified = crate::jam::trie::verify_range(&root, &request, &response).unwrap();
    assert_eq!(hex::encode(verified.complete_to), item["complete_to"]);
}

#[test]
fn exact_ce129_bounds_both_messages_before_reading_the_entries_payload() {
    let capture: serde_json::Value =
        serde_json::from_str(include_str!("../trie/fixtures/polkajam-ce129.json")).unwrap();
    let item = capture["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "single-c8")
        .unwrap();
    let captured = test_support::json_bytes(&item["response_frame_hex"]);
    let nodes_len = u32::from_le_bytes(captured[..4].try_into().unwrap()) as usize;
    let entries_start = 4 + nodes_len + 4;
    let aggregate = captured.len() - 8;
    assert_eq!((nodes_len, captured.len() - entries_start), (576, 2050));
    let request = StateRequest {
        block: test_support::json_array(&item["block"]),
        start: test_support::json_array(&item["start"]),
        end: test_support::json_array(&item["end"]),
        // A singleton may exceed this peer-facing maximum, including zero.
        max_size: 0,
    };

    for (mode, budget, succeeds) in [
        (StateResponseMode::Exact, aggregate - 1, false),
        (StateResponseMode::Exact, aggregate, true),
        (StateResponseMode::Diagnostic, aggregate - 1, true),
    ] {
        let mut c = connection_with(|limits| limits.max_message_size = budget).unwrap();
        open_up(&mut c);
        let id = if mode == StateResponseMode::Exact {
            c.request_exact_state(request.clone()).unwrap()
        } else {
            c.request_diagnostic_state(request.clone()).unwrap()
        };
        let kind = SubstreamKind::Ce129 { request_id: id };
        assert_eq!(c.desired_outgoing_substreams(), Some(kind));
        c.substream_opened(2, kind).unwrap();
        assert_eq!(
            drain(&mut c, 2, 7),
            (Req::State(request.clone()).wire(), true)
        );
        // Only the second frame's length is available when the cap must reject.
        assert!(feed(&mut c, 2, &captured[..entries_start - 1], 3).is_empty());
        let prefix = c.read_write(
            2,
            &captured[entries_start - 1..entries_start],
            false,
            &mut [],
        );
        if !succeeds {
            assert!(prefix.reset);
            assert_eq!(
                prefix.event,
                Some(Event::RequestFailed {
                    request_id: id,
                    reason: RequestError::ResponseTooLarge,
                })
            );
        } else {
            assert!(!prefix.reset && prefix.event.is_none());
            assert!(feed(&mut c, 2, &captured[entries_start..], 7).is_empty());
            let Some(Event::DiagnosticStateResponse {
                request_id,
                response: Ok(response),
                response_wire,
                ..
            }) = c.read_write(2, &[], true, &mut []).event
            else {
                panic!("missing CE129 singleton")
            };
            assert_eq!(request_id, id);
            assert_eq!(response.entries.len(), 1);
            assert_eq!(response_wire, captured);
        }
        assert_eq!(c.streams.len(), 1);
    }
}

#[test]
fn diagnostic_ce129_preserves_malformed_wire_and_up0() {
    for (response_wire, error) in [
        (Vec::new(), ProtocolError::UnexpectedFin),
        (vec![2, 0], ProtocolError::UnexpectedFin),
        (
            [frame(&[]), vec![2, 0, 0, 0, 7]].concat(),
            ProtocolError::UnexpectedFin,
        ),
        (
            [frame(&[7]), frame(&[])].concat(),
            ProtocolError::Decode(DecodeError::UnexpectedEnd),
        ),
        (
            [frame(&[]), frame(&[]), frame(&[])].concat(),
            ProtocolError::TrailingResponse,
        ),
    ] {
        let mut c = connected();
        let (request_id, request_wire) = sent_state_diagnostic(&mut c, state_request());
        assert!(feed(&mut c, 2, &response_wire, 1).is_empty());
        let fin = c.read_write(2, &[], true, &mut []);
        assert!(!fin.reset);
        assert_eq!(
            fin.event,
            Some(Event::DiagnosticStateResponse {
                request_id,
                response: Err(error),
                request_wire,
                response_wire,
            })
        );
        assert_eq!(c.streams.len(), 1);
        assert!(c.request_state(state_request()).is_ok());
    }
}

#[test]
fn diagnostic_ce129_oversize_or_no_data_resets_only_its_stream() {
    let mut c = connected();
    let (request_id, _) = sent_state_diagnostic(&mut c, state_request());
    let response = [frame(&[]), 4097u32.to_le_bytes().to_vec()].concat();
    let progress = c.read_write(2, &response, false, &mut []);
    assert!(progress.reset);
    assert_eq!(
        progress.event,
        Some(Event::RequestFailed {
            request_id,
            reason: RequestError::ResponseTooLarge
        })
    );
    assert_eq!(c.streams.len(), 1);

    let (request_id, _) = sent_state_diagnostic(&mut c, state_request());
    assert_eq!(
        c.substream_reset(2, RequestError::NoData),
        Some(Event::RequestFailed {
            request_id,
            reason: RequestError::NoData
        })
    );
    assert_eq!(c.streams.len(), 1);
    assert!(c.request_state(state_request()).is_ok());
}

fn open_up(c: &mut Connection) {
    assert_eq!(c.desired_outgoing_substreams(), Some(SubstreamKind::Up0));
    c.substream_opened(1, SubstreamKind::Up0).unwrap();
}

/// A request of each stream kind.
#[derive(Clone)]
enum Req {
    Blocks(BlockRequest),
    Justification(Hash),
    State(StateRequest),
    Warp(u32),
}

impl Req {
    /// What the request writes: its stream kind, then its framed payload.
    fn wire(&self) -> Vec<u8> {
        let (kind, payload) = match self {
            Req::Blocks(request) => (128, request.encode().to_vec()),
            Req::Justification(target) => (130, target.to_vec()),
            Req::State(request) => (129, request.encode().to_vec()),
            Req::Warp(start_set_id) => (153, start_set_id.to_le_bytes().to_vec()),
        };
        [vec![kind], frame(&payload)].concat()
    }

    /// Makes the request; returns its id and the substream it waits for.
    fn make(self, c: &mut Connection) -> (RequestId, SubstreamKind) {
        match self {
            Req::Blocks(request) => {
                let id = c.request_blocks(request).unwrap();
                (id, SubstreamKind::Ce128 { request_id: id })
            }
            Req::Justification(target) => {
                let id = c.request_justification(target).unwrap();
                (id, SubstreamKind::Ce130 { request_id: id })
            }
            Req::State(request) => {
                let id = c.request_state(request).unwrap();
                (id, SubstreamKind::Ce129 { request_id: id })
            }
            Req::Warp(start_set_id) => {
                let id = c.request_warp(start_set_id).unwrap();
                (id, SubstreamKind::Ce153 { request_id: id })
            }
        }
    }
}

/// [`request`] in `direction`.
fn towards(direction: Direction) -> Req {
    Req::Blocks(BlockRequest {
        direction,
        ..request()
    })
}

/// Makes `req` and opens the substream it asks for as stream 2.
fn open(c: &mut Connection, req: Req) -> RequestId {
    let (id, kind) = req.make(c);
    assert_eq!(c.desired_outgoing_substreams(), Some(kind));
    c.substream_opened(2, kind).unwrap();
    id
}

/// [`open`], then checks that the request and FIN are written.
fn sent(c: &mut Connection, req: Req) -> RequestId {
    let id = open(c, req.clone());
    assert_eq!(drain(c, 2, 7), (req.wire(), true));
    id
}

fn drain(c: &mut Connection, id: SubstreamId, width: usize) -> (Vec<u8>, bool) {
    let mut bytes = Vec::new();
    let mut finished = false;
    loop {
        let mut out = vec![0; width];
        let p = c.read_write(id, &[], false, &mut out);
        assert!(p.event.is_none());
        assert!(!p.reset);
        bytes.extend_from_slice(&out[..p.written]);
        if p.finish_write {
            assert!(!finished);
            finished = true;
        }
        if p.written == 0 {
            break;
        }
    }
    (bytes, finished)
}

fn feed(c: &mut Connection, id: SubstreamId, bytes: &[u8], width: usize) -> Vec<Event> {
    let mut events = Vec::new();
    for chunk in bytes.chunks(width) {
        let mut input = chunk;
        while !input.is_empty() {
            let p = c.read_write(id, input, false, &mut []);
            assert!(!p.reset, "{p:?}");
            assert!(p.read > 0);
            input = &input[p.read..];
            events.extend(p.event);
        }
    }
    events
}

#[test]
fn capture_up0_observes_original_frames_once_with_either_stream_opener() {
    let handshake_frame = frame(&handshake().encode());
    let announcement = Announcement {
        header: block().header,
        final_: handshake().final_,
    };
    let announcement_frame = frame(&announcement.encode(&tiny_params()));
    let malformed = frame(&[0xff]);
    for incoming in [false, true] {
        let mut c = connection();
        if incoming {
            c.substream_incoming(1).unwrap();
        } else {
            open_up(&mut c);
        }
        let mut peer_handshake = if incoming { vec![0] } else { vec![] };
        peer_handshake.extend(&handshake_frame);
        let mut local_handshake = if incoming { vec![] } else { vec![0] };
        local_handshake.extend(&handshake_frame);
        let peer = [
            peer_handshake.clone(),
            announcement_frame.clone(),
            malformed.clone(),
        ]
        .concat();
        let mut output = Vec::new();
        let mut received = Vec::new();
        let mut sent = Vec::new();
        let mut events = Vec::new();
        for byte in peer {
            let mut out = [0; 1];
            let progress = c.read_write_capturing_up0(1, &[byte], false, &mut out, |frame| {
                let frames = if frame.send { &mut sent } else { &mut received };
                frames.push((frame.handshake, frame.includes_kind, frame.wire.to_vec()));
            });
            assert_eq!(progress.read, 1);
            output.extend_from_slice(&out[..progress.written]);
            events.extend(progress.event);
        }
        assert_eq!(sent, [(true, !incoming, local_handshake.clone())]);
        assert_eq!(output, local_handshake);
        assert_eq!(
            received,
            [
                (true, incoming, peer_handshake),
                (false, false, announcement_frame.clone()),
                (false, false, malformed.clone()),
            ]
        );
        assert!(matches!(
            events.as_slice(),
            [
                Event::HandshakeReceived(_),
                Event::Announcement(_),
                Event::ProtocolError(_),
            ]
        ));
    }
}

#[test]
fn scripted_peer_fragmentation_and_both_up0_directions() {
    let announcement = Announcement {
        header: block().header,
        final_: handshake().final_,
    };
    let mut peer = frame(&handshake().encode());
    peer.extend(frame(&announcement.encode(&tiny_params())));
    peer.extend(frame(&announcement.encode(&tiny_params())));
    for width in [1, 2, 3, 4, 5, 37, 4096] {
        for incoming in [false, true] {
            let mut c = connection();
            if incoming {
                c.substream_incoming(1).unwrap();
                assert_eq!(c.read_write(1, &[0], false, &mut []).read, 1);
                assert_eq!(c.desired_outgoing_substreams(), None);
            } else {
                open_up(&mut c);
            }
            let payload = announcement.encode(&tiny_params());
            assert_eq!(c.send_announcement(&payload), Err(Error::InvalidState));
            let (wire, fin) = drain(&mut c, 1, width);
            let mut expected = vec![];
            if !incoming {
                expected.push(0);
            }
            expected.extend(frame(&handshake().encode()));
            assert_eq!(wire, expected);
            assert!(!fin);
            assert_eq!(
                feed(&mut c, 1, &peer, width),
                vec![
                    Event::HandshakeReceived(handshake()),
                    Event::Announcement(announcement.clone()),
                    Event::Announcement(announcement.clone())
                ]
            );
            c.send_announcement(&payload).unwrap();
            assert_eq!(c.send_announcement(&payload), Err(Error::InvalidState));
            assert_eq!(drain(&mut c, 1, width), (frame(&payload), false));
        }
    }
}

#[rstest]
fn ce128_single_block_requires_both_fins_and_binds_both_directions(
    #[values(AscendingExclusive, DescendingInclusive)] direction: Direction,
) {
    let req = BlockRequest {
        hash: if direction == AscendingExclusive {
            block().header.parent
        } else {
            request().hash
        },
        direction,
        ..request()
    };
    for width in [1, 2, 3, 4, 5, 41, 4096] {
        let mut c = connected();
        let id = open(&mut c, Req::Blocks(req.clone()));
        let response = block_frame();
        let stalled = c.read_write(2, &response, true, &mut []);
        assert_eq!(stalled.read, 0);
        assert!(!stalled.finish_write);
        assert!(stalled.event.is_none());
        assert_eq!(
            drain(&mut c, 2, width),
            (Req::Blocks(req.clone()).wire(), true)
        );
        assert!(feed(&mut c, 2, &response, width).is_empty());
        assert!(c.read_write(2, &[], false, &mut []).event.is_none());
        let done = c.read_write(2, &[], true, &mut []);
        assert_eq!(
            done.event,
            Some(Event::BlockResponse {
                request_id: id,
                blocks: vec![block()]
            })
        );
        assert_eq!(c.streams.len(), 1);
        assert!(c.pending.is_empty());
        assert!(c.read_write(2, &[], true, &mut []).reset);
        assert_eq!(c.substream_reset(2, RequestError::Rejected), None);
    }
}

#[test]
fn response_cannot_complete_in_fin_emitting_call() {
    let mut c = connected();
    let id = open(&mut c, Req::Blocks(request()));
    let response = block_frame();
    let p = c.read_write(2, &response, true, &mut [0; 100]);
    assert_eq!(p.written, 42);
    assert!(p.finish_write);
    assert_eq!(p.read, 0);
    assert!(p.event.is_none());
    let p = c.read_write(2, &response, true, &mut []);
    assert_eq!(p.read, response.len());
    assert_eq!(
        p.event,
        Some(Event::BlockResponse {
            request_id: id,
            blocks: vec![block()]
        })
    );
}

#[test]
fn every_truncated_frame_is_terminal() {
    for ce in [false, true] {
        let wire = if ce {
            block_frame()
        } else {
            frame(&handshake().encode())
        };
        for end in 0..wire.len() {
            let mut c = connected();
            let stream = if ce {
                sent(&mut c, Req::Blocks(request()));
                2
            } else {
                1
            };
            let p = c.read_write(stream, &wire[..end], true, &mut []);
            assert_eq!(
                p.event,
                Some(Event::ProtocolError(ProtocolError::UnexpectedFin)),
                "end {end}"
            );
            assert!(p.reset);
            assert!(c.closed);
            assert!(c.streams.is_empty());
            assert!(c.pending.is_empty());
            assert_eq!(c.request_blocks(request()), Err(Error::Closed));
        }
    }
    let mut c = connected();
    let id = sent(&mut c, Req::Blocks(request()));
    assert_eq!(
        c.read_write(2, &[0; 4], true, &mut []).event,
        Some(Event::RequestFailed {
            request_id: id,
            reason: RequestError::NoBlocks
        })
    );
}

#[rstest]
fn empty_response_waits_for_both_fins_and_releases_only_its_request(
    #[values(AscendingExclusive, DescendingInclusive)] direction: Direction,
) {
    for width in 1..=4 {
        for fin_with_frame in [false, true] {
            let mut c = connection_with(|l| l.max_streams = 3).unwrap();
            open_up(&mut c);
            let empty_id = open(&mut c, towards(direction.clone()));
            let other_id = c.request_blocks(request()).unwrap();
            let kind = c.desired_outgoing_substreams().unwrap();
            c.substream_opened(3, kind).unwrap();
            assert_eq!(c.request_blocks(request()), Err(Error::Limit));
            assert_eq!(c.substream_incoming(4), Err(Error::Limit));

            // Even an entire empty frame plus peer FIN cannot finish before local FIN.
            let p = c.read_write(2, &[0; 4], true, &mut []);
            assert_eq!(p.read, 0);
            assert!(!p.finish_write);
            assert!(p.event.is_none());
            let p = c.read_write(2, &[0; 4], true, &mut [0; 42]);
            assert!(p.finish_write);
            assert_eq!(p.read, 0);
            assert!(p.event.is_none());

            let mut event = None;
            let mut consumed = 0;
            for chunk in [0; 4].chunks(width) {
                consumed += chunk.len();
                let fin = fin_with_frame && consumed == 4;
                let p = c.read_write(2, chunk, fin, &mut []);
                assert_eq!(p.read, chunk.len());
                assert!(!p.reset);
                assert!(!p.finish_write);
                if !fin {
                    assert!(p.event.is_none());
                    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
                    assert!(c.read_write(2, &[], false, &mut []).event.is_none());
                }
                event = p.event;
            }
            if !fin_with_frame {
                let p = c.read_write(2, &[], true, &mut []);
                assert!(!p.reset);
                event = p.event;
            }
            assert_eq!(
                event,
                Some(Event::RequestFailed {
                    request_id: empty_id,
                    reason: RequestError::NoBlocks,
                })
            );
            assert!(!c.closed);
            assert_eq!(c.occupied(), 2);
            assert_eq!(
                c.cancel_request(empty_id, RequestError::Cancelled),
                Err(Error::InvalidState)
            );
            assert_eq!(c.substream_reset(2, RequestError::Rejected), None);

            // Both request and stream capacity are available immediately after FIN.
            let replacement = c.request_blocks(request()).unwrap();
            let kind = c.desired_outgoing_substreams().unwrap();
            assert_eq!(
                kind,
                SubstreamKind::Ce128 {
                    request_id: replacement
                }
            );
            c.substream_opened(4, kind).unwrap();

            // The independent UP0 exchange and existing CE request still succeed.
            drain(&mut c, 1, 1);
            assert_eq!(
                feed(&mut c, 1, &frame(&handshake().encode()), 1),
                vec![Event::HandshakeReceived(handshake())]
            );
            let a = Announcement {
                header: block().header,
                final_: handshake().final_,
            };
            assert_eq!(
                feed(&mut c, 1, &frame(&a.encode(&tiny_params())), 1),
                vec![Event::Announcement(a)]
            );
            drain(&mut c, 3, 1);
            assert_eq!(
                c.read_write(3, &block_frame(), true, &mut []).event,
                Some(Event::BlockResponse {
                    request_id: other_id,
                    blocks: vec![block()]
                })
            );
            assert_eq!(
                c.cancel_request(replacement, RequestError::Cancelled)
                    .unwrap()
                    .0,
                Some(4)
            );
            assert_eq!(c.occupied(), 1);
        }
    }
}

#[rstest]
fn empty_response_rejects_same_call_or_later_trailing_bytes(
    #[values(AscendingExclusive, DescendingInclusive)] direction: Direction,
) {
    for together in [false, true] {
        for fin in [false, true] {
            // Neither arbitrary trailing bytes nor another valid frame are allowed.
            for trailing in [vec![42], vec![0; 4], block_frame()] {
                let mut c = connected();
                sent(&mut c, towards(direction.clone()));
                let mut wire = vec![];
                if together {
                    wire.extend_from_slice(&[0; 4]);
                } else {
                    assert!(feed(&mut c, 2, &[0; 4], 1).is_empty());
                    assert!(c.read_write(2, &[], false, &mut []).event.is_none());
                }
                wire.extend_from_slice(&trailing);
                let p = c.read_write(2, &wire, fin, &mut []);
                assert_eq!(
                    p.event,
                    Some(Event::ProtocolError(ProtocolError::TrailingResponse))
                );
                assert!(p.reset);
                assert!(c.closed);
            }
        }
    }
}

#[rstest]
fn missing_or_truncated_empty_frame_prefix_is_still_terminal(
    #[values(AscendingExclusive, DescendingInclusive)] direction: Direction,
) {
    for length in 0..4 {
        let mut c = connected();
        sent(&mut c, towards(direction.clone()));
        assert!(feed(&mut c, 2, &[0; 4][..length], 1).is_empty());
        let p = c.read_write(2, &[], true, &mut []);
        assert_eq!(
            p.event,
            Some(Event::ProtocolError(ProtocolError::UnexpectedFin))
        );
        assert!(p.reset);
        assert!(c.closed);
    }
}

#[test]
fn malformed_payloads_oversize_and_trailing_frames() {
    for payload in [vec![], vec![0; 36], vec![0; 38], vec![255; 45]] {
        let mut c = connected();
        assert!(matches!(
            c.read_write(1, &frame(&payload), false, &mut []).event,
            Some(Event::ProtocolError(ProtocolError::Decode(_)))
        ));
    }
    let mut c = connected();
    let oversize = u32::MAX.to_le_bytes();
    let request_id = sent(&mut c, Req::Blocks(request()));
    let p = c.read_write(2, &oversize, false, &mut []);
    assert!(p.reset);
    assert_eq!(p.read, 4);
    assert_eq!(
        p.event,
        Some(Event::RequestFailed {
            request_id,
            reason: RequestError::ResponseTooLarge
        })
    );
    // The same connection keeps UP0 and can accept a smaller CE128 retry.
    assert_eq!(
        feed(&mut c, 1, &frame(&handshake().encode()), 1),
        vec![Event::HandshakeReceived(handshake())]
    );
    assert!(c.request_blocks(request()).is_ok());
    assert_eq!(
        c.read_write(1, &oversize, false, &mut []).event,
        Some(Event::ProtocolError(ProtocolError::MessageTooLarge))
    );
    for together in [false, true] {
        let mut c = connected();
        sent(&mut c, Req::Blocks(request()));
        let mut wire = block_frame();
        if together {
            wire.push(0);
        } else {
            assert!(feed(&mut c, 2, &wire, 1).is_empty());
            wire = vec![0];
        }
        assert_eq!(
            c.read_write(2, &wire, true, &mut []).event,
            Some(Event::ProtocolError(ProtocolError::TrailingResponse))
        );
    }
    for direction in [AscendingExclusive, DescendingInclusive] {
        let mut c = connected();
        let hash = [42; 32];
        sent(
            &mut c,
            Req::Blocks(BlockRequest {
                hash,
                direction,
                ..request()
            }),
        );
        assert_eq!(
            c.read_write(2, &block_frame(), true, &mut []).event,
            Some(Event::ProtocolError(ProtocolError::ResponseMismatch))
        );
    }
}

#[test]
fn every_budget_at_boundary_and_over_limit() {
    for max in [0, 36] {
        assert!(matches!(
            connection_with(|l| l.max_message_size = max),
            Err(Error::Limit)
        ));
    }
    let mut l = limits();
    l.max_message_size = 37;
    l.max_leaves_in_handshake = 0;
    let mut c = Connection::new(tiny_params(), handshake(), l.clone()).unwrap();
    open_up(&mut c);
    assert_eq!(
        feed(&mut c, 1, &frame(&handshake().encode()), 1),
        vec![Event::HandshakeReceived(handshake())]
    );
    assert_eq!(
        c.read_write(1, &38u32.to_le_bytes(), false, &mut []).event,
        Some(Event::ProtocolError(ProtocolError::MessageTooLarge))
    );
    let mut h = handshake();
    h.leaves.push(h.final_.clone());
    assert!(matches!(
        Connection::new(tiny_params(), h.clone(), l),
        Err(Error::Limit)
    ));
    for leaves in [0, 1, 2, 3] {
        let mut c = connected();
        h.leaves = vec![h.final_.clone(); leaves];
        let event = c.read_write(1, &frame(&h.encode()), false, &mut []).event;
        if leaves <= 2 {
            assert_eq!(event, Some(Event::HandshakeReceived(h.clone())));
        } else {
            assert_eq!(
                event,
                Some(Event::ProtocolError(ProtocolError::Decode(
                    DecodeError::LengthLimit
                )))
            );
        }
    }
    for body_limit in [0, 6, 7, 8] {
        let mut c = connection_with(|l| l.max_body_bytes = body_limit).unwrap();
        open_up(&mut c);
        let id = sent(&mut c, Req::Blocks(request()));
        let event = c.read_write(2, &block_frame(), true, &mut []).event;
        if body_limit >= 7 {
            assert_eq!(
                event,
                Some(Event::BlockResponse {
                    request_id: id,
                    blocks: vec![block()]
                })
            );
        } else {
            assert_eq!(
                event,
                Some(Event::ProtocolError(ProtocolError::Decode(
                    DecodeError::LengthLimit
                )))
            );
        }
    }
    let mut c = connection_with(|l| l.max_pending_requests = 0).unwrap();
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    assert!(matches!(
        connection_with(|l| l.max_streams = 0),
        Err(Error::Limit)
    ));
    let mut c = connection_with(|l| l.max_streams = 1).unwrap();
    assert_eq!(c.desired_outgoing_substreams(), Some(SubstreamKind::Up0));
    assert_eq!(c.substream_incoming(9), Err(Error::Limit));
    c.substream_opened(1, SubstreamKind::Up0).unwrap();
    c.request_blocks(request()).unwrap();
    assert_eq!(c.desired_outgoing_substreams(), None);
}

#[test]
fn request_lifecycle_cleanup_and_reservation_accounting() {
    let mut c = connected();
    for iteration in 0..1000 {
        let a = c.request_blocks(request()).unwrap();
        let b = c.request_blocks(request()).unwrap();
        assert_ne!(a, b);
        assert_eq!(c.request_blocks(request()), Err(Error::Limit));
        assert_eq!(
            c.cancel_request(b, RequestError::Cancelled).unwrap().0,
            None
        );
        let kind = c.desired_outgoing_substreams().unwrap();
        assert_eq!(kind, SubstreamKind::Ce128 { request_id: a });
        assert_eq!(c.desired_outgoing_substreams(), None);
        match iteration % 4 {
            0 => assert_eq!(
                c.outgoing_open_failed(kind).unwrap(),
                Event::RequestFailed {
                    request_id: a,
                    reason: RequestError::OpenFailed
                }
            ),
            1 => {
                c.cancel_request(a, RequestError::Timeout).unwrap();
                assert_eq!(c.substream_opened(2, kind), Err(Error::InvalidState));
            }
            2 => {
                c.substream_opened(2, kind).unwrap();
                assert_eq!(
                    c.substream_reset(2, RequestError::Rejected),
                    Some(Event::RequestFailed {
                        request_id: a,
                        reason: RequestError::Rejected
                    })
                );
            }
            _ => {
                c.substream_opened(2, kind).unwrap();
                drain(&mut c, 2, 1);
                feed(&mut c, 2, &block_frame(), 1);
                assert_eq!(
                    c.cancel_request(a, RequestError::Timeout).unwrap().0,
                    Some(2)
                );
            }
        }
        assert_eq!(
            c.cancel_request(a, RequestError::Cancelled),
            Err(Error::InvalidState)
        );
        assert_eq!(c.outgoing_open_failed(kind), Err(Error::InvalidState));
        assert!(c.pending.is_empty());
        assert_eq!(c.streams.len(), 1);
        assert_eq!(c.occupied(), 1);
    }
    let mut req = request();
    req.max_blocks = 0;
    assert_eq!(c.request_blocks(req), Err(Error::InvalidRequest));
    c.next_request = u64::MAX;
    assert_eq!(c.request_blocks(request()), Err(Error::IdExhausted));
}

/// A typed reset reports its reason and releases its request; a request of
/// another kind, queued behind it, gets the stream.
#[rstest]
#[case::blocks(Req::Blocks(request()), Req::Justification([42; 32]))]
#[case::justification(Req::Justification([42; 32]), Req::Blocks(request()))]
#[case::warp(Req::Warp(0), Req::Blocks(request()))]
fn typed_resets_preserve_reason_and_release_request(
    #[case] reset: Req,
    #[case] queued: Req,
    #[values(
        RequestError::NoData,
        RequestError::Transient,
        RequestError::Rejected,
        RequestError::ResetWithoutCode
    )]
    reason: RequestError,
) {
    let mut c = connected();
    let request_id = sent(&mut c, reset);
    let (_, queued) = queued.make(&mut c);
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    assert_eq!(
        c.substream_reset(2, reason),
        Some(Event::RequestFailed { request_id, reason })
    );
    assert_eq!(c.substream_reset(2, reason), None);
    assert_eq!(c.streams.len(), 1);
    assert_eq!(c.desired_outgoing_substreams(), Some(queued));
    assert!(c.request_blocks(request()).is_ok());
}

#[test]
fn incoming_stream_limits_rejection_duplicates_and_up0_loss() {
    let mut c = connection();
    for id in 0..4 {
        c.substream_incoming(id).unwrap();
    }
    assert_eq!(c.substream_incoming(4), Err(Error::Limit));
    assert_eq!(c.desired_outgoing_substreams(), None);
    assert_eq!(c.substream_incoming(0), Err(Error::InvalidState));
    assert!(c.read_write(0, &[], true, &mut []).reset);
    assert!(c.read_write(1, &[128], false, &mut []).reset);
    assert!(c.read_write(2, &[255], false, &mut []).reset);
    let p = c.read_write(3, &[0], false, &mut []);
    assert!(!p.reset);
    for id in 4..1000 {
        c.substream_incoming(id).unwrap();
        assert!(c.read_write(id, &[0], false, &mut []).reset);
        assert_eq!(c.streams.len(), 1);
    }
    assert_eq!(
        c.substream_reset(3, RequestError::Rejected),
        Some(Event::ProtocolError(ProtocolError::Up0Lost))
    );
    assert!(c.streams.is_empty());
    assert_eq!(c.substream_incoming(1001), Err(Error::Closed));
    assert_eq!(c.desired_outgoing_substreams(), None);
    let mut c = connection();
    let kind = c.desired_outgoing_substreams().unwrap();
    assert_eq!(
        c.outgoing_open_failed(kind),
        Ok(Event::ProtocolError(ProtocolError::Up0Lost))
    );
}

#[test]
fn up0_fin_and_invalid_announcements() {
    let mut c = connected();
    assert_eq!(
        c.read_write(1, &frame(&handshake().encode()), true, &mut [])
            .event,
        Some(Event::HandshakeReceived(handshake()))
    );
    assert_eq!(
        c.read_write(1, &[], true, &mut []).event,
        Some(Event::ProtocolError(ProtocolError::UnexpectedFin))
    );
    let mut c = connected();
    drain(&mut c, 1, 1);
    assert!(matches!(
        c.send_announcement(&[]),
        Err(Error::Protocol(ProtocolError::Decode(_)))
    ));
    assert_eq!(c.send_announcement(&vec![0; 4097]), Err(Error::Limit));
    feed(&mut c, 1, &frame(&handshake().encode()), 1);
    assert!(matches!(
        c.read_write(1, &frame(&handshake().encode()), false, &mut [])
            .event,
        Some(Event::ProtocolError(ProtocolError::Decode(_)))
    ));
}

#[test]
fn fuzz_style_random_and_mutated_streams_remain_bounded() {
    let mut seed = 0x1234_5678u32;
    for iteration in 0..5000 {
        let mut c = connected();
        let ce = iteration % 2 == 0;
        let id = if ce {
            sent(&mut c, Req::Blocks(request()));
            2
        } else {
            1
        };
        let mut bytes = if ce {
            block_frame()
        } else {
            frame(&handshake().encode())
        };
        for _ in 0..1 + iteration % 8 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let index = usize::try_from(seed).unwrap() % bytes.len();
            bytes[index] = seed.to_le_bytes()[1];
        }
        if iteration % 5 == 0 {
            for byte in &mut bytes {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                *byte = seed.to_le_bytes()[0];
            }
        }
        if iteration % 3 == 0 {
            bytes.truncate(iteration % bytes.len());
        }
        for chunk in bytes.chunks(1 + iteration % 17) {
            let mut rest = chunk;
            while !rest.is_empty() {
                let p = c.read_write(id, rest, false, &mut [0; 3]);
                assert!(p.read <= rest.len());
                assert!(p.written <= 3);
                if p.reset {
                    break;
                }
                assert!(p.read > 0);
                rest = &rest[p.read..];
            }
            if c.closed {
                break;
            }
        }
        let _ = c.read_write(id, &[], true, &mut []);
        assert!(c.streams.len() <= c.limits.max_streams);
        assert!(c.pending.len() <= c.limits.max_pending_requests);
    }
}

#[test]
fn active_and_opening_requests_share_capacity_and_cleanup() {
    let mut c = connected();
    let a = open(&mut c, Req::Blocks(request()));
    let b = c.request_blocks(request()).unwrap();
    let kind = c.desired_outgoing_substreams().unwrap();
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    c.substream_incoming(3).unwrap();
    assert_eq!(c.substream_incoming(4), Err(Error::Limit));
    // An ID collision does not consume b's opening reservation.
    assert_eq!(c.substream_opened(2, kind), Err(Error::InvalidState));
    assert_eq!(c.occupied(), 4);
    c.substream_opened(4, kind).unwrap();
    assert_eq!(c.occupied(), 4);
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    assert_eq!(
        c.substream_reset(4, RequestError::Rejected),
        Some(Event::RequestFailed {
            request_id: b,
            reason: RequestError::Rejected,
        })
    );
    assert_eq!(c.substream_reset(4, RequestError::Rejected), None);
    drain(&mut c, 2, 1);
    feed(&mut c, 2, &block_frame(), 1);
    assert_eq!(
        c.substream_reset(2, RequestError::Rejected),
        Some(Event::RequestFailed {
            request_id: a,
            reason: RequestError::Rejected,
        })
    );
    assert!(c.read_write(2, &[], true, &mut []).event.is_none());
    assert_eq!(c.substream_reset(3, RequestError::Timeout), None);
    assert_eq!(c.occupied(), 1);
    c.request_blocks(request()).unwrap();
    c.request_blocks(request()).unwrap();
}

#[test]
fn exact_response_budget_and_all_stream_kind_bytes() {
    let wire = block_frame();
    for max in [wire.len() - 5, wire.len() - 4] {
        let mut c = connection_with(|l| l.max_message_size = max).unwrap();
        open_up(&mut c);
        let id = sent(&mut c, Req::Blocks(request()));
        let p = c.read_write(2, &wire, true, &mut []);
        if max == wire.len() - 4 {
            assert_eq!(
                p.event,
                Some(Event::BlockResponse {
                    request_id: id,
                    blocks: vec![block()]
                })
            );
        } else {
            assert_eq!(p.read, 4);
            assert!(p.reset);
            assert_eq!(
                p.event,
                Some(Event::RequestFailed {
                    request_id: id,
                    reason: RequestError::ResponseTooLarge
                })
            );
        }
    }
    for kind in 0..=255 {
        let mut c = connection();
        c.substream_incoming(1).unwrap();
        let p = c.read_write(1, &[kind], false, &mut []);
        assert_eq!(p.read, 1);
        assert_eq!(p.reset, kind != 0);
        assert_eq!(c.streams.len(), usize::from(kind == 0));
    }
    let mut c = connection();
    assert_eq!(c.desired_outgoing_substreams(), Some(SubstreamKind::Up0));
    c.substream_incoming(9).unwrap();
    assert!(c.read_write(9, &[0], false, &mut []).reset);
    c.substream_opened(1, SubstreamKind::Up0).unwrap();
    assert_eq!(drain(&mut c, 1, 1).0[0], 0);
}

#[test]
fn external_captured_frames() {
    let hex = test_support::json_bytes;
    let json = |path: &str| {
        test_support::load_json(&test_support::fixture_dir().join("polkajam").join(path))
    };
    let p = Params::from_protocol_parameters(&hex(&json("params.json")["protocol_parameters"]))
        .unwrap();
    let up = json("messages/up0.json");
    let ce = json("messages/ce128.json");
    assert_eq!(up["protocol_preamble_in_frames"], false);
    assert_eq!(ce["protocol_preamble_in_frames"], false);
    assert_eq!(up["same_stream"], true);
    assert_eq!(ce["same_stream"], true);
    assert_eq!(ce["response_fin_received"], true);
    let handshake_frame = hex(&up["handshake_frame_hex"]);
    let announce_frame = hex(&up["announcement_frame_hex"]);
    let request_frame = hex(&ce["request_frame_hex"]);
    let response_frame = hex(&ce["response_frame_hex"]);
    for wire in [
        &handshake_frame,
        &announce_frame,
        &request_frame,
        &response_frame,
    ] {
        assert_eq!(
            usize::try_from(u32::from_le_bytes(wire[..4].try_into().unwrap())).unwrap(),
            wire.len() - 4
        );
    }
    let h = Handshake::decode(&handshake_frame[4..], 64).unwrap();
    let a = Announcement::decode(&p, &announce_frame[4..]).unwrap();
    let req = BlockRequest::decode(&request_frame[4..]).unwrap();
    assert_eq!(req.max_blocks, 1);
    let b = Block::decode(&p, &response_frame[4..], 4096).unwrap();
    assert_eq!(
        a.header.hash(&p).as_slice(),
        hex(&up["announcement_header_hash"])
    );
    assert_eq!(b.header.hash(&p).as_slice(), hex(&ce["block_hashes"][0]));
    for width in [1, 4096] {
        let mut l = limits();
        l.max_body_bytes = 4096;
        l.max_leaves_in_handshake = 64;
        let mut c = Connection::new(p.clone(), h.clone(), l).unwrap();
        open_up(&mut c);
        let (local, fin) = drain(&mut c, 1, width);
        assert!(!fin);
        assert_eq!(&local[1..], handshake_frame);
        let mut incoming = handshake_frame.clone();
        incoming.extend_from_slice(&announce_frame);
        assert_eq!(
            feed(&mut c, 1, &incoming, width),
            vec![
                Event::HandshakeReceived(h.clone()),
                Event::Announcement(a.clone())
            ]
        );
        let id = open(&mut c, Req::Blocks(req.clone()));
        let (local, fin) = drain(&mut c, 2, width);
        assert!(fin);
        assert_eq!(&local[1..], request_frame);
        assert!(feed(&mut c, 2, &response_frame, width).is_empty());
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::BlockResponse {
                request_id: id,
                blocks: vec![b.clone()]
            })
        );
    }
}

#[test]
fn ce130_fragmentation_and_fin_gate() {
    // Deliberately opaque: this layer must not claim consensus verification.
    let proof = vec![9; 300];
    for width in [1, 2, 4, 17, 4096] {
        let mut c = connected();
        let id = open(&mut c, Req::Justification([42; 32]));
        let expected = Req::Justification([42; 32]).wire();
        assert_eq!(drain(&mut c, 2, width), (expected, true));
        assert!(feed(&mut c, 2, &frame(&proof), width).is_empty());
        assert!(c.read_write(2, &[], false, &mut []).event.is_none());
        assert_eq!(
            c.read_write(2, &[], true, &mut []).event,
            Some(Event::JustificationResponse {
                request_id: id,
                target: [42; 32],
                justification: proof.clone(),
            })
        );
        assert!(c.read_write(2, &[], true, &mut []).reset);
    }
}

#[test]
fn ce130_requires_request_fin_before_consuming_response() {
    let mut c = connected();
    let id = open(&mut c, Req::Justification([42; 32]));
    let response = frame(&[3; 10]);
    let p = c.read_write(2, &response, true, &mut [0; 100]);
    assert!(p.finish_write);
    assert_eq!(p.read, 0);
    assert!(p.event.is_none());
    let p = c.read_write(2, &response, true, &mut []);
    assert!(!p.finish_write);
    assert_eq!(p.read, response.len());
    assert_eq!(
        p.event,
        Some(Event::JustificationResponse {
            request_id: id,
            target: [42; 32],
            justification: vec![3; 10],
        })
    );
}

#[test]
fn ce130_rejects_truncated_oversize_and_multiple_frames() {
    let mut cases = vec![
        (vec![], ProtocolError::UnexpectedFin),
        (vec![1, 0], ProtocolError::UnexpectedFin),
        (vec![3, 0, 0, 0, 1], ProtocolError::UnexpectedFin),
        (
            4097u32.to_le_bytes().to_vec(),
            ProtocolError::MessageTooLarge,
        ),
    ];
    let mut extra = frame(&[7; 10]);
    extra.extend(frame(&[8; 10]));
    cases.push((extra, ProtocolError::TrailingResponse));
    for (response, error) in cases {
        let mut c = connected();
        sent(&mut c, Req::Justification([42; 32]));
        let p = c.read_write(2, &response, true, &mut []);
        assert_eq!(p.event, Some(Event::ProtocolError(error)));
        assert!(p.reset);
        assert_eq!(c.request_justification([42; 32]), Err(Error::Closed));
    }
}

#[test]
fn ce130_shares_limits_and_checks_reservation_kind() {
    let mut c = connected();
    let proof_id = c.request_justification([42; 32]).unwrap();
    let block_id = c.request_blocks(request()).unwrap();
    assert_eq!(c.request_justification([43; 32]), Err(Error::Limit));
    let kind = SubstreamKind::Ce130 {
        request_id: proof_id,
    };
    assert_eq!(c.desired_outgoing_substreams(), Some(kind));
    let wrong = SubstreamKind::Ce128 {
        request_id: proof_id,
    };
    assert_eq!(c.substream_opened(2, wrong), Err(Error::InvalidState));
    assert_eq!(c.outgoing_open_failed(wrong), Err(Error::InvalidState));
    c.substream_opened(2, kind).unwrap();
    assert_eq!(c.request_blocks(request()), Err(Error::Limit));
    assert_eq!(
        c.substream_reset(2, RequestError::Rejected),
        Some(Event::RequestFailed {
            request_id: proof_id,
            reason: RequestError::Rejected,
        })
    );
    assert_eq!(
        c.desired_outgoing_substreams(),
        Some(SubstreamKind::Ce128 {
            request_id: block_id
        })
    );
    c.request_justification([43; 32]).unwrap();
}

#[test]
fn ce130_cancel_and_open_failure_free_capacity() {
    for opening in [false, true] {
        let mut c = connected();
        let id = c.request_justification([42; 32]).unwrap();
        let kind = SubstreamKind::Ce130 { request_id: id };
        if opening {
            assert_eq!(c.desired_outgoing_substreams(), Some(kind));
        }
        assert_eq!(
            c.cancel_request(id, RequestError::Timeout).unwrap(),
            (
                None,
                Event::RequestFailed {
                    request_id: id,
                    reason: RequestError::Timeout,
                }
            )
        );
        assert_eq!(c.substream_opened(2, kind), Err(Error::InvalidState));
        let id = c.request_justification([42; 32]).unwrap();
        let kind = c.desired_outgoing_substreams().unwrap();
        assert_eq!(
            c.outgoing_open_failed(kind),
            Ok(Event::RequestFailed {
                request_id: id,
                reason: RequestError::OpenFailed,
            })
        );
        let id = open(&mut c, Req::Justification([42; 32]));
        assert_eq!(
            c.cancel_request(id, RequestError::Cancelled).unwrap(),
            (
                Some(2),
                Event::RequestFailed {
                    request_id: id,
                    reason: RequestError::Cancelled,
                }
            )
        );
        assert_eq!(c.substream_reset(2, RequestError::Rejected), None);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Change {
    BrokenLink,
    LastByteMissing,
    FirstBlockOnly,
}

/// Responses to a request for three blocks or fewer, and what each yields.
#[rstest]
#[case::all_three(3, None, Ok(3))]
#[case::more_than_requested(2, None, Err(ProtocolError::Decode(DecodeError::LengthLimit)))]
#[case::broken_link(3, Some(Change::BrokenLink), Err(ProtocolError::ResponseMismatch))]
#[case::truncated(
    3,
    Some(Change::LastByteMissing),
    Err(ProtocolError::Decode(DecodeError::UnexpectedEnd))
)]
#[case::first_block_only(3, Some(Change::FirstBlockOnly), Ok(1))]
fn ce128_sequences_bind_every_link_count_and_reject_whole_malformed_response(
    #[values(AscendingExclusive, DescendingInclusive)] direction: Direction,
    #[case] max_blocks: u32,
    #[case] change: Option<Change>,
    #[case] expected: Result<usize, ProtocolError>,
) {
    let p = tiny_params();
    let mut blocks = vec![block()];
    for _ in 0..2 {
        let mut next = blocks.last().unwrap().clone();
        next.header.parent = next.header.hash(&p);
        next.header.slot += 1;
        blocks.push(next);
    }
    let hash = if direction == AscendingExclusive {
        blocks[0].header.parent
    } else {
        blocks.reverse();
        blocks[0].header.hash(&p)
    };
    let mut c = connected();
    let request_id = sent(
        &mut c,
        Req::Blocks(BlockRequest {
            hash,
            direction,
            max_blocks,
        }),
    );
    let mut wire_blocks = blocks.clone();
    if change == Some(Change::BrokenLink) {
        wire_blocks[1].header.parent = [99; 32];
    }
    let mut payload: Vec<_> = wire_blocks.iter().flat_map(|b| b.encode(&p)).collect();
    match change {
        Some(Change::LastByteMissing) => drop(payload.pop()),
        Some(Change::FirstBlockOnly) => payload.truncate(blocks[0].encode(&p).len()),
        _ => (),
    }
    let expected = match expected {
        Ok(count) => Event::BlockResponse {
            request_id,
            blocks: blocks[..count].to_vec(),
        },
        Err(error) => Event::ProtocolError(error),
    };
    assert_eq!(
        c.read_write(2, &frame(&payload), true, &mut []).event,
        Some(expected)
    );
}

fn captured_connection(capture: &Ce128) -> Connection {
    let mut c = Connection::new(
        capture.params.clone(),
        handshake(),
        Limits {
            max_message_size: capture.wire.len(),
            max_body_bytes: capture.wire.len(),
            ..limits()
        },
    )
    .unwrap();
    open_up(&mut c);
    c
}

fn captured_request(c: &mut Connection, request_frame: &[u8]) -> RequestId {
    let id = open(
        c,
        Req::Blocks(BlockRequest::decode(&request_frame[4..]).unwrap()),
    );
    assert_eq!(drain(c, 2, 7), ([&[128], request_frame].concat(), true));
    id
}

fn sent_raw_range(c: &mut Connection, request: BlockRequest) -> RequestId {
    let id = match request.direction {
        AscendingExclusive => {
            c.request_raw_blocks_ascending_exclusive(request.hash, request.max_blocks)
        }
        DescendingInclusive => c.request_raw_blocks(request.hash, request.max_blocks),
    }
    .unwrap();
    let kind = SubstreamKind::RawCe128 { request_id: id };
    assert_eq!(c.desired_outgoing_substreams(), Some(kind));
    c.substream_opened(2, kind).unwrap();
    assert_eq!(drain(c, 2, 7), (Req::Blocks(request).wire(), true));
    id
}

#[rstest]
fn raw_ce128_gp080_captured_ranges(
    captured_ce128: Ce128,
    #[values(AscendingExclusive, DescendingInclusive)] direction: Direction,
    #[values(false, true)] broken_link: bool,
) {
    let capture = captured_ce128;
    assert_eq!(
        capture.params.protocol_version,
        crate::jam::params::ProtocolVersion::V080
    );
    let mut order: Vec<_> = capture.blocks.iter().collect();
    let start = if direction == DescendingInclusive {
        order.reverse();
        &order[0].header_hash
    } else {
        &order[0].parent_hash
    };
    let mut c = captured_connection(&capture);
    let id = sent_raw_range(
        &mut c,
        BlockRequest {
            hash: hex::decode(start).unwrap().try_into().unwrap(),
            direction,
            max_blocks: 64,
        },
    );
    // Both directions use the same captured blocks with their original bodies.
    // Skipping an interior block keeps the wire structurally valid but breaks linkage.
    let mut payload = Vec::new();
    for (index, block) in order.iter().enumerate() {
        if !(broken_link && index == 1) {
            payload.extend_from_slice(&capture.payload()[block.start..block.end]);
        }
    }
    assert!(feed(&mut c, 2, &frame(&payload), 17).is_empty());
    let event = c.read_write(2, &[], true, &mut []).event;
    if broken_link {
        assert_eq!(
            event,
            Some(Event::ProtocolError(ProtocolError::ResponseMismatch))
        );
        return;
    }
    let Some(Event::RawBlockHeadersResponse {
        request_id,
        headers,
    }) = event
    else {
        panic!("expected the complete short range on FIN");
    };
    assert_eq!(request_id, id);
    assert_eq!(headers.len(), order.len());
    for (header, block) in headers.iter().zip(order) {
        assert_eq!(
            header.encoded,
            capture.payload()[block.start..block.body_start]
        );
        assert_eq!(hex::encode(header.hash), block.header_hash);
        assert_eq!(hex::encode(header.parent), block.parent_hash);
    }
}

#[test]
fn raw_ce128_gp081_captured_epoch_and_ticket_block_spans() {
    use crate::jam::{chain_spec::JamChainSpec, params::ProtocolVersion};

    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../verify/fixtures/gp081-dev-genesis-child.json"
    ))
    .unwrap();
    let spec =
        JamChainSpec::from_json_bytes(&serde_json::to_vec(&vector["spec"]).unwrap()).unwrap();
    assert_eq!(spec.params().protocol_version, ProtocolVersion::V081);
    // Original payload boundaries checked against the independently pinned header hashes.
    for (field, header_end, expected) in [
        (
            "ce128_payload",
            746,
            "94f8033f49c8fe2be45733735475207da75aee9977dc0d190bab496d6286084d",
        ),
        (
            "ce128_recent_payload",
            297,
            "3165f61fa5d87c1c070a9df93bf17951f048f856c0c3b340f7d88aa00e3de6ac",
        ),
    ] {
        let payload = test_support::json_bytes(&vector[field]);
        let mut c = Connection::new(
            spec.params().clone(),
            handshake(),
            Limits {
                max_body_bytes: payload.len() - header_end,
                ..limits()
            },
        )
        .unwrap();
        open_up(&mut c);
        let id = sent_raw_range(
            &mut c,
            BlockRequest {
                hash: hex::decode(expected).unwrap().try_into().unwrap(),
                direction: DescendingInclusive,
                max_blocks: 1,
            },
        );
        assert!(feed(&mut c, 2, &frame(&payload), 17).is_empty());
        let Some(Event::RawBlockHeadersResponse {
            request_id,
            headers,
        }) = c.read_write(2, &[], true, &mut []).event
        else {
            panic!("missing {field}");
        };
        assert_eq!(request_id, id);
        let [header] = &headers[..] else {
            panic!("unexpected number of headers for {field}");
        };
        assert_eq!(header.encoded, payload[..header_end]);
        assert_eq!(hex::encode(header.hash), expected);
        assert_eq!(header.parent, payload[..32]);
    }
}

#[rstest]
fn raw_ce128_reset_or_cancel_before_fin_releases_the_request(#[values(false, true)] cancel: bool) {
    let mut c = connected();
    let id = sent_raw_range(&mut c, request());
    assert!(feed(&mut c, 2, &block_frame(), 17).is_empty());
    if cancel {
        assert_eq!(
            c.cancel_request(id, RequestError::Cancelled).unwrap(),
            (
                Some(2),
                Event::RequestFailed {
                    request_id: id,
                    reason: RequestError::Cancelled
                }
            )
        );
    } else {
        assert_eq!(
            c.substream_reset(2, RequestError::NoData),
            Some(Event::RequestFailed {
                request_id: id,
                reason: RequestError::NoData
            })
        );
    }
    assert_eq!(c.substream_reset(2, RequestError::NoData), None);
    assert_eq!(c.streams.len(), 1);
    assert!(c.streams.iter().any(|(id, _)| *id == 1));
    assert!(c.request_raw_block(request().hash).is_ok());
}

fn sent_diagnostic(c: &mut Connection, request: BlockRequest) -> (RequestId, Vec<u8>) {
    let wire = Req::Blocks(request.clone()).wire();
    let id = c.request_diagnostic_blocks(request).unwrap();
    let kind = SubstreamKind::Ce128 { request_id: id };
    assert_eq!(c.desired_outgoing_substreams(), Some(kind));
    c.substream_opened(2, kind).unwrap();
    assert_eq!(drain(c, 2, 7), (wire.clone(), true));
    (id, wire)
}

#[test]
fn diagnostic_ce128_zero_captures_clean_empty_frame() {
    let mut c = connected();
    let request = BlockRequest {
        max_blocks: 0,
        ..request()
    };
    assert_eq!(
        c.request_blocks(request.clone()),
        Err(Error::InvalidRequest)
    );
    let (request_id, request_wire) = sent_diagnostic(&mut c, request);
    let response_wire = frame(&[]);
    assert!(feed(&mut c, 2, &response_wire, 1).is_empty());
    assert_eq!(
        c.read_write(2, &[], true, &mut []).event,
        Some(Event::DiagnosticBlockResponse {
            request_id,
            blocks: Ok(Vec::new()),
            request_wire,
            response_wire,
        })
    );
    assert_eq!(c.streams.len(), 1);
}

#[rstest]
fn diagnostic_ce128_captures_multiblock_frame_after_fin(captured_ce128: Ce128) {
    let capture = captured_ce128;
    let mut c = captured_connection(&capture);
    let request = BlockRequest::decode(&capture.request_frame[4..]).unwrap();
    let (id, expected_request) = sent_diagnostic(&mut c, request);
    assert!(feed(&mut c, 2, &capture.wire, 3).is_empty());
    let Some(Event::DiagnosticBlockResponse {
        request_id,
        blocks: Ok(blocks),
        request_wire,
        response_wire,
    }) = c.read_write(2, &[], true, &mut []).event
    else {
        panic!("diagnostic did not complete successfully on FIN");
    };
    assert_eq!(request_id, id);
    assert_eq!(request_wire, expected_request);
    assert_eq!(response_wire, capture.wire);
    assert_eq!(blocks.len(), capture.blocks.len());
    for (block, expected) in blocks.iter().zip(&capture.blocks) {
        assert_eq!(
            hex::encode(block.header.hash(&capture.params)),
            expected.header_hash
        );
    }
    assert_eq!(c.streams.len(), 1);
}

#[test]
fn diagnostic_ce128_preserves_bounded_malformed_wire() {
    for (response_wire, error) in [
        (Vec::new(), ProtocolError::UnexpectedFin),
        (vec![2, 0], ProtocolError::UnexpectedFin),
        (vec![2, 0, 0, 0, 7], ProtocolError::UnexpectedFin),
        (
            frame(&[7]),
            ProtocolError::Decode(DecodeError::UnexpectedEnd),
        ),
        (
            [frame(&[]), vec![7, 9]].concat(),
            ProtocolError::TrailingResponse,
        ),
    ] {
        let mut c = connected();
        let (request_id, request_wire) = sent_diagnostic(&mut c, request());
        assert!(feed(&mut c, 2, &response_wire, 1).is_empty());
        let fin = c.read_write(2, &[], true, &mut []);
        assert!(!fin.reset);
        assert_eq!(
            fin.event,
            Some(Event::DiagnosticBlockResponse {
                request_id,
                blocks: Err(error),
                request_wire,
                response_wire,
            })
        );
        assert_eq!(c.streams.len(), 1);
        assert!(c.request_blocks(request()).is_ok());
    }
}

#[rstest]
fn diagnostic_ce128_count_and_hash_mismatches_are_request_local(captured_ce128: Ce128) {
    let capture = captured_ce128;
    let original_request = BlockRequest::decode(&capture.request_frame[4..]).unwrap();
    let count_request = BlockRequest {
        max_blocks: 1,
        ..original_request.clone()
    };
    let mut incorrect_link = capture.wire.clone();
    incorrect_link[4] ^= 1;
    for (diagnostic_request, response_wire, error) in [
        (
            count_request,
            capture.wire.clone(),
            ProtocolError::Decode(DecodeError::BlockCountLimit),
        ),
        (
            original_request,
            incorrect_link,
            ProtocolError::ResponseMismatch,
        ),
    ] {
        let mut c = captured_connection(&capture);
        let (request_id, request_wire) = sent_diagnostic(&mut c, diagnostic_request);
        let fin = c.read_write(2, &response_wire, true, &mut []);
        assert!(!fin.reset);
        assert_eq!(fin.read, response_wire.len());
        assert_eq!(
            fin.event,
            Some(Event::DiagnosticBlockResponse {
                request_id,
                blocks: Err(error),
                request_wire,
                response_wire,
            })
        );
        assert_eq!(c.streams.len(), 1);
        assert!(c.request_blocks(request()).is_ok());
    }
}

#[test]
fn diagnostic_ce128_oversize_resets_only_its_stream() {
    let mut c = connected();
    let (request_id, _) = sent_diagnostic(&mut c, request());
    let progress = c.read_write(2, &4097u32.to_le_bytes(), false, &mut []);
    assert!(progress.reset);
    assert_eq!(
        progress.event,
        Some(Event::RequestFailed {
            request_id,
            reason: RequestError::ResponseTooLarge
        })
    );
    assert_eq!(c.streams.len(), 1);
    assert!(c.request_blocks(request()).is_ok());
}

#[rstest]
fn captured_ce128_sequence_waits_for_fin(captured_ce128: Ce128) {
    let capture = captured_ce128;
    let mut c = captured_connection(&capture);
    let id = captured_request(&mut c, &capture.request_frame);
    // No header may escape before the entire fragmented sequence and FIN arrive.
    assert!(feed(&mut c, 2, &capture.wire, 7).is_empty());
    let Some(Event::BlockResponse { request_id, blocks }) =
        c.read_write(2, &[], true, &mut []).event
    else {
        panic!("captured sequence did not complete on FIN");
    };
    assert_eq!(request_id, id);
    assert_eq!(blocks.len(), capture.blocks.len());
    for (block, expected) in blocks.iter().zip(&capture.blocks) {
        assert_eq!(
            hex::encode(block.header.hash(&capture.params)),
            expected.header_hash
        );
    }
}

#[rstest]
fn captured_ce128_rejects_broken_parent_links(
    captured_ce128: Ce128,
    #[values(0, 1, 2, 3, 4)] block: usize,
) {
    let capture = captured_ce128;
    let mut c = captured_connection(&capture);
    captured_request(&mut c, &capture.request_frame);
    let mut bad = capture.wire.clone();
    bad[4 + capture.blocks[block].start] ^= 1;
    assert_eq!(
        c.read_write(2, &bad, true, &mut []).event,
        Some(Event::ProtocolError(ProtocolError::ResponseMismatch))
    );
}

#[rstest]
#[case::truncated(Corruption::Truncated, DecodeError::UnexpectedEnd)]
#[case::too_many_tickets(Corruption::TooManyTickets, DecodeError::LengthLimit)]
fn captured_ce128_rejects_malformed_extrinsics_atomically(
    captured_ce128: Ce128,
    #[values(0, 1, 2, 3, 4)] block: usize,
    #[case] corruption: Corruption,
    #[case] expected: DecodeError,
) {
    let capture = captured_ce128;
    let mut c = captured_connection(&capture);
    captured_request(&mut c, &capture.request_frame);
    let payload = capture.corrupted_payload(block, corruption);
    assert_eq!(
        c.read_write(2, &frame(&payload), true, &mut []).event,
        Some(Event::ProtocolError(ProtocolError::Decode(expected)))
    );
}

#[rstest]
#[case::unknown_hash("unknown-hash")]
#[case::tip("tip-no-data")]
fn captured_ce128_no_data_resets_leave_connection_usable(
    captured_ce128: Ce128,
    #[case] name: &str,
) {
    let capture = captured_ce128;
    let reset = capture
        .resets
        .iter()
        .find(|reset| reset.name == name)
        .unwrap();
    assert!(reset.reset);
    assert_eq!(reset.source, "stream");
    assert_eq!(reset.stream_error_code, 6);
    assert!(reset.response_frame_hex.is_none());
    let mut c = captured_connection(&capture);
    let id = captured_request(&mut c, &reset.request_frame);
    // The reset arrives out of band, not as CE128 bytes.
    assert_eq!(
        c.substream_reset(2, RequestError::Rejected),
        Some(Event::RequestFailed {
            request_id: id,
            reason: RequestError::Rejected
        })
    );
    assert_eq!(c.substream_reset(2, RequestError::Rejected), None);
    assert_eq!(c.streams.len(), 1); // UP0 survives.
    let next = captured_request(&mut c, &capture.request_frame);
    assert_ne!(id, next);
    assert!(
        matches!(c.read_write(2, &capture.wire, true, &mut []).event,
        Some(Event::BlockResponse { request_id, blocks }) if request_id == next && blocks.len() == capture.blocks.len())
    );
}
