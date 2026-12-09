// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! The JSON-RPC service of a JAM chain.
//!
//! A JAM chain answers the `jamHead_unstable_*` group and narrow explorer
//! state reads over the header-only sync, under a bound on the bytes and
//! finalized headers each follow pins, and the
//! encoding-neutral methods of [`METHODS`]. Every other method,
//! `chainHead_v1_*` included, is answered with method-not-found: its header
//! bytes and hashes would be JAM ones under a name whose clients expect SCALE.
//!
//! From the chain specification, `chainSpec_v1_chainName` returns the `id`,
//! `chainSpec_v1_genesisHash` the hash of the genesis header, and
//! `chainSpec_v1_properties` an empty object, since a JAM chain specification
//! has no properties.
//!
//! Errors use the codes of the matching `chainHead_v1` cases: `-32800` for one
//! follow too many, `-32801` for an unknown or unpinned block, `-32804` for a
//! hash repeated in one unpin.

use crate::{platform::PlatformRef, sync_service};
use alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString as _},
    sync::Arc,
    vec,
    vec::Vec,
};
use futures_lite::stream::StreamExt as _;
use futures_util::stream;
use smoldot::{
    jam::codec,
    json_rpc::{methods, parse},
};

const JAM_PIN_BYTES: usize = 4 * 1024 * 1024;
const JAM_PIN_COUNT: usize = 512;

/// The methods a JAM chain answers, as `rpc_methods` lists them.
const METHODS: &[&str] = &[
    "chainSpec_v1_chainName",
    "chainSpec_v1_genesisHash",
    "chainSpec_v1_properties",
    "jamHead_unstable_follow",
    "jamHead_unstable_header",
    "jamHead_unstable_unfollow",
    "jamHead_unstable_unpin",
    "jam_unstable_capabilities",
    "jam_unstable_requestCe128",
    "jam_unstable_requestCe129",
    "jam_unstable_requestCe130",
    "jam_unstable_requestCe131",
    "jam_unstable_requestCe132",
    "jam_unstable_requestCe133",
    "jam_unstable_requestCe134",
    "jam_unstable_requestCe135",
    "jam_unstable_requestCe136",
    "jam_unstable_requestCe137",
    "jam_unstable_requestCe138",
    "jam_unstable_requestCe139",
    "jam_unstable_requestCe140",
    "jam_unstable_requestCe141",
    "jam_unstable_requestCe142",
    "jam_unstable_requestCe143",
    "jam_unstable_requestCe144",
    "jam_unstable_requestCe145",
    "jam_unstable_requestCe146",
    "jam_unstable_requestCe147",
    "jam_unstable_requestCe148",
    "jam_unstable_requestCe149",
    "jam_unstable_requestCe150",
    "jam_unstable_requestCe151",
    "jam_unstable_requestCe152",
    "jam_unstable_requestCe153",
    "jam_unstable_requestCe154",
    "jamState_unstable_snapshot",
    "jamState_unstable_peerAttestedSnapshot",
    "jamDiagnostics_unstable_ce128",
    "jamDiagnostics_unstable_ce129",
    "jamDiagnostics_unstable_ce129Range",
    "jamDiagnostics_unstable_finalityRequest",
    "jamServices_unstable_ce129",
    "rpc_methods",
];

fn capabilities_json(announcement_only: bool) -> serde_json::Value {
    // Schema 1 lists the installed operations. Missing entries are unavailable.
    // The finality exchange RPC is gated to passive mode by the sync service.
    let mut operations = Vec::from([
        ("UP0", "handshake", true),
        ("UP0", "receive-announcements", true),
        ("CE128", "initiate", true),
        ("CE129", "initiate", true),
        ("CE130", "initiate", announcement_only),
        ("CE153", "initiate", announcement_only),
    ]
    .map(|(code, operation, enabled)| {
        serde_json::json!({ "code": code, "operation": operation, "enabled": enabled })
    }));
    let mut public = vec![
        serde_json::json!({"method":"jam_unstable_requestCe128", "requestedKind":128, "wireKind":128, "origin":"peer"}),
        serde_json::json!({"method":"jam_unstable_requestCe129", "requestedKind":129, "wireKind":129, "origin":"peer"}),
        serde_json::json!({"method":"jam_unstable_requestCe130", "requestedKind":130, "wireKind":null, "origin":"placeholder"}),
        serde_json::json!({"method":"jam_unstable_requestCe153", "requestedKind":153, "wireKind":null, "origin":"placeholder"}),
        serde_json::json!({"method":"jam_unstable_requestCe154", "requestedKind":154, "wireKind":128, "origin":"derived-from-ce128"}),
    ];
    for id in 131..=152 {
        let kind = smoldot::jam::exchange::ExchangeKind::new(id).expect("assigned exchange kind");
        operations.push(serde_json::json!({
            "code": alloc::format!("CE{id}"), "operation":"initiate", "enabled":true
        }));
        public.push(serde_json::json!({
            "method":alloc::format!("jam_unstable_requestCe{id}"),
            "requestedKind":id, "wireKind":id, "origin":"peer", "proposal":kind.is_proposal()
        }));
    }
    serde_json::json!({
        "schemaVersion": 1,
        "pinBootnode": true,
        "offlineTransport": true,
        "operations": operations,
        "publicRequests": public
    })
}

fn hash_hex(hash: [u8; 32]) -> String {
    alloc::format!("0x{}", hex::encode(hash))
}

fn hex_bytes(bytes: &[u8]) -> String {
    alloc::format!("0x{}", hex::encode(bytes))
}

fn placeholder_json(kind: u8) -> serde_json::Value {
    serde_json::json!({
        "origin": "placeholder", "requestedKind": kind, "wireKind": null,
        "payload": alloc::format!("0x{}", hex::encode_upper(smoldot::jam::requests::PLACEHOLDER)),
    })
}

fn take_exchange(method: &mut methods::MethodCall<'_>) -> Option<(u8, Vec<Vec<u8>>)> {
    use methods::MethodCall::*;
    let (kind, messages) = match method {
        jam_unstable_requestCe131 { messages } => (131, messages),
        jam_unstable_requestCe132 { messages } => (132, messages),
        jam_unstable_requestCe133 { messages } => (133, messages),
        jam_unstable_requestCe134 { messages } => (134, messages),
        jam_unstable_requestCe135 { messages } => (135, messages),
        jam_unstable_requestCe136 { messages } => (136, messages),
        jam_unstable_requestCe137 { messages } => (137, messages),
        jam_unstable_requestCe138 { messages } => (138, messages),
        jam_unstable_requestCe139 { messages } => (139, messages),
        jam_unstable_requestCe140 { messages } => (140, messages),
        jam_unstable_requestCe141 { messages } => (141, messages),
        jam_unstable_requestCe142 { messages } => (142, messages),
        jam_unstable_requestCe143 { messages } => (143, messages),
        jam_unstable_requestCe144 { messages } => (144, messages),
        jam_unstable_requestCe145 { messages } => (145, messages),
        jam_unstable_requestCe146 { messages } => (146, messages),
        jam_unstable_requestCe147 { messages } => (147, messages),
        jam_unstable_requestCe148 { messages } => (148, messages),
        jam_unstable_requestCe149 { messages } => (149, messages),
        jam_unstable_requestCe150 { messages } => (150, messages),
        jam_unstable_requestCe151 { messages } => (151, messages),
        jam_unstable_requestCe152 { messages } => (152, messages),
        _ => return None,
    };
    let messages = core::mem::take(&mut messages.0)
        .into_iter()
        .map(|message| message.0)
        .collect();
    Some((kind, messages))
}

async fn exchange_rpc(
    service: &sync_service::jam::JamSyncService,
    id: &str,
    kind: u8,
    messages: Vec<Vec<u8>>,
) -> String {
    use sync_service::jam::ExchangeRpcError;
    match service.exchange(kind, messages).await {
        Ok(messages) => {
            // Write directly to the final RPC string: large CE148 segment
            // replies would otherwise hold several hex copies in WASM memory.
            use core::fmt::Write as _;
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let size: usize = messages.iter().map(|m| m.len() * 2 + 5).sum();
            let mut out = String::with_capacity(id.len() + size + 96);
            write!(out, r#"{{"jsonrpc":"2.0","id":{id},"result":{{"origin":"peer","requestedKind":{kind},"wireKind":{kind},"messages":["#).unwrap();
            for (index, message) in messages.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str("\"0x");
                for byte in message {
                    out.push(char::from(HEX[usize::from(byte >> 4)]));
                    out.push(char::from(HEX[usize::from(byte & 15)]));
                }
                out.push('"');
            }
            out.push_str("]}}");
            out
        }
        Err(ExchangeRpcError::Invalid(reason)) => parse::build_error_response(
            id,
            parse::ErrorResponse::InvalidParams(Some(&alloc::format!("CE{kind}: {reason}"))),
            None,
        ),
        Err(ExchangeRpcError::Busy) => parse::build_error_response(
            id,
            parse::ErrorResponse::ApplicationDefined(-33022, "the JAM exchange slot is busy"),
            None,
        ),
        Err(ExchangeRpcError::Unavailable) => parse::build_error_response(
            id,
            parse::ErrorResponse::ApplicationDefined(-33023, "no JAM peer completed the exchange"),
            None,
        ),
        Err(ExchangeRpcError::Transport(reason)) => parse::build_error_response(
            id,
            parse::ErrorResponse::ApplicationDefined(
                -33024,
                &alloc::format!("CE{kind} stream failed: {reason:?}"),
            ),
            None,
        ),
    }
}

async fn public_block_request(
    service: &sync_service::jam::JamSyncService,
    hash: [u8; 32],
    direction: u8,
    maximum: u32,
    projection: sync_service::jam::BlockProjection,
) -> Result<serde_json::Value, sync_service::jam::DiagnosticError> {
    use sync_service::jam::{BlockProjection, Ce128Request, Ce128Response, DiagnosticError};
    let mut request = Ce128Request::new(hash, Some(direction), Some(maximum))?;
    request.projection = Some(projection);
    let Ce128Response::Public {
        payload,
        items,
        empty_reason,
    } = service.diagnostic_ce128(request).await?
    else {
        return Err(DiagnosticError::Malformed);
    };
    let items = items
        .iter()
        .map(|bytes| hex_bytes(bytes))
        .collect::<Vec<_>>();
    Ok(match projection {
        BlockProjection::Blocks => serde_json::json!({
            "origin":"peer", "requestedKind":128, "wireKind":128, "payload":hex_bytes(&payload),
            "blocks":items, "emptyReason":empty_reason,
        }),
        BlockProjection::Headers => serde_json::json!({
            "origin":"derived-from-ce128", "requestedKind":154, "wireKind":128, "payload":hex_bytes(&payload),
            "headers":items, "emptyReason":empty_reason,
        }),
    })
}

fn public_state_json(
    range: sync_service::jam::Ce129RangeDiagnostic,
) -> Result<serde_json::Value, sync_service::jam::DiagnosticError> {
    use sync_service::jam::DiagnosticError;
    let response = range.response.map_err(|error| match error.kind {
        smoldot::jam::net::ProtocolError::MessageTooLarge
        | smoldot::jam::net::ProtocolError::AllocationFailed => {
            DiagnosticError::StateTransport(smoldot::jam::net::RequestError::ResponseTooLarge)
        }
        _ => DiagnosticError::Malformed,
    })?;
    let mut frames = range.response_wire.as_slice();
    let mut next_payload = || {
        let (prefix, rest) = frames.split_at_checked(4)?;
        let len = usize::try_from(u32::from_le_bytes(prefix.try_into().ok()?)).ok()?;
        let (payload, tail) = rest.split_at_checked(len)?;
        frames = tail;
        Some(payload)
    };
    let nodes_payload = next_payload().ok_or(DiagnosticError::Malformed)?;
    let entries_payload = next_payload().ok_or(DiagnosticError::Malformed)?;
    if !frames.is_empty() {
        return Err(DiagnosticError::Malformed);
    }
    Ok(serde_json::json!({
        "origin":"peer", "requestedKind":129, "wireKind":129,
        "payload":[hex_bytes(nodes_payload), hex_bytes(entries_payload)],
        "nodes":response.nodes.iter().map(|node| hex_bytes(node)).collect::<Vec<_>>(),
        "entries":state_entries_json(response.entries),
    }))
}

fn state_snapshot_json(snapshot: sync_service::jam::StateSnapshot) -> serde_json::Value {
    serde_json::json!({
        "blockHash": hash_hex(snapshot.block),
        "stateRoot": hash_hex(snapshot.state_root),
        "proofHeader": hash_hex(snapshot.proof_header),
        "anchorTrust": snapshot.anchor_trust(),
        "timeslot": snapshot.timeslot,
        "entropy": snapshot.entropy.into_iter().map(hash_hex).collect::<Vec<_>>(),
    })
}

fn peer_attested_snapshot_json(
    snapshot: sync_service::jam::PeerAttestedStateSnapshot,
) -> serde_json::Value {
    serde_json::json!({
        "blockHash": hash_hex(snapshot.block),
        "targetSlot": snapshot.slot,
        "targetSource": snapshot.source.as_str(),
        "verification": snapshot.proof_status(),
        "timeslot": snapshot.timeslot,
        "entropy": snapshot.entropy.into_iter().map(hash_hex).collect::<Vec<_>>(),
    })
}

fn ce128_extrinsics_json(groups: [Vec<u8>; 5]) -> serde_json::Value {
    let [tickets, preimages, guarantees, assurances, disputes] =
        groups.map(|group| alloc::format!("0x{}", hex::encode(group)));
    serde_json::json!({
        "tickets": tickets, "preimages": preimages, "guarantees": guarantees,
        "assurances": assurances, "disputes": disputes,
    })
}

fn ce128_diagnostic_json(diagnostic: sync_service::jam::Ce128Diagnostic) -> serde_json::Value {
    serde_json::json!({
        "message": "CE128",
        "targetHash": hash_hex(diagnostic.target),
        "direction": "descending-inclusive",
        "maxBlocks": 1,
        "returnedSlot": diagnostic.returned_slot,
        "encodedHeader": alloc::format!("0x{}", hex::encode(diagnostic.encoded_header)),
        "encodedExtrinsics": ce128_extrinsics_json(diagnostic.encoded_extrinsics),
        "responseBytes": diagnostic.response_bytes,
        "verification": "peer-response-unverified",
    })
}

fn ce128_response_json(response: sync_service::jam::Ce128Response) -> serde_json::Value {
    use smoldot::jam::types::Direction;
    use sync_service::jam::Ce128Response;

    match response {
        Ce128Response::Public { .. } => {
            unreachable!("a diagnostic RPC requested diagnostic output")
        }
        Ce128Response::Legacy(block) => ce128_diagnostic_json(block),
        Ce128Response::Exchange {
            request,
            peer,
            elapsed_ms,
            request_wire,
            response_wire,
            blocks,
        } => {
            let (direction_byte, direction) = match request.direction {
                Direction::AscendingExclusive => (0, "ascending-exclusive"),
                Direction::DescendingInclusive => (1, "descending-inclusive"),
            };
            let (blocks, decode_error) = match blocks {
                Ok(blocks) => (blocks.into_iter().map(|block| serde_json::json!({
                    "hash": hash_hex(block.target),
                    "parentHash": hash_hex(block.parent),
                    "returnedSlot": block.returned_slot,
                    "encodedHeader": alloc::format!("0x{}", hex::encode(block.encoded_header)),
                    "encodedExtrinsics": ce128_extrinsics_json(block.encoded_extrinsics),
                    "responseBytes": block.response_bytes,
                })).collect::<Vec<_>>(), None),
                Err(error) => (Vec::new(), Some(error)),
            };
            serde_json::json!({
                "message": "CE128",
                "targetHash": hash_hex(request.hash),
                "direction": direction,
                "directionByte": direction_byte,
                "maxBlocks": request.max_blocks,
                "peer": peer,
                "elapsedMs": elapsed_ms,
                "verification": "peer-response-unverified",
                "responseBytes": response_wire.len().saturating_sub(4),
                "blocks": blocks,
                "decodeError": decode_error,
                "wire": {
                    "scope": "jam-ce-substream",
                    "transportBytes": "not-captured",
                    "request": {
                        "direction": "outbound",
                        "hex": alloc::format!("0x{}", hex::encode(&request_wire)),
                        "byteLength": request_wire.len(),
                    },
                    "response": {
                        "direction": "inbound",
                        "hex": alloc::format!("0x{}", hex::encode(&response_wire)),
                        "byteLength": response_wire.len(),
                    },
                },
            })
        }
    }
}

/// Splits the captured CE129 response into its two protocol frames without
/// re-encoding either one. The network layer has already accepted the frames;
/// this metadata only makes their captured layout readable in JSON.
fn ce129_response_frames(response_wire: &[u8]) -> Vec<serde_json::Value> {
    let mut frames = Vec::with_capacity(2);
    let mut offset = 0usize;
    for name in ["proof-nodes", "entries"] {
        let Some(prefix) = response_wire.get(offset..offset.saturating_add(4)) else {
            break;
        };
        let payload_byte_length = usize::try_from(u32::from_le_bytes(
            prefix.try_into().expect("four-byte CE129 frame prefix"),
        ))
        .expect("u32 CE129 frame length fits usize");
        let Some(byte_length) = payload_byte_length.checked_add(4) else {
            break;
        };
        let Some(next_offset) = offset.checked_add(byte_length) else {
            break;
        };
        if next_offset > response_wire.len() {
            break;
        }
        frames.push(serde_json::json!({
            "name": name,
            "offset": offset,
            "byteLength": byte_length,
            "payloadByteLength": payload_byte_length,
        }));
        offset = next_offset;
    }
    frames
}

fn ce129_diagnostic_json(diagnostic: sync_service::jam::Ce129Diagnostic) -> serde_json::Value {
    let value_bytes = diagnostic.value.len();
    let request_payload_bytes = diagnostic
        .request_wire
        .get(1..5)
        .and_then(|prefix| prefix.try_into().ok())
        .map(u32::from_le_bytes)
        .map(usize::try_from)
        .and_then(Result::ok);
    let response_frames = ce129_response_frames(&diagnostic.response_wire);
    serde_json::json!({
        "message": "CE129",
        "stateKey": diagnostic.key,
        "blockHash": hash_hex(diagnostic.block),
        "value": alloc::format!("0x{}", hex::encode(&diagnostic.value)),
        // Kept for the existing compact diagnostic summary. The actual CE
        // response stream byte length is `wire.response.byteLength`.
        "responseBytes": value_bytes,
        "valueBytes": value_bytes,
        "wire": {
            "scope": "jamnp-ce-application-substream",
            "transportBytes": "not-captured",
            "request": {
                "direction": "outbound",
                "hex": alloc::format!("0x{}", hex::encode(&diagnostic.request_wire)),
                "byteLength": diagnostic.request_wire.len(),
                "frames": [{
                    "name": "ce129-request",
                    "offset": 0,
                    "byteLength": diagnostic.request_wire.len(),
                    "kind": 129,
                    "payloadOffset": 5,
                    "payloadByteLength": request_payload_bytes,
                }],
            },
            "response": {
                "direction": "inbound",
                "hex": alloc::format!("0x{}", hex::encode(&diagnostic.response_wire)),
                "byteLength": diagnostic.response_wire.len(),
                "frames": response_frames,
            },
        },
        "verification": "peer-response-unverified",
    })
}

fn state_entries_json(
    entries: Vec<(smoldot::jam::trie::StateKey, Vec<u8>)>,
) -> Vec<serde_json::Value> {
    entries
        .into_iter()
        .map(|(key, value)| {
            serde_json::json!({
                "key": alloc::format!("0x{}", hex::encode(key)),
                "value": alloc::format!("0x{}", hex::encode(value)),
            })
        })
        .collect()
}

fn ce129_range_json(range: sync_service::jam::Ce129RangeDiagnostic) -> serde_json::Value {
    let (entries, nodes, error) = match range.response {
        Ok(decoded) => {
            let nodes = decoded
                .nodes
                .into_iter()
                .map(|node| alloc::format!("0x{}", hex::encode(node)))
                .collect::<Vec<_>>();
            (state_entries_json(decoded.entries), nodes, None)
        }
        Err(error) => (Vec::new(), Vec::new(), Some(error.diagnostic)),
    };
    serde_json::json!({
        "message": "CE129",
        "verification": "peer-response-unverified",
        "blockHash": hash_hex(range.request.block),
        "startKey": alloc::format!("0x{}", hex::encode(range.request.start)),
        "endKey": alloc::format!("0x{}", hex::encode(range.request.end)),
        "maxResponseBytes": range.request.max_size,
        "peer": range.peer,
        "elapsedMs": range.elapsed_ms,
        "entries": entries,
        "proofNodes": nodes,
        "decodeError": error,
        "wire": {
            "scope": "jamnp-ce-application-substream",
            "transportBytes": "not-captured",
            "request": {
                "direction": "outbound",
                "hex": alloc::format!("0x{}", hex::encode(&range.request_wire)),
                "byteLength": range.request_wire.len(),
            },
            "response": {
                "direction": "inbound",
                "hex": alloc::format!("0x{}", hex::encode(&range.response_wire)),
                "byteLength": range.response_wire.len(),
                "frames": ce129_response_frames(&range.response_wire),
            },
        },
    })
}

fn services_range_json(range: sync_service::jam::ServicesStateRange) -> serde_json::Value {
    let entries = state_entries_json(range.entries);
    serde_json::json!({ "blockHash": hash_hex(range.block), "entries": entries })
}

fn finality_diagnostic_json(result: sync_service::jam::FinalityDiagnostic) -> serde_json::Value {
    let (kind, message, target) = match &result.request {
        smoldot::jam::net::FinalityRequest::Justification(hash) => {
            (130, "CE130", serde_json::json!(hash_hex(*hash)))
        }
        smoldot::jam::net::FinalityRequest::Warp(set) => (153, "CE153", serde_json::json!(set)),
    };
    let (decoded, error) = match result.proofs {
        Ok(proofs) => {
            let mut summaries = proofs.into_iter().map(|proof| {
                serde_json::json!({
                    "round": proof.round().to_string(),
                    "setId": proof.set_id(),
                    "targetHash": hash_hex(proof.target().hash),
                    "posteriorStateRoot": hash_hex(proof.target().state_root),
                    "slot": proof.target().slot,
                    "precommitCount": proof.precommit_count(),
                    "ancestryCount": proof.ancestry_count(),
                })
            });
            let value = match result.request {
                smoldot::jam::net::FinalityRequest::Justification(_) => {
                    serde_json::json!({"justification": summaries.next()})
                }
                smoldot::jam::net::FinalityRequest::Warp(_) => {
                    serde_json::json!({"fragments": summaries.collect::<Vec<_>>()})
                }
            };
            (Some(value), None)
        }
        Err(error) => (None, Some(error)),
    };
    serde_json::json!({
        "message": message,
        "kind": kind,
        "target": target,
        "peer": result.peer,
        "elapsedMs": result.elapsed_ms,
        "verification": "peer-response-unverified",
        "decoded": decoded,
        "decodeError": error,
        "wire": {
            "scope": "jamnp-ce-application-substream", "transportBytes": "not-captured",
            "request": {
                "direction": "outbound", "byteLength": result.request_wire.len(),
                "hex": alloc::format!("0x{}", hex::encode(result.request_wire)),
            },
            "response": {
                "direction": "inbound", "byteLength": result.response_wire.len(),
                "hex": alloc::format!("0x{}", hex::encode(result.response_wire)),
            },
        },
    })
}

fn diagnostic_error(request_id: &str, error: sync_service::jam::DiagnosticError) -> String {
    let (code, message) = match error {
        sync_service::jam::DiagnosticError::FinalityDiagnosticBusy => {
            (-33020, "another CE130 or CE153 diagnostic is in progress")
        }
        sync_service::jam::DiagnosticError::FinalityDiagnosticTransport(reason) => {
            let message = alloc::format!("finality diagnostic stream failed: {reason:?}");
            return parse::build_error_response(
                request_id,
                parse::ErrorResponse::ApplicationDefined(-33021, &message),
                None,
            );
        }
        sync_service::jam::DiagnosticError::InvalidBlockDirection => {
            return parse::build_error_response(
                request_id,
                parse::ErrorResponse::InvalidParams(Some("CE128 direction must be 0 or 1")),
                None,
            );
        }
        sync_service::jam::DiagnosticError::BlockTransport(reason) => {
            use smoldot::jam::net::RequestError;
            let message = match reason {
                RequestError::ResponseTooLarge => "CE128 response exceeds the local frame budget",
                RequestError::InvalidResponse => "malformed CE128 response",
                RequestError::NoData => "peer reset the CE128 stream with NoData",
                RequestError::Transient => "peer reset the CE128 stream with a transient code",
                RequestError::Rejected => "peer rejected the CE128 stream",
                RequestError::ResetWithoutCode => "peer reset the CE128 stream without a code",
                RequestError::Cancelled => "CE128 request was cancelled",
                RequestError::NoBlocks => "peer returned no blocks",
                RequestError::OpenFailed => "could not open a CE128 stream to the peer",
                RequestError::Timeout => "CE128 request timed out",
            };
            (-33018, message)
        }
        sync_service::jam::DiagnosticError::UnsupportedStateKey => (
            -33012,
            "only fixed Appendix-C state keys C(1) through C(16) are supported",
        ),
        sync_service::jam::DiagnosticError::StateTransport(reason) => {
            let message = alloc::format!("CE129 range exchange failed: {reason:?}");
            return parse::build_error_response(
                request_id,
                parse::ErrorResponse::ApplicationDefined(-33019, &message),
                None,
            );
        }
        sync_service::jam::DiagnosticError::InvalidStateRange => {
            (-33017, "the CE129 state range or byte limit is invalid")
        }
        sync_service::jam::DiagnosticError::Busy => {
            (-33013, "another CE128 diagnostic is already in progress")
        }
        sync_service::jam::DiagnosticError::StateReadBusy => {
            (-33016, "the shared CE129 state-read slot is already in use")
        }
        sync_service::jam::DiagnosticError::Unavailable => (
            -33014,
            "the connected peer did not complete the diagnostic request",
        ),
        sync_service::jam::DiagnosticError::Malformed => (
            -33015,
            "the peer diagnostic response did not match its request",
        ),
    };
    parse::build_error_response(
        request_id,
        parse::ErrorResponse::ApplicationDefined(code, message),
        None,
    )
}

struct JamFollow {
    headers: hashbrown::HashMap<[u8; 32], Vec<u8>, fnv::FnvBuildHasher>,
    counted_headers: BTreeSet<[u8; 32]>,
    finalized_pinned_remaining: usize,
    notifications: async_channel::Receiver<sync_service::Notification>,
}

impl JamFollow {
    fn new(
        finalized_header: Vec<u8>,
        notifications: async_channel::Receiver<sync_service::Notification>,
    ) -> (Self, [u8; 32]) {
        let mut follow = Self {
            headers: Default::default(),
            counted_headers: BTreeSet::new(),
            finalized_pinned_remaining: JAM_PIN_COUNT - 1,
            notifications,
        };
        let root = follow.pin(finalized_header);
        follow.counted_headers.insert(root);
        (follow, root)
    }

    /// Pins a header by its canonical JAM encoding and returns its hash.
    fn pin(&mut self, encoded: Vec<u8>) -> [u8; 32] {
        let hash = codec::header_hash(&encoded);
        self.headers.insert(hash, encoded);
        hash
    }

    fn unpin(&mut self, hash: &[u8; 32]) {
        self.headers.remove(hash);
        if self.counted_headers.remove(hash) {
            self.finalized_pinned_remaining += 1;
        }
    }
}

fn follow_event(subscription: &str, result: methods::JamHeadFollowEvent) -> String {
    methods::ServerToClient::jamHead_unstable_followEvent {
        subscription: Cow::Borrowed(subscription),
        result,
    }
    .to_json_request_object_parameters(None)
}

/// Pins what `notification` reports and sends its events. An error ends the
/// subscription with `stop`; the budget and slot checks fail before anything
/// is pinned, charged or sent.
async fn jam_notification(
    id: &str,
    follow: &mut JamFollow,
    notification: sync_service::Notification,
    responses: &async_channel::Sender<String>,
) -> Result<(), ()> {
    let events = match notification {
        // `scale_encoded_header` holds the canonical JAM encoding here.
        sync_service::Notification::Block(block) => {
            let retained: usize = follow.headers.values().map(Vec::len).sum();
            if retained.saturating_add(block.scale_encoded_header.len()) > JAM_PIN_BYTES {
                return Err(());
            }
            // The sync service reports verified headers, which always have a slot.
            let slot = codec::header_slot(&block.scale_encoded_header).ok_or(())?;
            let hash = follow.pin(block.scale_encoded_header);
            let new_block = methods::JamHeadFollowEvent::NewBlock {
                block_hash: methods::HashHexString(hash),
                parent_block_hash: methods::HashHexString(block.parent_hash),
                slot,
            };
            if block.is_new_best {
                vec![
                    new_block,
                    methods::JamHeadFollowEvent::BestBlockChanged {
                        best_block_hash: methods::HashHexString(hash),
                    },
                ]
            } else {
                vec![new_block]
            }
        }
        // The sync service verifies finality; this adapter only accounts for pins.
        // Headers are pinned here independently and survive tree pruning.
        sync_service::Notification::Finalized {
            finalized_blocks_hashes,
            best_block_hash_if_changed,
            pruned_blocks,
        } => {
            let newly_counted: BTreeSet<_> = finalized_blocks_hashes
                .iter()
                .chain(&pruned_blocks)
                .filter(|hash| {
                    follow.headers.contains_key(*hash) && !follow.counted_headers.contains(*hash)
                })
                .copied()
                .collect();
            // A finality jump exceeding the budget intentionally stops clients that
            // kept too many pins. Check before changing accounting or emitting events.
            if newly_counted.len() > follow.finalized_pinned_remaining {
                return Err(());
            }
            follow.finalized_pinned_remaining -= newly_counted.len();
            follow.counted_headers.extend(newly_counted);
            let finalized = methods::JamHeadFollowEvent::Finalized {
                finalized_block_hashes: finalized_blocks_hashes
                    .into_iter()
                    .map(methods::HashHexString)
                    .collect(),
                pruned_block_hashes: pruned_blocks
                    .into_iter()
                    .map(methods::HashHexString)
                    .collect(),
            };
            match best_block_hash_if_changed {
                Some(hash) => vec![
                    methods::JamHeadFollowEvent::BestBlockChanged {
                        best_block_hash: methods::HashHexString(hash),
                    },
                    finalized,
                ],
                None => vec![finalized],
            }
        }
        sync_service::Notification::BestBlockChanged { hash } => {
            vec![methods::JamHeadFollowEvent::BestBlockChanged {
                best_block_hash: methods::HashHexString(hash),
            }]
        }
    };
    for event in events {
        responses
            .send(follow_event(id, event))
            .await
            .map_err(|_| ())?;
    }
    Ok(())
}

pub(crate) async fn run_jam<P: PlatformRef>(
    config: super::super::JamConfig<P>,
    requests: async_channel::Receiver<String>,
    responses: async_channel::Sender<String>,
    large_request: Arc<core::sync::atomic::AtomicBool>,
) {
    let max_follows = usize::try_from(config.max_subscriptions).unwrap_or(usize::MAX);
    let mut follows: BTreeMap<String, JamFollow> = BTreeMap::new();
    let mut sequence = 0u64;
    loop {
        enum Wake {
            Request(Result<String, async_channel::RecvError>),
            Block(String, Option<sync_service::Notification>),
        }
        let wake =
            futures_lite::future::or(async { Wake::Request(requests.recv().await) }, async {
                let mut waits = stream::FuturesUnordered::new();
                for (id, follow) in &follows {
                    waits.push(async move {
                        Wake::Block(id.clone(), follow.notifications.recv().await.ok())
                    });
                }
                match waits.next().await {
                    Some(wake) => wake,
                    None => futures_lite::future::pending().await,
                }
            })
            .await;
        match wake {
            Wake::Request(Err(_)) => return,
            Wake::Block(id, notification) => {
                let Some(follow) = follows.get_mut(&id) else {
                    continue;
                };
                let ok = if let Some(notification) = notification {
                    jam_notification(&id, follow, notification, &responses)
                        .await
                        .is_ok()
                } else {
                    false
                };
                if !ok {
                    follows.remove(&id);
                    let _ = responses
                        .send(follow_event(&id, methods::JamHeadFollowEvent::Stop))
                        .await;
                }
            }
            Wake::Request(Ok(request)) => {
                let permit = (request.len() > super::super::JAM_RPC_BYTES)
                    .then(|| super::super::LargeExchangePermit(large_request.clone()));
                let (request_id, mut method) =
                    match methods::parse_jsonrpc_client_to_server(&request) {
                        Ok(parsed) => parsed,
                        Err(methods::ParseClientToServerError::JsonRpcParse(_)) => {
                            let _ = responses.send(parse::build_parse_error_response()).await;
                            continue;
                        }
                        Err(methods::ParseClientToServerError::Method { request_id, error }) => {
                            let _ = responses.send(error.to_json_error(request_id)).await;
                            continue;
                        }
                        Err(methods::ParseClientToServerError::UnknownNotification { .. }) => {
                            continue;
                        }
                    };
                if let Some((kind, messages)) = take_exchange(&mut method) {
                    let service = config.sync_service.clone();
                    let responses = responses.clone();
                    let id = String::from(request_id);
                    config
                        .platform
                        .spawn_task("jam-public-exchange".into(), async move {
                            let _permit = permit;
                            let reply = exchange_rpc(&service, &id, kind, messages).await;
                            let _ = responses.send(reply).await;
                        });
                    continue;
                }
                let response = match method {
                    methods::MethodCall::jamHead_unstable_follow {} => {
                        if follows.len() >= max_follows || sequence == u64::MAX {
                            parse::build_error_response(
                                request_id,
                                parse::ErrorResponse::ApplicationDefined(
                                    -32800,
                                    "too many active follow subscriptions",
                                ),
                                None,
                            )
                        } else {
                            sequence += 1;
                            let id = sequence.to_string();
                            let snapshot = config.sync_service.subscribe_all(16, false).await;
                            let _ = responses
                                .send(
                                    methods::Response::jamHead_unstable_follow(Cow::Borrowed(&id))
                                        .to_json_response(request_id),
                                )
                                .await;
                            // `scale_encoded_header` fields hold canonical JAM encodings.
                            let (mut follow, root) = JamFollow::new(
                                snapshot.finalized_block_scale_encoded_header,
                                snapshot.new_blocks,
                            );
                            let _ = responses
                                .send(follow_event(
                                    &id,
                                    methods::JamHeadFollowEvent::Initialized {
                                        finalized_block_hashes: vec![methods::HashHexString(root)],
                                    },
                                ))
                                .await;
                            let mut valid = true;
                            let mut best_hash = root;
                            for mut block in snapshot.non_finalized_blocks_ancestry_order {
                                if block.is_new_best {
                                    best_hash = codec::header_hash(&block.scale_encoded_header);
                                }
                                // Snapshot best is reported only after all forks have been
                                // announced. Live block notifications retain their usual order.
                                block.is_new_best = false;
                                if jam_notification(
                                    &id,
                                    &mut follow,
                                    sync_service::Notification::Block(block),
                                    &responses,
                                )
                                .await
                                .is_err()
                                {
                                    valid = false;
                                    break;
                                }
                            }
                            if valid {
                                let _ = responses
                                    .send(follow_event(
                                        &id,
                                        methods::JamHeadFollowEvent::BestBlockChanged {
                                            best_block_hash: methods::HashHexString(best_hash),
                                        },
                                    ))
                                    .await;
                                follows.insert(id, follow);
                            } else {
                                let _ = responses
                                    .send(follow_event(&id, methods::JamHeadFollowEvent::Stop))
                                    .await;
                            }
                            continue;
                        }
                    }
                    methods::MethodCall::jamHead_unstable_header {
                        follow_subscription,
                        hash,
                    } => match follows.get(&*follow_subscription) {
                        None => methods::Response::jamHead_unstable_header(None)
                            .to_json_response(request_id),
                        Some(follow) => match follow.headers.get(&hash.0) {
                            Some(bytes) => methods::Response::jamHead_unstable_header(Some(
                                methods::HexString(bytes.clone()),
                            ))
                            .to_json_response(request_id),
                            None => parse::build_error_response(
                                request_id,
                                parse::ErrorResponse::ApplicationDefined(
                                    -32801,
                                    "unknown or unpinned block",
                                ),
                                None,
                            ),
                        },
                    },
                    methods::MethodCall::jamHead_unstable_unpin {
                        follow_subscription,
                        hash_or_hashes,
                    } => {
                        let mut error = None;
                        if let Some(follow) = follows.get_mut(&*follow_subscription) {
                            let hashes = match hash_or_hashes {
                                methods::HashHexStringSingleOrArray::Single(hash) => vec![hash],
                                methods::HashHexStringSingleOrArray::Array(hashes) => hashes,
                            };
                            let mut seen = BTreeSet::new();
                            for hash in &hashes {
                                if !seen.insert(hash.0) {
                                    error = Some(parse::ErrorResponse::ApplicationDefined(
                                        -32804,
                                        "duplicate block hash",
                                    ));
                                    break;
                                }
                                if !follow.headers.contains_key(&hash.0) {
                                    error = Some(parse::ErrorResponse::ApplicationDefined(
                                        -32801,
                                        "unknown or unpinned block",
                                    ));
                                    break;
                                }
                            }
                            if error.is_none() {
                                for hash in hashes {
                                    follow.unpin(&hash.0);
                                }
                            }
                        }
                        match error {
                            Some(error) => parse::build_error_response(request_id, error, None),
                            None => methods::Response::jamHead_unstable_unpin(())
                                .to_json_response(request_id),
                        }
                    }
                    methods::MethodCall::jamHead_unstable_unfollow {
                        follow_subscription,
                    } => {
                        follows.remove(&*follow_subscription);
                        methods::Response::jamHead_unstable_unfollow(())
                            .to_json_response(request_id)
                    }
                    methods::MethodCall::jamState_unstable_snapshot {} => {
                        // CE 129 can wait for a peer response. Keep the RPC
                        // event loop available for live follow notifications
                        // while the sync service owns and verifies that read.
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config
                            .platform
                            .spawn_task("jam-state-snapshot".into(), async move {
                                let response = match sync_service.state_snapshot().await {
                                    Ok(snapshot) => methods::Response::jamState_unstable_snapshot(
                                        state_snapshot_json(snapshot),
                                    )
                                    .to_json_response(&request_id),
                                    Err(sync_service::jam::StateSnapshotError::NoPeerAnchor) => {
                                        parse::build_error_response(
                                            &request_id,
                                            parse::ErrorResponse::ApplicationDefined(
                                                -33001,
                                                "no peer header state root has been observed yet",
                                            ),
                                            None,
                                        )
                                    }
                                    Err(sync_service::jam::StateSnapshotError::NoPeerTarget) => {
                                        parse::build_error_response(
                                            &request_id,
                                            parse::ErrorResponse::ApplicationDefined(
                                                -33004,
                                                "no peer CE129 target has been observed yet",
                                            ),
                                            None,
                                        )
                                    }
                                    Err(
                                        sync_service::jam::StateSnapshotError::StateReadUnavailable,
                                    ) => parse::build_error_response(
                                        &request_id,
                                        parse::ErrorResponse::ApplicationDefined(
                                            -33003,
                                            "CE129 state read unavailable from connected peers",
                                        ),
                                        None,
                                    ),
                                    Err(sync_service::jam::StateSnapshotError::Malformed) => {
                                        parse::build_error_response(
                                            &request_id,
                                            parse::ErrorResponse::ApplicationDefined(
                                                -33002,
                                                "the CE129 state response was malformed",
                                            ),
                                            None,
                                        )
                                    }
                                };
                                let _ = responses.send(response).await;
                            });
                        continue;
                    }
                    methods::MethodCall::jamState_unstable_peerAttestedSnapshot {} => {
                        // This is intentionally distinct from the proof-verified
                        // method above. It only exposes exact values decoded
                        // from a connected peer's CE129 response.
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config.platform.spawn_task(
                            "jam-peer-attested-snapshot".into(),
                            async move {
                                let response = match sync_service
                                    .peer_attested_state_snapshot()
                                    .await
                                {
                                    Ok(snapshot) => {
                                        methods::Response::jamState_unstable_peerAttestedSnapshot(
                                            peer_attested_snapshot_json(snapshot),
                                        )
                                        .to_json_response(&request_id)
                                    }
                                    Err(sync_service::jam::StateSnapshotError::NoPeerTarget)
                                    | Err(sync_service::jam::StateSnapshotError::NoPeerAnchor) => {
                                        parse::build_error_response(
                                            &request_id,
                                            parse::ErrorResponse::ApplicationDefined(
                                                -33004,
                                                "no peer CE129 target has been observed yet",
                                            ),
                                            None,
                                        )
                                    }
                                    Err(
                                        sync_service::jam::StateSnapshotError::StateReadUnavailable,
                                    ) => parse::build_error_response(
                                        &request_id,
                                        parse::ErrorResponse::ApplicationDefined(
                                            -33003,
                                            "peer CE129 state read unavailable",
                                        ),
                                        None,
                                    ),
                                    Err(sync_service::jam::StateSnapshotError::Malformed) => {
                                        parse::build_error_response(
                                            &request_id,
                                            parse::ErrorResponse::ApplicationDefined(
                                                -33002,
                                                "the peer CE129 state response was malformed",
                                            ),
                                            None,
                                        )
                                    }
                                };
                                let _ = responses.send(response).await;
                            },
                        );
                        continue;
                    }
                    methods::MethodCall::jam_unstable_requestCe130 { .. } => {
                        methods::Response::jam_unstable_requestCe130(placeholder_json(130))
                            .to_json_response(request_id)
                    }
                    methods::MethodCall::jam_unstable_requestCe153 { .. } => {
                        methods::Response::jam_unstable_requestCe153(placeholder_json(153))
                            .to_json_response(request_id)
                    }
                    methods::MethodCall::jam_unstable_requestCe128 {
                        ref block_hash,
                        direction,
                        max_blocks: maximum,
                    }
                    | methods::MethodCall::jam_unstable_requestCe154 {
                        ref block_hash,
                        direction,
                        max_headers: maximum,
                    } => {
                        use sync_service::jam::BlockProjection;
                        let hash = block_hash.0;
                        let projection = if matches!(
                            method,
                            methods::MethodCall::jam_unstable_requestCe128 { .. }
                        ) {
                            BlockProjection::Blocks
                        } else {
                            BlockProjection::Headers
                        };
                        let service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config
                            .platform
                            .spawn_task("jam-public-block-request".into(), async move {
                                let response = match public_block_request(
                                    &service, hash, direction, maximum, projection,
                                )
                                .await
                                {
                                    Ok(value) => match projection {
                                        BlockProjection::Blocks => {
                                            methods::Response::jam_unstable_requestCe128(value)
                                        }
                                        BlockProjection::Headers => {
                                            methods::Response::jam_unstable_requestCe154(value)
                                        }
                                    }
                                    .to_json_response(&request_id),
                                    Err(error) => diagnostic_error(&request_id, error),
                                };
                                let _ = responses.send(response).await;
                            });
                        continue;
                    }
                    methods::MethodCall::jam_unstable_requestCe129 {
                        block_hash,
                        start_key,
                        end_key,
                        max_size,
                    } => {
                        if start_key.0 > end_key.0 {
                            let _ = responses
                                .send(parse::build_error_response(
                                    request_id,
                                    parse::ErrorResponse::InvalidParams(Some(
                                        "startKey exceeds endKey",
                                    )),
                                    None,
                                ))
                                .await;
                            continue;
                        }
                        let request = smoldot::jam::trie::StateRequest {
                            block: block_hash.0,
                            start: start_key.0,
                            end: end_key.0,
                            max_size,
                        };
                        let service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config
                            .platform
                            .spawn_task("jam-public-state-request".into(), async move {
                                let response = match service
                                    .diagnostic_ce129_range(request, true)
                                    .await
                                    .and_then(public_state_json)
                                {
                                    Ok(value) => {
                                        methods::Response::jam_unstable_requestCe129(value)
                                            .to_json_response(&request_id)
                                    }
                                    Err(error) => diagnostic_error(&request_id, error),
                                };
                                let _ = responses.send(response).await;
                            });
                        continue;
                    }
                    methods::MethodCall::jamDiagnostics_unstable_ce128 {
                        block_hash,
                        direction,
                        max_blocks,
                    } => {
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config
                            .platform
                            .spawn_task("jam-diagnostic-ce128".into(), async move {
                                let result = match sync_service::jam::Ce128Request::new(
                                    block_hash.0,
                                    direction,
                                    max_blocks,
                                ) {
                                    Ok(probe) => sync_service.diagnostic_ce128(probe).await,
                                    Err(error) => Err(error),
                                };
                                let response = match result {
                                    Ok(diagnostic) => {
                                        methods::Response::jamDiagnostics_unstable_ce128(
                                            ce128_response_json(diagnostic),
                                        )
                                        .to_json_response(&request_id)
                                    }
                                    Err(error) => diagnostic_error(&request_id, error),
                                };
                                let _ = responses.send(response).await;
                            });
                        continue;
                    }
                    methods::MethodCall::jamDiagnostics_unstable_ce129 {
                        block_hash,
                        state_key,
                    } => {
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config
                            .platform
                            .spawn_task("jam-diagnostic-ce129".into(), async move {
                                let response = match sync_service
                                    .diagnostic_ce129(block_hash.0, state_key)
                                    .await
                                {
                                    Ok(diagnostic) => {
                                        methods::Response::jamDiagnostics_unstable_ce129(
                                            ce129_diagnostic_json(diagnostic),
                                        )
                                        .to_json_response(&request_id)
                                    }
                                    Err(error) => diagnostic_error(&request_id, error),
                                };
                                let _ = responses.send(response).await;
                            });
                        continue;
                    }
                    methods::MethodCall::jamDiagnostics_unstable_finalityRequest {
                        kind,
                        target,
                    } => {
                        use smoldot::jam::net::FinalityRequest;
                        let input = match kind {
                            130 => serde_json::from_value::<methods::HashHexString>(target)
                                .ok()
                                .map(|hash| FinalityRequest::Justification(hash.0)),
                            153 => target
                                .as_u64()
                                .and_then(|set| u32::try_from(set).ok())
                                .map(FinalityRequest::Warp),
                            _ => None,
                        };
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config.platform.spawn_task("jam-finality-diagnostic".into(), async move {
                            let response = match input {
                                Some(request) => match sync_service.diagnostic_finality(request).await {
                                    Ok(exchange) => methods::Response::jamDiagnostics_unstable_finalityRequest(
                                        finality_diagnostic_json(exchange),
                                    ).to_json_response(&request_id),
                                    Err(error) => diagnostic_error(&request_id, error),
                                },
                                None => parse::build_error_response(
                                    &request_id,
                                    parse::ErrorResponse::InvalidParams(Some(
                                        "expected [130, 32-byte header hash] or [153, u32 set ID]",
                                    )), None,
                                ),
                            };
                            let _ = responses.send(response).await;
                        });
                        continue;
                    }
                    methods::MethodCall::jamDiagnostics_unstable_ce129Range {
                        block_hash,
                        start_key,
                        end_key,
                        max_size,
                    } => {
                        let request = smoldot::jam::trie::StateRequest {
                            block: block_hash.0,
                            start: start_key.0,
                            end: end_key.0,
                            max_size,
                        };
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config.platform.spawn_task(
                            "jam-diagnostic-ce129-range".into(),
                            async move {
                                let response =
                                    match sync_service.diagnostic_ce129_range(request, false).await
                                    {
                                        Ok(range) => {
                                            methods::Response::jamDiagnostics_unstable_ce129Range(
                                                ce129_range_json(range),
                                            )
                                            .to_json_response(&request_id)
                                        }
                                        Err(error) => diagnostic_error(&request_id, error),
                                    };
                                let _ = responses.send(response).await;
                            },
                        );
                        continue;
                    }
                    methods::MethodCall::jamServices_unstable_ce129 {
                        block_hash,
                        start_key,
                        end_key,
                        max_size,
                    } => {
                        let request = smoldot::jam::trie::StateRequest {
                            block: block_hash.0,
                            start: start_key.0,
                            end: end_key.0,
                            max_size,
                        };
                        let sync_service = config.sync_service.clone();
                        let responses = responses.clone();
                        let request_id = String::from(request_id);
                        config
                            .platform
                            .spawn_task("jam-services-ce129".into(), async move {
                                let response = match sync_service.services_ce129(request).await {
                                    Ok(range) => methods::Response::jamServices_unstable_ce129(
                                        services_range_json(range),
                                    )
                                    .to_json_response(&request_id),
                                    Err(error) => diagnostic_error(&request_id, error),
                                };
                                let _ = responses.send(response).await;
                            });
                        continue;
                    }
                    methods::MethodCall::jam_unstable_capabilities {} => {
                        methods::Response::jam_unstable_capabilities(capabilities_json(
                            config.sync_service.announcement_only(),
                        ))
                        .to_json_response(request_id)
                    }
                    methods::MethodCall::rpc_methods {} => {
                        methods::Response::rpc_methods(methods::RpcMethods {
                            methods: METHODS.iter().map(|name| (*name).into()).collect(),
                        })
                        .to_json_response(request_id)
                    }
                    methods::MethodCall::chainSpec_v1_chainName {} => {
                        methods::Response::chainSpec_v1_chainName(Cow::Borrowed(&config.chain_name))
                            .to_json_response(request_id)
                    }
                    methods::MethodCall::chainSpec_v1_genesisHash {} => {
                        methods::Response::chainSpec_v1_genesisHash(methods::HashHexString(
                            config.genesis_block_hash,
                        ))
                        .to_json_response(request_id)
                    }
                    methods::MethodCall::chainSpec_v1_properties {} => {
                        methods::Response::chainSpec_v1_properties(
                            serde_json::from_str("{}").unwrap(),
                        )
                        .to_json_response(request_id)
                    }
                    _ => parse::build_error_response(
                        request_id,
                        parse::ErrorResponse::MethodNotFound,
                        None,
                    ),
                };
                let _ = responses.send(response).await;
            }
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests;
