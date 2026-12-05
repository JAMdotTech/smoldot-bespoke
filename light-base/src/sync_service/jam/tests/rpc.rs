// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! The JSON-RPC methods of a JAM chain, through the real frontend.

use super::*;

// Mock only the sync/RPC boundary so snapshot forks can be tested without
// constructing or bypassing consensus verification. The RPC frontend is real.
fn rpc_snapshot(
    blocks: Vec<BlockNotification>,
) -> (
    crate::json_rpc_service::Frontend<FakePlatform>,
    async_channel::Sender<Notification>,
    Vec<u8>,
) {
    rpc_snapshot_with(blocks, 2)
}

fn rpc_snapshot_with(
    blocks: Vec<BlockNotification>,
    max_subscriptions: u32,
) -> (
    crate::json_rpc_service::Frontend<FakePlatform>,
    async_channel::Sender<Notification>,
    Vec<u8>,
) {
    let platform = platform(Control::default());
    let root = header_bytes(0);
    let (notifications, new_blocks) = async_channel::bounded(16);
    let (to_background, requests) = async_channel::bounded(16);
    let sync_service = Arc::new(JamSyncService {
        to_background,
        announcement_only: false,
    });
    platform.spawn_task("rpc-snapshot-test".into(), {
        let root = root.clone();
        async move {
            while let Ok(request) = requests.recv().await {
                match request {
                    ForegroundRequest::Exchange(_) => panic!("unscripted exchange in RPC fixture"),
                    ForegroundRequest::Subscribe(request) => {
                        assert!(!request.runtime_interest);
                        let _ = request.send_back.send(SubscribeAll {
                            finalized_block_scale_encoded_header: root.clone(),
                            finalized_block_runtime: None,
                            non_finalized_blocks_ancestry_order: blocks.clone(),
                            new_blocks: new_blocks.clone(),
                        });
                    }
                    ForegroundRequest::StateSnapshot { send_back } => {
                        let _ = send_back.send(Err(StateSnapshotError::NoPeerAnchor));
                    }
                    ForegroundRequest::PeerAttestedStateSnapshot { send_back } => {
                        let _ = send_back.send(Err(StateSnapshotError::NoPeerTarget));
                    }
                    ForegroundRequest::DiagnosticCe128 { request, send_back } => {
                        // The browser-provided hash must survive the real JSON-RPC
                        // parser and foreground boundary without substitution.
                        assert_eq!(request, Ce128Request::new([0x11; 32], None, None).unwrap());
                        let _ = send_back.send(Err(DiagnosticError::Unavailable));
                    }
                    ForegroundRequest::DiagnosticCe129 {
                        block,
                        state_key,
                        send_back,
                    } => {
                        // The test exercises an upper-bound fixed C(16) path
                        // and the unsupported C(0) error with distinct wire hashes.
                        let error = match state_key {
                            16 => {
                                assert_eq!(block, [0x22; 32]);
                                DiagnosticError::Unavailable
                            }
                            0 => {
                                assert_eq!(block, [0x33; 32]);
                                DiagnosticError::UnsupportedStateKey
                            }
                            _ => panic!("unexpected diagnostic state key: {state_key}"),
                        };
                        let _ = send_back.send(Err(error));
                    }
                    ForegroundRequest::FinalityDiagnostic { request, send_back } => {
                        assert_eq!(request, net::FinalityRequest::Warp(u32::MAX));
                        let _ = send_back.send(Err(DiagnosticError::Unavailable));
                    }
                    ForegroundRequest::DiagnosticCe129Range {
                        request, send_back, ..
                    } => {
                        assert_eq!(request.max_size, u32::MAX);
                        let reply = Ce129RangeDiagnostic {
                            peer: Some("192.0.2.1:40000".into()),
                            elapsed_ms: 17,
                            request_wire: [vec![129], framed(request.encode().to_vec())].concat(),
                            response_wire: vec![0; 8],
                            response: Ok(smoldot::jam::trie::StateResponse {
                                entries: vec![],
                                nodes: vec![],
                            }),
                            request,
                        };
                        let _ = send_back.send(Ok(reply));
                    }
                    ForegroundRequest::ServicesCe129 { request, send_back } => {
                        assert_eq!(request.block, [0x44; 32]);
                        assert_eq!(request.start, [0x11; 31]);
                        assert_eq!(request.end, [0xff; 31]);
                        assert_eq!(request.max_size, 4096);
                        let _ = send_back.send(Ok(ServicesStateRange {
                            block: request.block,
                            entries: vec![(request.start, vec![0x01, 0xaf])],
                        }));
                    }
                }
            }
        }
    });
    let frontend = crate::json_rpc_service::service_jam(crate::json_rpc_service::JamConfig {
        platform,
        log_name: "snapshot-test".into(),
        sync_service,
        max_pending_requests: core::num::NonZeroU32::new(8).unwrap(),
        max_subscriptions,
        chain_name: "snapshot".into(),
        genesis_block_hash: [7; 32],
    });
    (frontend, notifications, root)
}

async fn rpc_message(frontend: &crate::json_rpc_service::Frontend<FakePlatform>) -> Value {
    let text = future::or(frontend.next_json_rpc_response(), async {
        smol::Timer::after(Duration::from_secs(3)).await;
        panic!("RPC message timed out");
    })
    .await;
    serde_json::from_str(&text).unwrap()
}

async fn rpc_call(
    frontend: &crate::json_rpc_service::Frontend<FakePlatform>,
    method: &str,
    params: Value,
) -> Value {
    frontend
        .queue_rpc_request(
            json!({"jsonrpc":"2.0", "id":7, "method":method, "params":params}).to_string(),
        )
        .unwrap();
    let reply = rpc_message(frontend).await;
    // A request after snapshot delivery also detects extra snapshot notifications.
    assert_eq!(reply["id"], 7, "unexpected notification: {reply}");
    reply
}

fn rpc_hash(bytes: &[u8]) -> String {
    prefixed(blake2b_256(bytes))
}

#[test]
fn rpc_capabilities_reports_local_operations_for_the_selected_mode() {
    smol::block_on(async {
        let (frontend, _notifications, _) = rpc_snapshot(Vec::new());
        let reply = rpc_call(&frontend, "jam_unstable_capabilities", json!([])).await;
        assert_eq!(reply["result"]["schemaVersion"], 1);
        assert_eq!(reply["result"]["pinBootnode"], true);
        assert_eq!(reply["result"]["offlineTransport"], true);
        assert_eq!(
            reply["result"]["publicRequests"].as_array().unwrap().len(),
            27
        );
        assert_eq!(
            reply["result"]["publicRequests"][4],
            json!({
                "method":"jam_unstable_requestCe154", "requestedKind":154,
                "wireKind":128, "origin":"derived-from-ce128"
            })
        );
        assert_eq!(
            reply["result"]["operations"].as_array().unwrap()[..6],
            json!([
                { "code": "UP0", "operation": "handshake", "enabled": true },
                { "code": "UP0", "operation": "receive-announcements", "enabled": true },
                { "code": "CE128", "operation": "initiate", "enabled": true },
                { "code": "CE129", "operation": "initiate", "enabled": true },
                { "code": "CE130", "operation": "initiate", "enabled": false },
                { "code": "CE153", "operation": "initiate", "enabled": false }
            ])
            .as_array()
            .unwrap()[..]
        );
        let operations = reply["result"]["operations"].as_array().unwrap();
        let requests = reply["result"]["publicRequests"].as_array().unwrap();
        for id in 131..=152 {
            let kind = smoldot::jam::exchange::ExchangeKind::new(id).unwrap();
            assert!(requests.contains(&json!({
                "method":alloc::format!("jam_unstable_requestCe{id}"),
                "requestedKind":id, "wireKind":id, "origin":"peer", "proposal":kind.is_proposal()
            })));
            assert!(operations.contains(&json!({
                "code":alloc::format!("CE{id}"), "operation":"initiate", "enabled":true
            })));
        }
    });
}

#[test]
fn public_request_placeholders_and_invalid_inputs_require_no_peer() {
    smol::block_on(async {
        let (frontend, _notifications, _) = rpc_snapshot(Vec::new());
        let hash = prefixed([7; 32]);
        let key = prefixed([0; 31]);
        for (kind, input) in [
            (130, json!([hash])),
            (153, json!([0])),
            (153, json!([u32::MAX])),
        ] {
            let reply = rpc_call(
                &frontend,
                &alloc::format!("jam_unstable_requestCe{kind}"),
                input,
            )
            .await;
            assert_eq!(
                reply["result"],
                json!({
                    "origin":"placeholder", "requestedKind":kind, "wireKind":null, "payload":"0xDEADBEEF"
                })
            );
        }
        for (method, input) in [
            ("jam_unstable_requestCe128", json!([hash, 1])),
            ("jam_unstable_requestCe128", json!([hash, 2, 1])),
            ("jam_unstable_requestCe129", json!([hash, key, key, -1])),
            (
                "jam_unstable_requestCe129",
                json!([hash, prefixed([1; 31]), key, 0]),
            ),
            ("jam_unstable_requestCe129", json!([hash, key, hash, 0])),
            ("jam_unstable_requestCe130", json!(["0x12"])),
            ("jam_unstable_requestCe153", json!([4294967296u64])),
            ("jam_unstable_requestCe154", json!([hash, 1, -1])),
        ] {
            let reply = rpc_call(&frontend, method, input).await;
            assert_eq!(reply["error"]["code"], -32602, "{method}: {reply}");
        }
    });
}

async fn rpc_follow_snapshot(
    frontend: &crate::json_rpc_service::Frontend<FakePlatform>,
    root: &[u8],
    blocks: &[BlockNotification],
    best: &[u8],
) -> String {
    let reply = rpc_call(frontend, "jamHead_unstable_follow", json!([])).await;
    let id = reply["result"].as_str().unwrap().to_owned();
    let initialized = rpc_message(frontend).await;
    assert_eq!(initialized["params"]["subscription"], id);
    assert_eq!(
        initialized["params"]["result"],
        json!({"event":"initialized", "finalizedBlockHashes":[rpc_hash(root)]})
    );
    for block in blocks {
        let event = rpc_message(frontend).await;
        assert_eq!(event["params"]["subscription"], id);
        assert_eq!(event["params"]["result"]["event"], "newBlock");
        assert_eq!(
            event["params"]["result"]["blockHash"],
            rpc_hash(&block.scale_encoded_header)
        );
        assert_eq!(
            event["params"]["result"]["parentBlockHash"],
            prefixed(block.parent_hash)
        );
        assert_eq!(
            event["params"]["result"]["slot"],
            smoldot::jam::codec::header_slot(&block.scale_encoded_header).unwrap()
        );
    }
    let best_event = rpc_message(frontend).await;
    assert_eq!(best_event["params"]["subscription"], id);
    assert_eq!(
        best_event["params"]["result"],
        json!({"event":"bestBlockChanged", "bestBlockHash":rpc_hash(best)})
    );
    id
}

#[test]
fn jam_rpc_root_only_snapshot_reports_best_once_and_keeps_anchor_pinned() {
    smol::block_on(async {
        let (frontend, _notifications, root) = rpc_snapshot(Vec::new());
        let id = rpc_follow_snapshot(&frontend, &root, &[], &root).await;
        let reply = rpc_call(
            &frontend,
            "jamHead_unstable_header",
            json!([id, rpc_hash(&root)]),
        )
        .await;
        assert_eq!(reply["result"], prefixed(&root));
    });
}

fn rpc_large_snapshot_blocks() -> Vec<BlockNotification> {
    let mut parent_hash = blake2b_256(&header_bytes(0));
    (1u32..=600)
        .map(|number| {
            let block = BlockNotification {
                is_new_best: number == 600,
                scale_encoded_header: header_bytes(number),
                parent_hash,
            };
            parent_hash = blake2b_256(&block.scale_encoded_header);
            block
        })
        .collect()
}

#[test]
fn jam_rpc_large_snapshot_initializes_then_excess_finality_stops_follow() {
    smol::block_on(async {
        let blocks = rpc_large_snapshot_blocks();
        let best = &blocks.last().unwrap().scale_encoded_header;
        let (frontend, notifications, root) = rpc_snapshot(blocks.clone());
        let id = rpc_follow_snapshot(&frontend, &root, &blocks, best).await;
        for bytes in core::iter::once(&root).chain(blocks.iter().map(|b| &b.scale_encoded_header)) {
            assert_eq!(
                rpc_call(
                    &frontend,
                    "jamHead_unstable_header",
                    json!([id, rpc_hash(bytes)])
                )
                .await["result"],
                prefixed(bytes)
            );
        }
        notifications
            .try_send(Notification::Finalized {
                finalized_blocks_hashes: blocks
                    .iter()
                    .map(|block| blake2b_256(&block.scale_encoded_header))
                    .collect(),
                best_block_hash_if_changed: Some(blake2b_256(best)),
                pruned_blocks: Vec::new(),
            })
            .unwrap();
        // Rejection must emit only stop, not bestBlockChanged or finalized first.
        let stopped = rpc_message(&frontend).await;
        assert_eq!(stopped["params"]["subscription"], id);
        assert_eq!(stopped["params"]["result"], json!({"event":"stop"}));
        for bytes in [&root, best] {
            assert_eq!(
                rpc_call(
                    &frontend,
                    "jamHead_unstable_header",
                    json!([id, rpc_hash(bytes)])
                )
                .await
                .get("result"),
                Some(&Value::Null)
            );
        }
    });
}

#[test]
fn jam_rpc_unpin_refunds_finalized_budget_for_later_finality() {
    smol::block_on(async {
        let blocks = rpc_large_snapshot_blocks();
        let best = &blocks.last().unwrap().scale_encoded_header;
        let (frontend, notifications, root) = rpc_snapshot(blocks.clone());
        let id = rpc_follow_snapshot(&frontend, &root, &blocks, best).await;
        for (index, batch) in blocks.chunks(300).enumerate() {
            notifications
                .try_send(Notification::Finalized {
                    finalized_blocks_hashes: batch
                        .iter()
                        .map(|block| blake2b_256(&block.scale_encoded_header))
                        .collect(),
                    best_block_hash_if_changed: None,
                    pruned_blocks: Vec::new(),
                })
                .unwrap();
            let finalized = rpc_message(&frontend).await;
            assert_eq!(finalized["params"]["subscription"], id);
            assert_eq!(
                finalized["params"]["result"],
                json!({
                    "event":"finalized",
                    "finalizedBlockHashes":batch.iter().map(|b| rpc_hash(&b.scale_encoded_header)).collect::<Vec<_>>(),
                    "prunedBlockHashes":[],
                })
            );
            if index == 0 {
                let unpinned: Vec<_> = blocks[..100]
                    .iter()
                    .map(|block| rpc_hash(&block.scale_encoded_header))
                    .collect();
                assert_eq!(
                    rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, unpinned]))
                        .await
                        .get("result"),
                    Some(&Value::Null)
                );
                for hash in unpinned {
                    assert_eq!(
                        rpc_call(&frontend, "jamHead_unstable_header", json!([id, hash])).await["error"]
                            ["code"],
                        -32801
                    );
                }
            }
        }
        // Without the 100 refunds, the second charge of 300 would stop this follow.
        for bytes in core::iter::once(&root).chain(
            blocks[100..]
                .iter()
                .map(|block| &block.scale_encoded_header),
        ) {
            assert_eq!(
                rpc_call(
                    &frontend,
                    "jamHead_unstable_header",
                    json!([id, rpc_hash(bytes)])
                )
                .await["result"],
                prefixed(bytes)
            );
        }
    });
}

#[test]
fn jam_rpc_fork_snapshot_reports_all_blocks_before_best_and_preserves_live_order() {
    smol::block_on(async {
        let blocks = vec![
            notification(1, 0, true),
            notification(2, 0, false),
            notification(3, 2, false),
        ];
        let (frontend, notifications, root) = rpc_snapshot(blocks.clone());
        let id = rpc_follow_snapshot(&frontend, &root, &blocks, &header_bytes(1)).await;
        for block in &blocks {
            let reply = rpc_call(
                &frontend,
                "jamHead_unstable_header",
                json!([id, rpc_hash(&block.scale_encoded_header)]),
            )
            .await;
            assert_eq!(reply["result"], prefixed(&block.scale_encoded_header));
        }
        notifications
            .try_send(Notification::Block(notification(4, 3, true)))
            .unwrap();
        let live_block = rpc_message(&frontend).await;
        assert_eq!(
            live_block["params"]["result"],
            json!({"event":"newBlock", "blockHash":rpc_hash(&header_bytes(4)), "parentBlockHash":rpc_hash(&header_bytes(3)), "slot":4})
        );
        assert_eq!(
            rpc_message(&frontend).await["params"]["result"],
            json!({"event":"bestBlockChanged", "bestBlockHash":rpc_hash(&header_bytes(4))})
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamHead_unstable_header",
                json!([id, rpc_hash(&header_bytes(4))])
            )
            .await["result"],
            prefixed(header_bytes(4))
        );
    });
}

#[test]
fn jam_rpc_unpin_unknown_and_already_unpinned_are_32801_and_batches_are_atomic() {
    smol::block_on(async {
        let blocks = vec![notification(1, 0, true)];
        let (frontend, _notifications, root) = rpc_snapshot(blocks.clone());
        let id = rpc_follow_snapshot(&frontend, &root, &blocks, &header_bytes(1)).await;
        let known = rpc_hash(&header_bytes(1));
        let unknown = rpc_hash(&[99]);
        for hashes in [json!(unknown), json!([known, unknown])] {
            assert_eq!(
                rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, hashes])).await["error"]["code"],
                -32801
            );
            assert_eq!(
                rpc_call(&frontend, "jamHead_unstable_header", json!([id, known])).await["result"],
                prefixed(header_bytes(1))
            );
        }
        assert_eq!(
            rpc_call(
                &frontend,
                "jamHead_unstable_unpin",
                json!([id, [known, known]])
            )
            .await["error"]["code"],
            -32804
        );
        assert_eq!(
            rpc_call(&frontend, "jamHead_unstable_header", json!([id, known])).await["result"],
            prefixed(header_bytes(1))
        );
        assert_eq!(
            rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, known]))
                .await
                .get("result"),
            Some(&Value::Null)
        );
        for hashes in [json!(known), json!([rpc_hash(&root), known])] {
            assert_eq!(
                rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, hashes])).await["error"]["code"],
                -32801
            );
            assert_eq!(
                rpc_call(
                    &frontend,
                    "jamHead_unstable_header",
                    json!([id, rpc_hash(&root)])
                )
                .await["result"],
                prefixed(header_bytes(0))
            );
        }
        assert_eq!(
            rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, 42])).await["error"]["code"],
            -32602
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamHead_unstable_unpin",
                json!(["unknown-subscription", unknown])
            )
            .await
            .get("result"),
            Some(&Value::Null)
        );
        assert_eq!(
            rpc_call(&frontend, "jamHead_unstable_unfollow", json!([id]))
                .await
                .get("result"),
            Some(&Value::Null)
        );
        assert_eq!(
            rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, unknown]))
                .await
                .get("result"),
            Some(&Value::Null)
        );
    });
}

#[test]
fn jam_rpc_answers_its_methods_and_nothing_else() {
    smol::block_on(async {
        let (frontend, _notifications, root) = rpc_snapshot_with(Vec::new(), 3);
        let methods = json!([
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
        ]);
        assert_eq!(
            rpc_call(&frontend, "rpc_methods", json!([])).await["result"],
            json!({ "methods": methods })
        );
        for (method, result) in [
            ("chainSpec_v1_chainName", json!("snapshot")),
            ("chainSpec_v1_genesisHash", json!(prefixed([7; 32]))),
            ("chainSpec_v1_properties", json!({})),
        ] {
            assert_eq!(
                rpc_call(&frontend, method, json!([])).await["result"],
                result
            );
        }
        // The mock sync service deliberately has no diagnostic peer response,
        // but the browser-facing methods are registered, receive exact hashes,
        // and remain retryable.
        assert_eq!(
            rpc_call(&frontend, "jamState_unstable_snapshot", json!([])).await["error"]["code"],
            -33001
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamState_unstable_peerAttestedSnapshot",
                json!([])
            )
            .await["error"]["code"],
            -33004
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamDiagnostics_unstable_ce128",
                json!([prefixed([0x11; 32])]),
            )
            .await["error"]["code"],
            -33014
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamDiagnostics_unstable_ce129",
                json!([prefixed([0x22; 32]), 16]),
            )
            .await["error"]["code"],
            -33014
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamDiagnostics_unstable_ce129",
                json!([prefixed([0x33; 32]), 0]),
            )
            .await["error"]["code"],
            -33012
        );
        let block = prefixed([0x44; 32]);
        let start = prefixed([0x11; 31]);
        let end = prefixed([0xff; 31]);
        assert_eq!(
            rpc_call(
                &frontend,
                "jamDiagnostics_unstable_finalityRequest",
                json!([153, u32::MAX])
            )
            .await["error"]["code"],
            -33014
        );
        for invalid in [json!([153, -1]), json!([130, "0x12"]), json!([149, 0])] {
            assert_eq!(
                rpc_call(
                    &frontend,
                    "jamDiagnostics_unstable_finalityRequest",
                    invalid
                )
                .await["error"]["code"],
                -32602
            );
        }
        let response = rpc_call(
            &frontend,
            "jamDiagnostics_unstable_ce129Range",
            json!([block, start, end, u32::MAX]),
        )
        .await;
        let result = &response["result"];
        assert_eq!(result["blockHash"], block);
        assert_eq!(result["startKey"], start);
        assert_eq!(result["endKey"], end);
        assert_eq!(result["maxResponseBytes"], u32::MAX);
        assert_eq!(result["entries"], json!([]));
        assert_eq!(result["proofNodes"], json!([]));
        assert!(result["decodeError"].is_null());
        assert_eq!(result["wire"]["request"]["byteLength"], 103);
        assert_eq!(result["wire"]["response"]["hex"], "0x0000000000000000");
        assert_eq!(
            result["wire"]["response"]["frames"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamServices_unstable_ce129",
                json!([block, start, end, 4096]),
            )
            .await["result"],
            json!({ "blockHash": block, "entries": [{"key": start, "value": "0x01af"}] })
        );
        assert_eq!(
            rpc_call(
                &frontend,
                "jamServices_unstable_ce129",
                json!([block, "0x11", end, 4096]),
            )
            .await["error"]["code"],
            -32602
        );
        // Up to the configured maximum of follows, each answering the group.
        for _ in 0..3 {
            let id = rpc_follow_snapshot(&frontend, &root, &[], &root).await;
            let hash = rpc_hash(&root);
            assert_eq!(
                rpc_call(&frontend, "jamHead_unstable_header", json!([id, hash])).await["result"],
                prefixed(&root)
            );
            assert!(
                rpc_call(&frontend, "jamHead_unstable_unpin", json!([id, hash])).await["result"]
                    .is_null()
            );
        }
        assert_eq!(
            rpc_call(&frontend, "jamHead_unstable_follow", json!([])).await["error"]["code"],
            -32800
        );
        assert!(
            rpc_call(&frontend, "jamHead_unstable_unfollow", json!(["1"])).await["result"]
                .is_null()
        );
        rpc_follow_snapshot(&frontend, &root, &[], &root).await;
        // `chainHead_v1` would carry JAM bytes under SCALE names.
        for (method, params) in [
            ("chainHead_v1_follow", json!([false])),
            ("chainHead_v1_header", json!(["2", rpc_hash(&root)])),
            ("chainHead_v1_unpin", json!(["2", rpc_hash(&root)])),
            ("chainHead_v1_unfollow", json!(["2"])),
            ("chain_getBlockHash", json!([])),
        ] {
            assert_eq!(
                rpc_call(&frontend, method, params).await["error"]["code"],
                -32601,
                "{method}"
            );
        }
    });
}
