// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Verified state reads: reservation, retries and provenance.

use super::*;

/// Builds all authenticated trie nodes for the two values used by the static
/// explorer snapshot. Keeping every node in the scripted response makes each
/// exact-key CE129 response independently prove its boundary path.
fn snapshot_trie(entries: &[(trie::StateKey, Vec<u8>)]) -> (Hash, Vec<[u8; 64]>) {
    fn leaf(key: &trie::StateKey, value: &[u8]) -> [u8; 64] {
        let mut node = [0; 64];
        node[1..32].copy_from_slice(key);
        if value.len() <= 32 {
            node[0] = 0x80 | u8::try_from(value.len()).unwrap();
            node[32..32 + value.len()].copy_from_slice(value);
        } else {
            node[0] = 0xc0;
            node[32..].copy_from_slice(&blake2b_256(value));
        }
        node
    }

    fn subtree(
        entries: &[(trie::StateKey, Vec<u8>)],
        depth: usize,
        nodes: &mut Vec<[u8; 64]>,
    ) -> Hash {
        match entries {
            [] => [0; 32],
            [(key, value)] => {
                let node = leaf(key, value);
                let hash = blake2b_256(&node);
                nodes.push(node);
                hash
            }
            _ => {
                let split =
                    entries.partition_point(|(key, _)| key[depth / 8] & (0x80 >> (depth % 8)) == 0);
                let mut node = [0; 64];
                node[..32].copy_from_slice(&subtree(&entries[..split], depth + 1, nodes));
                node[0] &= 0x7f;
                node[32..].copy_from_slice(&subtree(&entries[split..], depth + 1, nodes));
                let hash = blake2b_256(&node);
                nodes.push(node);
                hash
            }
        }
    }

    let mut nodes = Vec::new();
    let root = subtree(entries, 0, &mut nodes);
    (root, nodes)
}

async fn reserve_snapshot_read(state: &Arc<async_lock::Mutex<State>>) -> StateRequest {
    loop {
        if let Some(request) = state.lock().await.reads.reserve(0) {
            return request;
        }
        future::yield_now().await;
    }
}

#[test]
fn static_snapshot_reads_c6_then_c11_from_one_peer_header_anchor() {
    smol::block_on(async {
        let entropy = [[0x61; 32], [0x62; 32], [0x63; 32], [0x64; 32]];
        let timeslot = 9_998_628u32;
        let entropy_key = trie::state_key(6);
        let timeslot_key = trie::state_key(11);
        let entropy_bytes = entropy.into_iter().flatten().collect::<Vec<_>>();
        let timeslot_bytes = timeslot.to_le_bytes().to_vec();
        let items = vec![
            (entropy_key, entropy_bytes.clone()),
            (timeslot_key, timeslot_bytes.clone()),
        ];
        let (root, nodes) = snapshot_trie(&items);
        let state = Arc::new(async_lock::Mutex::new(root_state()));

        // This header is intentionally not inserted into the verified tree.
        // The explorer prototype accepts its root claim but must still verify
        // both CE 129 ranges against the captured root.
        let (at, proof_header) = {
            let mut s = state.lock().await;
            let params = s.params.clone();
            let parent = s.tree.best().clone();
            let mut peer_header = Header::decode(&params, parent.encoded()).unwrap();
            peer_header.parent = parent.hash();
            peer_header.slot = parent.slot() + 1;
            peer_header.prior_state_root = root;
            let peer_hash = peer_header.hash(&params);
            s.retain_peer_state_anchor(&peer_header);
            assert_eq!(s.tree.best().hash(), parent.hash());
            let anchor = s
                .peer_reported_read(entropy_key, entropy_key, STATE_READ_BYTES)
                .unwrap();
            assert_eq!(anchor.root, root);
            assert_eq!(anchor.root_header, Some(peer_hash));
            assert_eq!(anchor.trust, Trust::PeerReported);
            (anchor.at, peer_hash)
        };

        let reader_state = state.clone();
        let reader = async move { read_state_snapshot(&reader_state).await };
        let responder_state = state.clone();
        let responder = async move {
            let first = reserve_snapshot_read(&responder_state).await;
            assert_eq!(first.block, at);
            assert_eq!((first.start, first.end), (entropy_key, entropy_key));
            responder_state
                .lock()
                .await
                .reads
                .received(
                    0,
                    &StateResponse {
                        nodes: nodes.clone(),
                        entries: vec![(entropy_key, entropy_bytes)],
                    },
                )
                .unwrap();

            let second = reserve_snapshot_read(&responder_state).await;
            assert_eq!(second.block, at);
            assert_eq!((second.start, second.end), (timeslot_key, timeslot_key));
            responder_state
                .lock()
                .await
                .reads
                .received(
                    0,
                    &StateResponse {
                        nodes,
                        entries: vec![(timeslot_key, timeslot_bytes)],
                    },
                )
                .unwrap();
        };

        let (snapshot, ()) = future::zip(reader, responder).await;
        let snapshot = snapshot.unwrap();
        assert_eq!(snapshot.block, at);
        assert_eq!(snapshot.state_root, root);
        assert_eq!(snapshot.proof_header, proof_header);
        assert_eq!(snapshot.trust, Trust::PeerReported);
        assert_eq!(snapshot.entropy, entropy);
        assert_eq!(snapshot.timeslot, timeslot);
    });
}

#[test]
fn static_snapshot_requires_a_peer_header_anchor() {
    smol::block_on(async {
        let state = Arc::new(async_lock::Mutex::new(root_state()));
        assert_eq!(
            read_state_snapshot(&state).await,
            Err(StateSnapshotError::NoPeerAnchor)
        );
    });
}

#[test]
fn static_snapshot_distinguishes_a_ce129_failure_from_a_missing_anchor() {
    smol::block_on(async {
        let state = Arc::new(async_lock::Mutex::new(root_state()));
        {
            let mut s = state.lock().await;
            let params = s.params.clone();
            let parent = s.tree.best().clone();
            let mut peer_header = Header::decode(&params, parent.encoded()).unwrap();
            peer_header.parent = parent.hash();
            peer_header.slot = parent.slot() + 1;
            peer_header.prior_state_root = [0x9a; 32];
            s.retain_peer_state_anchor(&peer_header);
            // One scripted peer declines the first CE129 request.
            s.reads = StateReads::new(1);
        }

        let reader_state = state.clone();
        let reader = async move { read_state_snapshot(&reader_state).await };
        let responder_state = state.clone();
        let responder = async move {
            let _ = reserve_snapshot_read(&responder_state).await;
            responder_state.lock().await.reads.release(0, false);
        };
        let (snapshot, ()) = future::zip(reader, responder).await;
        assert_eq!(snapshot, Err(StateSnapshotError::StateReadUnavailable));
    });
}

#[test]
fn peer_header_anchor_keeps_the_highest_seen_slot() {
    let mut state = root_state();
    let params = state.params.clone();
    let template = state.tree.best().encoded().to_vec();

    let mut older = Header::decode(&params, &template).unwrap();
    older.parent = [0x41; 32];
    older.prior_state_root = [0x42; 32];
    older.slot = 1;
    state.retain_peer_state_anchor(&older);

    let mut newest = Header::decode(&params, &template).unwrap();
    newest.parent = [0x51; 32];
    newest.prior_state_root = [0x52; 32];
    newest.slot = 2;
    let newest_hash = newest.hash(&params);
    state.retain_peer_state_anchor(&newest);
    // A delayed CE 128/announcement header cannot roll the state query back.
    state.retain_peer_state_anchor(&older);

    let key = trie::state_key(6);
    let read = state
        .peer_reported_read(key, key, STATE_READ_BYTES)
        .unwrap();
    assert_eq!(read.at, newest.parent);
    assert_eq!(read.root, newest.prior_state_root);
    assert_eq!(read.root_header, Some(newest_hash));
    assert_eq!(read.request.block, newest.parent);
    assert_eq!(read.trust, Trust::PeerReported);
}

#[test]
fn ce129_diagnostic_uses_supplied_block_and_exact_singleton_c6_range() {
    smol::block_on(async {
        let state = Arc::new(async_lock::Mutex::new(root_state()));
        let input = {
            let mut state = state.lock().await;
            state.reads = StateReads::new(1);
            [0x61; 32]
        };
        let value = vec![0xc6, 0x12, 0x9a];
        let reader_state = state.clone();
        let reader = async move { read_ce129_diagnostic(&reader_state, input, 6).await };
        let responder_state = state.clone();
        let response_value = value.clone();
        let responder = async move {
            let request = reserve_snapshot_read(&responder_state).await;
            let key = trie::state_key(6);
            assert_eq!(request.block, input);
            assert_eq!(request.start, key);
            assert_eq!(request.end, key);
            assert_eq!(request.start.len(), 31);
            assert_eq!(request.start[0], 6);
            assert_eq!(&request.start[1..], &[0; 30]);
            assert_eq!(request.max_size, STATE_READ_BYTES);
            responder_state
                .lock()
                .await
                .reads
                .received(
                    0,
                    &StateResponse {
                        nodes: Vec::new(),
                        entries: vec![(key, response_value)],
                    },
                )
                .unwrap();
        };

        let (diagnostic, ()) = future::zip(reader, responder).await;
        let diagnostic = diagnostic.unwrap();
        assert_eq!(diagnostic.key, 6);
        assert_eq!(diagnostic.block, input);
        assert_eq!(diagnostic.value, value);
    });
}

#[test]
fn ce129_diagnostic_accepts_all_fixed_appendix_c_keys_and_rejects_outer_bounds() {
    smol::block_on(async {
        for key_index in 1u8..=16 {
            let state = Arc::new(async_lock::Mutex::new(root_state()));
            let input = [key_index; 32];
            let value = vec![key_index, 0x12, 0x9a];
            {
                state.lock().await.reads = StateReads::new(1);
            }

            let reader_state = state.clone();
            let reader =
                async move { read_ce129_diagnostic(&reader_state, input, key_index).await };
            let responder_state = state.clone();
            let response_value = value.clone();
            let responder = async move {
                let request = reserve_snapshot_read(&responder_state).await;
                let key = trie::state_key(key_index);
                assert_eq!(request.block, input);
                assert_eq!(request.start, key);
                assert_eq!(request.end, key);
                responder_state
                    .lock()
                    .await
                    .reads
                    .received(
                        0,
                        &StateResponse {
                            nodes: Vec::new(),
                            entries: vec![(key, response_value)],
                        },
                    )
                    .unwrap();
            };

            let (diagnostic, ()) = future::zip(reader, responder).await;
            let diagnostic = diagnostic.unwrap();
            assert_eq!(diagnostic.key, key_index);
            assert_eq!(diagnostic.block, input);
            assert_eq!(diagnostic.value, value);
        }

        let state = Arc::new(async_lock::Mutex::new(root_state()));
        for key_index in [0, 17] {
            assert!(matches!(
                read_ce129_diagnostic(&state, [0x71; 32], key_index).await,
                Err(DiagnosticError::UnsupportedStateKey)
            ));
        }
    });
}

#[test]
fn ce129_diagnostic_reports_shared_slot_contention_as_busy() {
    smol::block_on(async {
        let state = Arc::new(async_lock::Mutex::new(root_state()));
        let occupied = {
            let mut state = state.lock().await;
            state.reads = StateReads::new(1);
            let key = trie::state_key(11);
            state
                .reads
                .start_peer_attested(PeerAttestedStateRead {
                    block: [0x71; 32],
                    slot: 0,
                    source: PeerAttestationSource::UserSupplied,
                    request: StateRequest {
                        block: [0x71; 32],
                        start: key,
                        end: key,
                        max_size: STATE_READ_BYTES,
                    },
                })
                .unwrap()
        };

        assert!(matches!(
            read_ce129_diagnostic(&state, [0x72; 32], 11).await,
            Err(DiagnosticError::StateReadBusy)
        ));
        drop(occupied);
    });
}

#[test]
fn peer_state_reads_prefer_live_and_bound_the_retained_fallback() {
    let mut state = root_state();
    let params = state.params.clone();
    let template = state.tree.best().encoded().to_vec();
    let key = trie::state_key(6);

    let mut served = Header::decode(&params, &template).unwrap();
    served.parent = [0x31; 32];
    served.prior_state_root = [0x32; 32];
    served.slot = 900;
    let served_hash = served.hash(&params);
    state.retain_peer_served_state_anchor(&served);

    let mut live = Header::decode(&params, &template).unwrap();
    live.parent = [0x41; 32];
    live.prior_state_root = [0x42; 32];
    live.slot = 901;
    let live_hash = live.hash(&params);
    state.retain_peer_state_anchor(&live);

    let reads = state.peer_reported_reads(key, key, STATE_READ_BYTES);
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[0].root_header, Some(live_hash));
    assert_eq!(reads[0].at, live.parent);
    assert_eq!(reads[1].root_header, Some(served_hash));
    assert_eq!(reads[1].at, served.parent);

    // CE129 serves the posterior state described by the announcing header's
    // `prior_state_root`, so the raw peer-attested path must name its parent
    // rather than the announcing child hash.
    let raw_reads = state.peer_attested_reads(key, key, STATE_READ_BYTES);
    assert_eq!(raw_reads.len(), 2);
    assert_eq!(raw_reads[0].block, live.parent);
    assert_eq!(raw_reads[0].source, PeerAttestationSource::AnnouncedHead);
    assert_eq!(raw_reads[1].block, served_hash);
    assert_eq!(
        raw_reads[1].source,
        PeerAttestationSource::AdvertisedAvailability
    );

    let mut stale_live = Header::decode(&params, &template).unwrap();
    stale_live.parent = [0x51; 32];
    stale_live.prior_state_root = [0x52; 32];
    stale_live.slot = 1_029; // 129 slots past the peer-served header.
    state.retain_peer_state_anchor(&stale_live);
    let reads = state.peer_reported_reads(key, key, STATE_READ_BYTES);
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].root_header, Some(stale_live.hash(&params)));
}

#[test]
fn state_reads_provenance_retry_and_transient() {
    smol::block_on(async {
        for trust in [Trust::Finalized, Trust::Authenticated, Trust::PeerReported] {
            let mut reads = StateReads::default();
            let key = trie::state_key(8);
            let mut node = [0; 64];
            node[0] = 0x81;
            node[1..32].copy_from_slice(&key);
            node[32] = 7;
            let root = smoldot::jam::crypto::blake2b_256(&node);
            let read = StateRead {
                root_header: Some([3; 32]),
                at: [9; 32],
                root,
                trust,
                request: StateRequest {
                    block: [9; 32],
                    start: key,
                    end: key,
                    max_size: 4000,
                },
            };
            let result = reads.start(read.clone()).unwrap();
            assert!(reads.start(read.clone()).is_err());
            assert!(reads.reserve(0).is_some());
            assert!(reads.reserve(1).is_none());
            reads.release(0, true);
            assert!(reads.reserve(0).is_some());
            let bad = StateResponse {
                nodes: vec![node],
                entries: vec![(key, vec![8])],
            };
            assert!(reads.received(0, &bad).is_err());
            assert!(reads.reserve(0).is_none());
            assert!(reads.reserve(1).is_some());
            let good = StateResponse {
                nodes: vec![node],
                entries: vec![(key, vec![7])],
            };
            reads.received(1, &good).unwrap();
            let result = result.await.unwrap().unwrap();
            assert_eq!(result.root_header, read.root_header);
            assert_eq!(
                (result.at, result.root, result.trust),
                (read.at, root, trust)
            );
            assert_eq!(result.range.entries, good.entries);
        }
        let mut reads = StateReads::default();
        let req = StateRequest {
            block: [9; 32],
            start: [0; 31],
            end: [0; 31],
            max_size: 1,
        };
        let _rx = reads
            .start(StateRead {
                root_header: None,
                at: req.block,
                root: [0; 32],
                trust: Trust::Finalized,
                request: req,
            })
            .unwrap();
        assert!(reads.reserve(0).is_some());
        reads.release(0, false); // NoData: another peer, not the refusing peer.
        assert!(reads.reserve(0).is_none());
        assert!(reads.reserve(1).is_some());
        assert_eq!(classify_reset(Some(6)), net::RequestError::NoData);
        assert_eq!(classify_reset(Some(3)), net::RequestError::Transient);
        assert_eq!(classify_reset(Some(1)), net::RequestError::Rejected);
        assert_eq!(classify_reset(None), net::RequestError::ResetWithoutCode);
    });
}

#[test]
fn services_reads_check_range_shape_and_accept_empty_exact_responses() {
    smol::block_on(async {
        let mut reads = StateReads::new(1);
        let request = StateRequest {
            block: [0x44; 32],
            start: [0x11; 31],
            end: [0x22; 31],
            max_size: 128,
        };
        assert!(matches!(
            reads.start_services(StateRequest {
                start: request.end,
                end: request.start,
                ..request.clone()
            }),
            Err(net::Error::InvalidRequest)
        ));
        for (entries, valid) in [
            (vec![(request.start, vec![1]), (request.end, vec![2])], true),
            (vec![(request.end, vec![]), (request.start, vec![])], false),
            (
                vec![(request.start, vec![]), (request.start, vec![])],
                false,
            ),
            (vec![([0; 31], vec![])], false),
            (vec![(request.start, vec![0; 100])], false),
        ] {
            let rx = reads.start_services(request.clone()).unwrap();
            assert_eq!(reads.reserve(0).as_ref(), Some(&request));
            assert!(matches!(
                reads.start_services(request.clone()),
                Err(net::Error::Limit)
            ));
            let response = StateResponse {
                nodes: vec![],
                entries,
            };
            reads.received(0, &response).unwrap();
            let result = rx.await.unwrap();
            if valid {
                let range = result.unwrap();
                assert_eq!(range.block, request.block);
                assert_eq!(range.entries, response.entries);
            } else {
                assert!(matches!(result, Err(StateReadError::Malformed)));
            }
        }
        let exact = StateRequest {
            end: request.start,
            ..request
        };
        let rx = reads.start_services(exact.clone()).unwrap();
        assert_eq!(reads.reserve(0).as_ref(), Some(&exact));
        reads
            .received(
                0,
                &StateResponse {
                    nodes: vec![],
                    entries: vec![],
                },
            )
            .unwrap();
        assert!(rx.await.unwrap().unwrap().entries.is_empty());
    });
}

#[test]
fn peer_attested_read_accepts_one_exact_value_without_a_trie_proof() {
    smol::block_on(async {
        let mut reads = StateReads::new(1);
        let key = trie::state_key(11);
        let read = PeerAttestedStateRead {
            block: [0x9a; 32],
            slot: 9_998_628,
            source: PeerAttestationSource::AnnouncedHead,
            request: StateRequest {
                block: [0x9a; 32],
                start: key,
                end: key,
                max_size: 800_000,
            },
        };
        let rx = reads.start_peer_attested(read.clone()).unwrap();
        assert_eq!(reads.reserve(0), Some(read.request.clone()));
        assert_eq!(read.request.start.len(), 31);
        assert_eq!(read.request.start[0], 11);
        assert_eq!(&read.request.start[1..], &[0; 30]);
        assert_eq!(read.request.start, read.request.end);
        // No nodes and no matching root: the test would fail on the verified
        // path, but this explicit route only accepts one exact decoded entry.
        let request_wire = vec![129, 98, 0, 0, 0];
        let response_wire = vec![0, 0, 0, 0, 0, 0, 0, 0];
        reads
            .received_with_wire(
                0,
                &StateResponse {
                    nodes: Vec::new(),
                    entries: vec![(key, 9_998_628u32.to_le_bytes().to_vec())],
                },
                request_wire.clone(),
                response_wire.clone(),
            )
            .unwrap();
        let result = rx.await.unwrap().unwrap();
        assert_eq!(result.block, read.block);
        assert_eq!(result.slot, read.slot);
        assert_eq!(result.source, PeerAttestationSource::AnnouncedHead);
        assert_eq!(result.value, 9_998_628u32.to_le_bytes().to_vec());
        assert_eq!(result.request_wire, request_wire);
        assert_eq!(result.response_wire, response_wire);
    });
}

#[test]
fn state_read_exhaustion_frees_slot() {
    smol::block_on(async {
        for peers in 0..=2 {
            let mut reads = StateReads::new(peers);
            let read = StateRead {
                at: [0; 32],
                root: [0; 32],
                trust: Trust::Finalized,
                root_header: None,
                request: StateRequest {
                    block: [0; 32],
                    start: [0; 31],
                    end: [0; 31],
                    max_size: 1,
                },
            };
            let rx = reads.start(read.clone()).unwrap();
            for peer in 0..peers {
                assert!(reads.reserve(peer).is_some());
                reads.release(peer, false);
            }
            assert_eq!(rx.await.unwrap().unwrap_err(), StateReadError::Unavailable);
            assert!(reads.start(read).is_ok());
        }
    });
}

/// How the first peer fails a state read.
#[derive(Clone, Copy, PartialEq)]
enum ReadFailure {
    /// The proof does not match the root.
    BadProof,
    NoData,
    Transient,
    /// A reset without a code, as Firefox reports every reset.
    ResetWithoutCode,
    /// The stream never opens, so the opening deadline fires first.
    OpeningDeadline,
}

#[test]
fn state_read_scripted_driver_retries_proof_nodata_and_transient() {
    smol::block_on(async {
        use ReadFailure::*;
        for failure in [
            BadProof,
            NoData,
            Transient,
            ResetWithoutCode,
            OpeningDeadline,
        ] {
            let state = Arc::new(async_lock::Mutex::new(root_state()));
            let params = state.lock().await.params.clone();
            let genesis = Final {
                hash: state.lock().await.tree.finalized().hash(),
                slot: 0,
            };
            let platform = platform(Control {
                handshake: handshake_frame(genesis, vec![]),
                supported: true,
                ..Control::default()
            });
            let key = trie::state_key(8);
            let value = vec![7; 336 * 6 + 2];
            let (root, good) = active_set_trie(&value);
            let mut bad = good.clone();
            *bad.last_mut().unwrap() ^= 1;
            let first = match failure {
                BadProof => Ok(bad),
                NoData => Err(Reset(Some(6), "no state")),
                ResetWithoutCode => Err(Reset(None, "Error in input stream")),
                _ => Err(Reset(Some(3), "busy")),
            };
            {
                let mut c = platform.0.lock().unwrap();
                c.io.stall_outbound = failure == OpeningDeadline;
                c.io.state_responses = if failure == OpeningDeadline {
                    [Ok(good)].into()
                } else {
                    [first, Ok(good)].into()
                };
            }
            // Authenticate two scripted headers, finalize the first with a real
            // signature, and read its state against the second's prior root.
            let read = {
                let (keys, public) = grandpa_key(42).await;
                let mut s = state.lock().await;
                assert!(s.finalized_read(key, key, 4000).is_none());
                s.authorities =
                    AuthoritySet::from_checkpoint(&params, 0, vec![public; 6], vec![public; 6])
                        .unwrap();
                let mut header = Header::decode(&params, s.tree.finalized().encoded()).unwrap();
                let mut target = None;
                for slot in 1..=2 {
                    let parent = s.tree.best().clone();
                    header.parent = parent.hash();
                    header.slot = slot;
                    header.prior_state_root = root;
                    target.get_or_insert(final_of(&params, &header));
                    let verified = assume_verified(&params, &header, parent.post_state().clone());
                    s.tree.insert_verified(verified).unwrap();
                }
                let target = target.unwrap();
                let commit = (target.clone(), root);
                let signer = (&keys, public);
                let proof = single_vote_justification(signer, (1, 0), commit, &[], &params).await;
                s.finalize(target.hash, &proof).unwrap();
                let read = s.finalized_read(key, key, 4000).unwrap();
                assert_eq!((read.at, read.root), (target.hash, root));
                assert_eq!(read.root_header, Some(s.tree.best().hash()));
                read
            };
            let rx = state.lock().await.reads.start(read.clone()).unwrap();
            // Run the failing peer first. NoData leaves the connection alive, so
            // end that turn as soon as it releases the shared reservation.
            let released = async {
                let mut shifted = false;
                loop {
                    let owner = state.lock().await.reads.owner;
                    if failure == OpeningDeadline {
                        if owner.is_some() && !shifted {
                            platform.0.lock().unwrap().clock_shift = Duration::from_secs(21);
                            shifted = true;
                        }
                        if shifted && owner.is_none() {
                            break;
                        }
                    } else if !platform.0.lock().unwrap().io.state_requests.is_empty()
                        && owner.is_none()
                    {
                        break;
                    }
                    future::yield_now().await;
                }
            };
            let (mut fetch, mut probe) = (FetchSize::default(), None);
            let connection = fake_connection(&platform);
            let driver = drive(
                &platform,
                "state-test",
                &params,
                0,
                &state,
                connection,
                (&mut fetch, &mut probe),
            );
            future::or(driver, released).await;
            // The teardown cleanup of `peer_loop`; also covers an opening
            // deadline firing before the queued read's deadline.
            state.lock().await.reads.release(0, false);
            platform.0.lock().unwrap().io.stall_outbound = false;
            let peer = if failure == Transient { 0 } else { 1 };
            if failure != Transient {
                assert!(state.lock().await.reads.reserve(0).is_none());
            }
            let (mut fetch, mut probe) = (FetchSize::default(), None);
            let connection = fake_connection(&platform);
            let driver = drive(
                &platform,
                "state-test",
                &params,
                peer,
                &state,
                connection,
                (&mut fetch, &mut probe),
            );
            let result = while_driving(10, "state read", driver, async {
                rx.await.unwrap().unwrap()
            })
            .await;
            assert_eq!(
                (result.at, result.root, result.trust),
                (read.at, read.root, read.trust)
            );
            assert_eq!(result.range.entries, vec![(key, value)]);
            assert_eq!(result.root_header, read.root_header);
            let reads = if failure == OpeningDeadline { 1 } else { 2 };
            assert_eq!(
                platform.0.lock().unwrap().io.state_requests,
                vec![read.request.encode().to_vec(); reads]
            );
        }
    });
}

/// A reset without a code fails a state read like `NoData`, but three in a
/// row end the connection; a response in between starts the count again.
#[test]
fn three_resets_without_code_in_a_row_end_the_connection() {
    smol::block_on(async {
        let mut state = root_state();
        // One peer, so each failed read ends at once and the next can start.
        state.reads = StateReads::new(1);
        let genesis = Final {
            hash: state.tree.finalized().hash(),
            slot: 0,
        };
        let params = state.params.clone();
        let state = Arc::new(async_lock::Mutex::new(state));
        let platform = platform(Control {
            handshake: handshake_frame(genesis, vec![]),
            supported: true,
            ..Control::default()
        });
        let key = trie::state_key(8);
        let (root, good) = active_set_trie(&[7; 336 * 6 + 2]);
        let codeless = || Err(Reset(None, "Error in input stream"));
        let responses = [
            codeless(),
            codeless(),
            Ok(good),
            codeless(),
            codeless(),
            codeless(),
        ];
        platform.0.lock().unwrap().io.state_responses = responses.into();
        let read = StateRead {
            at: [9; 32],
            root,
            trust: Trust::Finalized,
            root_header: None,
            request: StateRequest {
                block: [9; 32],
                start: key,
                end: key,
                max_size: 4000,
            },
        };
        let mut answered = Vec::new();
        let reads = async {
            for _ in 0..6 {
                let rx = state.lock().await.reads.start(read.clone()).unwrap();
                answered.push(rx.await.unwrap().is_ok());
            }
            future::pending().await
        };
        let budget = (&mut FetchSize::default(), &mut None);
        let connection = fake_connection(&platform);
        let driver = drive_connection(
            &platform,
            "codeless",
            &params,
            (0, None),
            &state,
            connection,
            budget,
        );
        let end = within(10, "resets without a code", future::or(driver, reads)).await;
        assert_eq!(end.as_str(), "resets-without-code");
        // The third reset in a row fails its read before the connection ends.
        assert_eq!(answered[..5], [false, false, true, false, false]);
        assert_eq!(platform.0.lock().unwrap().io.state_requests.len(), 6);
    });
}
