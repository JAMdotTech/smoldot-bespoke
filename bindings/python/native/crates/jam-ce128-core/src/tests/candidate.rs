use super::*;

#[test]
fn oversized_response_is_a_framing_failure() {
    assert!(matches!(
        request_error(RequestError::ResponseTooLarge),
        Ce128Error::Framing(_)
    ));
}

#[test]
fn short_directional_ranges_return_original_header_spans_after_fin() {
    let params = captured_params();
    let older = range_test_block([0x42; HASH_BYTES], 11);
    let newer = range_test_block(older.header.hash(&params), 12);
    for (direction_byte, start, blocks) in [
        (0, older.header.parent, [&older, &newer]),
        (1, newer.header.hash(&params), [&newer, &older]),
    ] {
        let mut driver = up0_ready_driver(handshake());
        let id = if direction_byte == 0 {
            driver
                .protocol
                .request_raw_blocks_ascending_exclusive(start, 3)
        } else {
            driver.protocol.request_raw_blocks(start, 3)
        }
        .unwrap();
        let kind = driver.protocol.desired_outgoing_substreams().unwrap();
        driver.protocol.substream_opened(2, kind).unwrap();
        let (request, fin) = drain(&mut driver.protocol, 2);
        assert!(fin);
        assert_eq!(&request[..5], &[128, 37, 0, 0, 0]);
        assert_eq!(&request[5..37], &start);
        assert_eq!(&request[37..], &[direction_byte, 3, 0, 0, 0]);

        let payloads = blocks.map(|block| block.encode(&params));
        let wire = frame(&payloads.concat());
        for fragment in wire.chunks(7) {
            assert!(driver.feed_raw(2, fragment, false).unwrap().is_none());
        }
        let Some(super::super::RawCe128Response::Headers {
            request_id,
            headers,
        }) = driver.feed_raw(2, &[], true).unwrap()
        else {
            panic!("expected a two-block range after FIN");
        };
        assert_eq!(request_id, id);
        assert_eq!(headers.len(), 2);
        for ((header, payload), block) in headers.iter().zip(payloads.iter()).zip(blocks) {
            assert_eq!(header.encoded, payload[..payload.len() - block.body.len()]);
            assert_eq!(header.hash, block.header.hash(&params));
        }
    }
}

// Serve the recorded state exchange over a local authenticated QUIC connection. The client
// sees exactly the same UP0 receipt and CE129 bytes for both supplied posterior roots.
#[test]
fn captured_ce129_verifies_only_the_correct_root_and_keeps_up0_on_failure() {
    let capture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../../../lib/src/jam/trie/fixtures/polkajam-ce129.json"
    ))
    .unwrap();
    let exchange = capture["exchanges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|exchange| exchange["name"] == "early-stop")
        .unwrap();
    let bytes = |name: &str| decode_hex(exchange[name].as_str().unwrap());
    let request = VerifiedStateRequest {
        block: bytes("block").try_into().unwrap(),
        start: bytes("start").try_into().unwrap(),
        end: bytes("end").try_into().unwrap(),
        max_size: exchange["max_size"].as_u64().unwrap().try_into().unwrap(),
        posterior_state_root: bytes("root").try_into().unwrap(),
    };
    let expected_key = decode_hex(exchange["expected_keys"][0].as_str().unwrap());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        install_rustls_provider();
        let (certificate, private_key) = generate_ephemeral_local_identity().unwrap();
        let (_, parsed) = parse_x509_certificate(&certificate).unwrap();
        let public_key: Hash = parsed
            .public_key()
            .subject_public_key
            .data
            .as_ref()
            .try_into()
            .unwrap();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone().into()],
                PrivatePkcs8KeyDer::from(private_key).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![jamnp_s_alpn(&[0; HASH_BYTES]).into_bytes()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let endpoint = Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let config = ClientConfig::new(
            &endpoint.local_addr().unwrap().to_string(),
            [0; HASH_BYTES],
            1,
            public_key,
            None,
            None,
            None,
            [0; HASH_BYTES],
            0,
            captured_protocol_parameters(),
            8192,
            1,
        )
        .unwrap();
        let request_wire = [[129].as_slice(), &bytes("request_frame_hex")].concat();
        let response_wire = bytes("response_frame_hex");
        let receipt_wire = frame(&handshake().encode());
        let peer_receipt = receipt_wire.clone();
        let peer = tokio::spawn(async move {
            for kind in [129, 129, 128] {
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                let (mut up_sender, mut up_receiver) = connection.accept_bi().await.unwrap();
                let mut prefix = [0; 5];
                up_receiver.read_exact(&mut prefix).await.unwrap();
                assert_eq!(prefix[0], 0);
                let local_size = u32::from_le_bytes(prefix[1..].try_into().unwrap());
                assert!(local_size <= 4096);
                up_receiver
                    .read_exact(&mut vec![0; local_size as usize])
                    .await
                    .unwrap();
                up_sender.write_all(&peer_receipt).await.unwrap();
                let (mut sender, mut receiver) = connection.accept_bi().await.unwrap();
                let received = receiver.read_to_end(128).await.unwrap();
                if kind == 129 {
                    assert_eq!(received, request_wire);
                    sender.write_all(&response_wire).await.unwrap();
                } else {
                    assert_eq!(received[0], kind);
                    assert_eq!(&received[5..37], &handshake().final_.hash);
                    // Finish the CE128 range stream before the response's frame prefix.
                }
                sender.finish().unwrap();
                connection.closed().await;
            }
        });
        for corrupt_root in [false, true] {
            let mut query = request.clone();
            if corrupt_root {
                query.posterior_state_root[0] ^= 1;
            }
            let outcome = observe_up0_and_fetch_verified_state_ranges(
                &config,
                &[query],
                Duration::from_secs(10),
                CancellationToken::new(),
            )
            .await
            .unwrap();
            let anchor = match (corrupt_root, outcome) {
                (false, Up0AndStateRangesOutcome::Complete { anchor, responses }) => {
                    assert_eq!(responses.len(), 1);
                    assert_eq!(responses[0].request, request);
                    assert_eq!(responses[0].entries.len(), 1);
                    assert_eq!(responses[0].entries[0].0.as_slice(), expected_key);
                    assert_eq!(responses[0].complete_to.as_slice(), bytes("complete_to"));
                    anchor
                }
                (
                    true,
                    Up0AndStateRangesOutcome::FetchFailed {
                        anchor,
                        error: Ce128Error::Framing(message),
                    },
                ) => {
                    assert!(message.contains("CE129 state proof failed"), "{message}");
                    anchor
                }
                _ => panic!("unexpected CE129 proof outcome for corrupt_root={corrupt_root}"),
            };
            assert_eq!(anchor.handshake_wire, receipt_wire);
            assert_eq!(anchor.peer_certificate_der, certificate);
            assert_eq!(anchor.peer_public_key, public_key);
            assert_eq!(anchor.peer_finalized_hash, handshake().final_.hash);
        }
        let outcome = observe_up0_and_fetch_descending_blocks_raw(
            &config,
            None,
            2,
            Duration::from_secs(10),
            CancellationToken::new(),
        )
        .await
        .unwrap();
        let Up0AndBlocksOutcome::FetchFailed {
            anchor,
            error: Ce128Error::Framing(_),
        } = outcome
        else {
            panic!("expected a retained receipt after premature CE128 FIN");
        };
        assert_eq!(anchor.handshake_wire, receipt_wire);
        assert_eq!(anchor.peer_certificate_der, certificate);
        tokio::time::timeout(Duration::from_secs(10), peer)
            .await
            .unwrap()
            .unwrap();
    });
}
