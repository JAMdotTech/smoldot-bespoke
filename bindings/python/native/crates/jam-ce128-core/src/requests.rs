//! One authenticated peer request, keeping the caller's wire fields independent
//! of the connection's timeout and local resource budgets.

use super::{
    AuthenticatedUp0Session, Ce128Error, ClientConfig, await_response, event_error,
    open_authenticated_up0_session,
};
use smoldot::jam::{
    exchange::{ExchangeKind, ExchangeLimits, MAX_EXCHANGE_MESSAGES, validate_request},
    net::{Event, ProtocolError, SubstreamKind},
    requests::{advertised_tip, block_spans, empty_reason, validate_state},
    trie::{StateRequest, StateResponse},
    types::BlockRequest,
};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub use smoldot::jam::{requests::PLACEHOLDER, types::Direction};

pub enum PeerRequest {
    Blocks(BlockRequest),
    Headers(BlockRequest),
    State(StateRequest),
    Exchange { kind: u8, messages: Vec<Vec<u8>> },
}

impl ClientConfig {
    pub fn exchange_limits(&self) -> ExchangeLimits {
        ExchangeLimits {
            max_bytes: self.max_response_bytes,
            max_messages: MAX_EXCHANGE_MESSAGES,
        }
    }
}

impl PeerRequest {
    pub fn outbound(
        config: &ClientConfig,
        kind: u8,
        messages: Vec<Vec<u8>>,
    ) -> Result<Self, Ce128Error> {
        let invalid = |e| Ce128Error::Configuration(format!("invalid CE{kind} request: {e:?}"));
        let protocol = ExchangeKind::new(kind).map_err(invalid)?;
        validate_request(
            &config.params()?,
            protocol,
            &messages,
            config.exchange_limits(),
        )
        .map_err(invalid)?;
        Ok(Self::Exchange { kind, messages })
    }

    pub fn range(
        hash: super::Hash,
        direction: u8,
        maximum: u32,
        headers: bool,
    ) -> Result<Self, Ce128Error> {
        let direction = match direction {
            0 => Direction::AscendingExclusive,
            1 => Direction::DescendingInclusive,
            _ => return Err(Ce128Error::Configuration("direction must be 0 or 1".into())),
        };
        let request = BlockRequest {
            hash,
            direction,
            max_blocks: maximum,
        };
        Ok(if headers {
            Self::Headers(request)
        } else {
            Self::Blocks(request)
        })
    }

    pub fn state(
        block: super::Hash,
        start: super::StateKey,
        end: super::StateKey,
        max_size: u32,
    ) -> Result<Self, Ce128Error> {
        if start > end {
            return Err(Ce128Error::Configuration(
                "start_key must not sort after end_key".into(),
            ));
        }
        Ok(Self::State(StateRequest {
            block,
            start,
            end,
            max_size,
        }))
    }
}

pub enum PeerResponse {
    Exchange(Vec<Vec<u8>>),
    Range {
        payload: Vec<u8>,
        items: Vec<Vec<u8>>,
        empty_reason: Option<&'static str>,
    },
    State {
        messages: (Vec<u8>, Vec<u8>),
        decoded: StateResponse,
    },
}

/// Return one LE32-length-prefixed message and any remaining bytes.
fn frame(bytes: &[u8]) -> Result<(&[u8], &[u8]), Ce128Error> {
    let (length, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| Ce128Error::Framing("incomplete frame length".into()))?;
    rest.split_at_checked(u32::from_le_bytes(*length) as usize)
        .ok_or_else(|| Ce128Error::Framing("incomplete frame payload".into()))
}

fn protocol_error(error: ProtocolError) -> Ce128Error {
    Ce128Error::Framing(format!("JAM response: {error:?}"))
}

pub async fn exchange(
    config: &ClientConfig,
    request: PeerRequest,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<PeerResponse, Ce128Error> {
    let operation = async {
        let mut session = open_authenticated_up0_session(config).await?;
        let result = exchange_in_session(config, &mut session, request).await;
        session.connection.close(0u32.into(), b"request complete");
        session.endpoint.wait_idle().await;
        result
    };
    match cancellation
        .run_until_cancelled(tokio::time::timeout(timeout, operation))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Err(_)) => Err(Ce128Error::Timeout),
        Some(Ok(result)) => result,
    }
}

async fn exchange_in_session(
    config: &ClientConfig,
    session: &mut AuthenticatedUp0Session,
    mut request: PeerRequest,
) -> Result<PeerResponse, Ce128Error> {
    let driver = &mut session.driver;
    let exchange_label;
    let (id, label) = match &mut request {
        PeerRequest::Exchange { kind, messages } => {
            exchange_label = format!("CE{kind}");
            (
                driver
                    .protocol
                    .request_exchange(*kind, std::mem::take(messages)),
                exchange_label.as_str(),
            )
        }
        PeerRequest::Blocks(range) | PeerRequest::Headers(range) => (
            driver.protocol.request_diagnostic_blocks(range.clone()),
            "CE128",
        ),
        PeerRequest::State(state) => (driver.protocol.request_exact_state(state.clone()), "CE129"),
    };
    let id =
        id.map_err(|error| Ce128Error::Configuration(format!("cannot queue {label}: {error:?}")))?;
    let (stream_id, kind, mut sender, mut receiver) = driver.open_next(&session.connection).await?;
    let expected = match request {
        PeerRequest::Exchange { kind, .. } => SubstreamKind::Exchange {
            request_id: id,
            kind,
        },
        PeerRequest::State(_) => SubstreamKind::Ce129 { request_id: id },
        _ => SubstreamKind::Ce128 { request_id: id },
    };
    if kind != expected {
        return Err(Ce128Error::Framing(format!("wrong stream for {label}")));
    }
    driver.flush(stream_id, &mut sender).await?;
    let event =
        await_response(driver, &session.connection, stream_id, &mut receiver, label).await?;
    match (request, event) {
        (
            PeerRequest::Exchange { kind, .. },
            Event::ExchangeResponse {
                request_id,
                kind: received,
                messages,
            },
        ) if request_id == id && kind == received => Ok(PeerResponse::Exchange(messages)),
        (
            request @ (PeerRequest::Blocks(_) | PeerRequest::Headers(_)),
            Event::DiagnosticBlockResponse {
                request_id,
                blocks,
                response_wire,
                ..
            },
        ) if request_id == id => {
            drop(blocks.map_err(protocol_error)?);
            let (payload, rest) = frame(&response_wire)?;
            if !rest.is_empty() {
                return Err(Ce128Error::Framing("trailing CE128 response".into()));
            }
            let headers = matches!(request, PeerRequest::Headers(_));
            let range = match &request {
                PeerRequest::Blocks(r) | PeerRequest::Headers(r) => r,
                _ => unreachable!(),
            };
            let spans = block_spans(&config.params()?, range, payload, config.max_response_bytes)
                .map_err(protocol_error)?;
            let known = advertised_tip(
                &range.hash,
                Some(&session.anchor.peer_finalized_hash),
                &session.peer_leaves,
            );
            let reason = empty_reason(range, spans.len(), known);
            let items: Vec<Vec<u8>> = spans
                .into_iter()
                .map(|span| {
                    if headers {
                        span.header.to_vec()
                    } else {
                        span.block.to_vec()
                    }
                })
                .collect();
            let payload = if headers {
                items.concat()
            } else {
                payload.to_vec()
            };
            Ok(PeerResponse::Range {
                payload,
                items,
                empty_reason: reason,
            })
        }
        (
            PeerRequest::State(state),
            Event::DiagnosticStateResponse {
                request_id,
                response,
                response_wire,
                ..
            },
        ) if request_id == id => {
            let decoded = response.map_err(protocol_error)?;
            let (nodes, rest) = frame(&response_wire)?;
            let (entries, rest) = frame(rest)?;
            if !rest.is_empty() {
                return Err(Ce128Error::Framing("trailing CE129 response".into()));
            }
            validate_state(&state, &decoded, nodes.len() + entries.len())
                .map_err(protocol_error)?;
            Ok(PeerResponse::State {
                messages: (nodes.to_vec(), entries.to_vec()),
                decoded,
            })
        }
        (_, other) => Err(event_error(other)
            .unwrap_or_else(|| Ce128Error::Framing(format!("unexpected {label} response")))),
    }
}
