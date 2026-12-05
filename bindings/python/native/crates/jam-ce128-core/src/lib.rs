//! Bounded native transport for JAMNP-S UP0 and raw CE128 exchanges.
//!
//! The successful result is the original, deframed CE128 payload.  This crate
//! preserves a complete one-block payload for compatibility and can obtain
//! bounded directional ranges of exact original header byte spans. It also
//! exposes the authenticated peer's UP0 finality assertion as an immutable
//! receipt. Callers own finality trust policy, header authentication, and
//! persistence decisions.

#![forbid(unsafe_code)]

use std::{
    future::Future,
    net::{SocketAddr, ToSocketAddrs},
    pin::Pin,
    sync::{Arc, Once},
    time::Duration,
};

use futures_util::future::{Either, select, select_all};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use smoldot::jam::{
    codec::decode_block_header_sequence,
    net::{
        Connection as SmoldotConnection, Event, Limits, RequestError, RequestId, SubstreamId,
        SubstreamKind,
    },
    params::{Params, ProtocolVersion},
    trie::{self, StateKey, StateRequest},
    types::{Direction, Final, Handshake, Header},
};
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use x509_parser::{
    extensions::GeneralName, parse_x509_certificate, prelude::FromDer, time::ASN1Time,
    x509::SubjectPublicKeyInfo,
};

pub mod requests;

pub const HASH_BYTES: usize = 32;
/// Exact byte width of a JAM fixed/static state key.
pub const STATE_KEY_BYTES: usize = 31;
/// Hard cap on exact header spans returned from one CE128 range request.
///
/// The transport already caps the entire framed payload. This independent
/// count cap prevents a tiny-block response from turning into an unbounded
/// sequence/allocation request at the FFI boundary.
pub const MAX_BLOCK_HEADERS_PER_REQUEST: u32 = 256;
/// Upper bound on the total number of one-block CE128 streams opened during
/// one authenticated QUIC session. It keeps the FFI result bounded while
/// allowing peers that rate-limit new QUIC sessions to serve a useful prefix
/// without weakening the per-block response cap.
pub const MAX_RAW_BLOCKS_PER_SESSION: usize = 32;
/// Aggregate retention limit for one raw-block session result.  Each raw
/// stream is independently limited by ``ClientConfig::max_response_bytes``;
/// this second cap prevents a collection of individually valid large bodies
/// from growing one Python FFI result without bound.
pub const MAX_RAW_BLOCK_SESSION_BYTES: usize = 64 * 1024 * 1024;
/// At most this many raw-body CE128 streams may be active after an
/// authenticated header-range discovery. The public-30 profile's 8 MiB
/// response cap therefore retains at most 32 MiB of in-flight raw response
/// bodies, in addition to the independently capped 64 MiB returned batch.
pub const MAX_CONCURRENT_RAW_BODY_STREAMS: usize = 4;
/// Separate cap for incomplete raw response frames held by the concurrent
/// body window. A profile with a larger per-response cap automatically uses a
/// narrower window rather than multiplying its memory bound.
pub const MAX_RAW_BODY_IN_FLIGHT_BYTES: usize = 32 * 1024 * 1024;
/// The diagnostic CE129 surface permits a deliberately small, finite set of
/// independent singleton/range reads on one authenticated UP0 session. The
/// public-30 fixed-state diagnostic needs exactly sixteen entries.
pub const MAX_STATE_RANGES_PER_SESSION: usize = 16;
/// CE129's vendored state-machine ceiling is one MiB. Keep a lower public
/// request cap so one peer response cannot consume that entire ceiling and so
/// the cap stays compatible with the established public-30 state probes.
pub const MAX_STATE_RESPONSE_BYTES: u32 = 800_000;
/// Aggregate decoded proof/value cap for one bounded state diagnostic session.
/// It includes the worst allowed value payload plus every permitted boundary
/// node for each range.
pub const MAX_STATE_SESSION_BYTES: usize =
    MAX_STATE_RANGES_PER_SESSION * (MAX_STATE_RESPONSE_BYTES as usize + 496 * 64);
static RUSTLS_PROVIDER: Once = Once::new();

pub type Hash = [u8; HASH_BYTES];

/// One caller-supplied CE129 range and the already authenticated posterior
/// state root against which it must verify.
///
/// The named block's header itself contains the *prior* state root. Callers
/// must therefore supply the direct child header's `prior_state_root` when
/// requesting the named block's posterior state. This type deliberately
/// makes that root explicit rather than treating a peer response as proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStateRequest {
    pub block: Hash,
    pub start: StateKey,
    pub end: StateKey,
    pub max_size: u32,
    pub posterior_state_root: Hash,
}

impl VerifiedStateRequest {
    fn wire_request(&self) -> StateRequest {
        StateRequest {
            block: self.block,
            start: self.start,
            end: self.end,
            max_size: self.max_size,
        }
    }

    pub fn validate(&self) -> Result<(), Ce128Error> {
        if self.start > self.end {
            return Err(Ce128Error::Configuration(
                "CE129 start key must not sort after end key".into(),
            ));
        }
        if self.max_size == 0 || self.max_size > MAX_STATE_RESPONSE_BYTES {
            return Err(Ce128Error::Configuration(format!(
                "CE129 max_size must be between 1 and {MAX_STATE_RESPONSE_BYTES}"
            )));
        }
        Ok(())
    }
}

/// A CE129 response whose nodes, entries, ordering, inclusion, and range
/// completeness have all been checked against `request.posterior_state_root`.
///
/// `nodes` and `entries` retain the exact decoded values emitted by Smoldot's
/// bounded CE129 decoder. The transport framing itself is intentionally not
/// reconstructed or represented as a new authoritative byte transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStateResponse {
    pub request: VerifiedStateRequest,
    pub nodes: Vec<[u8; 64]>,
    pub entries: Vec<(StateKey, Vec<u8>)>,
    pub complete_to: StateKey,
}

/// An authenticated peer's UP0 finality assertion and the direct-P2P context
/// in which it was observed.
///
/// The peer's `finalized_*` fields are an authenticated JAMNP-S source claim,
/// not a locally verified GRANDPA justification. The exact framed UP0 message
/// is retained so a collector can preserve the source evidence alongside its
/// configured peer key, optional certificate pin, and negotiated ALPN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Up0FinalityAnchor {
    pub genesis_hash: Hash,
    pub local_finalized_hash: Hash,
    pub local_finalized_slot: u32,
    pub peer_finalized_hash: Hash,
    pub peer_finalized_slot: u32,
    pub peer_leaf_count: usize,
    /// The complete remote UP0 message, including its four-byte JAMNP frame
    /// length prefix. It is not decoded/re-encoded by this transport layer.
    pub handshake_wire: Vec<u8>,
    /// Endpoint authority supplied by the selected deployment profile. This
    /// preserves a DNS hostname (and optional `quic://` scheme) if one was
    /// configured, rather than only the result of name resolution.
    pub configured_endpoint: String,
    /// Socket address actually connected by QUIC. This is retained separately
    /// from `configured_endpoint` because DNS and QUIC paths can change
    /// between collector runs.
    pub connected_endpoint: String,
    pub peer_public_key: Hash,
    pub alpn: String,
    /// The leaf certificate actually presented by the authenticated remote
    /// peer during this connection. It is not a copy of a configured pin.
    pub peer_certificate_der: Vec<u8>,
    /// Whether the connection used an explicit configured certificate pin.
    /// When false, the observed certificate was authenticated against
    /// `peer_public_key` and its required JAMNP-S DNS name instead.
    pub peer_certificate_pinned: bool,
}

impl Up0FinalityAnchor {
    pub fn peer_certificate_pinned(&self) -> bool {
        self.peer_certificate_pinned
    }
}

/// Outcome of a one-session UP0 observation and bounded CE128 request.
///
/// Once UP0 has completed, the authenticated receipt remains useful source
/// evidence even when the subsequent CE128 range/body request fails. Keeping
/// that distinction at the native boundary lets callers retain the receipt
/// before reporting the CE128 availability failure.
pub enum Up0AndBlocksOutcome {
    Complete {
        anchor: Up0FinalityAnchor,
        payloads: Vec<Vec<u8>>,
    },
    FetchFailed {
        anchor: Up0FinalityAnchor,
        error: Ce128Error,
    },
}

/// Backwards-compatible name for a descending CE128 outcome.
pub type Up0AndDescendingBlocksOutcome = Up0AndBlocksOutcome;
/// Outcome for an ascending-exclusive CE128 request following a UP0 receipt.
pub type Up0AndAscendingBlocksOutcome = Up0AndBlocksOutcome;

/// Outcome of a bounded group of locally proof-verified CE129 state ranges
/// following one authenticated UP0 handshake. As with the CE128 outcomes, a
/// completed UP0 receipt remains useful source evidence if the later state
/// exchange fails.
pub enum Up0AndStateRangesOutcome {
    Complete {
        anchor: Up0FinalityAnchor,
        responses: Vec<VerifiedStateResponse>,
    },
    FetchFailed {
        anchor: Up0FinalityAnchor,
        error: Ce128Error,
    },
}

/// Outcome of the narrow fresh-tip state diagnostic: one UP0 assertion, one
/// exact CE128 child at that assertion, then bounded CE129 singleton ranges
/// for the child header's parent over the same authenticated connection.
pub enum Up0AndTipParentStateRangesOutcome {
    Complete {
        anchor: Up0FinalityAnchor,
        child_payload: Vec<u8>,
        responses: Vec<VerifiedStateResponse>,
    },
    FetchFailed {
        anchor: Up0FinalityAnchor,
        error: Ce128Error,
    },
}

/// A configuration error or a bounded transport outcome.
#[derive(Debug, Error)]
pub enum Ce128Error {
    #[error("configuration: {0}")]
    Configuration(String),
    #[error("connection: {0}")]
    Connection(String),
    #[error("request timed out")]
    Timeout,
    #[error("peer has no block for this request")]
    Unavailable,
    #[error("invalid response framing: {0}")]
    Framing(String),
    #[error("request was cancelled or the client is closed")]
    Closed,
}

/// Immutable, deployment-supplied state for one explicit peer.
///
/// A peer certificate pin is optional: without one, the runtime certificate is
/// bound directly to `peer_public_key` and its JAMNP-S DNS name during the TLS
/// handshake. A caller may also omit both local identity values to make an
/// in-memory, one-client Ed25519 identity.
#[derive(Clone)]
pub struct ClientConfig {
    /// The endpoint authority exactly as supplied by the deployment profile,
    /// including an optional `quic://` scheme. Preserve it for provenance;
    /// `endpoint` is the address selected by DNS resolution at construction.
    configured_endpoint: String,
    endpoint: SocketAddr,
    genesis_hash: Hash,
    alpn_version: u8,
    peer_public_key: Hash,
    peer_certificate_der: Option<Vec<u8>>,
    local_certificate_der: Vec<u8>,
    local_private_key_der: Vec<u8>,
    local_finalized_hash: Hash,
    local_finalized_slot: u32,
    protocol_parameters: Vec<u8>,
    protocol_version: ProtocolVersion,
    max_response_bytes: usize,
    max_handshake_leaves: usize,
}

impl ClientConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoint: &str,
        genesis_hash: Hash,
        alpn_version: u8,
        peer_public_key: Hash,
        peer_certificate_der: Option<Vec<u8>>,
        local_certificate_der: Option<Vec<u8>>,
        local_private_key_der: Option<Vec<u8>>,
        local_finalized_hash: Hash,
        local_finalized_slot: u32,
        protocol_parameters: Vec<u8>,
        max_response_bytes: usize,
        max_handshake_leaves: usize,
    ) -> Result<Self, Ce128Error> {
        if max_response_bytes < 37 || u32::try_from(max_response_bytes).is_err() {
            return Err(Ce128Error::Configuration(
                "max_response_bytes must be between 37 and u32::MAX".into(),
            ));
        }
        if max_response_bytes > MAX_RAW_BODY_IN_FLIGHT_BYTES {
            return Err(Ce128Error::Configuration(format!(
                "max_response_bytes must not exceed {MAX_RAW_BODY_IN_FLIGHT_BYTES} for bounded concurrent raw CE128 bodies"
            )));
        }
        if peer_certificate_der.as_ref().is_some_and(Vec::is_empty) {
            return Err(Ce128Error::Configuration(
                "peer_certificate_der must be non-empty when supplied".into(),
            ));
        }
        let configured_endpoint = endpoint.to_owned();
        let endpoint = parse_endpoint(endpoint)?;
        if let Some(certificate_der) = peer_certificate_der.as_deref() {
            validate_peer_certificate(certificate_der, &peer_public_key)?;
        }
        let (local_certificate_der, local_private_key_der) = match (
            local_certificate_der,
            local_private_key_der,
        ) {
            (None, None) => generate_ephemeral_local_identity()?,
            (Some(certificate_der), Some(private_key_der))
                if !certificate_der.is_empty() && !private_key_der.is_empty() =>
            {
                (certificate_der, private_key_der)
            }
            (Some(_), Some(_)) => {
                return Err(Ce128Error::Configuration(
                    "local TLS certificate and private key must be non-empty".into(),
                ));
            }
            _ => {
                return Err(Ce128Error::Configuration(
                    "supply both local TLS certificate and private key, or neither for an ephemeral identity"
                        .into(),
                ));
            }
        };
        Params::from_protocol_parameters(&protocol_parameters).map_err(|error| {
            Ce128Error::Configuration(format!("invalid protocol_parameters: {error:?}"))
        })?;
        Ok(Self {
            configured_endpoint,
            endpoint,
            genesis_hash,
            alpn_version,
            peer_public_key,
            peer_certificate_der,
            local_certificate_der,
            local_private_key_der,
            local_finalized_hash,
            local_finalized_slot,
            protocol_parameters,
            protocol_version: ProtocolVersion::V080,
            max_response_bytes,
            max_handshake_leaves,
        })
    }

    pub fn alpn(&self) -> String {
        jamnp_s_alpn_for_version(self.alpn_version, &self.genesis_hash)
    }

    pub fn peer_name(&self) -> String {
        jamnp_s_peer_name(&self.peer_public_key)
    }

    pub fn with_protocol_version(mut self, version: &str) -> Result<Self, Ce128Error> {
        self.protocol_version = match version {
            "0.8.0" => ProtocolVersion::V080,
            "0.8.1" => ProtocolVersion::V081,
            _ => {
                return Err(Ce128Error::Configuration(
                    "protocol_version must be 0.8.0 or 0.8.1".into(),
                ));
            }
        };
        Ok(self)
    }

    fn params(&self) -> Result<Params, Ce128Error> {
        let mut params =
            Params::from_protocol_parameters(&self.protocol_parameters).map_err(|error| {
                Ce128Error::Configuration(format!("invalid protocol_parameters: {error:?}"))
            })?;
        params.protocol_version = self.protocol_version;
        Ok(params)
    }

    fn limits(&self) -> Limits {
        let raw_body_stream_window = self.raw_body_stream_window();
        Limits {
            max_message_size: self.max_response_bytes,
            max_warp_message_size: self.max_response_bytes,
            max_body_bytes: self.max_response_bytes,
            max_leaves_in_handshake: self.max_handshake_leaves,
            // One authenticated UP0 stream, the bounded raw-body window, and
            // one spare stream for an unsolicited peer attempt that we reset.
            max_pending_requests: raw_body_stream_window,
            max_streams: raw_body_stream_window + 2,
        }
    }

    /// Bound raw-body concurrency by both the fixed protocol window and the
    /// configured per-response retention cap. This leaves the existing 64 MiB
    /// result cap intact while preventing a larger reviewed profile from
    /// multiplying its incomplete-frame memory unexpectedly.
    fn raw_body_stream_window(&self) -> usize {
        let memory_window = MAX_RAW_BODY_IN_FLIGHT_BYTES / self.max_response_bytes;
        memory_window.clamp(1, MAX_CONCURRENT_RAW_BODY_STREAMS)
    }
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("configured_endpoint", &self.configured_endpoint)
            .field("endpoint", &self.endpoint)
            .field("genesis_hash", &"<32 bytes>")
            .field("alpn_version", &self.alpn_version)
            .field("peer_public_key", &"<32 bytes>")
            .field(
                "peer_certificate_pinned",
                &self.peer_certificate_der.is_some(),
            )
            .field(
                "peer_certificate_der_len",
                &self.peer_certificate_der.as_ref().map_or(0, Vec::len),
            )
            .field(
                "local_certificate_der_len",
                &self.local_certificate_der.len(),
            )
            .field("local_private_key_der", &"<redacted>")
            .field("local_finalized_hash", &"<32 bytes>")
            .field("local_finalized_slot", &self.local_finalized_slot)
            .field("protocol_parameters_len", &self.protocol_parameters.len())
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_handshake_leaves", &self.max_handshake_leaves)
            .finish()
    }
}

/// Parses an explicit `quic://host:port` or `host:port` endpoint.
fn parse_endpoint(value: &str) -> Result<SocketAddr, Ce128Error> {
    let authority = value.strip_prefix("quic://").unwrap_or(value);
    if authority.is_empty() || authority.contains('/') {
        return Err(Ce128Error::Configuration(
            "endpoint must be quic://host:port or host:port".into(),
        ));
    }
    authority
        .to_socket_addrs()
        .map_err(|error| Ce128Error::Configuration(format!("cannot resolve endpoint: {error}")))?
        .next()
        .ok_or_else(|| Ce128Error::Configuration("endpoint resolves to no addresses".into()))
}

/// Returns JAMNP-S v1's ALPN value for the configured genesis hash.
///
/// Kept as a compatibility convenience. Deployment profiles should use
/// [`jamnp_s_alpn_for_version`] because deployed networks can select a
/// different supported protocol revision.
pub fn jamnp_s_alpn(genesis_hash: &Hash) -> String {
    jamnp_s_alpn_for_version(1, genesis_hash)
}

/// Returns JAMNP-S's ALPN value for an explicit profile-selected version.
pub fn jamnp_s_alpn_for_version(version: u8, genesis_hash: &Hash) -> String {
    let mut prefix = String::with_capacity(8);
    for byte in genesis_hash.iter().take(4) {
        use std::fmt::Write as _;
        let _ = write!(prefix, "{byte:02x}");
    }
    format!("jamnp-s/{version}/{prefix}")
}

/// Calculates the JAMNP-S alternative name for an Ed25519 public key.
///
/// The protocol interprets the 32 input octets as a little-endian integer and
/// repeatedly emits its five least-significant bits using the specified custom
/// base32 alphabet.
pub fn jamnp_s_peer_name(public_key: &Hash) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut output = String::with_capacity(53);
    output.push('e');
    let mut accumulator = 0u16;
    let mut bits = 0usize;
    let mut index = 0usize;
    while output.len() < 53 {
        while bits < 5 && index < public_key.len() {
            accumulator |= u16::from(public_key[index]) << bits;
            bits += 8;
            index += 1;
        }
        output.push(char::from(ALPHABET[usize::from(accumulator & 0x1f)]));
        accumulator >>= 5;
        bits = bits.saturating_sub(5);
    }
    output
}

fn validate_peer_certificate(
    certificate_der: &[u8],
    expected_key: &Hash,
) -> Result<(), Ce128Error> {
    let (remaining, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|error| Ce128Error::Configuration(format!("invalid peer certificate: {error}")))?;
    if !remaining.is_empty() {
        return Err(Ce128Error::Configuration(
            "peer certificate has trailing DER data".into(),
        ));
    }
    const ED25519_OID: &str = "1.3.101.112";
    if certificate.public_key().algorithm.algorithm.to_id_string() != ED25519_OID {
        return Err(Ce128Error::Configuration(
            "peer certificate must carry an Ed25519 public key".into(),
        ));
    }
    if certificate.public_key().subject_public_key.data.as_ref() != expected_key {
        return Err(Ce128Error::Configuration(
            "peer certificate public key does not match peer_public_key".into(),
        ));
    }
    if certificate
        .extensions()
        .iter()
        .any(|extension| extension.critical)
    {
        return Err(Ce128Error::Configuration(
            "peer certificate has an unsupported critical extension".into(),
        ));
    }
    let alternative_name = certificate
        .subject_alternative_name()
        .map_err(|error| {
            Ce128Error::Configuration(format!("invalid peer certificate SAN: {error}"))
        })?
        .ok_or_else(|| {
            Ce128Error::Configuration("peer certificate has no alternative name".into())
        })?;
    let expected_name = jamnp_s_peer_name(expected_key);
    let names = &alternative_name.value.general_names;
    if names.len() != 1
        || !matches!(&names[0], GeneralName::DNSName(name) if *name == expected_name)
    {
        return Err(Ce128Error::Configuration(
            "peer certificate alternative name does not match peer_public_key".into(),
        ));
    }
    Ok(())
}

/// Authenticates a runtime-presented peer certificate without trusting a CA.
///
/// The configured peer public key is the root of trust. The certificate is
/// accepted only when it carries that exact Ed25519 key and its sole DNS SAN is
/// the JAMNP-S encoding of the same key. Rustls calls the signature methods on
/// [`PeerIdentityVerifier`] afterwards, which proves the remote endpoint has
/// the corresponding private key; this function never treats the certificate
/// contents alone as proof of identity.
fn validate_presented_peer_certificate(
    certificate_der: &[u8],
    expected_key: &Hash,
    now: UnixTime,
) -> Result<(), rustls::Error> {
    validate_peer_certificate(certificate_der, expected_key).map_err(|_| {
        rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
    })?;
    let (remaining, certificate) = parse_x509_certificate(certificate_der)
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    if !remaining.is_empty() {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ));
    }
    let now = i64::try_from(now.as_secs())
        .ok()
        .and_then(|seconds| ASN1Time::from_timestamp(seconds).ok())
        .ok_or_else(|| {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        })?;
    if !certificate.validity().is_valid_at(now) {
        return Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ));
    }
    Ok(())
}

/// A certificate verifier that pins a JAMNP-S endpoint to its configured
/// Ed25519 public key rather than to a captured certificate byte string.
#[derive(Debug)]
struct PeerIdentityVerifier {
    expected_key: Hash,
    expected_name: String,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PeerIdentityVerifier {
    fn new(expected_key: Hash) -> Self {
        Self {
            expected_key,
            expected_name: jamnp_s_peer_name(&expected_key),
            crypto_provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for PeerIdentityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if server_name.to_str().as_ref() != self.expected_name {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        validate_presented_peer_certificate(end_entity.as_ref(), &self.expected_key, now)?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a self-signed, in-memory-only Ed25519 TLS client identity.
///
/// It has exactly one JAMNP-S DNS SAN derived from its generated public key,
/// and is discarded with [`ClientConfig`]. It deliberately omits X.509 key-use
/// extensions: JAMNP-S's certificate profile authenticates the key/SAN pair,
/// and minimal peers can reject an otherwise-valid certificate carrying an
/// unprocessed critical extension. This is appropriate for an MVP peer that
/// accepts ephemeral identities; a deployment that authorizes specific peers
/// should supply a persistent local certificate and PKCS#8 private key instead.
fn generate_ephemeral_local_identity() -> Result<(Vec<u8>, Vec<u8>), Ce128Error> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|error| {
        Ce128Error::Configuration(format!("cannot generate ephemeral Ed25519 key: {error}"))
    })?;
    let public_key_der = key_pair.public_key_der();
    let (remaining, public_key_info) =
        SubjectPublicKeyInfo::from_der(&public_key_der).map_err(|error| {
            Ce128Error::Configuration(format!(
                "cannot parse generated Ed25519 public key: {error}"
            ))
        })?;
    if !remaining.is_empty() || public_key_info.algorithm.algorithm.to_id_string() != "1.3.101.112"
    {
        return Err(Ce128Error::Configuration(
            "generated local key is not a complete Ed25519 public key".into(),
        ));
    }
    let public_key = hash_from_slice(
        public_key_info.subject_public_key.data.as_ref(),
        "generated local Ed25519 public key",
    )?;
    let parameters =
        rcgen::CertificateParams::new(vec![jamnp_s_peer_name(&public_key)]).map_err(|error| {
            Ce128Error::Configuration(format!("cannot create ephemeral TLS certificate: {error}"))
        })?;
    let certificate = parameters.self_signed(&key_pair).map_err(|error| {
        Ce128Error::Configuration(format!("cannot sign ephemeral TLS certificate: {error}"))
    })?;
    let certificate_der = certificate.der().to_vec();
    validate_peer_certificate(&certificate_der, &public_key).map_err(|error| {
        Ce128Error::Configuration(format!(
            "invalid generated ephemeral TLS certificate: {error}"
        ))
    })?;
    Ok((certificate_der, key_pair.serialize_der()))
}

fn install_rustls_provider() {
    RUSTLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn quinn_client_config(config: &ClientConfig) -> Result<quinn::ClientConfig, Ce128Error> {
    install_rustls_provider();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        config.local_private_key_der.clone(),
    ));
    let local_certificate = vec![CertificateDer::from(config.local_certificate_der.clone())];
    let mut tls = match &config.peer_certificate_der {
        Some(peer_certificate_der) => {
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(peer_certificate_der.clone()))
                .map_err(|error| {
                    Ce128Error::Configuration(format!("invalid peer certificate pin: {error}"))
                })?;
            RustlsClientConfig::builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(local_certificate, key)
        }
        None => RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PeerIdentityVerifier::new(
                config.peer_public_key,
            )))
            .with_client_auth_cert(local_certificate, key),
    }
    .map_err(|error| Ce128Error::Configuration(format!("invalid local TLS identity: {error}")))?;
    tls.alpn_protocols = vec![config.alpn().into_bytes()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|error| {
        Ce128Error::Configuration(format!("invalid QUIC TLS configuration: {error}"))
    })?;
    Ok(quinn::ClientConfig::new(std::sync::Arc::new(crypto)))
}

fn bind_address(remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        "0.0.0.0:0".parse().expect("static IPv4 bind address")
    } else {
        "[::]:0".parse().expect("static IPv6 bind address")
    }
}

/// Thin owner of the vendored sans-I/O protocol state machine.  Quinn supplies
/// streams; all CE128 and UP0 bytes, FIN discipline, response framing, and raw
/// response completion are driven through `smoldot::jam::net::Connection`.
struct Driver {
    protocol: SmoldotConnection,
    next_stream_id: SubstreamId,
    raw_body_stream_window: usize,
    /// Exact wire bytes consumed before the first remote UP0 handshake event.
    /// UP0's first message must be the handshake, so retaining this bounded
    /// sequence gives the caller provenance without retaining later, mutable
    /// announcements on a one-shot connection.
    handshake_wire: Vec<u8>,
    handshake_wire_limit: usize,
}

impl Driver {
    fn new(config: &ClientConfig) -> Result<Self, Ce128Error> {
        let handshake = Handshake {
            final_: Final {
                hash: config.local_finalized_hash,
                slot: config.local_finalized_slot,
            },
            leaves: Vec::new(),
        };
        let protocol = SmoldotConnection::new(config.params()?, handshake, config.limits())
            .map_err(|error| {
                Ce128Error::Configuration(format!("invalid JAMNP state: {error:?}"))
            })?;
        Ok(Self {
            protocol,
            next_stream_id: 1,
            raw_body_stream_window: config.raw_body_stream_window(),
            handshake_wire: Vec::new(),
            handshake_wire_limit: config.max_response_bytes.checked_add(4).ok_or_else(|| {
                Ce128Error::Configuration("UP0 handshake wire limit overflow".into())
            })?,
        })
    }

    fn allocate_stream_id(&mut self) -> Result<SubstreamId, Ce128Error> {
        let id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.checked_add(1).ok_or_else(|| {
            Ce128Error::Connection("JAMNP stream identifier space exhausted".into())
        })?;
        Ok(id)
    }

    fn reserve_next(&mut self) -> Result<SubstreamKind, Ce128Error> {
        self.protocol.desired_outgoing_substreams().ok_or_else(|| {
            Ce128Error::Connection("JAMNP state did not reserve an outgoing stream".into())
        })
    }

    fn register_opened(
        &mut self,
        kind: SubstreamKind,
        sender: SendStream,
        receiver: RecvStream,
    ) -> Result<(SubstreamId, SubstreamKind, SendStream, RecvStream), Ce128Error> {
        let id = self.allocate_stream_id()?;
        self.protocol.substream_opened(id, kind).map_err(|error| {
            Ce128Error::Connection(format!("cannot register JAMNP stream: {error:?}"))
        })?;
        Ok((id, kind, sender, receiver))
    }

    fn failed_open(&mut self, kind: SubstreamKind, error: quinn::ConnectionError) -> Ce128Error {
        match self.protocol.outgoing_open_failed(kind) {
            Ok(event) => event_error(event).unwrap_or_else(|| {
                Ce128Error::Connection(format!("cannot open JAMNP stream: {error}"))
            }),
            Err(state) => {
                Ce128Error::Connection(format!("cannot resolve failed stream open: {state:?}"))
            }
        }
    }

    async fn open_next(
        &mut self,
        connection: &Connection,
    ) -> Result<(SubstreamId, SubstreamKind, SendStream, RecvStream), Ce128Error> {
        let kind = self.reserve_next()?;
        let (sender, receiver) = match connection.open_bi().await {
            Ok(streams) => streams,
            Err(error) => return Err(self.failed_open(kind, error)),
        };
        self.register_opened(kind, sender, receiver)
    }

    /// Accepts and drives one peer-initiated bidirectional stream while our
    /// outgoing UP0 remains live. JAMNP-S makes the QUIC initiator responsible
    /// for UP0, so an incoming stream is normally an unsupported/duplicate
    /// protocol attempt. It must nevertheless be registered and driven far
    /// enough for Smoldot to issue its reset; otherwise a peer can remain
    /// stranded behind an unaccepted QUIC stream.
    async fn accept_incoming(
        &mut self,
        mut sender: SendStream,
        mut receiver: RecvStream,
    ) -> Result<(), Ce128Error> {
        let id = self.allocate_stream_id()?;
        if self.protocol.substream_incoming(id).is_err() {
            let _ = sender.reset(0u32.into());
            let _ = receiver.stop(0u32.into());
            return Ok(());
        }
        loop {
            let chunk =
                tokio::time::timeout(Duration::from_secs(2), receiver.read_chunk(16 * 1024, true))
                    .await;
            let (input, peer_fin) = match chunk {
                Ok(Ok(Some(chunk))) => (chunk.bytes, false),
                Ok(Ok(None)) => (Default::default(), true),
                Ok(Err(error)) => {
                    let event = self.protocol.substream_reset(id, reset_reason(&error));
                    return Err(peer_stream_read_error("incoming stream", &error, event));
                }
                Err(_) => {
                    let _ = self.protocol.substream_reset(id, RequestError::Timeout);
                    let _ = sender.reset(0u32.into());
                    let _ = receiver.stop(0u32.into());
                    return Ok(());
                }
            };
            if self
                .feed_incoming(id, input.as_ref(), peer_fin, &mut sender)
                .await?
            {
                let _ = receiver.stop(0u32.into());
                return Ok(());
            }
            if peer_fin {
                let _ = sender.reset(0u32.into());
                return Err(Ce128Error::Framing(
                    "peer closed an incoming JAMNP stream before completion".into(),
                ));
            }
        }
    }

    /// Feeds received bytes through Smoldot and honors every transport action
    /// it emits. Returns true when the incoming stream has been reset and can
    /// be released. No peer bytes are surfaced in diagnostics.
    async fn feed_incoming(
        &mut self,
        id: SubstreamId,
        mut input: &[u8],
        peer_fin: bool,
        sender: &mut SendStream,
    ) -> Result<bool, Ce128Error> {
        loop {
            let mut output = [0u8; 16 * 1024];
            let progress = self.protocol.read_write(id, input, peer_fin, &mut output);
            if progress.written > 0 {
                sender
                    .write_all(&output[..progress.written])
                    .await
                    .map_err(|error| {
                        Ce128Error::Connection(format!(
                            "cannot write incoming JAMNP stream: {error}"
                        ))
                    })?;
            }
            if progress.finish_write {
                sender.finish().map_err(|error| {
                    Ce128Error::Connection(format!("cannot finish incoming JAMNP stream: {error}"))
                })?;
            }
            if progress.reset {
                let _ = sender.reset(0u32.into());
                return Ok(true);
            }
            if let Some(event) = progress.event {
                let _ = sender.reset(0u32.into());
                return Err(event_error(event).unwrap_or_else(|| {
                    Ce128Error::Framing("unexpected event on incoming JAMNP stream".into())
                }));
            }
            if progress.read == 0 {
                if input.is_empty() {
                    return Ok(false);
                }
                let _ = sender.reset(0u32.into());
                return Err(Ce128Error::Framing(
                    "incoming JAMNP reader made no progress".into(),
                ));
            }
            input = &input[progress.read..];
            if input.is_empty() {
                return Ok(false);
            }
        }
    }

    async fn flush(&mut self, id: SubstreamId, sender: &mut SendStream) -> Result<(), Ce128Error> {
        loop {
            let mut output = [0u8; 16 * 1024];
            let progress = self.protocol.read_write(id, &[], false, &mut output);
            if progress.reset {
                let _ = sender.reset(0u32.into());
                return Err(Ce128Error::Framing("JAMNP reset an outgoing stream".into()));
            }
            if progress.written > 0 {
                sender
                    .write_all(&output[..progress.written])
                    .await
                    .map_err(|error| {
                        Ce128Error::Connection(format!("cannot write JAMNP stream: {error}"))
                    })?;
            }
            if progress.finish_write {
                sender.finish().map_err(|error| {
                    Ce128Error::Connection(format!("cannot finish JAMNP stream: {error}"))
                })?;
            }
            if let Some(event) = progress.event {
                return Err(event_error(event).unwrap_or_else(|| {
                    Ce128Error::Framing("unexpected JAMNP event while writing".into())
                }));
            }
            if progress.written == 0 {
                return Ok(());
            }
        }
    }

    fn append_handshake_wire(&mut self, bytes: &[u8]) -> Result<(), Ce128Error> {
        let length = self
            .handshake_wire
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| Ce128Error::Framing("UP0 handshake length overflow".into()))?;
        if length > self.handshake_wire_limit {
            return Err(Ce128Error::Framing(format!(
                "UP0 handshake exceeds {} bytes",
                self.handshake_wire_limit
            )));
        }
        self.handshake_wire
            .try_reserve(bytes.len())
            .map_err(|_| Ce128Error::Framing("unable to allocate UP0 handshake receipt".into()))?;
        self.handshake_wire.extend_from_slice(bytes);
        Ok(())
    }

    fn feed_handshake(
        &mut self,
        id: SubstreamId,
        mut input: &[u8],
        peer_fin: bool,
    ) -> Result<Option<Handshake>, Ce128Error> {
        loop {
            let progress = self.protocol.read_write(id, input, peer_fin, &mut []);
            if progress.written != 0 || progress.finish_write {
                return Err(Ce128Error::Framing(
                    "UP0 produced unexpected outbound state".into(),
                ));
            }
            if progress.read > 0 {
                self.append_handshake_wire(&input[..progress.read])?;
            }
            if let Some(event) = progress.event {
                match event {
                    Event::HandshakeReceived(handshake) => return Ok(Some(handshake)),
                    Event::Announcement(_) => {}
                    other => {
                        return Err(event_error(other).unwrap_or_else(|| {
                            Ce128Error::Framing("unexpected JAMNP event on UP0".into())
                        }));
                    }
                }
            }
            if progress.reset {
                return Err(Ce128Error::Framing("JAMNP reset UP0".into()));
            }
            if progress.read == 0 {
                if input.is_empty() {
                    return Ok(None);
                }
                return Err(Ce128Error::Framing("UP0 reader made no progress".into()));
            }
            input = &input[progress.read..];
            if input.is_empty() {
                return Ok(None);
            }
        }
    }

    fn feed_raw(
        &mut self,
        id: SubstreamId,
        mut input: &[u8],
        peer_fin: bool,
    ) -> Result<Option<RawCe128Response>, Ce128Error> {
        loop {
            let progress = self.protocol.read_write(id, input, peer_fin, &mut []);
            if progress.written != 0 || progress.finish_write {
                return Err(Ce128Error::Framing(
                    "CE128 produced unexpected outbound state".into(),
                ));
            }
            if let Some(event) = progress.event {
                match event {
                    Event::RawBlockResponse {
                        request_id,
                        payload,
                    } => {
                        return Ok(Some(RawCe128Response::Block {
                            request_id,
                            payload,
                        }));
                    }
                    Event::RawBlockHeadersResponse {
                        request_id,
                        headers,
                    } => {
                        let mut encoded_headers = Vec::new();
                        encoded_headers
                            .try_reserve_exact(headers.len())
                            .map_err(|_| {
                                Ce128Error::Framing(
                                    "unable to allocate CE128 header response".into(),
                                )
                            })?;
                        for header in headers {
                            encoded_headers.push(RawHeaderSpan {
                                hash: header.hash,
                                encoded: header.encoded,
                            });
                        }
                        return Ok(Some(RawCe128Response::Headers {
                            request_id,
                            headers: encoded_headers,
                        }));
                    }
                    other => {
                        return Err(event_error(other).unwrap_or_else(|| {
                            Ce128Error::Framing("unexpected JAMNP event on CE128".into())
                        }));
                    }
                }
            }
            if progress.reset {
                return Err(Ce128Error::Framing("JAMNP reset CE128".into()));
            }
            if progress.read == 0 {
                if input.is_empty() {
                    return Ok(None);
                }
                return Err(Ce128Error::Framing("CE128 reader made no progress".into()));
            }
            input = &input[progress.read..];
            if input.is_empty() {
                return Ok(None);
            }
        }
    }

    fn feed_response(
        &mut self,
        id: SubstreamId,
        mut input: &[u8],
        peer_fin: bool,
        label: &str,
    ) -> Result<Option<Event>, Ce128Error> {
        loop {
            let progress = self.protocol.read_write(id, input, peer_fin, &mut []);
            if progress.written != 0 || progress.finish_write {
                return Err(Ce128Error::Framing(format!(
                    "{label} produced unexpected outbound state"
                )));
            }
            if let Some(event) = progress.event {
                return Ok(Some(event));
            }
            if progress.reset {
                return Err(Ce128Error::Framing(format!("JAMNP reset {label}")));
            }
            if progress.read == 0 {
                if input.is_empty() {
                    return Ok(None);
                }
                return Err(Ce128Error::Framing(format!(
                    "{label} reader made no progress"
                )));
            }
            input = &input[progress.read..];
            if input.is_empty() {
                return Ok(None);
            }
        }
    }
}

/// One header retained from an authenticated CE128 range response.
///
/// Smoldot derives and checks `hash` and the descending parent linkage before
/// it emits this value. `encoded` remains the exact byte span supplied by the
/// peer, rather than a re-encoded header. Keeping the two together lets a
/// same-session body request bind its raw response to the range that selected
/// it without making the caller trust the transport as a block verifier.
struct RawHeaderSpan {
    hash: Hash,
    encoded: Vec<u8>,
}

/// A complete raw CE128 response after a clean peer FIN.
enum RawCe128Response {
    Block {
        request_id: RequestId,
        payload: Vec<u8>,
    },
    Headers {
        request_id: RequestId,
        headers: Vec<RawHeaderSpan>,
    },
}

/// One fully opened raw-body request. Its sender has already written and
/// cleanly finished the bounded CE128 request, but remains available so a
/// later availability boundary can explicitly reset this exact QUIC stream.
struct ActiveRawBody {
    header_index: usize,
    request_id: RequestId,
    stream_id: SubstreamId,
    sender: SendStream,
    receiver: RecvStream,
}

/// A Smoldot request reservation waiting for QUIC bidi-stream credit. Keep at
/// most one such open in progress: a peer that initially grants one stream can
/// then receive and answer it before we ask for more credit.
struct PendingRawBodyOpen {
    header_index: usize,
    request_id: RequestId,
    kind: SubstreamKind,
    slot_index: usize,
}

/// Ordered state for bodies selected by one authenticated header range.
///
/// Responses may finish out of order, but only a contiguous, exact-header
/// prefix is ever surfaced. The opening frontier is held within the body
/// window of the first uncommitted item, which bounds speculative retained
/// bodies even if the newest request stalls.
struct RawBodyBatch {
    headers: Vec<RawHeaderSpan>,
    window: usize,
    next_to_open: usize,
    next_to_commit: usize,
    pending_payloads: Vec<Option<Vec<u8>>>,
    payloads: Vec<Vec<u8>>,
    payload_bytes: usize,
    unavailable_index: Option<usize>,
}

impl RawBodyBatch {
    fn new(headers: Vec<RawHeaderSpan>, window: usize) -> Result<Self, Ce128Error> {
        if headers.is_empty() {
            return Err(Ce128Error::Framing(
                "CE128 range completed without a header".into(),
            ));
        }
        if window == 0 {
            return Err(Ce128Error::Configuration(
                "raw CE128 body stream window must be greater than zero".into(),
            ));
        }
        let mut pending_payloads = Vec::new();
        pending_payloads
            .try_reserve_exact(headers.len())
            .map_err(|_| {
                Ce128Error::Framing("unable to allocate descending raw response state".into())
            })?;
        pending_payloads.resize_with(headers.len(), || None);
        let mut payloads = Vec::new();
        payloads.try_reserve_exact(headers.len()).map_err(|_| {
            Ce128Error::Framing("unable to allocate descending raw response list".into())
        })?;
        Ok(Self {
            headers,
            window,
            next_to_open: 0,
            next_to_commit: 0,
            pending_payloads,
            payloads,
            payload_bytes: 0,
            unavailable_index: None,
        })
    }

    fn next_raw_body_to_open(&mut self) -> Option<(usize, Hash)> {
        if self.unavailable_index.is_some()
            || self.next_to_open >= self.headers.len()
            || self.next_to_open >= self.next_to_commit.saturating_add(self.window)
        {
            return None;
        }
        let index = self.next_to_open;
        self.next_to_open += 1;
        Some((index, self.headers[index].hash))
    }

    fn body_is_irrelevant_after_unavailability(&self, index: usize) -> bool {
        self.unavailable_index
            .is_some_and(|boundary| index >= boundary)
    }

    fn ensure_response_index(&self, index: usize) -> Result<(), Ce128Error> {
        if index >= self.headers.len() {
            return Err(Ce128Error::Framing(
                "raw CE128 body response index exceeds ranged headers".into(),
            ));
        }
        if index >= self.next_to_open {
            return Err(Ce128Error::Framing(
                "raw CE128 body response was not requested".into(),
            ));
        }
        if index < self.next_to_commit {
            return Err(Ce128Error::Framing(
                "raw CE128 body response was already committed".into(),
            ));
        }
        if self.body_is_irrelevant_after_unavailability(index) {
            return Err(Ce128Error::Framing(
                "raw CE128 body response follows an unavailable predecessor".into(),
            ));
        }
        if self.pending_payloads[index].is_some() {
            return Err(Ce128Error::Framing(
                "raw CE128 body response was duplicated".into(),
            ));
        }
        Ok(())
    }

    fn record_payload(&mut self, index: usize, payload: Vec<u8>) -> Result<(), Ce128Error> {
        self.ensure_response_index(index)?;
        if !payload.starts_with(&self.headers[index].encoded) {
            return Err(Ce128Error::Framing(
                "raw CE128 body response does not begin with its ranged header".into(),
            ));
        }
        self.pending_payloads[index] = Some(payload);
        self.commit_contiguous_prefix()
    }

    /// Records an explicit availability boundary. Later speculative bodies are
    /// discarded and must never be returned. The caller cancels corresponding
    /// active QUIC streams immediately after this method returns.
    fn record_unavailable(&mut self, index: usize) -> Result<usize, Ce128Error> {
        if index >= self.headers.len() || index >= self.next_to_open || index < self.next_to_commit
        {
            return Err(Ce128Error::Framing(
                "raw CE128 unavailable response was not an active body request".into(),
            ));
        }
        let boundary = self
            .unavailable_index
            .map_or(index, |current| current.min(index));
        self.unavailable_index = Some(boundary);
        for payload in self.pending_payloads.iter_mut().skip(boundary) {
            *payload = None;
        }
        self.commit_contiguous_prefix()?;
        Ok(boundary)
    }

    fn commit_contiguous_prefix(&mut self) -> Result<(), Ce128Error> {
        let end = self.unavailable_index.unwrap_or(self.headers.len());
        while self.next_to_commit < end {
            let Some(payload) = self.pending_payloads[self.next_to_commit].take() else {
                break;
            };
            self.payload_bytes =
                self.payload_bytes
                    .checked_add(payload.len())
                    .ok_or_else(|| {
                        Ce128Error::Framing("descending raw CE128 response length overflow".into())
                    })?;
            if self.payload_bytes > MAX_RAW_BLOCK_SESSION_BYTES {
                return Err(Ce128Error::Framing(format!(
                    "descending raw CE128 response exceeds {MAX_RAW_BLOCK_SESSION_BYTES} bytes"
                )));
            }
            self.payloads.push(payload);
            self.next_to_commit += 1;
        }
        Ok(())
    }

    fn is_finished(&self) -> bool {
        match self.unavailable_index {
            Some(boundary) => self.next_to_commit == boundary,
            None => self.next_to_commit == self.headers.len(),
        }
    }

    fn finish(self) -> Result<Vec<Vec<u8>>, Ce128Error> {
        if !self.is_finished() {
            return Err(Ce128Error::Framing(
                "raw CE128 body session ended before a contiguous prefix completed".into(),
            ));
        }
        if self.payloads.is_empty() {
            return Err(Ce128Error::Unavailable);
        }
        Ok(self.payloads)
    }
}

fn raw_body_failure(
    batch: &mut RawBodyBatch,
    index: usize,
    error: Ce128Error,
) -> Result<Option<usize>, Ce128Error> {
    // A body beyond an already observed unavailable predecessor would never
    // have been requested by the sequential path. Ignore it after explicitly
    // resetting its stream rather than allowing it to poison the valid prefix.
    if batch.body_is_irrelevant_after_unavailability(index) {
        return Ok(None);
    }
    match error {
        Ce128Error::Unavailable => batch.record_unavailable(index).map(Some),
        error => Err(error),
    }
}

fn cancel_active_raw_body(
    driver: &mut Driver,
    slot: &mut Option<ActiveRawBody>,
) -> Result<(), Ce128Error> {
    let Some(mut active) = slot.take() else {
        return Ok(());
    };
    let (transport_id, event) = driver
        .protocol
        .cancel_request(active.request_id, RequestError::Cancelled)
        .map_err(|error| {
            Ce128Error::Connection(format!("cannot cancel raw CE128 body request: {error:?}"))
        })?;
    if transport_id != Some(active.stream_id)
        || !matches!(event, Event::RequestFailed { request_id, .. } if request_id == active.request_id)
    {
        return Err(Ce128Error::Framing(
            "JAMNP cancelled the wrong raw CE128 body stream".into(),
        ));
    }
    // `finish` was already sent for the request, but resetting both halves
    // makes the availability cutoff visible to the peer and releases its
    // response credit before we continue awaiting predecessor bodies.
    let _ = active.sender.reset(0u32.into());
    let _ = active.receiver.stop(0u32.into());
    Ok(())
}

fn cancel_pending_raw_body_open(
    driver: &mut Driver,
    pending: &mut Option<PendingRawBodyOpen>,
) -> Result<(), Ce128Error> {
    let Some(pending) = pending.take() else {
        return Ok(());
    };
    let (transport_id, event) = driver
        .protocol
        .cancel_request(pending.request_id, RequestError::Cancelled)
        .map_err(|error| {
            Ce128Error::Connection(format!(
                "cannot cancel raw CE128 opening request: {error:?}"
            ))
        })?;
    if transport_id.is_some()
        || !matches!(event, Event::RequestFailed { request_id, .. } if request_id == pending.request_id)
    {
        return Err(Ce128Error::Framing(
            "JAMNP cancelled the wrong pending raw CE128 request".into(),
        ));
    }
    Ok(())
}

fn cancel_raw_bodies_after_unavailability(
    driver: &mut Driver,
    slots: &mut [Option<ActiveRawBody>; MAX_CONCURRENT_RAW_BODY_STREAMS],
    pending_open: &mut Option<PendingRawBodyOpen>,
    boundary: usize,
) -> Result<(), Ce128Error> {
    if pending_open
        .as_ref()
        .is_some_and(|pending| pending.header_index > boundary)
    {
        cancel_pending_raw_body_open(driver, pending_open)?;
    }
    for slot in slots {
        if slot
            .as_ref()
            .is_some_and(|active| active.header_index > boundary)
        {
            cancel_active_raw_body(driver, slot)?;
        }
    }
    Ok(())
}

/// During the raw-body multiplexer the local initiator already owns an active
/// UP0 stream. Any peer-initiated bidi stream is consequently unsolicited.
/// Reset it immediately instead of entering `accept_incoming`'s diagnostic
/// two-second read loop, which would starve all active CE128 body readers.
fn reject_unsolicited_raw_mux_stream(mut sender: SendStream, mut receiver: RecvStream) {
    let _ = sender.reset(0u32.into());
    let _ = receiver.stop(0u32.into());
}

enum RawBodyMuxEvent {
    Read(usize, Result<Option<quinn::Chunk>, quinn::ReadError>),
    Opened(Result<(SendStream, RecvStream), quinn::ConnectionError>),
    Incoming(Result<(SendStream, RecvStream), quinn::ConnectionError>),
    Closed(quinn::ConnectionError),
}

fn request_error(reason: RequestError) -> Ce128Error {
    match reason {
        RequestError::NoBlocks | RequestError::NoData => Ce128Error::Unavailable,
        RequestError::ResponseTooLarge => {
            Ce128Error::Framing("JAMNP response exceeded its size limit".into())
        }
        RequestError::InvalidResponse => Ce128Error::Framing("invalid JAMNP response".into()),
        RequestError::Cancelled | RequestError::Timeout => Ce128Error::Closed,
        RequestError::Transient => {
            Ce128Error::Connection("peer temporarily rejected request".into())
        }
        RequestError::Rejected | RequestError::ResetWithoutCode | RequestError::OpenFailed => {
            Ce128Error::Connection(format!("peer rejected JAMNP request: {reason:?}"))
        }
    }
}

fn event_error(event: Event) -> Option<Ce128Error> {
    match event {
        Event::RequestFailed { reason, .. } => Some(request_error(reason)),
        Event::ProtocolError(error) => Some(Ce128Error::Framing(format!("{error:?}"))),
        _ => None,
    }
}

fn reset_reason(error: &quinn::ReadError) -> RequestError {
    match error {
        quinn::ReadError::Reset(code) if code.into_inner() == 6 => RequestError::NoData,
        quinn::ReadError::Reset(_) => RequestError::Rejected,
        _ => RequestError::ResetWithoutCode,
    }
}

/// Prevent an untrusted peer-close reason from turning a transport diagnostic
/// into a byte dump. QUIC close reason strings are bounded here and retain only
/// printable ASCII that is useful to an operator.
fn safe_close_reason(reason: &str) -> String {
    let result = reason
        .chars()
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
        .take(160)
        .collect::<String>();
    if result.is_empty() {
        "<empty>".into()
    } else {
        result
    }
}

fn connection_error_context(error: &quinn::ConnectionError) -> String {
    match error {
        quinn::ConnectionError::VersionMismatch => "peer version-mismatch".into(),
        quinn::ConnectionError::TransportError(error) => format!(
            "peer transport-close code={:?} frame={:?} reason={}",
            error.code,
            error.frame,
            safe_close_reason(&error.reason),
        ),
        quinn::ConnectionError::ConnectionClosed(close) => format!(
            "peer transport-close code={:?} frame={:?} reason={}",
            close.error_code,
            close.frame_type,
            safe_close_reason(&String::from_utf8_lossy(close.reason.as_ref())),
        ),
        quinn::ConnectionError::ApplicationClosed(close) => format!(
            "peer application-close code={} reason={}",
            close.error_code.into_inner(),
            safe_close_reason(&String::from_utf8_lossy(close.reason.as_ref())),
        ),
        quinn::ConnectionError::Reset => "peer connection-reset".into(),
        quinn::ConnectionError::TimedOut => "connection idle-timeout".into(),
        quinn::ConnectionError::LocallyClosed => "local connection-close".into(),
        quinn::ConnectionError::CidsExhausted => "local connection-id exhaustion".into(),
    }
}

/// Formats only peer-provided transport diagnostics that help distinguish a
/// stream reset from a connection close. It deliberately omits stream bytes,
/// certificate material, and any non-printable close-reason data.
fn read_error_context(error: &quinn::ReadError) -> String {
    match error {
        quinn::ReadError::Reset(code) => format!("peer stream-reset code={}", code.into_inner()),
        quinn::ReadError::ConnectionLost(connection) => connection_error_context(connection),
        quinn::ReadError::ClosedStream => "local-or-peer closed-stream".into(),
        quinn::ReadError::IllegalOrderedRead => "local ordered-read misuse".into(),
        quinn::ReadError::ZeroRttRejected => "0-RTT rejected".into(),
    }
}

fn peer_stream_read_error(
    stream_kind: &str,
    error: &quinn::ReadError,
    event: Option<Event>,
) -> Ce128Error {
    let transport = read_error_context(error);
    match event.and_then(event_error) {
        Some(Ce128Error::Framing(message)) => Ce128Error::Framing(format!(
            "{stream_kind} read failed ({transport}); JAMNP {message}"
        )),
        Some(Ce128Error::Connection(message)) => {
            Ce128Error::Connection(format!("{message} ({stream_kind}: {transport})"))
        }
        Some(error) => error,
        None => Ce128Error::Connection(format!("{stream_kind} read failed ({transport})")),
    }
}

async fn await_handshake(
    driver: &mut Driver,
    id: SubstreamId,
    receiver: &mut RecvStream,
    connection: &Connection,
) -> Result<Handshake, Ce128Error> {
    loop {
        let read = Box::pin(receiver.read_chunk(16 * 1024, true));
        let accepted = Box::pin(connection.accept_bi());
        let closed = Box::pin(connection.closed());
        match select(read, select(accepted, closed)).await {
            Either::Left((read, _)) => match read {
                Ok(Some(chunk)) => {
                    if let Some(handshake) = driver.feed_handshake(id, &chunk.bytes, false)? {
                        return Ok(handshake);
                    }
                }
                Ok(None) => {
                    if let Some(handshake) = driver.feed_handshake(id, &[], true)? {
                        return Ok(handshake);
                    }
                    return Err(Ce128Error::Framing(
                        "peer closed UP0 before a complete handshake".into(),
                    ));
                }
                Err(error) => {
                    let event = driver.protocol.substream_reset(id, reset_reason(&error));
                    return Err(peer_stream_read_error("UP0", &error, event));
                }
            },
            Either::Right((Either::Left((accepted, _)), _)) => {
                let (sender, receiver) = accepted.map_err(|error| {
                    Ce128Error::Connection(format!(
                        "cannot accept incoming JAMNP stream ({})",
                        connection_error_context(&error)
                    ))
                })?;
                driver.accept_incoming(sender, receiver).await?;
            }
            Either::Right((Either::Right((close_reason, _)), _)) => {
                return Err(Ce128Error::Connection(format!(
                    "QUIC closed during UP0 ({})",
                    connection_error_context(&close_reason)
                )));
            }
        }
    }
}

/// A negotiated QUIC connection can otherwise obscure an ALPN mismatch until
/// the remote application closes its first stream. Check it before sending
/// JAMNP bytes, using the profile-selected protocol version.
fn verify_negotiated_alpn(
    connection: &Connection,
    config: &ClientConfig,
) -> Result<String, Ce128Error> {
    let handshake_data = connection.handshake_data().ok_or_else(|| {
        Ce128Error::Connection("QUIC connection supplied no rustls handshake data".into())
    })?;
    let handshake_data = handshake_data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .map_err(|_| {
            Ce128Error::Connection(
                "QUIC connection did not use the rustls handshake provider".into(),
            )
        })?;
    let expected = config.alpn();
    let Some(protocol) = handshake_data.protocol.as_deref() else {
        return Err(Ce128Error::Connection(
            "QUIC connection negotiated no ALPN protocol".into(),
        ));
    };
    if protocol != expected.as_bytes() {
        return Err(Ce128Error::Connection(
            "negotiated ALPN does not match the configured JAMNP-S profile".into(),
        ));
    }
    std::str::from_utf8(protocol)
        .map(str::to_owned)
        .map_err(|_| Ce128Error::Connection("negotiated ALPN is not UTF-8".into()))
}

/// Returns the leaf certificate the remote actually presented for this
/// connection. Quinn exposes the rustls chain only after authentication has
/// completed, so this is evidence from the connection rather than a copy of
/// deployment configuration.
fn observed_peer_certificate_der(connection: &Connection) -> Result<Vec<u8>, Ce128Error> {
    let peer_identity = connection.peer_identity().ok_or_else(|| {
        Ce128Error::Connection("QUIC connection supplied no peer certificate chain".into())
    })?;
    let certificates = peer_identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| {
            Ce128Error::Connection(
                "QUIC connection did not expose a rustls peer certificate chain".into(),
            )
        })?;
    let certificate = certificates.first().ok_or_else(|| {
        Ce128Error::Connection("QUIC connection supplied an empty peer certificate chain".into())
    })?;
    Ok(certificate.as_ref().to_vec())
}

async fn request_raw_block(
    driver: &mut Driver,
    connection: &Connection,
    expected_hash: Hash,
) -> Result<Vec<u8>, Ce128Error> {
    let request_id = driver
        .protocol
        .request_raw_block(expected_hash)
        .map_err(|error| {
            Ce128Error::Configuration(format!("cannot queue raw CE128 request: {error:?}"))
        })?;
    let (stream_id, kind, mut sender, mut receiver) = driver.open_next(connection).await?;
    if !matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id) {
        return Err(Ce128Error::Framing(
            "JAMNP opened the wrong stream for CE128".into(),
        ));
    }
    driver.flush(stream_id, &mut sender).await?;
    match await_raw_response(driver, connection, stream_id, &mut receiver).await? {
        RawCe128Response::Block {
            request_id: id,
            payload,
        } if id == request_id => Ok(payload),
        RawCe128Response::Block { .. } => Err(Ce128Error::Framing(
            "CE128 single-block response carried the wrong request identifier".into(),
        )),
        RawCe128Response::Headers { .. } => Err(Ce128Error::Framing(
            "CE128 single-block request returned a range response".into(),
        )),
    }
}

async fn request_raw_block_headers(
    driver: &mut Driver,
    connection: &Connection,
    expected_hash: Hash,
    direction: Direction,
    max_blocks: u32,
) -> Result<Vec<RawHeaderSpan>, Ce128Error> {
    let request_id = match direction {
        Direction::DescendingInclusive => driver
            .protocol
            .request_raw_blocks(expected_hash, max_blocks),
        Direction::AscendingExclusive => driver
            .protocol
            .request_raw_blocks_ascending_exclusive(expected_hash, max_blocks),
    }
    .map_err(|error| {
        Ce128Error::Configuration(format!("cannot queue raw CE128 range request: {error:?}"))
    })?;
    let (stream_id, kind, mut sender, mut receiver) = driver.open_next(connection).await?;
    if !matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id) {
        return Err(Ce128Error::Framing(
            "JAMNP opened the wrong stream for CE128 range".into(),
        ));
    }
    driver.flush(stream_id, &mut sender).await?;
    match await_raw_response(driver, connection, stream_id, &mut receiver).await? {
        RawCe128Response::Headers {
            request_id: id,
            headers,
        } if id == request_id => Ok(headers),
        RawCe128Response::Headers { .. } => Err(Ce128Error::Framing(
            "CE128 range response carried the wrong request identifier".into(),
        )),
        RawCe128Response::Block { .. } => Err(Ce128Error::Framing(
            "CE128 range request returned a single-block raw response".into(),
        )),
    }
}

/// Issue one bounded CE129 request over an already authenticated UP0 session
/// and verify the returned range against the caller-supplied posterior root.
async fn request_verified_state(
    driver: &mut Driver,
    connection: &Connection,
    request: VerifiedStateRequest,
) -> Result<VerifiedStateResponse, Ce128Error> {
    request.validate()?;
    let wire_request = request.wire_request();
    let request_id = driver
        .protocol
        .request_state(wire_request.clone())
        .map_err(|error| {
            Ce128Error::Configuration(format!("cannot queue CE129 request: {error:?}"))
        })?;
    let (stream_id, kind, mut sender, mut receiver) = driver.open_next(connection).await?;
    if !matches!(kind, SubstreamKind::Ce129 { request_id: id } if id == request_id) {
        return Err(Ce128Error::Framing(
            "JAMNP opened the wrong stream for CE129".into(),
        ));
    }
    driver.flush(stream_id, &mut sender).await?;
    let event = await_response(driver, connection, stream_id, &mut receiver, "CE129").await?;
    let (response_id, response) = match event {
        Event::StateResponse {
            request_id,
            response,
            ..
        } => (request_id, response),
        other => {
            return Err(event_error(other)
                .unwrap_or_else(|| Ce128Error::Framing("unexpected JAMNP event on CE129".into())));
        }
    };
    if response_id != request_id {
        return Err(Ce128Error::Framing(
            "CE129 response carried the wrong request identifier".into(),
        ));
    }
    let verified = trie::verify_range(&request.posterior_state_root, &wire_request, &response)
        .map_err(|error| Ce128Error::Framing(format!("CE129 state proof failed: {error:?}")))?;
    Ok(VerifiedStateResponse {
        request,
        nodes: response.nodes,
        entries: response.entries,
        complete_to: verified.complete_to,
    })
}

async fn await_response(
    driver: &mut Driver,
    connection: &Connection,
    stream_id: SubstreamId,
    receiver: &mut RecvStream,
    label: &str,
) -> Result<Event, Ce128Error> {
    loop {
        let read = Box::pin(receiver.read_chunk(16 * 1024, true));
        let accepted = Box::pin(connection.accept_bi());
        let closed = Box::pin(connection.closed());
        match select(read, select(accepted, closed)).await {
            Either::Left((read, _)) => match read {
                Ok(Some(chunk)) => {
                    if let Some(response) =
                        driver.feed_response(stream_id, &chunk.bytes, false, label)?
                    {
                        return Ok(response);
                    }
                }
                Ok(None) => {
                    if let Some(response) = driver.feed_response(stream_id, &[], true, label)? {
                        return Ok(response);
                    }
                    return Err(Ce128Error::Framing(format!(
                        "peer closed {label} without a complete response"
                    )));
                }
                Err(error) => {
                    let event = driver
                        .protocol
                        .substream_reset(stream_id, reset_reason(&error));
                    return Err(peer_stream_read_error(label, &error, event));
                }
            },
            Either::Right((Either::Left((accepted, _)), _)) => {
                let (sender, receiver) = accepted.map_err(|error| {
                    Ce128Error::Connection(format!(
                        "cannot accept incoming JAMNP stream ({})",
                        connection_error_context(&error)
                    ))
                })?;
                driver.accept_incoming(sender, receiver).await?;
            }
            Either::Right((Either::Right((close_reason, _)), _)) => {
                return Err(Ce128Error::Connection(format!(
                    "QUIC closed during {label} ({})",
                    connection_error_context(&close_reason)
                )));
            }
        }
    }
}

async fn await_raw_response(
    driver: &mut Driver,
    connection: &Connection,
    stream_id: SubstreamId,
    receiver: &mut RecvStream,
) -> Result<RawCe128Response, Ce128Error> {
    loop {
        let read = Box::pin(receiver.read_chunk(16 * 1024, true));
        let accepted = Box::pin(connection.accept_bi());
        let closed = Box::pin(connection.closed());
        match select(read, select(accepted, closed)).await {
            Either::Left((read, _)) => match read {
                Ok(Some(chunk)) => {
                    if let Some(response) = driver.feed_raw(stream_id, &chunk.bytes, false)? {
                        return Ok(response);
                    }
                }
                Ok(None) => {
                    if let Some(response) = driver.feed_raw(stream_id, &[], true)? {
                        return Ok(response);
                    }
                    return Err(Ce128Error::Framing(
                        "peer closed CE128 without a completed response".into(),
                    ));
                }
                Err(error) => {
                    let event = driver
                        .protocol
                        .substream_reset(stream_id, reset_reason(&error));
                    return Err(peer_stream_read_error("raw CE128", &error, event));
                }
            },
            Either::Right((Either::Left((accepted, _)), _)) => {
                let (sender, receiver) = accepted.map_err(|error| {
                    Ce128Error::Connection(format!(
                        "cannot accept incoming JAMNP stream ({})",
                        connection_error_context(&error)
                    ))
                })?;
                driver.accept_incoming(sender, receiver).await?;
            }
            Either::Right((Either::Right((close_reason, _)), _)) => {
                return Err(Ce128Error::Connection(format!(
                    "QUIC closed during raw CE128 ({})",
                    connection_error_context(&close_reason)
                )));
            }
        }
    }
}

async fn fetch_once(config: &ClientConfig, expected_hash: Hash) -> Result<Vec<u8>, Ce128Error> {
    let mut endpoint = Endpoint::client(bind_address(config.endpoint))
        .map_err(|error| Ce128Error::Connection(format!("cannot bind QUIC endpoint: {error}")))?;
    endpoint.set_default_client_config(quinn_client_config(config)?);
    let connection = endpoint
        .connect(config.endpoint, &config.peer_name())
        .map_err(|error| Ce128Error::Connection(format!("cannot start QUIC connection: {error}")))?
        .await
        .map_err(|error| Ce128Error::Connection(format!("QUIC connection failed: {error}")))?;
    verify_negotiated_alpn(&connection, config)?;
    let mut driver = Driver::new(config)?;
    let (up0_id, up0_kind, mut up0_sender, mut up0_receiver) =
        driver.open_next(&connection).await?;
    if up0_kind != SubstreamKind::Up0 {
        return Err(Ce128Error::Framing("JAMNP did not open UP0 first".into()));
    }
    driver.flush(up0_id, &mut up0_sender).await?;
    await_handshake(&mut driver, up0_id, &mut up0_receiver, &connection).await?;
    let result = request_raw_block(&mut driver, &connection, expected_hash).await;
    connection.close(0u32.into(), b"request complete");
    endpoint.wait_idle().await;
    result
}

/// Opens a direct JAMNP-S session only long enough to receive the remote UP0
/// handshake and returns a durable source receipt for its finality assertion.
///
/// This deliberately does not turn the assertion into a consensus proof. The
/// collector records the receipt and applies its own configured trust policy.
async fn observe_up0_anchor_once(config: &ClientConfig) -> Result<Up0FinalityAnchor, Ce128Error> {
    let mut endpoint = Endpoint::client(bind_address(config.endpoint))
        .map_err(|error| Ce128Error::Connection(format!("cannot bind QUIC endpoint: {error}")))?;
    endpoint.set_default_client_config(quinn_client_config(config)?);
    let connection = endpoint
        .connect(config.endpoint, &config.peer_name())
        .map_err(|error| Ce128Error::Connection(format!("cannot start QUIC connection: {error}")))?
        .await
        .map_err(|error| Ce128Error::Connection(format!("QUIC connection failed: {error}")))?;
    let alpn = verify_negotiated_alpn(&connection, config)?;
    let peer_certificate_der = observed_peer_certificate_der(&connection)?;

    let mut driver = Driver::new(config)?;
    let (up0_id, up0_kind, mut up0_sender, mut up0_receiver) =
        driver.open_next(&connection).await?;
    if up0_kind != SubstreamKind::Up0 {
        return Err(Ce128Error::Framing("JAMNP did not open UP0 first".into()));
    }
    driver.flush(up0_id, &mut up0_sender).await?;
    let remote = await_handshake(&mut driver, up0_id, &mut up0_receiver, &connection).await?;
    let anchor = up0_finality_anchor(
        config,
        remote,
        &mut driver,
        &connection,
        alpn,
        peer_certificate_der,
    );
    connection.close(0u32.into(), b"UP0 receipt complete");
    endpoint.wait_idle().await;
    Ok(anchor)
}

/// Retain the source evidence emitted by one completed UP0 handshake before
/// opening any CE128 stream on that authenticated connection.
fn up0_finality_anchor(
    config: &ClientConfig,
    remote: Handshake,
    driver: &mut Driver,
    connection: &Connection,
    alpn: String,
    peer_certificate_der: Vec<u8>,
) -> Up0FinalityAnchor {
    Up0FinalityAnchor {
        genesis_hash: config.genesis_hash,
        local_finalized_hash: config.local_finalized_hash,
        local_finalized_slot: config.local_finalized_slot,
        peer_finalized_hash: remote.final_.hash,
        peer_finalized_slot: remote.final_.slot,
        peer_leaf_count: remote.leaves.len(),
        handshake_wire: std::mem::take(&mut driver.handshake_wire),
        configured_endpoint: config.configured_endpoint.clone(),
        connected_endpoint: connection.remote_address().to_string(),
        peer_public_key: config.peer_public_key,
        alpn,
        peer_certificate_der,
        peer_certificate_pinned: config.peer_certificate_der.is_some(),
    }
}

fn descending_start_hash(peer_finalized_hash: Hash, explicit_start_hash: Option<Hash>) -> Hash {
    explicit_start_hash.unwrap_or(peer_finalized_hash)
}

/// Open one authenticated QUIC connection and issue sequential, exact
/// one-block CE128 requests over that connection.
///
/// Each request still uses ``request_raw_block`` (rather than CE128's range
/// form), so every returned item is exactly one deframed ``Header ++
/// Extrinsic`` payload.  The vendored state machine retires a raw stream on a
/// completed response while retaining the authenticated UP0 stream, which is
/// what makes the next single-block request safe to open on the same session.
async fn fetch_blocks_once(
    config: &ClientConfig,
    expected_hashes: &[Hash],
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    let mut endpoint = Endpoint::client(bind_address(config.endpoint))
        .map_err(|error| Ce128Error::Connection(format!("cannot bind QUIC endpoint: {error}")))?;
    endpoint.set_default_client_config(quinn_client_config(config)?);
    let connection = endpoint
        .connect(config.endpoint, &config.peer_name())
        .map_err(|error| Ce128Error::Connection(format!("cannot start QUIC connection: {error}")))?
        .await
        .map_err(|error| Ce128Error::Connection(format!("QUIC connection failed: {error}")))?;
    verify_negotiated_alpn(&connection, config)?;
    let mut driver = Driver::new(config)?;
    let (up0_id, up0_kind, mut up0_sender, mut up0_receiver) =
        driver.open_next(&connection).await?;
    if up0_kind != SubstreamKind::Up0 {
        return Err(Ce128Error::Framing("JAMNP did not open UP0 first".into()));
    }
    driver.flush(up0_id, &mut up0_sender).await?;
    await_handshake(&mut driver, up0_id, &mut up0_receiver, &connection).await?;

    let result = async {
        let mut payloads = Vec::new();
        payloads
            .try_reserve_exact(expected_hashes.len())
            .map_err(|_| {
                Ce128Error::Framing("unable to allocate raw CE128 session response list".into())
            })?;
        let mut total_bytes = 0usize;
        for expected_hash in expected_hashes {
            let payload = match request_raw_block(&mut driver, &connection, *expected_hash).await {
                Ok(payload) => payload,
                // A public archival peer may retain a newest prefix only. The
                // entries accumulated before an explicit CE128 availability
                // response are still exact, independently verifiable raw
                // blocks, so return that prefix for the collector to commit.
                // Do not turn an initial miss, transport error, malformed
                // response, or cancellation into a successful empty result.
                Err(Ce128Error::Unavailable) if !payloads.is_empty() => break,
                Err(error) => return Err(error),
            };
            total_bytes = total_bytes.checked_add(payload.len()).ok_or_else(|| {
                Ce128Error::Framing("raw CE128 session response length overflow".into())
            })?;
            if total_bytes > MAX_RAW_BLOCK_SESSION_BYTES {
                return Err(Ce128Error::Framing(format!(
                    "raw CE128 session response exceeds {MAX_RAW_BLOCK_SESSION_BYTES} bytes"
                )));
            }
            payloads.push(payload);
        }
        Ok(payloads)
    }
    .await;
    connection.close(0u32.into(), b"request complete");
    endpoint.wait_idle().await;
    result
}

/// Open one authenticated JAMNP-S session, discover a bounded directional
/// header range, then retrieve the matching complete blocks without opening a
/// second QUIC connection.
///
/// The range path is deliberately used only to discover the next trusted raw
/// request hashes. Smoldot verifies the requested direction's first binding
/// and every adjacent parent link before returning [`RawHeaderSpan`] values.
/// Each later raw response must begin with that exact header span; full header
/// and extrinsic authentication remains the collector's responsibility before
/// persistence.
async fn fetch_blocks_in_direction_once(
    config: &ClientConfig,
    expected_hash: Hash,
    direction: Direction,
    max_blocks: u32,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    let mut endpoint = Endpoint::client(bind_address(config.endpoint))
        .map_err(|error| Ce128Error::Connection(format!("cannot bind QUIC endpoint: {error}")))?;
    endpoint.set_default_client_config(quinn_client_config(config)?);
    let connection = endpoint
        .connect(config.endpoint, &config.peer_name())
        .map_err(|error| Ce128Error::Connection(format!("cannot start QUIC connection: {error}")))?
        .await
        .map_err(|error| Ce128Error::Connection(format!("QUIC connection failed: {error}")))?;
    verify_negotiated_alpn(&connection, config)?;
    let mut driver = Driver::new(config)?;
    let (up0_id, up0_kind, mut up0_sender, mut up0_receiver) =
        driver.open_next(&connection).await?;
    if up0_kind != SubstreamKind::Up0 {
        return Err(Ce128Error::Framing("JAMNP did not open UP0 first".into()));
    }
    driver.flush(up0_id, &mut up0_sender).await?;
    await_handshake(&mut driver, up0_id, &mut up0_receiver, &connection).await?;

    let result = fetch_blocks_in_direction_in_session(
        &mut driver,
        &connection,
        expected_hash,
        direction,
        max_blocks,
    )
    .await;
    connection.close(0u32.into(), b"request complete");
    endpoint.wait_idle().await;
    result
}

/// Fetch a directional raw CE128 batch after an already-authenticated UP0
/// handshake. Keeping this separate from connection setup lets the combined
/// anchor-plus-batch APIs retain their receipt and issue the range plus a
/// bounded concurrent raw-body window on the same `Driver`/QUIC connection.
async fn fetch_blocks_in_direction_in_session(
    driver: &mut Driver,
    connection: &Connection,
    expected_hash: Hash,
    direction: Direction,
    max_blocks: u32,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    let headers =
        request_raw_block_headers(driver, connection, expected_hash, direction, max_blocks).await?;
    if headers.is_empty() {
        return Err(Ce128Error::Framing(
            "CE128 range completed without a header".into(),
        ));
    }
    if headers.len()
        > usize::try_from(max_blocks).map_err(|_| {
            Ce128Error::Configuration("max_blocks cannot fit the local address space".into())
        })?
    {
        return Err(Ce128Error::Framing(
            "CE128 range exceeded the requested block count".into(),
        ));
    }

    let mut batch = RawBodyBatch::new(headers, driver.raw_body_stream_window)?;
    let mut slots: [Option<ActiveRawBody>; MAX_CONCURRENT_RAW_BODY_STREAMS] =
        std::array::from_fn(|_| None);
    let mut pending_open: Option<PendingRawBodyOpen> = None;

    loop {
        if batch.is_finished() {
            // An explicit unavailable response can race with speculative newer
            // bodies. They are never part of the returned prefix, so make the
            // matching QUIC cancellation visible before the caller closes the
            // completed session.
            if let Some(boundary) = batch.unavailable_index {
                cancel_raw_bodies_after_unavailability(
                    driver,
                    &mut slots,
                    &mut pending_open,
                    boundary,
                )?;
            }
            return batch.finish();
        }

        // Reserve only one QUIC opening at a time. If the peer initially
        // grants one bidi-stream credit, this branch remains selectable with
        // existing response reads rather than blocking all of them in a
        // second eager `open_bi().await`.
        if pending_open.is_none() {
            if let Some(slot_index) = slots.iter().position(Option::is_none) {
                if let Some((header_index, expected_hash)) = batch.next_raw_body_to_open() {
                    let request_id =
                        driver
                            .protocol
                            .request_raw_block(expected_hash)
                            .map_err(|error| {
                                Ce128Error::Configuration(format!(
                                    "cannot queue concurrent raw CE128 request: {error:?}"
                                ))
                            })?;
                    let kind = driver.reserve_next()?;
                    if !matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id)
                    {
                        return Err(Ce128Error::Framing(
                            "JAMNP reserved the wrong stream for concurrent CE128".into(),
                        ));
                    }
                    pending_open = Some(PendingRawBodyOpen {
                        header_index,
                        request_id,
                        kind,
                        slot_index,
                    });
                }
            }
        }

        let event = {
            // `RecvStream::read_chunk` is explicitly cancellation-safe. The
            // losing futures are dropped after `select_all` returns, allowing
            // us to retain direct ownership of every stream for an explicit
            // matching reset at an availability boundary.
            let mut waits: Vec<Pin<Box<dyn Future<Output = RawBodyMuxEvent> + '_>>> =
                Vec::with_capacity(MAX_CONCURRENT_RAW_BODY_STREAMS + 3);
            for (slot_index, slot) in slots.iter_mut().enumerate() {
                if let Some(active) = slot.as_mut() {
                    waits.push(Box::pin(async move {
                        RawBodyMuxEvent::Read(
                            slot_index,
                            active.receiver.read_chunk(16 * 1024, true).await,
                        )
                    }));
                }
            }
            if pending_open.is_some() {
                waits.push(Box::pin(async {
                    RawBodyMuxEvent::Opened(connection.open_bi().await)
                }));
            }
            waits.push(Box::pin(async {
                RawBodyMuxEvent::Incoming(connection.accept_bi().await)
            }));
            waits.push(Box::pin(async {
                RawBodyMuxEvent::Closed(connection.closed().await)
            }));
            let (event, _selected, remaining) = select_all(waits).await;
            drop(remaining);
            event
        };

        match event {
            RawBodyMuxEvent::Read(slot_index, read) => {
                let Some(active) = slots[slot_index].take() else {
                    return Err(Ce128Error::Framing(
                        "raw CE128 multiplexer selected an empty stream slot".into(),
                    ));
                };
                if batch.body_is_irrelevant_after_unavailability(active.header_index) {
                    let mut slot = Some(active);
                    cancel_active_raw_body(driver, &mut slot)?;
                    continue;
                }

                let response = match read {
                    Ok(Some(chunk)) => driver.feed_raw(active.stream_id, &chunk.bytes, false),
                    Ok(None) => match driver.feed_raw(active.stream_id, &[], true) {
                        Ok(Some(response)) => Ok(Some(response)),
                        Ok(None) => Err(Ce128Error::Framing(
                            "peer closed CE128 without a completed response".into(),
                        )),
                        Err(error) => Err(error),
                    },
                    Err(error) => {
                        let event = driver
                            .protocol
                            .substream_reset(active.stream_id, reset_reason(&error));
                        Err(peer_stream_read_error("raw CE128", &error, event))
                    }
                };

                match response {
                    Ok(None) => slots[slot_index] = Some(active),
                    Ok(Some(RawCe128Response::Block {
                        request_id,
                        payload,
                    })) if request_id == active.request_id => {
                        batch.record_payload(active.header_index, payload)?;
                    }
                    Ok(Some(RawCe128Response::Block { .. })) => {
                        return Err(Ce128Error::Framing(
                            "raw CE128 body response carried the wrong request identifier".into(),
                        ));
                    }
                    Ok(Some(RawCe128Response::Headers { .. })) => {
                        return Err(Ce128Error::Framing(
                            "CE128 body stream returned a header-range response".into(),
                        ));
                    }
                    Err(error) => {
                        if let Some(boundary) =
                            raw_body_failure(&mut batch, active.header_index, error)?
                        {
                            cancel_raw_bodies_after_unavailability(
                                driver,
                                &mut slots,
                                &mut pending_open,
                                boundary,
                            )?;
                        }
                    }
                }
            }
            RawBodyMuxEvent::Opened(opened) => {
                let pending = pending_open.take().ok_or_else(|| {
                    Ce128Error::Framing("raw CE128 multiplexer lost its opening reservation".into())
                })?;
                let (sender, receiver) = match opened {
                    Ok(streams) => streams,
                    Err(error) => return Err(driver.failed_open(pending.kind, error)),
                };
                let (stream_id, kind, mut sender, receiver) =
                    driver.register_opened(pending.kind, sender, receiver)?;
                if kind != pending.kind || slots[pending.slot_index].is_some() {
                    return Err(Ce128Error::Framing(
                        "JAMNP opened an unexpected concurrent CE128 stream".into(),
                    ));
                }
                driver.flush(stream_id, &mut sender).await?;
                slots[pending.slot_index] = Some(ActiveRawBody {
                    header_index: pending.header_index,
                    request_id: pending.request_id,
                    stream_id,
                    sender,
                    receiver,
                });
            }
            RawBodyMuxEvent::Incoming(accepted) => {
                let (sender, receiver) = accepted.map_err(|error| {
                    Ce128Error::Connection(format!(
                        "cannot accept incoming JAMNP stream ({})",
                        connection_error_context(&error)
                    ))
                })?;
                reject_unsolicited_raw_mux_stream(sender, receiver);
            }
            RawBodyMuxEvent::Closed(close_reason) => {
                return Err(Ce128Error::Connection(format!(
                    "QUIC closed during raw CE128 ({})",
                    connection_error_context(&close_reason)
                )));
            }
        }
    }
}

/// The open QUIC session and authenticated UP0 state shared by the combined
/// source-observation/CE128 operation. Keeping the receipt alongside the
/// driver lets a later fetch timeout, cancellation, or framing error retain
/// authenticated source evidence for the caller.
struct AuthenticatedUp0Session {
    endpoint: Endpoint,
    connection: Connection,
    driver: Driver,
    anchor: Up0FinalityAnchor,
    peer_leaves: Vec<Hash>,
}

/// Open one authenticated JAMNP-S session and retain its UP0 receipt for a
/// later same-session CE128 operation.
async fn open_authenticated_up0_session(
    config: &ClientConfig,
) -> Result<AuthenticatedUp0Session, Ce128Error> {
    let mut endpoint = Endpoint::client(bind_address(config.endpoint))
        .map_err(|error| Ce128Error::Connection(format!("cannot bind QUIC endpoint: {error}")))?;
    endpoint.set_default_client_config(quinn_client_config(config)?);
    let connection = endpoint
        .connect(config.endpoint, &config.peer_name())
        .map_err(|error| Ce128Error::Connection(format!("cannot start QUIC connection: {error}")))?
        .await
        .map_err(|error| Ce128Error::Connection(format!("QUIC connection failed: {error}")))?;
    let alpn = verify_negotiated_alpn(&connection, config)?;
    let peer_certificate_der = observed_peer_certificate_der(&connection)?;
    let mut driver = Driver::new(config)?;
    let (up0_id, up0_kind, mut up0_sender, mut up0_receiver) =
        driver.open_next(&connection).await?;
    if up0_kind != SubstreamKind::Up0 {
        return Err(Ce128Error::Framing("JAMNP did not open UP0 first".into()));
    }
    driver.flush(up0_id, &mut up0_sender).await?;
    let remote = await_handshake(&mut driver, up0_id, &mut up0_receiver, &connection).await?;
    let peer_leaves = remote.leaves.iter().map(|leaf| leaf.hash).collect();
    let anchor = up0_finality_anchor(
        config,
        remote,
        &mut driver,
        &connection,
        alpn,
        peer_certificate_der,
    );
    Ok(AuthenticatedUp0Session {
        endpoint,
        connection,
        driver,
        anchor,
        peer_leaves,
    })
}

fn validate_state_ranges(requests: &[VerifiedStateRequest]) -> Result<(), Ce128Error> {
    if requests.is_empty() || requests.len() > MAX_STATE_RANGES_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "CE129 requests must contain between 1 and {MAX_STATE_RANGES_PER_SESSION} ranges"
        )));
    }
    for request in requests {
        request.validate()?;
    }
    Ok(())
}

fn verified_state_response_bytes(response: &VerifiedStateResponse) -> Result<usize, Ce128Error> {
    let mut size = response
        .nodes
        .len()
        .checked_mul(64)
        .ok_or_else(|| Ce128Error::Framing("CE129 proof size overflow".into()))?;
    for (key, value) in &response.entries {
        let _ = key;
        size = size
            .checked_add(STATE_KEY_BYTES)
            .and_then(|total| total.checked_add(value.len()))
            .ok_or_else(|| Ce128Error::Framing("CE129 entry size overflow".into()))?;
    }
    Ok(size)
}

async fn fetch_verified_state_ranges_in_session(
    driver: &mut Driver,
    connection: &Connection,
    requests: &[VerifiedStateRequest],
) -> Result<Vec<VerifiedStateResponse>, Ce128Error> {
    validate_state_ranges(requests)?;
    let mut responses = Vec::new();
    responses
        .try_reserve_exact(requests.len())
        .map_err(|_| Ce128Error::Framing("unable to allocate CE129 response list".into()))?;
    let mut total_bytes = 0usize;
    for request in requests {
        let response = request_verified_state(driver, connection, request.clone()).await?;
        total_bytes = total_bytes
            .checked_add(verified_state_response_bytes(&response)?)
            .ok_or_else(|| Ce128Error::Framing("CE129 session size overflow".into()))?;
        if total_bytes > MAX_STATE_SESSION_BYTES {
            return Err(Ce128Error::Framing(format!(
                "CE129 session response exceeds {MAX_STATE_SESSION_BYTES} bytes"
            )));
        }
        responses.push(response);
    }
    Ok(responses)
}

fn validate_state_singletons(keys: &[StateKey], max_size: u32) -> Result<(), Ce128Error> {
    if keys.is_empty() || keys.len() > MAX_STATE_RANGES_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "CE129 singleton keys must contain between 1 and {MAX_STATE_RANGES_PER_SESSION} entries"
        )));
    }
    if max_size == 0 || max_size > MAX_STATE_RESPONSE_BYTES {
        return Err(Ce128Error::Configuration(format!(
            "CE129 max_size must be between 1 and {MAX_STATE_RESPONSE_BYTES}"
        )));
    }
    for (index, key) in keys.iter().enumerate() {
        if keys[..index].contains(key) {
            return Err(Ce128Error::Configuration(
                "CE129 singleton keys must not repeat".into(),
            ));
        }
    }
    Ok(())
}

/// Fetch the peer-UP0 target as one raw CE128 child, authenticate its exact
/// header digest against that UP0 target, then use its parent/root relationship
/// to execute singleton CE129 requests without opening a second QUIC session.
async fn fetch_tip_parent_state_singletons_in_session(
    config: &ClientConfig,
    driver: &mut Driver,
    connection: &Connection,
    expected_child_hash: Hash,
    keys: &[StateKey],
    max_size: u32,
) -> Result<(Vec<u8>, Vec<VerifiedStateResponse>), Ce128Error> {
    validate_state_singletons(keys, max_size)?;
    if expected_child_hash == config.genesis_hash {
        return Err(Ce128Error::Unavailable);
    }
    let child_payload = request_raw_block(driver, connection, expected_child_hash).await?;
    let params = config.params()?;
    let mut headers =
        decode_block_header_sequence(&params, &child_payload, config.max_response_bytes, 1)
            .map_err(|error| {
                Ce128Error::Framing(format!("cannot delimit CE128 child header: {error:?}"))
            })?;
    if headers.len() != 1 {
        return Err(Ce128Error::Framing(
            "single CE128 child response did not contain exactly one header".into(),
        ));
    }
    let child = headers.pop().ok_or_else(|| {
        Ce128Error::Framing("single CE128 child response omitted its header".into())
    })?;
    if child.hash != expected_child_hash {
        return Err(Ce128Error::Framing(
            "CE128 child header hash does not match the authenticated UP0 target".into(),
        ));
    }
    let header = Header::decode(&params, &child.encoded).map_err(|error| {
        Ce128Error::Framing(format!("cannot decode CE128 child header: {error:?}"))
    })?;
    if header.parent != child.parent {
        return Err(Ce128Error::Framing(
            "CE128 child header parent does not match its delimited metadata".into(),
        ));
    }
    let mut requests = Vec::new();
    requests.try_reserve_exact(keys.len()).map_err(|_| {
        Ce128Error::Framing("unable to allocate CE129 singleton request list".into())
    })?;
    for key in keys {
        requests.push(VerifiedStateRequest {
            block: header.parent,
            start: *key,
            end: *key,
            max_size,
            posterior_state_root: header.prior_state_root,
        });
    }
    let responses = fetch_verified_state_ranges_in_session(driver, connection, &requests).await?;
    Ok((child_payload, responses))
}

async fn fetch_headers_once(
    config: &ClientConfig,
    expected_hash: Hash,
    max_blocks: u32,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    let mut endpoint = Endpoint::client(bind_address(config.endpoint))
        .map_err(|error| Ce128Error::Connection(format!("cannot bind QUIC endpoint: {error}")))?;
    endpoint.set_default_client_config(quinn_client_config(config)?);
    let connection = endpoint
        .connect(config.endpoint, &config.peer_name())
        .map_err(|error| Ce128Error::Connection(format!("cannot start QUIC connection: {error}")))?
        .await
        .map_err(|error| Ce128Error::Connection(format!("QUIC connection failed: {error}")))?;
    verify_negotiated_alpn(&connection, config)?;
    let mut driver = Driver::new(config)?;
    let (up0_id, up0_kind, mut up0_sender, mut up0_receiver) =
        driver.open_next(&connection).await?;
    if up0_kind != SubstreamKind::Up0 {
        return Err(Ce128Error::Framing("JAMNP did not open UP0 first".into()));
    }
    driver.flush(up0_id, &mut up0_sender).await?;
    await_handshake(&mut driver, up0_id, &mut up0_receiver, &connection).await?;
    let result = request_raw_block_headers(
        &mut driver,
        &connection,
        expected_hash,
        Direction::DescendingInclusive,
        max_blocks,
    )
    .await
    .map(|headers| headers.into_iter().map(|header| header.encoded).collect());
    connection.close(0u32.into(), b"request complete");
    endpoint.wait_idle().await;
    result
}

/// Fetches one complete raw CE128 payload with a finite deadline and a caller
/// supplied cancellation token. A new connection is deliberately used for each
/// request until a target deployment demonstrates the exact peer transport;
/// this preserves clean shutdown and prevents an unverified session from
/// affecting later records.
pub async fn fetch_block_raw(
    config: &ClientConfig,
    expected_hash: Hash,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Vec<u8>, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    match cancellation
        .run_until_cancelled(tokio::time::timeout(
            timeout,
            fetch_once(config, expected_hash),
        ))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Ok(result)) => result,
        Some(Err(_)) => Err(Ce128Error::Timeout),
    }
}

/// Observes one remote UP0 finality assertion over an authenticated direct
/// JAMNP-S connection.
///
/// The timeout covers socket creation, TLS, ALPN verification, UP0 opening,
/// and receipt of the peer handshake. The result is source evidence only; it
/// does not verify GRANDPA finality or authenticate block/header bytes.
pub async fn observe_up0_finality_anchor(
    config: &ClientConfig,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Up0FinalityAnchor, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    match cancellation
        .run_until_cancelled(tokio::time::timeout(
            timeout,
            observe_up0_anchor_once(config),
        ))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Ok(result)) => result,
        Some(Err(_)) => Err(Ce128Error::Timeout),
    }
}

/// Fetch a bounded sequence of complete raw CE128 payloads over one
/// authenticated QUIC session.
///
/// ``timeout`` is a deadline for the whole connection, UP0 handshake, and all
/// sequential one-block exchanges. If a peer explicitly reports that it has
/// no block after a non-empty successful prefix, the prefix is returned in
/// request order. Each entry is still an exact raw ``Header ++ Extrinsic``
/// span and callers must authenticate it independently before storage. An
/// initial unavailable response, cancellation, or any other later failure is
/// returned as an error rather than a successful empty/ambiguous prefix.
pub async fn fetch_blocks_raw(
    config: &ClientConfig,
    expected_hashes: &[Hash],
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    if expected_hashes.is_empty() || expected_hashes.len() > MAX_RAW_BLOCKS_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "expected_hashes must contain between 1 and {MAX_RAW_BLOCKS_PER_SESSION} hashes"
        )));
    }
    match cancellation
        .run_until_cancelled(tokio::time::timeout(
            timeout,
            fetch_blocks_once(config, expected_hashes),
        ))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Ok(result)) => result,
        Some(Err(_)) => Err(Ce128Error::Timeout),
    }
}

/// Fetch a bounded descending-inclusive run of complete raw CE128 payloads
/// through one authenticated QUIC and UP0 session.
///
/// The native transport first obtains a CE128 header range, whose first hash
/// and parent linkage are checked by the vendored state machine, and then
/// requests matching raw blocks over a bounded concurrent CE128 window on
/// that *same* connection. Each returned raw payload must start with the exact header
/// bytes from that range. This avoids a connection-rate-limit race between
/// discovery and body retrieval while leaving full block authentication to the
/// caller. A peer may return a non-empty prefix when a later raw body becomes
/// explicitly unavailable.
pub async fn fetch_descending_blocks_raw(
    config: &ClientConfig,
    expected_hash: Hash,
    max_blocks: u32,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    let requested_blocks = usize::try_from(max_blocks).map_err(|_| {
        Ce128Error::Configuration("max_blocks cannot fit the local address space".into())
    })?;
    if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
        )));
    }
    match cancellation
        .run_until_cancelled(tokio::time::timeout(
            timeout,
            fetch_blocks_in_direction_once(
                config,
                expected_hash,
                Direction::DescendingInclusive,
                max_blocks,
            ),
        ))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Ok(result)) => result,
        Some(Err(_)) => Err(Ce128Error::Timeout),
    }
}

/// Fetch a bounded ascending-exclusive run of complete raw CE128 payloads
/// through one authenticated QUIC and UP0 session.
///
/// `expected_parent_hash` is the preceding known header (normally the
/// chainspec-pinned genesis header for the initial range). The native transport
/// obtains an ascending CE128 header range, verifies that every returned
/// header begins with that parent and continues by exact parent linkage, then
/// requests matching raw blocks over a bounded concurrent CE128 window on the
/// same connection. Each returned payload begins with the exact header bytes
/// from that range and remains in ascending response order.
pub async fn fetch_ascending_blocks_raw(
    config: &ClientConfig,
    expected_parent_hash: Hash,
    max_blocks: u32,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    let requested_blocks = usize::try_from(max_blocks).map_err(|_| {
        Ce128Error::Configuration("max_blocks cannot fit the local address space".into())
    })?;
    if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
        )));
    }
    match cancellation
        .run_until_cancelled(tokio::time::timeout(
            timeout,
            fetch_blocks_in_direction_once(
                config,
                expected_parent_hash,
                Direction::AscendingExclusive,
                max_blocks,
            ),
        ))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Ok(result)) => result,
        Some(Err(_)) => Err(Ce128Error::Timeout),
    }
}

/// Observe an authenticated UP0 finality assertion and fetch a bounded
/// descending-inclusive CE128 batch over that *same* QUIC/UP0 session.
///
/// When `explicit_start_hash` is `None`, the CE128 range begins at the final
/// hash advertised by the just-observed UP0 receipt. Supplying a hash instead
/// preserves a caller's stable cursor while still retaining the fresh UP0
/// assertion as source evidence. The timeout covers the complete connection,
/// UP0, range, and body exchanges. The returned receipt must still be
/// persisted before any caller advances a durable block cursor; block bytes
/// require the same independent authentication as `fetch_descending_blocks_raw`.
pub async fn observe_up0_and_fetch_descending_blocks_raw(
    config: &ClientConfig,
    explicit_start_hash: Option<Hash>,
    max_blocks: u32,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Up0AndDescendingBlocksOutcome, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    let requested_blocks = usize::try_from(max_blocks).map_err(|_| {
        Ce128Error::Configuration("max_blocks cannot fit the local address space".into())
    })?;
    if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
        )));
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut session = match cancellation
        .run_until_cancelled(tokio::time::timeout_at(
            deadline,
            open_authenticated_up0_session(config),
        ))
        .await
    {
        None => return Err(Ce128Error::Closed),
        Some(Ok(Ok(session))) => session,
        Some(Ok(Err(error))) => return Err(error),
        Some(Err(_)) => return Err(Ce128Error::Timeout),
    };
    let expected_hash =
        descending_start_hash(session.anchor.peer_finalized_hash, explicit_start_hash);
    // Genesis is a chainspec-pinned boundary, never CE128 evidence. Return
    // the valid UP0 receipt with an allowed empty batch so the Collector can
    // retain only its pinned genesis header.
    let result = if expected_hash == config.genesis_hash {
        Ok(Vec::new())
    } else {
        let cancellation_wait = Box::pin(cancellation.cancelled());
        let fetch = Box::pin(tokio::time::timeout_at(
            deadline,
            fetch_blocks_in_direction_in_session(
                &mut session.driver,
                &session.connection,
                expected_hash,
                Direction::DescendingInclusive,
                max_blocks,
            ),
        ));
        match select(cancellation_wait, fetch).await {
            Either::Left((_cancelled, _)) => Err(Ce128Error::Closed),
            Either::Right((result, _)) => match result {
                Ok(result) => result,
                Err(_) => Err(Ce128Error::Timeout),
            },
        }
    };
    session.connection.close(0u32.into(), b"request complete");
    session.endpoint.wait_idle().await;
    Ok(match result {
        Ok(payloads) => Up0AndBlocksOutcome::Complete {
            anchor: session.anchor,
            payloads,
        },
        Err(error) => Up0AndBlocksOutcome::FetchFailed {
            anchor: session.anchor,
            error,
        },
    })
}

/// Observe an authenticated UP0 finality assertion and fetch a bounded
/// ascending-exclusive CE128 batch over that *same* QUIC/UP0 session.
///
/// `expected_parent_hash` is required because ascending CE128 starts after a
/// locally retained parent rather than at a peer's advertised final. For
/// genesis-up synchronization it is the chainspec-pinned genesis header hash.
/// The returned anchor must be persisted before the independently
/// authenticated raw blocks or a durable cursor are persisted. If the CE128
/// range/body request fails after UP0 succeeds, the outcome still retains the
/// authenticated anchor for source provenance.
pub async fn observe_up0_and_fetch_ascending_blocks_raw(
    config: &ClientConfig,
    expected_parent_hash: Hash,
    max_blocks: u32,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Up0AndAscendingBlocksOutcome, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    let requested_blocks = usize::try_from(max_blocks).map_err(|_| {
        Ce128Error::Configuration("max_blocks cannot fit the local address space".into())
    })?;
    if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
        return Err(Ce128Error::Configuration(format!(
            "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
        )));
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut session = match cancellation
        .run_until_cancelled(tokio::time::timeout_at(
            deadline,
            open_authenticated_up0_session(config),
        ))
        .await
    {
        None => return Err(Ce128Error::Closed),
        Some(Ok(Ok(session))) => session,
        Some(Ok(Err(error))) => return Err(error),
        Some(Err(_)) => return Err(Ce128Error::Timeout),
    };
    let cancellation_wait = Box::pin(cancellation.cancelled());
    let fetch = Box::pin(tokio::time::timeout_at(
        deadline,
        fetch_blocks_in_direction_in_session(
            &mut session.driver,
            &session.connection,
            expected_parent_hash,
            Direction::AscendingExclusive,
            max_blocks,
        ),
    ));
    let result = match select(cancellation_wait, fetch).await {
        Either::Left((_cancelled, _)) => Err(Ce128Error::Closed),
        Either::Right((result, _)) => match result {
            Ok(result) => result,
            Err(_) => Err(Ce128Error::Timeout),
        },
    };
    session.connection.close(0u32.into(), b"request complete");
    session.endpoint.wait_idle().await;
    Ok(match result {
        Ok(payloads) => Up0AndBlocksOutcome::Complete {
            anchor: session.anchor,
            payloads,
        },
        Err(error) => Up0AndBlocksOutcome::FetchFailed {
            anchor: session.anchor,
            error,
        },
    })
}

/// Observe one authenticated UP0 assertion and execute a bounded set of
/// locally proof-verified CE129 ranges over that same QUIC/UP0 session.
///
/// Each request names the block whose posterior state is sought and carries
/// the independently authenticated posterior root to verify against. The
/// native transport validates range ordering, bounded response sizes, proof
/// nodes, ordered entries, inclusion, and completeness before exposing data.
/// It does not authenticate the supplied root or decide finality; callers must
/// bind that root to a verified direct child header before calling.
pub async fn observe_up0_and_fetch_verified_state_ranges(
    config: &ClientConfig,
    requests: &[VerifiedStateRequest],
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Up0AndStateRangesOutcome, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    validate_state_ranges(requests)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut session = match cancellation
        .run_until_cancelled(tokio::time::timeout_at(
            deadline,
            open_authenticated_up0_session(config),
        ))
        .await
    {
        None => return Err(Ce128Error::Closed),
        Some(Ok(Ok(session))) => session,
        Some(Ok(Err(error))) => return Err(error),
        Some(Err(_)) => return Err(Ce128Error::Timeout),
    };
    let cancellation_wait = Box::pin(cancellation.cancelled());
    let fetch = Box::pin(tokio::time::timeout_at(
        deadline,
        fetch_verified_state_ranges_in_session(&mut session.driver, &session.connection, requests),
    ));
    let result = match select(cancellation_wait, fetch).await {
        Either::Left((_cancelled, _)) => Err(Ce128Error::Closed),
        Either::Right((result, _)) => match result {
            Ok(result) => result,
            Err(_) => Err(Ce128Error::Timeout),
        },
    };
    session.connection.close(0u32.into(), b"request complete");
    session.endpoint.wait_idle().await;
    Ok(match result {
        Ok(responses) => Up0AndStateRangesOutcome::Complete {
            anchor: session.anchor,
            responses,
        },
        Err(error) => Up0AndStateRangesOutcome::FetchFailed {
            anchor: session.anchor,
            error,
        },
    })
}

/// Observe a fresh authenticated UP0 target, fetch exactly that target through
/// CE128, then fetch proof-verified singleton state entries for its parent on
/// the *same* QUIC/UP0 session.
///
/// This is a deliberately narrow diagnostic building block. It avoids a
/// second new connection between a fresh CE128 anchor and an availability-
/// sensitive CE129 request while making the required posterior-root relation
/// explicit: the named state block is the CE128 child's parent and its trusted
/// root is that child's `prior_state_root`.
pub async fn observe_up0_and_fetch_tip_parent_state_singletons(
    config: &ClientConfig,
    keys: &[StateKey],
    max_size: u32,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Up0AndTipParentStateRangesOutcome, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    validate_state_singletons(keys, max_size)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut session = match cancellation
        .run_until_cancelled(tokio::time::timeout_at(
            deadline,
            open_authenticated_up0_session(config),
        ))
        .await
    {
        None => return Err(Ce128Error::Closed),
        Some(Ok(Ok(session))) => session,
        Some(Ok(Err(error))) => return Err(error),
        Some(Err(_)) => return Err(Ce128Error::Timeout),
    };
    let expected_child_hash = session.anchor.peer_finalized_hash;
    let cancellation_wait = Box::pin(cancellation.cancelled());
    let fetch = Box::pin(tokio::time::timeout_at(
        deadline,
        fetch_tip_parent_state_singletons_in_session(
            config,
            &mut session.driver,
            &session.connection,
            expected_child_hash,
            keys,
            max_size,
        ),
    ));
    let result = match select(cancellation_wait, fetch).await {
        Either::Left((_cancelled, _)) => Err(Ce128Error::Closed),
        Either::Right((result, _)) => match result {
            Ok(result) => result,
            Err(_) => Err(Ce128Error::Timeout),
        },
    };
    session.connection.close(0u32.into(), b"request complete");
    session.endpoint.wait_idle().await;
    Ok(match result {
        Ok((child_payload, responses)) => Up0AndTipParentStateRangesOutcome::Complete {
            anchor: session.anchor,
            child_payload,
            responses,
        },
        Err(error) => Up0AndTipParentStateRangesOutcome::FetchFailed {
            anchor: session.anchor,
            error,
        },
    })
}

/// Fetches up to `max_blocks` descending-inclusive CE128 blocks and returns
/// the exact original bytes of each header, in response order.
///
/// Bodies are only structurally skipped by the vendored codec to locate their
/// boundaries; they are never copied into this result or re-encoded. A peer
/// may validly return a non-empty sequence shorter than `max_blocks`; callers
/// must continue from the parent of the final verified header if they require
/// more coverage.
pub async fn fetch_block_headers_raw(
    config: &ClientConfig,
    expected_hash: Hash,
    max_blocks: u32,
    timeout: Duration,
    cancellation: CancellationToken,
) -> Result<Vec<Vec<u8>>, Ce128Error> {
    if timeout.is_zero() {
        return Err(Ce128Error::Configuration(
            "timeout must be greater than zero".into(),
        ));
    }
    if max_blocks == 0 || max_blocks > MAX_BLOCK_HEADERS_PER_REQUEST {
        return Err(Ce128Error::Configuration(format!(
            "max_blocks must be between 1 and {MAX_BLOCK_HEADERS_PER_REQUEST}"
        )));
    }
    match cancellation
        .run_until_cancelled(tokio::time::timeout(
            timeout,
            fetch_headers_once(config, expected_hash, max_blocks),
        ))
        .await
    {
        None => Err(Ce128Error::Closed),
        Some(Ok(result)) => result,
        Some(Err(_)) => Err(Ce128Error::Timeout),
    }
}

/// Validates and copies one FFI hash argument.
pub fn hash_from_slice(value: &[u8], field: &str) -> Result<Hash, Ce128Error> {
    value.try_into().map_err(|_| {
        Ce128Error::Configuration(format!("{field} must be exactly {HASH_BYTES} bytes"))
    })
}

/// Validates and copies one FFI state-key argument.
pub fn state_key_from_slice(value: &[u8], field: &str) -> Result<StateKey, Ce128Error> {
    value.try_into().map_err(|_| {
        Ce128Error::Configuration(format!("{field} must be exactly {STATE_KEY_BYTES} bytes"))
    })
}

#[cfg(test)]
mod tests {
    mod candidate;

    use super::*;
    use smoldot::jam::net::{
        ProtocolError,
        raw::{RawCe128Error, RawCe128Request, RawCe128Response},
    };
    use smoldot::jam::types::{Block, Header};

    fn decode_hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0, "hex fixture must have an even length");
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }

    fn contract() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../../../../../contracts/jam-ce128/v1/ce128-v1.json"
        ))
        .expect("CE128 v1 contract fixture must be valid JSON")
    }

    fn contract_vector<'a>(contract: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
        contract["vectors"]
            .as_array()
            .expect("contract vectors must be an array")
            .iter()
            .find(|entry| entry["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing contract vector {name}"))
    }

    fn captured_params() -> Params {
        Params::from_protocol_parameters(&decode_hex(
            "0a00000000000000010000000000000064000000000000000200200000000c000000809698000000000080f0fa020000000000ca9a3b00000000002d31010000000008001000080003001800000008000600500004008000050000fa00008070d20000093d00000c000000c0000080000000000c00000a000000",
        ))
        .unwrap()
    }

    fn captured_protocol_parameters() -> Vec<u8> {
        decode_hex(
            "0a00000000000000010000000000000064000000000000000200200000000c000000809698000000000080f0fa020000000000ca9a3b00000000002d31010000000008001000080003001800000008000600500004008000050000fa00008070d20000093d00000c000000c0000080000000000c00000a000000",
        )
    }

    fn limits() -> Limits {
        Limits {
            max_message_size: 4096,
            max_warp_message_size: 4096,
            max_body_bytes: 0,
            max_leaves_in_handshake: 1,
            max_pending_requests: 1,
            max_streams: 3,
        }
    }

    fn handshake() -> Handshake {
        Handshake {
            final_: Final {
                hash: [7; HASH_BYTES],
                slot: 3,
            },
            leaves: Vec::new(),
        }
    }

    fn empty_extrinsic() -> Vec<u8> {
        // The seven top-level Gray Paper extrinsic component counts are all
        // zero. This gives the range decoder a structurally complete body
        // without making this transport test depend on application evidence.
        vec![0; 7]
    }

    fn range_test_block(parent: Hash, slot: u32) -> Block {
        Block {
            header: Header {
                parent,
                prior_state_root: [0x11; HASH_BYTES],
                extrinsic_hash: [0x22; HASH_BYTES],
                slot,
                epoch_mark: None,
                tickets_mark: None,
                author_index: 0,
                entropy_source: [0x33; 96],
                offenders_mark: Vec::new(),
                seal: [0x44; 96],
            },
            body: empty_extrinsic(),
        }
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut result = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        result.extend_from_slice(payload);
        result
    }

    fn raw_headers(values: &[&[u8]]) -> Vec<RawHeaderSpan> {
        values
            .iter()
            .enumerate()
            .map(|(index, encoded)| RawHeaderSpan {
                hash: [u8::try_from(index).unwrap(); HASH_BYTES],
                encoded: encoded.to_vec(),
            })
            .collect()
    }

    fn open_all_raw_body_indexes(batch: &mut RawBodyBatch) -> Vec<usize> {
        let mut indexes = Vec::new();
        while let Some((index, _)) = batch.next_raw_body_to_open() {
            indexes.push(index);
        }
        indexes
    }

    fn test_client_config(max_response_bytes: usize) -> Result<ClientConfig, Ce128Error> {
        ClientConfig::new(
            "127.0.0.1:40000",
            [1; HASH_BYTES],
            1,
            [2; HASH_BYTES],
            None,
            None,
            None,
            [3; HASH_BYTES],
            0,
            captured_protocol_parameters(),
            max_response_bytes,
            1,
        )
    }

    fn drain(connection: &mut SmoldotConnection, id: SubstreamId) -> (Vec<u8>, bool) {
        let mut result = Vec::new();
        let mut sent_fin = false;
        loop {
            let mut output = [0; 7];
            let progress = connection.read_write(id, &[], false, &mut output);
            assert!(progress.event.is_none());
            assert!(!progress.reset);
            result.extend_from_slice(&output[..progress.written]);
            sent_fin |= progress.finish_write;
            if progress.written == 0 {
                return (result, sent_fin);
            }
        }
    }

    /// Opens the exact UP0 lifecycle through the same sans-I/O state machine
    /// that production `Driver` instances own.
    fn up0_ready_driver_with_limits(
        remote: Handshake,
        transport_limits: Limits,
        raw_body_stream_window: usize,
    ) -> Driver {
        let mut driver = Driver {
            protocol: SmoldotConnection::new(captured_params(), handshake(), transport_limits)
                .unwrap(),
            next_stream_id: 1,
            raw_body_stream_window,
            handshake_wire: Vec::new(),
            handshake_wire_limit: 4_100,
        };
        assert_eq!(
            driver.protocol.desired_outgoing_substreams(),
            Some(SubstreamKind::Up0)
        );
        driver
            .protocol
            .substream_opened(1, SubstreamKind::Up0)
            .unwrap();
        let (up0_wire, up0_fin) = drain(&mut driver.protocol, 1);
        assert_eq!(up0_wire[0], 0);
        assert!(!up0_fin);

        let peer_handshake = frame(&remote.encode());
        assert_eq!(
            driver.feed_handshake(1, &peer_handshake, false).unwrap(),
            Some(remote)
        );
        assert_eq!(driver.handshake_wire, peer_handshake);
        driver.next_stream_id = 2;
        driver
    }

    fn up0_ready_driver(remote: Handshake) -> Driver {
        up0_ready_driver_with_limits(remote, limits(), 1)
    }

    /// Opens the exact UP0 then raw CE128 lifecycle through the same sans-I/O
    /// state machine that production `Driver` instances own.
    fn raw_ready_driver() -> Driver {
        let mut driver = up0_ready_driver(handshake());

        let request_id = driver
            .protocol
            .request_raw_block([0x42; HASH_BYTES])
            .unwrap();
        let kind = driver.protocol.desired_outgoing_substreams().unwrap();
        assert!(matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id));
        driver.protocol.substream_opened(2, kind).unwrap();
        let (wire, sent_fin) = drain(&mut driver.protocol, 2);
        assert!(sent_fin);
        assert_eq!(wire[0], 128);
        assert_eq!(u32::from_le_bytes(wire[1..5].try_into().unwrap()), 37);
        assert_eq!(&wire[5..37], &[0x42; HASH_BYTES]);
        assert_eq!(wire[37], 1);
        assert_eq!(&wire[38..], &1u32.to_le_bytes());
        driver.next_stream_id = 3;
        driver
    }

    #[test]
    fn raw_body_batch_returns_out_of_order_responses_in_ranged_order() {
        let mut batch = RawBodyBatch::new(raw_headers(&[b"h0", b"h1", b"h2"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![0, 1, 2]);

        batch.record_payload(2, b"h2-third".to_vec()).unwrap();
        batch.record_payload(1, b"h1-second".to_vec()).unwrap();
        assert!(!batch.is_finished());
        batch.record_payload(0, b"h0-first".to_vec()).unwrap();

        assert_eq!(
            batch.finish().unwrap(),
            vec![
                b"h0-first".to_vec(),
                b"h1-second".to_vec(),
                b"h2-third".to_vec()
            ]
        );
    }

    #[test]
    fn raw_body_batch_rejects_payload_without_its_exact_header_prefix() {
        let mut batch = RawBodyBatch::new(raw_headers(&[b"expected"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![0]);
        assert!(matches!(
            batch.record_payload(0, b"different-body".to_vec()),
            Err(Ce128Error::Framing(message)) if message.contains("does not begin")
        ));
    }

    #[test]
    fn raw_body_batch_returns_only_contiguous_prefix_before_later_unavailability() {
        let mut batch = RawBodyBatch::new(raw_headers(&[b"h0", b"h1", b"h2", b"h3"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![0, 1, 2, 3]);

        // The newest predecessor is still in flight while a later body and
        // the explicit availability boundary arrive first.
        batch.record_payload(1, b"h1-second".to_vec()).unwrap();
        batch.record_payload(3, b"h3-speculative".to_vec()).unwrap();
        assert_eq!(batch.record_unavailable(2).unwrap(), 2);
        assert!(!batch.is_finished());
        batch.record_payload(0, b"h0-first".to_vec()).unwrap();

        assert_eq!(
            batch.finish().unwrap(),
            vec![b"h0-first".to_vec(), b"h1-second".to_vec()]
        );
    }

    #[test]
    fn raw_body_batch_uses_the_earliest_unavailable_index_and_waits_for_predecessors() {
        let mut batch = RawBodyBatch::new(raw_headers(&[b"h0", b"h1", b"h2", b"h3"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![0, 1, 2, 3]);

        // A higher request can finish first. A later report from a closer
        // predecessor must shrink the boundary rather than permit a skip.
        assert_eq!(batch.record_unavailable(3).unwrap(), 3);
        assert_eq!(batch.record_unavailable(1).unwrap(), 1);
        assert!(!batch.is_finished());
        batch.record_payload(0, b"h0-first".to_vec()).unwrap();

        assert_eq!(batch.finish().unwrap(), vec![b"h0-first".to_vec()]);
    }

    #[test]
    fn raw_body_opening_frontier_stays_within_the_concurrent_window() {
        let mut batch = RawBodyBatch::new(
            raw_headers(&[b"h0", b"h1", b"h2", b"h3", b"h4", b"h5", b"h6", b"h7"]),
            4,
        )
        .unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![0, 1, 2, 3]);

        // Finishing newer bodies cannot run the opening frontier away from a
        // stalled oldest body, so speculative retention remains bounded.
        batch.record_payload(3, b"h3-fourth".to_vec()).unwrap();
        batch.record_payload(2, b"h2-third".to_vec()).unwrap();
        batch.record_payload(1, b"h1-second".to_vec()).unwrap();
        assert!(open_all_raw_body_indexes(&mut batch).is_empty());

        batch.record_payload(0, b"h0-first".to_vec()).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![4, 5, 6, 7]);
    }

    #[test]
    fn raw_body_batch_rejects_initial_unavailability_and_terminal_failures() {
        let mut unavailable = RawBodyBatch::new(raw_headers(&[b"h0", b"h1"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut unavailable), vec![0, 1]);
        assert_eq!(unavailable.record_unavailable(0).unwrap(), 0);
        assert!(matches!(unavailable.finish(), Err(Ce128Error::Unavailable)));

        let mut failed = RawBodyBatch::new(raw_headers(&[b"h0", b"h1"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut failed), vec![0, 1]);
        failed.record_payload(0, b"h0-first".to_vec()).unwrap();
        assert!(matches!(
            raw_body_failure(
                &mut failed,
                1,
                Ce128Error::Connection("peer rejected stream".into())
            ),
            Err(Ce128Error::Connection(message)) if message == "peer rejected stream"
        ));
    }

    #[test]
    fn raw_body_batch_enforces_the_session_payload_cap_at_commit() {
        let mut batch = RawBodyBatch::new(raw_headers(&[b"h0"]), 4).unwrap();
        assert_eq!(open_all_raw_body_indexes(&mut batch), vec![0]);
        batch.payload_bytes = MAX_RAW_BLOCK_SESSION_BYTES;
        assert!(matches!(
            batch.record_payload(0, b"h0-one-byte-over".to_vec()),
            Err(Ce128Error::Framing(message)) if message.contains("exceeds")
        ));
    }

    #[test]
    fn concurrent_raw_body_window_has_explicit_memory_and_protocol_limits() {
        let config = test_client_config(8 * 1024 * 1024).unwrap();
        assert_eq!(
            config.raw_body_stream_window(),
            MAX_CONCURRENT_RAW_BODY_STREAMS
        );
        let config_limits = config.limits();
        assert_eq!(
            config_limits.max_pending_requests,
            MAX_CONCURRENT_RAW_BODY_STREAMS
        );
        assert_eq!(
            config_limits.max_streams,
            MAX_CONCURRENT_RAW_BODY_STREAMS + 2
        );
        assert!(matches!(
            test_client_config(MAX_RAW_BODY_IN_FLIGHT_BYTES + 1),
            Err(Ce128Error::Configuration(message)) if message.contains("bounded concurrent")
        ));
    }

    #[test]
    fn concurrent_raw_streams_open_before_out_of_order_responses() {
        let mut concurrent_limits = limits();
        concurrent_limits.max_pending_requests = MAX_CONCURRENT_RAW_BODY_STREAMS;
        concurrent_limits.max_streams = MAX_CONCURRENT_RAW_BODY_STREAMS + 2;
        let mut driver = up0_ready_driver_with_limits(
            handshake(),
            concurrent_limits,
            MAX_CONCURRENT_RAW_BODY_STREAMS,
        );
        let mut opened = Vec::new();

        for index in 0..MAX_CONCURRENT_RAW_BODY_STREAMS {
            let expected_hash = [u8::try_from(index + 1).unwrap(); HASH_BYTES];
            let request_id = driver.protocol.request_raw_block(expected_hash).unwrap();
            let kind = driver.protocol.desired_outgoing_substreams().unwrap();
            assert!(matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id));
            let stream_id = u64::try_from(index + 2).unwrap();
            driver.protocol.substream_opened(stream_id, kind).unwrap();
            assert!(drain(&mut driver.protocol, stream_id).1);
            opened.push((stream_id, request_id, index));
        }
        assert!(driver.protocol.desired_outgoing_substreams().is_none());

        for (stream_id, request_id, index) in opened.into_iter().rev() {
            let payload = vec![u8::try_from(index).unwrap()];
            assert!(matches!(
                driver.feed_raw(stream_id, &frame(&payload), true).unwrap(),
                Some(super::RawCe128Response::Block { request_id: id, payload: response })
                    if id == request_id && response == payload
            ));
        }
    }

    #[test]
    fn combined_anchor_and_range_share_the_authenticated_up0_session() {
        let remote = Handshake {
            final_: Final {
                hash: [0x93; HASH_BYTES],
                slot: 99,
            },
            leaves: Vec::new(),
        };
        let mut driver = up0_ready_driver(remote.clone());

        // The combined path uses the just-observed final only if the caller
        // has no stable cursor. No second UP0 opening is possible: stream 1
        // remains the authenticated UP0 and the CE128 range opens stream 2.
        assert_eq!(
            descending_start_hash(remote.final_.hash, None),
            remote.final_.hash
        );
        let explicit = [0x94; HASH_BYTES];
        assert_eq!(
            descending_start_hash(remote.final_.hash, Some(explicit)),
            explicit
        );
        assert_eq!(driver.next_stream_id, 2);
        let request_id = driver
            .protocol
            .request_raw_blocks(descending_start_hash(remote.final_.hash, None), 1)
            .unwrap();
        let kind = driver.protocol.desired_outgoing_substreams().unwrap();
        assert!(matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id));
        driver.protocol.substream_opened(2, kind).unwrap();
        let (wire, sent_fin) = drain(&mut driver.protocol, 2);
        assert!(sent_fin);
        assert_eq!(wire[0], 128);
        assert_eq!(&wire[5..37], &remote.final_.hash);
    }

    #[test]
    fn up0_handshake_receipt_retains_the_exact_remote_framing() {
        let mut driver = Driver {
            protocol: SmoldotConnection::new(captured_params(), handshake(), limits()).unwrap(),
            next_stream_id: 1,
            raw_body_stream_window: 1,
            handshake_wire: Vec::new(),
            handshake_wire_limit: 4_100,
        };
        assert_eq!(
            driver.protocol.desired_outgoing_substreams(),
            Some(SubstreamKind::Up0)
        );
        driver
            .protocol
            .substream_opened(1, SubstreamKind::Up0)
            .unwrap();
        let _ = drain(&mut driver.protocol, 1);

        let remote = Handshake {
            final_: Final {
                hash: [0x51; HASH_BYTES],
                slot: 42,
            },
            leaves: vec![Final {
                hash: [0x52; HASH_BYTES],
                slot: 43,
            }],
        };
        let wire = frame(&remote.encode());
        let received = driver.feed_handshake(1, &wire, false).unwrap();
        assert_eq!(received, Some(remote));
        assert_eq!(driver.handshake_wire, wire);
    }

    #[test]
    fn up0_handshake_receipt_retains_fragmented_remote_framing() {
        let mut driver = Driver {
            protocol: SmoldotConnection::new(captured_params(), handshake(), limits()).unwrap(),
            next_stream_id: 1,
            raw_body_stream_window: 1,
            handshake_wire: Vec::new(),
            handshake_wire_limit: 4_100,
        };
        assert_eq!(
            driver.protocol.desired_outgoing_substreams(),
            Some(SubstreamKind::Up0)
        );
        driver
            .protocol
            .substream_opened(1, SubstreamKind::Up0)
            .unwrap();
        let _ = drain(&mut driver.protocol, 1);

        let remote = Handshake {
            final_: Final {
                hash: [0x61; HASH_BYTES],
                slot: 45,
            },
            leaves: Vec::new(),
        };
        let wire = frame(&remote.encode());
        assert_eq!(driver.feed_handshake(1, &wire[..2], false).unwrap(), None);
        assert_eq!(driver.feed_handshake(1, &wire[2..7], false).unwrap(), None);
        assert_eq!(
            driver.feed_handshake(1, &wire[7..], false).unwrap(),
            Some(remote)
        );
        assert_eq!(driver.handshake_wire, wire);
    }

    #[test]
    fn up0_handshake_receipt_stops_at_the_handshake_event_boundary() {
        let mut driver = Driver {
            protocol: SmoldotConnection::new(captured_params(), handshake(), limits()).unwrap(),
            next_stream_id: 1,
            raw_body_stream_window: 1,
            handshake_wire: Vec::new(),
            handshake_wire_limit: 4_100,
        };
        assert_eq!(
            driver.protocol.desired_outgoing_substreams(),
            Some(SubstreamKind::Up0)
        );
        driver
            .protocol
            .substream_opened(1, SubstreamKind::Up0)
            .unwrap();
        let _ = drain(&mut driver.protocol, 1);

        let remote = Handshake {
            final_: Final {
                hash: [0x71; HASH_BYTES],
                slot: 46,
            },
            leaves: Vec::new(),
        };
        let wire = frame(&remote.encode());
        // QUIC chunking is unrelated to the UP0 frame boundary. A subsequent
        // frame can arrive in the same read, but must not become part of the
        // handshake receipt once the state machine emits the handshake event.
        let mut chunk = wire.clone();
        chunk.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            driver.feed_handshake(1, &chunk, false).unwrap(),
            Some(remote)
        );
        assert_eq!(driver.handshake_wire, wire);
    }

    #[test]
    fn alpn_uses_the_first_eight_lowercase_hex_nibbles() {
        let mut genesis = [0; HASH_BYTES];
        genesis[..4].copy_from_slice(&[0xab, 0xcd, 0x01, 0x23]);
        assert_eq!(jamnp_s_alpn(&genesis), "jamnp-s/1/abcd0123");
        assert_eq!(jamnp_s_alpn_for_version(0, &genesis), "jamnp-s/0/abcd0123");
    }

    #[test]
    fn peer_name_is_lowercase_and_protocol_length() {
        let name = jamnp_s_peer_name(&[0xff; HASH_BYTES]);
        assert_eq!(name.len(), 53);
        assert!(name.starts_with('e'));
        assert!(
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        );
    }

    #[test]
    fn peer_name_matches_the_configured_little_endian_identity_encoding() {
        let public_key: Hash =
            decode_hex("4418fb8c85bb3985394a8c2756d3643457ce614546202a2f50b093d762499ace")
                .try_into()
                .unwrap();
        assert_eq!(
            jamnp_s_peer_name(&public_key),
            "eecgwpgwq3noky4ijm4jmvjtmuzv44qvigciusxakq5epnrfj2utb"
        );
    }

    #[test]
    fn hash_arguments_have_an_exact_width() {
        assert!(hash_from_slice(&[0; HASH_BYTES], "hash").is_ok());
        assert!(hash_from_slice(&[0; HASH_BYTES - 1], "hash").is_err());
    }

    #[test]
    fn no_pin_and_no_local_material_build_a_dynamic_identity_client() {
        let config = ClientConfig::new(
            "quic://127.0.0.1:40000",
            [1; HASH_BYTES],
            0,
            [2; HASH_BYTES],
            None,
            None,
            None,
            [3; HASH_BYTES],
            0,
            captured_protocol_parameters(),
            1_024,
            1,
        )
        .expect("ephemeral identity configuration must be valid");
        assert_eq!(config.configured_endpoint, "quic://127.0.0.1:40000");
        assert_eq!(config.endpoint.to_string(), "127.0.0.1:40000");
        assert!(config.peer_certificate_der.is_none());
        assert!(!config.local_certificate_der.is_empty());
        assert!(!config.local_private_key_der.is_empty());
        assert!(quinn_client_config(&config).is_ok());
    }

    #[test]
    fn dynamic_peer_verifier_requires_key_name_and_validity() {
        let (certificate_der, _) = generate_ephemeral_local_identity().unwrap();
        let (_, certificate) = parse_x509_certificate(&certificate_der).unwrap();
        let public_key = hash_from_slice(
            certificate.public_key().subject_public_key.data.as_ref(),
            "certificate public key",
        )
        .unwrap();
        let verifier = PeerIdentityVerifier::new(public_key);
        let server_name = ServerName::try_from(jamnp_s_peer_name(&public_key)).unwrap();
        rustls::client::danger::ServerCertVerifier::verify_server_cert(
            &verifier,
            &CertificateDer::from(certificate_der.clone()),
            &[],
            &server_name,
            &[],
            UnixTime::now(),
        )
        .expect("matching runtime peer identity must verify");

        let wrong_name = ServerName::try_from("wrong.example").unwrap();
        assert!(
            rustls::client::danger::ServerCertVerifier::verify_server_cert(
                &verifier,
                &CertificateDer::from(certificate_der),
                &[],
                &wrong_name,
                &[],
                UnixTime::now(),
            )
            .is_err()
        );

        let (other_certificate_der, _) = generate_ephemeral_local_identity().unwrap();
        assert!(
            rustls::client::danger::ServerCertVerifier::verify_server_cert(
                &verifier,
                &CertificateDer::from(other_certificate_der),
                &[],
                &server_name,
                &[],
                UnixTime::now(),
            )
            .is_err()
        );
    }

    #[test]
    fn ephemeral_identity_avoids_critical_extensions() {
        let (certificate_der, _) = generate_ephemeral_local_identity().unwrap();
        let (_, certificate) = parse_x509_certificate(&certificate_der).unwrap();
        assert!(
            certificate
                .extensions()
                .iter()
                .all(|extension| !extension.critical),
            "the no-secret interoperability identity must not carry a critical extension"
        );
    }

    #[test]
    fn dynamic_peer_identity_rejects_critical_extensions() {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let public_key_der = key_pair.public_key_der();
        let (_, public_key_info) = SubjectPublicKeyInfo::from_der(&public_key_der).unwrap();
        let public_key = hash_from_slice(
            public_key_info.subject_public_key.data.as_ref(),
            "test certificate public key",
        )
        .unwrap();
        let mut parameters =
            rcgen::CertificateParams::new(vec![jamnp_s_peer_name(&public_key)]).unwrap();
        parameters.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let certificate_der = parameters.self_signed(&key_pair).unwrap().der().to_vec();
        assert!(matches!(
            validate_peer_certificate(&certificate_der, &public_key),
            Err(Ce128Error::Configuration(message)) if message.contains("critical extension")
        ));
    }

    #[test]
    fn local_identity_is_all_or_nothing() {
        let result = ClientConfig::new(
            "127.0.0.1:40000",
            [1; HASH_BYTES],
            1,
            [2; HASH_BYTES],
            None,
            Some(vec![1]),
            None,
            [3; HASH_BYTES],
            0,
            captured_protocol_parameters(),
            1_024,
            1,
        );
        assert!(
            matches!(result, Err(Ce128Error::Configuration(message)) if message.contains("both local TLS"))
        );
    }

    #[test]
    fn peer_stream_diagnostics_preserve_reset_code_and_stage() {
        let error = quinn::ReadError::Reset(quinn::VarInt::from_u32(23));
        assert_eq!(read_error_context(&error), "peer stream-reset code=23");
        assert!(matches!(
            peer_stream_read_error("UP0", &error, None),
            Ce128Error::Connection(message)
                if message.contains("UP0") && message.contains("code=23")
        ));
    }

    #[test]
    fn raw_ce128_is_driven_by_the_vendored_connection_state_machine() {
        let mut driver = raw_ready_driver();
        let response = frame(&[1, 2, 3, 4]);
        for fragment in response.chunks(2) {
            assert!(driver.feed_raw(2, fragment, false).unwrap().is_none());
        }
        assert!(matches!(
            driver.feed_raw(2, &[], true).unwrap(),
            Some(super::RawCe128Response::Block { payload, .. }) if payload == vec![1, 2, 3, 4]
        ));
    }

    #[test]
    fn completed_raw_stream_allows_a_second_single_block_request_on_the_same_up0() {
        let mut driver = raw_ready_driver();
        assert!(matches!(
            driver.feed_raw(2, &frame(&[1, 2]), true).unwrap(),
            Some(super::RawCe128Response::Block { payload, .. }) if payload == vec![1, 2]
        ));

        // The completed response retired stream 2 but retained UP0. A second
        // one-block request therefore opens a fresh CE128 stream on the same
        // authenticated session rather than requiring another QUIC handshake.
        let request_id = driver
            .protocol
            .request_raw_block([0x43; HASH_BYTES])
            .unwrap();
        let kind = driver.protocol.desired_outgoing_substreams().unwrap();
        assert!(matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id));
        driver.protocol.substream_opened(3, kind).unwrap();
        let (wire, sent_fin) = drain(&mut driver.protocol, 3);
        assert!(sent_fin);
        assert_eq!(wire[0], 128);
        assert_eq!(u32::from_le_bytes(wire[1..5].try_into().unwrap()), 37);
        assert_eq!(&wire[5..37], &[0x43; HASH_BYTES]);
        assert_eq!(wire[37], 1);
        assert_eq!(&wire[38..], &1u32.to_le_bytes());
        assert!(matches!(
            driver.feed_raw(3, &frame(&[3, 4, 5]), true).unwrap(),
            Some(super::RawCe128Response::Block { payload, .. }) if payload == vec![3, 4, 5]
        ));
    }

    #[test]
    fn completed_header_range_allows_matching_raw_body_on_the_same_up0() {
        let mut driver = raw_ready_driver();
        // Retire the helper's initial one-block request first. This leaves an
        // authenticated UP0 stream and proves the normal raw-stream lifecycle
        // before switching to a range request.
        assert!(matches!(
            driver.feed_raw(2, &frame(&[1, 2]), true).unwrap(),
            Some(super::RawCe128Response::Block { payload, .. }) if payload == vec![1, 2]
        ));

        let params = captured_params();
        let second = range_test_block([0x42; HASH_BYTES], 11);
        // A descending response begins at `first` and then carries its parent
        // (`second`), so construct the older block before binding it into the
        // newer header.
        let first = range_test_block(second.header.hash(&params), 12);
        let first_header_encoded = first.header.encode(&params);
        let range_payload = [first.encode(&params), second.encode(&params)].concat();

        let request_id = driver
            .protocol
            .request_raw_blocks(first.header.hash(&params), 2)
            .unwrap();
        let kind = driver.protocol.desired_outgoing_substreams().unwrap();
        assert!(matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id));
        driver.protocol.substream_opened(3, kind).unwrap();
        let (_, sent_fin) = drain(&mut driver.protocol, 3);
        assert!(sent_fin);
        let headers = match driver.feed_raw(3, &frame(&range_payload), true).unwrap() {
            Some(super::RawCe128Response::Headers { headers, .. }) => headers,
            _ => panic!("range must yield exact header spans"),
        };
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].hash, first.header.hash(&params));
        assert_eq!(headers[0].encoded, first_header_encoded);
        assert_eq!(headers[1].hash, second.header.hash(&params));

        // A clean range response removes stream 3 from Smoldot's state
        // machine. It is therefore safe to request the matching complete
        // body immediately on a fresh CE128 stream without a second QUIC or
        // UP0 handshake.
        let request_id = driver.protocol.request_raw_block(headers[0].hash).unwrap();
        let kind = driver.protocol.desired_outgoing_substreams().unwrap();
        assert!(matches!(kind, SubstreamKind::RawCe128 { request_id: id } if id == request_id));
        driver.protocol.substream_opened(4, kind).unwrap();
        let (_, sent_fin) = drain(&mut driver.protocol, 4);
        assert!(sent_fin);
        let first_payload = first.encode(&params);
        assert!(matches!(
            driver.feed_raw(4, &frame(&first_payload), true).unwrap(),
            Some(super::RawCe128Response::Block { payload, .. }) if payload == first_payload
        ));
    }

    #[test]
    fn raw_ce128_contract_vectors_drive_the_vendor_framing() {
        let contract = contract();
        assert_eq!(contract["format"], "jam-explorer-jam-ce128");
        assert_eq!(contract["version"], 1);

        let success = contract_vector(&contract, "descending-inclusive-one");
        let expected_hash: Hash = decode_hex(success["expected_hash_hex"].as_str().unwrap())
            .try_into()
            .unwrap();
        assert_eq!(
            RawCe128Request::descending_inclusive(expected_hash)
                .encode(37)
                .unwrap(),
            decode_hex(success["request_wire_hex"].as_str().unwrap())
        );
        let mut response = RawCe128Response::new(4096);
        for fragment in decode_hex(success["response_wire_hex"].as_str().unwrap()).chunks(2) {
            response.push(fragment).unwrap();
        }
        assert_eq!(
            response.finish().unwrap(),
            decode_hex(success["response_payload_hex"].as_str().unwrap())
        );

        let empty = contract_vector(&contract, "empty-response-is-unavailable");
        let mut response = RawCe128Response::new(4096);
        response
            .push(&decode_hex(empty["response_wire_hex"].as_str().unwrap()))
            .unwrap();
        assert_eq!(response.finish(), Err(RawCe128Error::EmptyResponse));

        let over_limit = contract_vector(&contract, "declared-response-over-limit");
        let mut response =
            RawCe128Response::new(over_limit["max_response_bytes"].as_u64().unwrap() as usize);
        assert_eq!(
            response.push(&decode_hex(
                over_limit["response_wire_hex"].as_str().unwrap()
            )),
            Err(RawCe128Error::Protocol(ProtocolError::MessageTooLarge))
        );

        let trailing = contract_vector(&contract, "trailing-byte-is-invalid");
        let mut response = RawCe128Response::new(4096);
        assert_eq!(
            response.push(&decode_hex(trailing["response_wire_hex"].as_str().unwrap())),
            Err(RawCe128Error::Protocol(ProtocolError::TrailingResponse))
        );
    }

    #[test]
    fn driver_maps_fin_trailing_and_reset_lifecycle_failures() {
        let mut premature = raw_ready_driver();
        assert!(matches!(
            premature.feed_raw(2, &[], true),
            Err(Ce128Error::Framing(message)) if message.contains("UnexpectedFin")
        ));

        let mut trailing = raw_ready_driver();
        let mut wire = frame(&[9]);
        wire.push(0);
        assert!(matches!(
            trailing.feed_raw(2, &wire, true),
            Err(Ce128Error::Framing(message)) if message.contains("TrailingResponse")
        ));

        let mut reset = raw_ready_driver();
        let event = reset
            .protocol
            .substream_reset(2, RequestError::NoData)
            .expect("raw CE128 stream must be active");
        assert!(matches!(event_error(event), Some(Ce128Error::Unavailable)));
    }

    #[test]
    fn cancellation_wins_before_network_configuration_is_used() {
        let config = ClientConfig {
            configured_endpoint: "127.0.0.1:40000".into(),
            endpoint: "127.0.0.1:40000".parse().unwrap(),
            genesis_hash: [0; HASH_BYTES],
            alpn_version: 1,
            peer_public_key: [0; HASH_BYTES],
            peer_certificate_der: Some(vec![1]),
            local_certificate_der: vec![1],
            local_private_key_der: vec![1],
            local_finalized_hash: [0; HASH_BYTES],
            local_finalized_slot: 0,
            protocol_version: ProtocolVersion::V080,
            protocol_parameters: vec![],
            max_response_bytes: 37,
            max_handshake_leaves: 0,
        };
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        assert!(matches!(
            runtime.block_on(fetch_block_raw(
                &config,
                [0; HASH_BYTES],
                Duration::from_secs(1),
                cancellation,
            )),
            Err(Ce128Error::Closed)
        ));
    }
}
