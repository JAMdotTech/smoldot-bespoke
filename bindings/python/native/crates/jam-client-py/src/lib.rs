#![forbid(unsafe_code)]

use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use jam_ce128_core::requests::{self, PeerRequest, PeerResponse};
use jam_ce128_core::{
    Ce128Error, ClientConfig, MAX_BLOCK_HEADERS_PER_REQUEST, MAX_RAW_BLOCKS_PER_SESSION,
    MAX_STATE_RANGES_PER_SESSION, MAX_STATE_RESPONSE_BYTES, Up0AndAscendingBlocksOutcome,
    Up0AndDescendingBlocksOutcome, Up0AndStateRangesOutcome, Up0AndTipParentStateRangesOutcome,
    Up0FinalityAnchor, VerifiedStateRequest, VerifiedStateResponse, fetch_ascending_blocks_raw,
    fetch_block_headers_raw, fetch_block_raw, fetch_blocks_raw, fetch_descending_blocks_raw,
    hash_from_slice, observe_up0_and_fetch_ascending_blocks_raw,
    observe_up0_and_fetch_descending_blocks_raw, observe_up0_and_fetch_tip_parent_state_singletons,
    observe_up0_and_fetch_verified_state_ranges, observe_up0_finality_anchor, state_key_from_slice,
};
use pyo3::{
    create_exception,
    exceptions::{PyConnectionError, PyException, PyRuntimeError, PyTimeoutError, PyValueError},
    prelude::*,
    types::{PyBytes, PySequence},
};
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

create_exception!(jam_explorer_jam_client, Ce128UnavailableError, PyException);
create_exception!(jam_explorer_jam_client, Ce128FramingError, PyException);
create_exception!(jam_explorer_jam_client, Ce128ClosedError, PyException);

/// An immutable receipt for one authenticated peer's UP0 finality assertion.
///
/// This is source provenance, not a locally verified GRANDPA proof. The
/// `handshake_wire` property preserves the remote framed UP0 handshake exactly
/// as consumed by the native JAMNP-S state machine.
#[pyclass(frozen, name = "Up0FinalityAnchorReceipt")]
pub struct PyUp0FinalityAnchorReceipt {
    anchor: Up0FinalityAnchor,
}

#[pymethods]
impl PyUp0FinalityAnchorReceipt {
    #[getter]
    fn genesis_hash<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.anchor.genesis_hash).into()
    }

    #[getter]
    fn local_finalized_hash<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.anchor.local_finalized_hash).into()
    }

    #[getter]
    fn local_finalized_slot(&self) -> u32 {
        self.anchor.local_finalized_slot
    }

    #[getter]
    fn peer_finalized_hash<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.anchor.peer_finalized_hash).into()
    }

    #[getter]
    fn peer_finalized_slot(&self) -> u32 {
        self.anchor.peer_finalized_slot
    }

    #[getter]
    fn peer_leaf_count(&self) -> usize {
        self.anchor.peer_leaf_count
    }

    #[getter]
    fn handshake_wire<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.anchor.handshake_wire).into()
    }

    #[getter]
    fn configured_endpoint(&self) -> String {
        self.anchor.configured_endpoint.clone()
    }

    #[getter]
    fn connected_endpoint(&self) -> String {
        self.anchor.connected_endpoint.clone()
    }

    #[getter]
    fn peer_public_key<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.anchor.peer_public_key).into()
    }

    #[getter]
    fn alpn(&self) -> String {
        self.anchor.alpn.clone()
    }

    #[getter]
    fn peer_certificate_der<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.anchor.peer_certificate_der).into()
    }

    #[getter]
    fn peer_certificate_pinned(&self) -> bool {
        self.anchor.peer_certificate_pinned()
    }

    fn __repr__(&self) -> String {
        format!(
            "Up0FinalityAnchorReceipt(configured_endpoint={:?}, connected_endpoint={:?}, peer_finalized_slot={})",
            self.anchor.configured_endpoint,
            self.anchor.connected_endpoint,
            self.anchor.peer_finalized_slot
        )
    }
}

/// An immutable, bounded CE129 request whose result must be verified against
/// the caller-provided posterior state root.
#[pyclass(frozen, name = "Ce129StateRequest")]
pub struct PyCe129StateRequest {
    request: VerifiedStateRequest,
}

#[pymethods]
impl PyCe129StateRequest {
    #[new]
    #[pyo3(signature = (block_hash, start_key, end_key, posterior_state_root, *, max_size=800_000))]
    fn new(
        block_hash: &[u8],
        start_key: &[u8],
        end_key: &[u8],
        posterior_state_root: &[u8],
        max_size: u32,
    ) -> PyResult<Self> {
        let request = VerifiedStateRequest {
            block: hash_from_slice(block_hash, "block_hash").map_err(py_error)?,
            start: state_key_from_slice(start_key, "start_key").map_err(py_error)?,
            end: state_key_from_slice(end_key, "end_key").map_err(py_error)?,
            max_size,
            posterior_state_root: hash_from_slice(posterior_state_root, "posterior_state_root")
                .map_err(py_error)?,
        };
        request.validate().map_err(py_error)?;
        Ok(Self { request })
    }

    #[getter]
    fn block_hash<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.request.block).into()
    }

    #[getter]
    fn start_key<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.request.start).into()
    }

    #[getter]
    fn end_key<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.request.end).into()
    }

    #[getter]
    fn posterior_state_root<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.request.posterior_state_root).into()
    }

    #[getter]
    fn max_size(&self) -> u32 {
        self.request.max_size
    }

    fn __repr__(&self) -> String {
        format!("Ce129StateRequest(max_size={})", self.request.max_size)
    }
}

/// One proof-verified CE129 range result. `proof_nodes` preserves ordered
/// 64-byte Appendix-D boundary nodes, while `entries` preserves ordered key /
/// value pairs. It does not fabricate a separate raw wire transcript.
#[pyclass(frozen, name = "Ce129StateResponse")]
pub struct PyCe129StateResponse {
    response: VerifiedStateResponse,
}

#[pymethods]
impl PyCe129StateResponse {
    #[getter]
    fn block_hash<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.response.request.block).into()
    }

    #[getter]
    fn start_key<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.response.request.start).into()
    }

    #[getter]
    fn end_key<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.response.request.end).into()
    }

    #[getter]
    fn posterior_state_root<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.response.request.posterior_state_root).into()
    }

    #[getter]
    fn max_size(&self) -> u32 {
        self.response.request.max_size
    }

    #[getter]
    fn complete_to<'py>(&self, py: Python<'py>) -> Py<PyBytes> {
        PyBytes::new(py, &self.response.complete_to).into()
    }

    #[getter]
    fn proof_nodes<'py>(&self, py: Python<'py>) -> Vec<Py<PyBytes>> {
        self.response
            .nodes
            .iter()
            .map(|node| PyBytes::new(py, node).into())
            .collect()
    }

    #[getter]
    fn entries<'py>(&self, py: Python<'py>) -> Vec<(Py<PyBytes>, Py<PyBytes>)> {
        self.response
            .entries
            .iter()
            .map(|(key, value)| (PyBytes::new(py, key).into(), PyBytes::new(py, value).into()))
            .collect()
    }

    #[getter]
    fn proof_node_count(&self) -> usize {
        self.response.nodes.len()
    }

    #[getter]
    fn entry_count(&self) -> usize {
        self.response.entries.len()
    }
}

fn py_error(error: Ce128Error) -> PyErr {
    match error {
        Ce128Error::Configuration(message) => PyValueError::new_err(message),
        Ce128Error::Connection(message) => PyConnectionError::new_err(message),
        Ce128Error::Timeout => PyTimeoutError::new_err("JAMNP request timed out"),
        Ce128Error::Unavailable => Ce128UnavailableError::new_err("peer has no requested block"),
        Ce128Error::Framing(message) => Ce128FramingError::new_err(message),
        Ce128Error::Closed => Ce128ClosedError::new_err("CE128 client is closed"),
    }
}

/// A one-request-at-a-time native CE128 client.
///
/// The constructor receives an explicit remote identity and optionally a
/// certificate pin/local persistent identity. It never derives a P2P endpoint
/// from an RPC URL, and `close()` cancels a bounded in-flight request before
/// preventing future calls.
#[pyclass(subclass)]
pub struct Ce128Client {
    config: ClientConfig,
    runtime: Runtime,
    cancellation: CancellationToken,
    closed: AtomicBool,
    request_lock: Mutex<()>,
    request_timeout: Duration,
}

#[pymethods]
impl Ce128Client {
    #[new]
    #[pyo3(signature = (
        endpoint,
        genesis_hash,
        peer_public_key,
        local_finalized_hash,
        local_finalized_slot,
        protocol_parameters,
        *,
        alpn_version=1,
        peer_certificate_der=None,
        local_certificate_der=None,
        local_private_key_der=None,
        max_response_bytes=1_048_576,
        max_handshake_leaves=64,
        protocol_version="0.8.0",
        request_timeout_ms=10_000
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        endpoint: String,
        genesis_hash: &[u8],
        peer_public_key: &[u8],
        local_finalized_hash: &[u8],
        local_finalized_slot: u32,
        protocol_parameters: &[u8],
        alpn_version: u8,
        peer_certificate_der: Option<&[u8]>,
        local_certificate_der: Option<&[u8]>,
        local_private_key_der: Option<&[u8]>,
        max_response_bytes: usize,
        max_handshake_leaves: usize,
        protocol_version: &str,
        request_timeout_ms: u64,
    ) -> PyResult<Self> {
        if request_timeout_ms == 0 {
            return Err(PyValueError::new_err("request_timeout_ms must be positive"));
        }
        let config = ClientConfig::new(
            &endpoint,
            hash_from_slice(genesis_hash, "genesis_hash").map_err(py_error)?,
            alpn_version,
            hash_from_slice(peer_public_key, "peer_public_key").map_err(py_error)?,
            peer_certificate_der.map(<[u8]>::to_vec),
            local_certificate_der.map(<[u8]>::to_vec),
            local_private_key_der.map(<[u8]>::to_vec),
            hash_from_slice(local_finalized_hash, "local_finalized_hash").map_err(py_error)?,
            local_finalized_slot,
            protocol_parameters.to_vec(),
            max_response_bytes,
            max_handshake_leaves,
        )
        .and_then(|cfg| cfg.with_protocol_version(protocol_version))
        .map_err(py_error)?;
        let runtime = Runtime::new().map_err(|error| {
            PyRuntimeError::new_err(format!("cannot create CE128 runtime: {error}"))
        })?;
        Ok(Self {
            config,
            runtime,
            cancellation: CancellationToken::new(),
            closed: AtomicBool::new(false),
            request_lock: Mutex::new(()),
            request_timeout: Duration::from_millis(request_timeout_ms),
        })
    }

    /// Observes the peer's UP0 finality assertion over an authenticated direct
    /// JAMNP-S connection.
    ///
    /// The returned receipt is source evidence: it records the peer's reported
    /// finalized hash/slot, exact framed UP0 handshake, negotiated profile,
    /// and configured peer identity context. It does not verify GRANDPA
    /// finality and does not contact an HTTP or WebSocket RPC endpoint.
    fn observe_up0_finality_anchor(
        &self,
        py: Python<'_>,
        timeout_ms: u64,
    ) -> PyResult<Py<PyUp0FinalityAnchorReceipt>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let anchor = py.allow_threads(|| {
            self.runtime.block_on(observe_up0_finality_anchor(
                &config,
                Duration::from_millis(timeout_ms),
                cancellation,
            ))
        });
        Py::new(
            py,
            PyUp0FinalityAnchorReceipt {
                anchor: anchor.map_err(py_error)?,
            },
        )
    }

    /// Returns one complete, deframed CE128 payload for `expected_hash`.
    ///
    /// The GIL is released while the native connection, UP0 handshake, and
    /// CE128 exchange are in progress. The returned data has not been decoded
    /// or re-encoded.
    fn fetch_block_raw<'py>(
        &self,
        py: Python<'py>,
        expected_hash: &[u8],
        timeout_ms: u64,
    ) -> PyResult<Py<PyBytes>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let expected_hash = hash_from_slice(expected_hash, "expected_hash").map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let result = py.allow_threads(|| {
            self.runtime.block_on(fetch_block_raw(
                &config,
                expected_hash,
                Duration::from_millis(timeout_ms),
                cancellation,
            ))
        });
        let payload = result.map_err(py_error)?;
        Ok(PyBytes::new(py, &payload).into())
    }

    /// Returns a bounded ordered sequence of complete raw CE128 payloads.
    ///
    /// The native core opens one authenticated QUIC session, completes the
    /// UP0 handshake once, then opens one CE128 stream per supplied trusted
    /// hash in order. ``timeout_ms`` bounds that *whole* session. A peer may
    /// return a non-empty exact prefix when it explicitly lacks a later block;
    /// an initial unavailable response and all other failures raise instead.
    /// Existing ``fetch_block_raw`` remains the compatibility one-request API.
    fn fetch_blocks_raw<'py>(
        &self,
        py: Python<'py>,
        expected_hashes: Vec<Vec<u8>>,
        timeout_ms: u64,
    ) -> PyResult<Vec<Py<PyBytes>>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        if expected_hashes.is_empty() || expected_hashes.len() > MAX_RAW_BLOCKS_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "expected_hashes must contain between 1 and {MAX_RAW_BLOCKS_PER_SESSION} hashes"
            )));
        }
        let expected_hashes = expected_hashes
            .iter()
            .enumerate()
            .map(|(index, expected_hash)| {
                hash_from_slice(expected_hash, &format!("expected_hashes[{index}]"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let payloads = py.allow_threads(|| {
            self.runtime.block_on(fetch_blocks_raw(
                &config,
                &expected_hashes,
                Duration::from_millis(timeout_ms),
                cancellation,
            ))
        });
        payloads
            .map_err(py_error)?
            .into_iter()
            .map(|payload| Ok(PyBytes::new(py, &payload).into()))
            .collect()
    }

    /// Returns a bounded descending-inclusive run of complete raw CE128
    /// payloads through one QUIC and UP0 session.
    ///
    /// The native client first requests the CE128 header range, whose first
    /// hash and descending linkage are checked by the vendored state machine,
    /// then requests matching raw bodies over up to four bounded CE128 streams
    /// on the same connection. Every returned payload is prefix-bound to the
    /// exact ranged header bytes and the result remains in range order.
    /// ``timeout_ms`` covers the whole session. A peer
    /// may return only a non-empty prefix after an explicit later
    /// unavailability response; callers must still verify and persist each
    /// full block independently.
    fn fetch_descending_blocks_raw<'py>(
        &self,
        py: Python<'py>,
        expected_hash: &[u8],
        max_blocks: u32,
        timeout_ms: u64,
    ) -> PyResult<Vec<Py<PyBytes>>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let requested_blocks = usize::try_from(max_blocks)
            .map_err(|_| PyValueError::new_err("max_blocks cannot fit the local address space"))?;
        if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
            )));
        }
        let expected_hash = hash_from_slice(expected_hash, "expected_hash").map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let payloads = py.allow_threads(|| {
            self.runtime.block_on(fetch_descending_blocks_raw(
                &config,
                expected_hash,
                max_blocks,
                Duration::from_millis(timeout_ms),
                cancellation,
            ))
        });
        payloads
            .map_err(py_error)?
            .into_iter()
            .map(|payload| Ok(PyBytes::new(py, &payload).into()))
            .collect()
    }

    /// Returns a bounded ascending-exclusive run of complete raw CE128
    /// payloads through one QUIC and UP0 session.
    ///
    /// `expected_parent_hash` is the retained parent of the first requested
    /// child, normally the chainspec-pinned genesis header during genesis-up
    /// synchronization. The vendored state machine checks the requested
    /// parent and contiguous ascending linkage before full matching bodies are
    /// requested on the same connection. Returned payloads remain in child to
    /// tip order and are exact original `Header ++ Extrinsic` bytes.
    fn fetch_ascending_blocks_raw<'py>(
        &self,
        py: Python<'py>,
        expected_parent_hash: &[u8],
        max_blocks: u32,
        timeout_ms: u64,
    ) -> PyResult<Vec<Py<PyBytes>>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let requested_blocks = usize::try_from(max_blocks)
            .map_err(|_| PyValueError::new_err("max_blocks cannot fit the local address space"))?;
        if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
            )));
        }
        let expected_parent_hash =
            hash_from_slice(expected_parent_hash, "expected_parent_hash").map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let payloads = py.allow_threads(|| {
            self.runtime.block_on(fetch_ascending_blocks_raw(
                &config,
                expected_parent_hash,
                max_blocks,
                Duration::from_millis(timeout_ms),
                cancellation,
            ))
        });
        payloads
            .map_err(py_error)?
            .into_iter()
            .map(|payload| Ok(PyBytes::new(py, &payload).into()))
            .collect()
    }

    /// Observes one authenticated UP0 assertion and retrieves a bounded
    /// ascending CE128 batch over that same QUIC/UP0 session.
    ///
    /// `expected_parent_hash` is required because ascending CE128 begins after
    /// a locally retained parent instead of at a peer's final. The caller must
    /// retain the returned UP0 receipt before persisting block bytes or moving
    /// its forward cursor.
    #[pyo3(signature = (expected_parent_hash, *, max_blocks, timeout_ms))]
    fn observe_up0_and_fetch_ascending_blocks_raw<'py>(
        &self,
        py: Python<'py>,
        expected_parent_hash: &[u8],
        max_blocks: u32,
        timeout_ms: u64,
    ) -> PyResult<(Py<PyUp0FinalityAnchorReceipt>, Vec<Py<PyBytes>>)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let requested_blocks = usize::try_from(max_blocks)
            .map_err(|_| PyValueError::new_err("max_blocks cannot fit the local address space"))?;
        if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
            )));
        }
        let expected_parent_hash =
            hash_from_slice(expected_parent_hash, "expected_parent_hash").map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let result = py.allow_threads(|| {
            self.runtime
                .block_on(observe_up0_and_fetch_ascending_blocks_raw(
                    &config,
                    expected_parent_hash,
                    max_blocks,
                    Duration::from_millis(timeout_ms),
                    cancellation,
                ))
        });
        match result.map_err(py_error)? {
            Up0AndAscendingBlocksOutcome::Complete { anchor, payloads } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let payloads = payloads
                    .into_iter()
                    .map(|payload| Ok(PyBytes::new(py, &payload).into()))
                    .collect::<PyResult<Vec<_>>>()?;
                Ok((receipt, payloads))
            }
            Up0AndAscendingBlocksOutcome::FetchFailed { anchor, error } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let error = py_error(error);
                error.value(py).setattr("up0_anchor", receipt)?;
                Err(error)
            }
        }
    }

    /// Observes one authenticated UP0 assertion and retrieves a bounded
    /// descending CE128 batch over that same QUIC/UP0 session.
    ///
    /// With no ``start_hash``, the batch begins at the final hash in the
    /// receipt returned by this invocation. Supplying ``start_hash`` instead
    /// keeps a caller's existing durable cursor stable while retaining the
    /// new UP0 observation. The caller must persist the receipt before it
    /// persists evidence or advances a cursor from the returned payloads.
    #[pyo3(signature = (start_hash=None, *, max_blocks, timeout_ms))]
    fn observe_up0_and_fetch_descending_blocks_raw<'py>(
        &self,
        py: Python<'py>,
        start_hash: Option<&[u8]>,
        max_blocks: u32,
        timeout_ms: u64,
    ) -> PyResult<(Py<PyUp0FinalityAnchorReceipt>, Vec<Py<PyBytes>>)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let requested_blocks = usize::try_from(max_blocks)
            .map_err(|_| PyValueError::new_err("max_blocks cannot fit the local address space"))?;
        if max_blocks == 0 || requested_blocks > MAX_RAW_BLOCKS_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "max_blocks must be between 1 and {MAX_RAW_BLOCKS_PER_SESSION}"
            )));
        }
        let start_hash = start_hash
            .map(|hash| hash_from_slice(hash, "start_hash"))
            .transpose()
            .map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let result = py.allow_threads(|| {
            self.runtime
                .block_on(observe_up0_and_fetch_descending_blocks_raw(
                    &config,
                    start_hash,
                    max_blocks,
                    Duration::from_millis(timeout_ms),
                    cancellation,
                ))
        });
        match result.map_err(py_error)? {
            Up0AndDescendingBlocksOutcome::Complete { anchor, payloads } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let payloads = payloads
                    .into_iter()
                    .map(|payload| Ok(PyBytes::new(py, &payload).into()))
                    .collect::<PyResult<Vec<_>>>()?;
                Ok((receipt, payloads))
            }
            Up0AndDescendingBlocksOutcome::FetchFailed { anchor, error } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let error = py_error(error);
                error.value(py).setattr("up0_anchor", receipt)?;
                Err(error)
            }
        }
    }

    /// Returns up to `max_blocks` exact original CE128 header spans in
    /// descending-inclusive response order.
    ///
    /// The GIL is released while the QUIC connection, UP0 handshake, and
    /// CE128 exchange run. Bodies are structurally skipped only to find their
    /// boundaries; the returned bytes are copied directly from the response,
    /// never decoded and re-encoded. A short non-empty list is valid.
    fn fetch_block_headers_raw<'py>(
        &self,
        py: Python<'py>,
        expected_hash: &[u8],
        max_blocks: u32,
        timeout_ms: u64,
    ) -> PyResult<Vec<Py<PyBytes>>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        if max_blocks == 0 || max_blocks > MAX_BLOCK_HEADERS_PER_REQUEST {
            return Err(PyValueError::new_err(format!(
                "max_blocks must be between 1 and {MAX_BLOCK_HEADERS_PER_REQUEST}"
            )));
        }
        let expected_hash = hash_from_slice(expected_hash, "expected_hash").map_err(py_error)?;
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let headers = py.allow_threads(|| {
            self.runtime.block_on(fetch_block_headers_raw(
                &config,
                expected_hash,
                max_blocks,
                Duration::from_millis(timeout_ms),
                cancellation,
            ))
        });
        headers
            .map_err(py_error)?
            .into_iter()
            .map(|header| Ok(PyBytes::new(py, &header).into()))
            .collect()
    }

    /// Observes an authenticated UP0 assertion and executes a bounded set of
    /// CE129 state requests over that same QUIC/UP0 session.
    ///
    /// Each `Ce129StateRequest` must name a block and supply the independently
    /// authenticated posterior state root for that block. The native client
    /// verifies ordered entries and boundary nodes against that root before it
    /// returns a `Ce129StateResponse`. This is a state-proof check, not a
    /// GRANDPA finality check or a replacement for authenticating the child
    /// header that supplied the root.
    #[pyo3(signature = (requests, *, timeout_ms))]
    fn observe_up0_and_fetch_verified_state_ranges<'py>(
        &self,
        py: Python<'py>,
        requests: Vec<Py<PyCe129StateRequest>>,
        timeout_ms: u64,
    ) -> PyResult<(
        Py<PyUp0FinalityAnchorReceipt>,
        Vec<Py<PyCe129StateResponse>>,
    )> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        if requests.is_empty() || requests.len() > MAX_STATE_RANGES_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "requests must contain between 1 and {MAX_STATE_RANGES_PER_SESSION} CE129 ranges"
            )));
        }
        let requests = requests
            .iter()
            .map(|request| request.bind(py).borrow().request.clone())
            .collect::<Vec<_>>();
        for request in &requests {
            request.validate().map_err(py_error)?;
        }
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let result = py.allow_threads(|| {
            self.runtime
                .block_on(observe_up0_and_fetch_verified_state_ranges(
                    &config,
                    &requests,
                    Duration::from_millis(timeout_ms),
                    cancellation,
                ))
        });
        match result.map_err(py_error)? {
            Up0AndStateRangesOutcome::Complete { anchor, responses } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let responses = responses
                    .into_iter()
                    .map(|response| Py::new(py, PyCe129StateResponse { response }))
                    .collect::<PyResult<Vec<_>>>()?;
                Ok((receipt, responses))
            }
            Up0AndStateRangesOutcome::FetchFailed { anchor, error } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let error = py_error(error);
                error.value(py).setattr("up0_anchor", receipt)?;
                Err(error)
            }
        }
    }

    /// Observes a fresh UP0 target, fetches that one exact CE128 child, then
    /// requests singleton CE129 state keys for the child's parent over the
    /// same authenticated QUIC/UP0 connection.
    ///
    /// This narrowly avoids opening a second connection between the CE128
    /// anchor and availability-sensitive state requests. It returns the UP0
    /// receipt, original raw CE128 child payload, and proof-verified CE129
    /// responses. Callers must still authenticate the raw child payload before
    /// treating its parent/root relationship as evidence.
    #[pyo3(signature = (keys, *, max_size=800_000, timeout_ms))]
    fn observe_up0_and_fetch_tip_parent_state_singletons<'py>(
        &self,
        py: Python<'py>,
        keys: Vec<Vec<u8>>,
        max_size: u32,
        timeout_ms: u64,
    ) -> PyResult<(
        Py<PyUp0FinalityAnchorReceipt>,
        Py<PyBytes>,
        Vec<Py<PyCe129StateResponse>>,
    )> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        if keys.is_empty() || keys.len() > MAX_STATE_RANGES_PER_SESSION {
            return Err(PyValueError::new_err(format!(
                "keys must contain between 1 and {MAX_STATE_RANGES_PER_SESSION} CE129 singleton keys"
            )));
        }
        if max_size == 0 || max_size > MAX_STATE_RESPONSE_BYTES {
            return Err(PyValueError::new_err(format!(
                "max_size must be between 1 and {MAX_STATE_RESPONSE_BYTES}"
            )));
        }
        let keys = keys
            .iter()
            .enumerate()
            .map(|(index, key)| state_key_from_slice(key, &format!("keys[{index}]")))
            .collect::<Result<Vec<_>, _>>()
            .map_err(py_error)?;
        for (index, key) in keys.iter().enumerate() {
            if keys[..index].contains(key) {
                return Err(PyValueError::new_err(
                    "keys must contain distinct CE129 singleton keys",
                ));
            }
        }
        let _request = self
            .request_lock
            .lock()
            .map_err(|_| PyRuntimeError::new_err("CE128 request lock is poisoned"))?;
        if self.closed.load(Ordering::Acquire) {
            return Err(Ce128ClosedError::new_err("CE128 client is closed"));
        }
        let config = self.config.clone();
        let cancellation = self.cancellation.clone();
        let result = py.allow_threads(|| {
            self.runtime
                .block_on(observe_up0_and_fetch_tip_parent_state_singletons(
                    &config,
                    &keys,
                    max_size,
                    Duration::from_millis(timeout_ms),
                    cancellation,
                ))
        });
        match result.map_err(py_error)? {
            Up0AndTipParentStateRangesOutcome::Complete {
                anchor,
                child_payload,
                responses,
            } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let child_payload = PyBytes::new(py, &child_payload).into();
                let responses = responses
                    .into_iter()
                    .map(|response| Py::new(py, PyCe129StateResponse { response }))
                    .collect::<PyResult<Vec<_>>>()?;
                Ok((receipt, child_payload, responses))
            }
            Up0AndTipParentStateRangesOutcome::FetchFailed { anchor, error } => {
                let receipt = Py::new(py, PyUp0FinalityAnchorReceipt { anchor })?;
                let error = py_error(error);
                error.value(py).setattr("up0_anchor", receipt)?;
                Err(error)
            }
        }
    }

    fn _request_range(
        &self,
        py: Python<'_>,
        block_hash: &[u8],
        direction: u8,
        maximum: u32,
        headers: bool,
    ) -> PyResult<PyRange> {
        let hash = hash_from_slice(block_hash, "block_hash").map_err(py_error)?;
        let request = PeerRequest::range(hash, direction, maximum, headers).map_err(py_error)?;
        let PeerResponse::Range {
            payload,
            items,
            empty_reason,
        } = self.exchange(py, request)?
        else {
            return Err(PyRuntimeError::new_err("expected a block range"));
        };
        Ok((
            PyBytes::new(py, &payload).unbind(),
            items
                .iter()
                .map(|item| PyBytes::new(py, item).unbind())
                .collect(),
            empty_reason,
        ))
    }

    fn _request_exchange(
        &self,
        py: Python<'_>,
        kind: u8,
        messages: &Bound<'_, PySequence>,
    ) -> PyResult<Vec<Py<PyBytes>>> {
        let limits = self.config.exchange_limits();
        let count = messages.len()?;
        if count > limits.max_messages {
            return Err(PyValueError::new_err("too many JAMNP messages"));
        }
        let mut remaining = limits.max_bytes;
        let mut owned = Vec::with_capacity(count);
        for i in 0..count {
            let item = messages.get_item(i)?;
            let bytes = item.downcast::<PyBytes>()?.as_bytes();
            remaining = remaining
                .checked_sub(bytes.len())
                .ok_or_else(|| PyValueError::new_err("JAMNP request exceeds the byte limit"))?;
            owned.push(bytes.to_vec());
        }
        let request = PeerRequest::outbound(&self.config, kind, owned).map_err(py_error)?;
        let PeerResponse::Exchange(reply) = self.exchange(py, request)? else {
            return Err(PyRuntimeError::new_err(
                "expected a JAMNP exchange response",
            ));
        };
        Ok(reply
            .iter()
            .map(|message| PyBytes::new(py, message).unbind())
            .collect())
    }

    fn _request_state(
        &self,
        py: Python<'_>,
        block_hash: &[u8],
        start_key: &[u8],
        end_key: &[u8],
        max_size: u32,
    ) -> PyResult<PyStateRange> {
        let request = PeerRequest::state(
            hash_from_slice(block_hash, "block_hash").map_err(py_error)?,
            state_key_from_slice(start_key, "start_key").map_err(py_error)?,
            state_key_from_slice(end_key, "end_key").map_err(py_error)?,
            max_size,
        )
        .map_err(py_error)?;
        let PeerResponse::State {
            messages: (nodes_message, entries_message),
            decoded,
        } = self.exchange(py, request)?
        else {
            return Err(PyRuntimeError::new_err("expected a state range"));
        };
        Ok((
            (
                PyBytes::new(py, &nodes_message).unbind(),
                PyBytes::new(py, &entries_message).unbind(),
            ),
            decoded
                .nodes
                .iter()
                .map(|node| PyBytes::new(py, node).unbind())
                .collect(),
            decoded
                .entries
                .iter()
                .map(|(key, value)| {
                    (
                        PyBytes::new(py, key).unbind(),
                        PyBytes::new(py, value).unbind(),
                    )
                })
                .collect(),
        ))
    }

    /// Cancels a current request and permanently closes this client instance.
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancellation.cancel();
    }

    #[getter]
    fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

type PyRange = (Py<PyBytes>, Vec<Py<PyBytes>>, Option<&'static str>);
type PyStateRange = (
    (Py<PyBytes>, Py<PyBytes>),
    Vec<Py<PyBytes>>,
    Vec<(Py<PyBytes>, Py<PyBytes>)>,
);

impl Ce128Client {
    fn exchange(&self, py: Python<'_>, request: PeerRequest) -> PyResult<PeerResponse> {
        py.allow_threads(|| {
            let _guard = self
                .request_lock
                .lock()
                .map_err(|_| Ce128Error::Connection("request lock poisoned".into()))?;
            if self.closed.load(Ordering::Acquire) {
                return Err(Ce128Error::Closed);
            }
            self.runtime.block_on(requests::exchange(
                &self.config,
                request,
                self.request_timeout,
                self.cancellation.clone(),
            ))
        })
        .map_err(py_error)
    }
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add(
        "_PLACEHOLDER",
        PyBytes::new(module.py(), &requests::PLACEHOLDER),
    )?;
    module.add_class::<Ce128Client>()?;
    module.add_class::<PyUp0FinalityAnchorReceipt>()?;
    module.add_class::<PyCe129StateRequest>()?;
    module.add_class::<PyCe129StateResponse>()?;
    module.add(
        "Ce128UnavailableError",
        module.py().get_type::<Ce128UnavailableError>(),
    )?;
    module.add(
        "Ce128FramingError",
        module.py().get_type::<Ce128FramingError>(),
    )?;
    module.add(
        "Ce128ClosedError",
        module.py().get_type::<Ce128ClosedError>(),
    )?;
    Ok(())
}
