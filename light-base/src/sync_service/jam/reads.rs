// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Verified state reads over CE 129: one read at a time, served by one
//! connection at a time, each response proven against the root the caller
//! authenticated.

use super::{
    Ce129RangeDiagnostic, DiagnosticError, MAX_PEERS, PEER_STATE_FALLBACK_MAX_LAG, PeerStateTarget,
    STATE_READ_BYTES, ServicesStateRange, State,
    connection::{Conn, InFlight},
    log::{
        End, Hex, Keys, Opt, Tag, Token, event, read_purpose, request_ended, state_response_bytes,
        trust_str,
    },
};
use crate::{log, platform::PlatformRef};
use alloc::vec::Vec;
use smoldot::jam::{
    net,
    trie::{self, StateRequest, StateResponse, VerifiedRange},
    types::Hash,
};

/// Provenance of the header claim carrying this posterior state root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trust {
    Finalized,
    Authenticated,
    /// Prototype-only: a connected peer reported the header but the client has
    /// not independently verified it. CE 129 still proves values against its
    /// claimed root.
    PeerReported,
}

/// The provenance of a CE129 target. It does not imply header authentication
/// or finality; it only supplies caveated diagnostic context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerAttestationSource {
    AnnouncedHead,
    AdvertisedAvailability,
    /// A browser diagnostic supplied this block hash. This is input
    /// provenance only; it is not retained as a peer target or evidence.
    UserSupplied,
}

impl PeerAttestationSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AnnouncedHead => "peer-announced-head",
            Self::AdvertisedAvailability => "peer-advertised-availability",
            Self::UserSupplied => "user-supplied-input",
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StateRead {
    pub at: Hash,
    pub root: Hash,
    pub trust: Trust,
    /// Header whose posterior root `root` is: the read block itself when a
    /// GRANDPA target signs it (the warp join), or its child when the root is
    /// that child's prior state root. For `PeerReported`, this is provenance,
    /// not an independently authenticated header.
    pub root_header: Option<Hash>,
    pub request: StateRequest,
}

#[derive(Debug)]
pub(crate) struct StateReadResult {
    pub at: Hash,
    pub root: Hash,
    pub trust: Trust,
    pub root_header: Option<Hash>,
    pub range: VerifiedRange,
}

/// A singleton CE129 read whose returned value is only peer-attested. The
/// response framing and entry shape are checked, but its trie proof is not.
#[derive(Clone, Debug)]
pub(crate) struct PeerAttestedStateRead {
    pub block: Hash,
    pub slot: u32,
    pub source: PeerAttestationSource,
    pub request: StateRequest,
}

/// A value decoded from one structurally valid CE129 response without a trie
/// proof check. It is deliberately a different type from [`StateReadResult`]
/// so no discovery, warp, or verified consumer can use it by accident.
#[derive(Clone, Debug)]
pub(crate) struct PeerAttestedStateReadResult {
    pub block: Hash,
    pub slot: u32,
    pub source: PeerAttestationSource,
    pub value: Vec<u8>,
    /// Exact completed CE129 application-stream bytes, retained only for the
    /// explicitly unverified peer-attested path.
    pub request_wire: Vec<u8>,
    pub response_wire: Vec<u8>,
}

impl StateReadResult {
    /// Whether this is the result of `read`: same block, root, trust and root header.
    pub(super) fn answers(&self, read: &StateRead) -> bool {
        self.at == read.at
            && self.root == read.root
            && self.trust == read.trust
            && self.root_header == read.root_header
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateReadError {
    Unavailable,
    Malformed,
}

const MAX_SERVICES_STATE_ENTRIES: usize = 4_096;
pub(super) const RANGE_DIAGNOSTIC: &str = "diagnostic-ce129-range";

pub(super) enum PendingStateRead {
    Verified(
        StateRead,
        futures_channel::oneshot::Sender<Result<StateReadResult, StateReadError>>,
    ),
    PeerAttested(
        PeerAttestedStateRead,
        futures_channel::oneshot::Sender<Result<PeerAttestedStateReadResult, StateReadError>>,
    ),
    Services(
        StateRequest,
        futures_channel::oneshot::Sender<Result<ServicesStateRange, StateReadError>>,
    ),
    DiagnosticRange(
        StateRequest,
        bool, // Public requests use an aggregate receive budget.
        futures_channel::oneshot::Sender<Result<Ce129RangeDiagnostic, DiagnosticError>>,
    ),
}

impl PendingStateRead {
    fn request(&self) -> &StateRequest {
        match self {
            Self::Verified(read, _) => &read.request,
            Self::PeerAttested(read, _) => &read.request,
            Self::Services(request, _) | Self::DiagnosticRange(request, _, _) => request,
        }
    }

    fn canceled(&self) -> bool {
        match self {
            Self::Verified(_, tx) => tx.is_canceled(),
            Self::PeerAttested(_, tx) => tx.is_canceled(),
            Self::Services(_, tx) => tx.is_canceled(),
            Self::DiagnosticRange(_, _, tx) => tx.is_canceled(),
        }
    }

    fn trust(&self) -> Option<Trust> {
        match self {
            Self::Verified(read, _) => Some(read.trust),
            Self::PeerAttested(_, _) | Self::Services(_, _) | Self::DiagnosticRange(..) => None,
        }
    }

    fn purpose(&self) -> &'static str {
        match self {
            Self::Verified(read, _) => read_purpose(read.trust),
            Self::PeerAttested(_, _) => "peer-attested",
            Self::Services(_, _) => "services",
            Self::DiagnosticRange(..) => RANGE_DIAGNOSTIC,
        }
    }

    fn unavailable(self) {
        match self {
            Self::Verified(_, tx) => {
                let _ = tx.send(Err(StateReadError::Unavailable));
            }
            Self::PeerAttested(_, tx) => {
                let _ = tx.send(Err(StateReadError::Unavailable));
            }
            Self::Services(_, tx) => {
                let _ = tx.send(Err(StateReadError::Unavailable));
            }
            Self::DiagnosticRange(_, _, tx) => {
                let _ = tx.send(Err(DiagnosticError::Unavailable));
            }
        }
    }
}

pub(super) struct StateReads {
    pub(super) manual_ranges_only: bool,
    pub(super) pending: Option<PendingStateRead>,
    pub(super) owner: Option<usize>,
    pub(super) attempts: u8,
    peers: usize,
}

impl StateReads {
    pub(super) fn new(peers: usize) -> Self {
        Self {
            manual_ranges_only: false,
            pending: None,
            owner: None,
            attempts: 0,
            peers: peers.min(MAX_PEERS),
        }
    }

    fn finish_exhausted(&mut self) {
        if self.owner.is_none()
            && (0..self.peers).all(|peer| self.attempts & (1u8 << peer) != 0)
            && let Some(pending) = self.pending.take()
        {
            pending.unavailable();
        }
    }
    /// Bounded in-process API: caller supplies the authenticated root and trust.
    /// Dropping the receiver cancels the read at the next reservation/response.
    pub(super) fn start(
        &mut self,
        read: StateRead,
    ) -> Result<
        futures_channel::oneshot::Receiver<Result<StateReadResult, StateReadError>>,
        net::Error,
    > {
        if read.at != read.request.block
            || read.request.start > read.request.end
            || read.request.max_size == 0
        {
            return Err(net::Error::InvalidRequest);
        }
        let (tx, rx) = futures_channel::oneshot::channel();
        self.start_pending(PendingStateRead::Verified(read, tx))?;
        Ok(rx)
    }

    /// Starts a singleton CE129 read whose response is exposed as peer-attested
    /// data only. It shares the same bounded request slot as verified reads.
    pub(super) fn start_peer_attested(
        &mut self,
        read: PeerAttestedStateRead,
    ) -> Result<
        futures_channel::oneshot::Receiver<Result<PeerAttestedStateReadResult, StateReadError>>,
        net::Error,
    > {
        if read.block != read.request.block
            || read.request.start != read.request.end
            || read.request.max_size == 0
        {
            return Err(net::Error::InvalidRequest);
        }
        let (tx, rx) = futures_channel::oneshot::channel();
        self.start_pending(PendingStateRead::PeerAttested(read, tx))?;
        Ok(rx)
    }

    pub(super) fn start_services(
        &mut self,
        request: StateRequest,
    ) -> Result<
        futures_channel::oneshot::Receiver<Result<ServicesStateRange, StateReadError>>,
        net::Error,
    > {
        if request.start > request.end || !(1..=STATE_READ_BYTES).contains(&request.max_size) {
            return Err(net::Error::InvalidRequest);
        }
        let (tx, rx) = futures_channel::oneshot::channel();
        self.start_pending(PendingStateRead::Services(request, tx))?;
        Ok(rx)
    }

    fn start_pending(&mut self, pending: PendingStateRead) -> Result<(), net::Error> {
        if self.manual_ranges_only && !matches!(&pending, PendingStateRead::DiagnosticRange(..)) {
            return Err(net::Error::Closed);
        }
        if self.owner.is_none()
            && self
                .pending
                .as_ref()
                .is_some_and(PendingStateRead::canceled)
        {
            self.pending = None;
        }
        if self.pending.is_some() || self.owner.is_some() {
            if let PendingStateRead::DiagnosticRange(_, _, tx) = pending {
                let _ = tx.send(Err(DiagnosticError::StateReadBusy));
            }
            return Err(net::Error::Limit);
        }
        self.pending = Some(pending);
        self.attempts = 0;
        self.finish_exhausted();
        Ok(())
    }

    pub(super) fn start_diagnostic_range(
        &mut self,
        request: StateRequest,
        public: bool,
        tx: futures_channel::oneshot::Sender<Result<Ce129RangeDiagnostic, DiagnosticError>>,
    ) {
        let _ = self.start_pending(PendingStateRead::DiagnosticRange(request, public, tx));
    }

    pub(super) fn reserve(&mut self, peer: usize) -> Option<StateRequest> {
        if peer >= self.peers || self.owner.is_some() {
            return None;
        }
        if self.pending.as_ref()?.canceled() {
            self.pending = None;
            return None;
        }
        let bit = 1u8 << peer;
        if self.attempts & bit != 0 {
            return None;
        }
        self.attempts |= bit;
        self.owner = Some(peer);
        Some(self.pending.as_ref()?.request().clone())
    }

    pub(super) fn release(&mut self, peer: usize, transient: bool) {
        if self.owner == Some(peer) {
            self.owner = None;
            if matches!(
                self.pending.as_ref(),
                Some(PendingStateRead::DiagnosticRange(..))
            ) {
                self.pending.take().unwrap().unavailable();
                return;
            }
            if transient && peer < MAX_PEERS {
                self.attempts &= !(1u8 << peer);
            }
            self.finish_exhausted();
        }
    }

    #[cfg(test)]
    pub(super) fn received(
        &mut self,
        peer: usize,
        response: &StateResponse,
    ) -> Result<(), trie::ProofError> {
        self.received_with_wire(peer, response, Vec::new(), Vec::new())
    }

    /// Retains raw CE129 application frames for peer-attested diagnostics.
    /// Verified reads use the decoded response.
    pub(super) fn received_with_wire(
        &mut self,
        peer: usize,
        response: &StateResponse,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    ) -> Result<(), trie::ProofError> {
        if self.owner != Some(peer) {
            return Err(trie::ProofError::InvalidRange);
        }
        self.owner = None;
        match self
            .pending
            .as_ref()
            .ok_or(trie::ProofError::InvalidRange)?
        {
            PendingStateRead::Verified(read, _) => {
                let range = match trie::verify_range(&read.root, &read.request, response) {
                    Ok(range) => range,
                    Err(error) => {
                        self.finish_exhausted();
                        return Err(error);
                    }
                };
                let Some(PendingStateRead::Verified(read, tx)) = self.pending.take() else {
                    return Err(trie::ProofError::InvalidRange);
                };
                let _ = tx.send(Ok(StateReadResult {
                    at: read.at,
                    root: read.root,
                    trust: read.trust,
                    root_header: read.root_header,
                    range,
                }));
            }
            PendingStateRead::PeerAttested(read, _) => {
                // Do not call `verify_range` here: this branch exists only for
                // the explicitly caveated explorer method. It still accepts no
                // ambiguous range: the response must contain exactly its one
                // requested key.
                let matches_request =
                    response.entries.len() == 1 && response.entries[0].0 == read.request.start;
                let Some(PendingStateRead::PeerAttested(read, tx)) = self.pending.take() else {
                    return Err(trie::ProofError::InvalidRange);
                };
                let result = if matches_request {
                    Ok(PeerAttestedStateReadResult {
                        block: read.block,
                        slot: read.slot,
                        source: read.source,
                        value: response.entries[0].1.clone(),
                        request_wire,
                        response_wire,
                    })
                } else {
                    Err(StateReadError::Malformed)
                };
                let _ = tx.send(result);
            }
            PendingStateRead::Services(request, _) => {
                let matches_request = services_response_matches(request, response);
                let Some(PendingStateRead::Services(request, tx)) = self.pending.take() else {
                    return Err(trie::ProofError::InvalidRange);
                };
                let result = if matches_request {
                    Ok(ServicesStateRange {
                        block: request.block,
                        entries: response.entries.clone(),
                    })
                } else {
                    Err(StateReadError::Malformed)
                };
                let _ = tx.send(result);
            }
            PendingStateRead::DiagnosticRange(..) => return Err(trie::ProofError::InvalidRange),
        }
        Ok(())
    }

    pub(super) fn pending_trust(&self) -> Option<Trust> {
        self.pending.as_ref().and_then(PendingStateRead::trust)
    }

    pub(super) fn pending_purpose(&self) -> Option<&'static str> {
        self.pending.as_ref().map(PendingStateRead::purpose)
    }

    pub(super) fn pending_canceled(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(PendingStateRead::canceled)
    }
}

// A structurally valid response is still only peer-reported. In particular,
// an empty or short response does not prove absence or range coverage.
fn services_response_matches(request: &StateRequest, response: &StateResponse) -> bool {
    if response.entries.len() > MAX_SERVICES_STATE_ENTRIES
        || response
            .entries
            .windows(2)
            .any(|entries| entries[0].0 >= entries[1].0)
    {
        return false;
    }
    let mut encoded_size = response.nodes.len() * 64;
    for (key, value) in &response.entries {
        if *key < request.start || *key > request.end {
            return false;
        }
        let length_prefix = smoldot::jam::codec::encode_natural(value.len() as u64);
        encoded_size += key.len() + length_prefix.len() + value.len();
    }
    encoded_size <= request.max_size as usize
}

impl State {
    /// Builds CE 129 reads from connected peer header claims. The newest live
    /// header is always tried first. A CE 128 header fetched at the peer's
    /// advertised state-availability hint is used only if the live tip cannot
    /// be served and remains within the bounded near-head retention window.
    /// Neither anchor is a finality claim.
    pub(super) fn peer_reported_reads(
        &self,
        start: trie::StateKey,
        end: trie::StateKey,
        max_size: u32,
    ) -> Vec<StateRead> {
        let mut anchors = Vec::with_capacity(2);
        if let Some(anchor) = self.peer_state_anchor {
            anchors.push(anchor);
        }
        if let Some(anchor) = self.peer_served_state_anchor
            && self.peer_state_anchor.is_none_or(|live| {
                live.slot.saturating_sub(anchor.slot) <= PEER_STATE_FALLBACK_MAX_LAG
            })
            && !anchors
                .iter()
                .any(|existing| existing.header == anchor.header)
        {
            anchors.push(anchor);
        }
        anchors
            .into_iter()
            .map(|anchor| StateRead {
                at: anchor.parent,
                root: anchor.prior_state_root,
                trust: Trust::PeerReported,
                root_header: Some(anchor.header),
                request: StateRequest {
                    block: anchor.parent,
                    start,
                    end,
                    max_size,
                },
            })
            .collect()
    }

    /// Builds the explicitly caveated raw CE129 reads. An announced head is
    /// freshest. The peer-advertised retained-state target is a fallback only
    /// while it remains near the live peer target; it is not a finality claim.
    pub(super) fn peer_attested_reads(
        &self,
        start: trie::StateKey,
        end: trie::StateKey,
        max_size: u32,
    ) -> Vec<PeerAttestedStateRead> {
        let mut targets: Vec<PeerStateTarget> = Vec::with_capacity(2);
        if let Some(target) = self.peer_attested_target {
            targets.push(target);
        }
        if let Some(target) = self.peer_availability_target
            && self.peer_attested_target.is_none_or(|live| {
                live.slot.saturating_sub(target.slot) <= PEER_STATE_FALLBACK_MAX_LAG
            })
            && !targets
                .iter()
                .any(|existing| existing.block == target.block)
        {
            targets.push(target);
        }
        targets
            .into_iter()
            .map(|target| PeerAttestedStateRead {
                block: target.block,
                slot: target.slot,
                source: target.source,
                request: StateRequest {
                    block: target.block,
                    start,
                    end,
                    max_size,
                },
            })
            .collect()
    }

    /// The most recent peer-reported read. Kept for narrow callers and tests;
    /// a state snapshot tries the near-head fallback only when it is needed.
    #[cfg(test)]
    pub(super) fn peer_reported_read(
        &self,
        start: trie::StateKey,
        end: trie::StateKey,
        max_size: u32,
    ) -> Option<StateRead> {
        self.peer_reported_reads(start, end, max_size)
            .into_iter()
            .next()
    }

    /// Wait until the best chain has an authenticated child of the finalized head.
    pub(super) fn finalized_read(
        &self,
        start: trie::StateKey,
        end: trie::StateKey,
        max_size: u32,
    ) -> Option<StateRead> {
        let at = self.tree.finalized().hash();
        let child = self
            .tree
            .ancestors(&self.tree.best().hash())
            .find(|child| child.parent() == at)?;
        let root = child.encoded().get(32..64)?.try_into().ok()?;
        Some(StateRead {
            at,
            root,
            trust: Trust::Authenticated,
            root_header: Some(child.hash()),
            request: StateRequest {
                block: at,
                start,
                end,
                max_size,
            },
        })
    }
}

impl<P: PlatformRef> Conn<'_, P> {
    pub(super) async fn diagnostic_state_response(
        &mut self,
        id: net::RequestId,
        response: Result<StateResponse, net::ProtocolError>,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    ) -> Result<(), End> {
        let Some(flight) = self
            .state_requested
            .take()
            .filter(|flight| flight.id == id && flight.tag.purpose == RANGE_DIAGNOSTIC)
        else {
            return Err(End::UnexpectedResponse);
        };
        let mut state = self.state.lock().await;
        if state.reads.owner != Some(self.peer_index) {
            return Err(End::UnexpectedResponse);
        }
        let Some(PendingStateRead::DiagnosticRange(request, _, tx)) = state.reads.pending.take()
        else {
            return Err(End::UnexpectedResponse);
        };
        state.reads.owner = None;
        drop(state);
        let response = response
            .map_err(|kind| super::Ce129RangeError {
                diagnostic: alloc::format!("{kind:?}"),
                kind,
            })
            .and_then(|response| {
                let size = response_wire.len().saturating_sub(8);
                smoldot::jam::requests::validate_state(&request, &response, size).map_err(
                    |kind| {
                        // Preserve the detailed errors exposed by the v0.1.0 diagnostic RPC.
                        let diagnostic = if response.entries.windows(2).any(|p| p[0].0 >= p[1].0) {
                            "entries are not in strictly increasing key order"
                        } else if response
                            .entries
                            .iter()
                            .any(|(key, _)| *key < request.start || *key > request.end)
                        {
                            "entry outside the inclusive requested range"
                        } else if {
                            let mut seen = alloc::collections::BTreeSet::new();
                            response.nodes.iter().any(|node| !seen.insert(node))
                        } {
                            "duplicate boundary node"
                        } else {
                            "encoded response exceeds requested maximum size"
                        };
                        super::Ce129RangeError {
                            kind,
                            diagnostic: diagnostic.into(),
                        }
                    },
                )?;
                Ok(response)
            });
        let outcome = if response.is_ok() { "ok" } else { "malformed" };
        request_ended!(
            self,
            "jam-state-request-ended",
            flight,
            outcome,
            bytes = response_wire.len()
        );
        let _ = tx.send(Ok(Ce129RangeDiagnostic {
            request,
            peer: self.peer_address.clone(),
            elapsed_ms: u64::try_from(super::log::elapsed_ms(self.platform, &flight.queued))
                .unwrap_or(u64::MAX),
            response,
            request_wire,
            response_wire,
        }));
        Ok(())
    }

    /// Handles a CE 129 response: the reserved read's proof.
    pub(super) async fn state_response(
        &mut self,
        request_id: net::RequestId,
        response: StateResponse,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    ) -> Result<(), End> {
        let Some(r) = self.state_requested.take().filter(|r| r.id == request_id) else {
            return Err(End::UnexpectedResponse);
        };
        let entries = response.entries.len();
        let nodes = response.nodes.len();
        let bytes = state_response_bytes(&response);
        if let Err(error) = self.state.lock().await.reads.received_with_wire(
            self.peer_index,
            &response,
            request_wire,
            response_wire,
        ) {
            request_ended!(
                self,
                "jam-state-request-ended",
                r,
                "rejected",
                entries = entries,
                nodes = nodes,
                bytes = bytes,
                error = Token(&error)
            );
            event!(
                self,
                "jam-state-rejected",
                slot = self.peer_index,
                req = r.tag.req,
                error = ?error
            );
            return Err(End::StateRejected);
        }
        request_ended!(
            self,
            "jam-state-request-ended",
            r,
            "ok",
            entries = entries,
            nodes = nodes,
            bytes = bytes
        );
        Ok(())
    }

    /// Handles a failed CE 129 request.
    pub(super) async fn state_failed(&mut self, reason: net::RequestError) -> Result<(), End> {
        if let Some(r) = self.state_requested.take() {
            request_ended!(self, "jam-state-request-ended", r, "failed", error = ?reason);
            if r.tag.purpose == RANGE_DIAGNOSTIC {
                let mut state = self.state.lock().await;
                if state.reads.owner != Some(self.peer_index) {
                    return Err(End::UnexpectedResponse);
                }
                let Some(PendingStateRead::DiagnosticRange(_, _, tx)) = state.reads.pending.take()
                else {
                    return Err(End::UnexpectedResponse);
                };
                state.reads.owner = None;
                let _ = tx.send(Err(DiagnosticError::StateTransport(reason)));
                return Ok(());
            }
        }
        self.state
            .lock()
            .await
            .reads
            .release(self.peer_index, reason == net::RequestError::Transient);
        if self.warp.is_some()
            || !matches!(
                reason,
                net::RequestError::NoData | net::RequestError::ResetWithoutCode
            )
        {
            return Err(End::StateFailed);
        }
        Ok(())
    }

    /// Takes the pending read, if this connection may serve it, and requests it.
    pub(super) async fn request_state(&mut self) -> Result<(), End> {
        let mut s = self.state.lock().await;
        if !s.stopped
            && s.warp_owner.is_none_or(|owner| owner == self.peer_index)
            && let Some(request) = s.reads.reserve(self.peer_index)
        {
            let trust = s.reads.pending_trust();
            let purpose = s.reads.pending_purpose().unwrap_or("state");
            let keys = alloc::format!("{}", Keys(&request));
            let block = request.block;
            let max_size = request.max_size;
            let start = request.start;
            let end = request.end;
            let result = if matches!(
                s.reads.pending,
                Some(PendingStateRead::DiagnosticRange(_, true, _))
            ) {
                self.connection.request_exact_state(request)
            } else if purpose == RANGE_DIAGNOSTIC {
                self.connection.request_diagnostic_state(request)
            } else {
                self.connection.request_state(request)
            };
            match result {
                Ok(id) => {
                    let tag = Tag::new(purpose);
                    self.state_requested = Some(InFlight::new(id, (), self.platform.now(), tag));
                    self.local_progress = true;
                    event!(
                        self,
                        "jam-state-request-queued",
                        slot = self.peer_index,
                        req = tag.req,
                        purpose = tag.purpose,
                        block = Hex(&block),
                        trust = Opt(trust.map(trust_str)),
                        keys = keys,
                        max_size = max_size,
                        start_key = Hex(&start),
                        end_key = Hex(&end)
                    );
                }
                Err(_) => {
                    s.reads.release(self.peer_index, true);
                    return Err(End::RequestRefused);
                }
            }
        }
        Ok(())
    }
}
