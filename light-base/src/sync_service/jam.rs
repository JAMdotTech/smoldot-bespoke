// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Header-only JAM synchronization with verified GRANDPA root advancement.
//!
//! Two connection slots draw peers from a pool of bootnodes and validators
//! read from `C(8)`.
//!
//! Memory is bounded: the header tree and its rebuild copy share [`TREE_BYTES`]
//! and hold at most 4096 headers, a response is at most [`FRAME_BYTES`] and a
//! warp response [`WARP_BYTES`], each connection keeps at most [`REPAIR_LIMIT`]
//! repair headers and as many announcements, and at most [`MAX_SUBSCRIBERS`]
//! subscriber queues hold at most 1 MiB each. A block larger than
//! [`FRAME_BYTES`] cannot be fetched, which stalls sync at it.

use super::{BlockNotification, Notification, SubscribeAll};
use crate::{
    jam_webtransport_cert::{P256PeerId, P256PeerIdParseError},
    log,
    platform::PlatformRef,
};
use alloc::{string::String, sync::Arc, vec::Vec};
use connection::slot_loop;
use core::{num::NonZeroUsize, time::Duration};
use discovery::{Discovery, Peer, Pool, Source};
use futures_lite::{StreamExt as _, future};
use reads::{
    PeerAttestationSource, PeerAttestedStateRead, PeerAttestedStateReadResult, StateRead,
    StateReadError, StateReadResult, StateReads, Trust,
};
use smoldot::jam::{
    chain_spec::{self, JamChainSpec},
    codec,
    finality::{self, AuthoritySet},
    net,
    params::Params,
    state::{LightState, StateError},
    tree::{self, HeaderTree},
    trie::{self, StateRequest},
    types::{BlockRequest, Direction, Final, GenesisLightState, Hash, Header},
    verify::verified_genesis,
};

const TREE_BYTES: usize = 16 * 1024 * 1024;
const FRAME_BYTES: usize = 1024 * 1024;
const WARP_BYTES: usize = 8 * 1024 * 1024;
const REPAIR_LIMIT: usize = 8;
const MAX_SUBSCRIBERS: usize = 8;
const MAX_PEERS: usize = 2;
const TIMEOUT: Duration = Duration::from_secs(20);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Upper bound on a state read response, enough for the warp join's `C(4)` to
/// `C(11)` range at full parameters.
const STATE_READ_BYTES: u32 = 800_000;
/// Do not render an availability fallback that is more than this many slots
/// behind the newest live peer header. Solonovo's observed CE 129 window is
/// about this size; a wider gap is presented as unavailable rather than stale.
const PEER_STATE_FALLBACK_MAX_LAG: u32 = 128;
/// An idle slot re-checks the pool at least this often.
const POOL_POLL: Duration = Duration::from_millis(500);
/// A slot on a discovered peer checks this often whether a bootnode is due.
const PREEMPT_POLL: Duration = Duration::from_secs(1);

/// Why a JAM chain cannot be added.
#[derive(Debug, derive_more::Display, derive_more::Error)]
pub enum ConfigError {
    /// The chain specification is larger than 16 MiB.
    #[display("chain specification exceeds 16 MiB")]
    SpecTooLarge,
    /// The chain specification is invalid.
    #[display("{_0}")]
    Spec(chain_spec::Error),
    /// The `bootnodes_p256` entry at `index` is not a P-256 curve point.
    #[display("JAM P256 identity of bootnodes_p256 entry {index}: {source:?}")]
    P256Identity {
        index: usize,
        source: P256PeerIdParseError,
    },
    /// The trusted starting state is invalid.
    #[display("JAM starting state: {_0:?}")]
    StartingState(StateError),
    /// The protocol parameters need more memory than the driver's budget.
    #[display("JAM trusted parameters exceed memory budget")]
    MemoryBudget,
    /// The trusted anchor does not fit in the header tree.
    #[display("JAM trusted anchor exceeds tree budget")]
    AnchorExceedsTreeBudget,
    /// The genesis header gives no valid GRANDPA authority set.
    #[display("JAM genesis finality: {_0}")]
    GenesisFinality(finality::Error),
    /// The chain spec has no `bootnodes_p256` entry and no genesis validator
    /// that can be dialed over WebTransport.
    #[display(
        "JAM chain spec has no dialable peer: it has no bootnodes_p256 entry, and no \
         validator in the genesis C(8) advertises a valid P-256 identity with a port"
    )]
    NoDialablePeer,
    /// The chain is already used by too many clients.
    #[display("too many chain references")]
    TooManyReferences,
}

pub(crate) struct Config {
    announcement_only: bool,
    capture_up0: bool,
    params: Params,
    tree: HeaderTree,
    /// The chain spec's `bootnodes_p256`.
    peers: Vec<Peer>,
    /// The genesis `C(8)` validators with a P-256 identity and a port: the
    /// pool's initial discovered set.
    genesis: Vec<Peer>,
    header_bytes: usize,
    authorities: AuthoritySet,
    max_blocks: usize,
    tree_config: tree::Config,
}

impl Config {
    pub(crate) fn from_spec(spec: &JamChainSpec) -> Result<Self, ConfigError> {
        let params = spec.params().clone();
        let (header_bytes, limits) = memory_limits(&params)?;
        let max_blocks = limits.max_blocks;
        let (header, raw_state) = spec.checkpoint().map_or(
            (spec.genesis_header(), spec.genesis_light_state()),
            |checkpoint| (&checkpoint.header, &checkpoint.state),
        );
        let state = Self::anchor_state(&params, raw_state)?;
        let authorities = match spec.checkpoint() {
            Some(checkpoint) => checkpoint.finality.clone(),
            None => {
                AuthoritySet::from_genesis(&params, header).map_err(ConfigError::GenesisFinality)?
            }
        };
        let mut peers: Vec<Peer> = Vec::new();
        for (index, node) in spec.boot_nodes().enumerate() {
            let identity = P256PeerId::from_text(&node.p256_id_text)
                .map_err(|source| ConfigError::P256Identity { index, source })?;
            peers.push(Peer {
                identity,
                ip: node.ip,
                port: node.port,
                source: Source::Bootnode,
            });
        }
        // Liveness sources only, like bootnodes: whatever they serve is verified
        // the same way. Records whose key is not a curve point are skipped.
        let genesis: Vec<Peer> = if spec.pin_bootnode() {
            Vec::new()
        } else {
            spec.genesis_validators()
                .filter_map(|endpoint| Peer::discovered(&endpoint))
                .map(|peer| Peer {
                    source: Source::Genesis,
                    ..peer
                })
                .collect()
        };
        if peers.is_empty() && genesis.is_empty() && !spec.announcement_only() {
            return Err(ConfigError::NoDialablePeer);
        }
        let root = verified_genesis(&params, header.clone(), state);
        let tree = HeaderTree::new(params.clone(), root, limits)
            .map_err(|_| ConfigError::AnchorExceedsTreeBudget)?;
        Ok(Self {
            announcement_only: spec.announcement_only(),
            capture_up0: spec.capture_up0(),
            params,
            tree,
            peers,
            genesis,
            authorities,
            max_blocks: max_blocks.get(),
            header_bytes,
            tree_config: limits,
        })
    }

    fn anchor_state(
        params: &Params,
        raw_state: &GenesisLightState,
    ) -> Result<LightState, ConfigError> {
        let state =
            LightState::from_anchor(params, raw_state).map_err(ConfigError::StartingState)?;
        state.validate(params).map_err(ConfigError::StartingState)?;
        Ok(state)
    }
}

fn memory_limits(params: &Params) -> Result<(usize, tree::Config), ConfigError> {
    // Worst-case owned header and post-state allocations, including vector capacity
    // slack. Two complete trees cover the survivor copy the tree makes on eviction.
    let validators = usize::from(params.max_validators);
    let epoch = usize::try_from(params.epoch_len).map_err(|_| ConfigError::MemoryBudget)?;
    let header_bytes = epoch
        .checked_mul(80)
        .and_then(|n| n.checked_add(validators * 192 + 2048))
        .ok_or(ConfigError::MemoryBudget)?;
    let state_bytes = epoch
        .checked_mul(160)
        .and_then(|n| n.checked_add(validators * 256 + 2048))
        .ok_or(ConfigError::MemoryBudget)?;
    if header_bytes > FRAME_BYTES / 2 || state_bytes > TREE_BYTES / 8 {
        return Err(ConfigError::MemoryBudget);
    }
    // Reserve one worst-case epoch/state and header for verification; keep the
    // second-tree allowance while eviction rebuilds survivors.
    let max_bytes = (TREE_BYTES - header_bytes - state_bytes) / 2;
    let max_blocks = (max_bytes / (HeaderTree::node_overhead() + 297)).min(4096);
    let max_blocks = NonZeroUsize::new(max_blocks)
        .filter(|n| n.get() >= 2)
        .ok_or(ConfigError::MemoryBudget)?;
    Ok((
        header_bytes,
        tree::Config {
            max_blocks,
            max_bytes,
            max_epoch_records: NonZeroUsize::new(8).ok_or(ConfigError::MemoryBudget)?,
        },
    ))
}

struct State {
    announcement_only: bool,
    capture_up0: bool,
    reads: StateReads,
    tree: HeaderTree,
    /// Highest-slot header reported by a connected peer. This prototype anchor
    /// is deliberately independent of header-tree verification.
    peer_state_anchor: Option<PeerStateAnchor>,
    /// A full header fetched by CE 128 at a peer's advertised state-availability
    /// hint. It is deliberately distinct from the newest live announcement:
    /// the peer may retain this older state while refusing the live tip.
    peer_served_state_anchor: Option<PeerStateAnchor>,
    /// Newest target block named by a peer header. It is used only by the
    /// caveated peer-attested snapshot method, never by verification or sync.
    peer_attested_target: Option<PeerStateTarget>,
    /// A peer's advertised retained state target. It is a bounded fallback for
    /// the caveated method, not a finality claim despite the protocol field's
    /// historical `Final` name.
    peer_availability_target: Option<PeerStateTarget>,
    /// One explicitly user-triggered CE128 probe. It is deliberately separate
    /// from sync and state-availability requests so its outcome can be shown
    /// to the browser without changing the header tree.
    diagnostic_ce128: Option<PendingCe128Diagnostic>,
    /// Once a handshaken connection claims an exchange, it owns the reply.
    /// Requests are never replayed on another peer after a disconnect.
    exchange: Option<PendingExchange>,
    manual_finality: Option<PendingFinalityDiagnostic>,
    params: Params,
    subscribers: Vec<async_channel::Sender<Notification>>,
    stopped: bool,
    /// The verified tree has reached its retention budget. Peer observations can continue.
    header_imports_paused: bool,
    header_bytes: usize,
    authorities: AuthoritySet,
    max_blocks: usize,
    /// A single shared proof reservation, deduplicated across peer drivers.
    proof_owner: Option<(usize, Hash)>,
    /// Attempted configured peers per retained target. Never grows beyond the tree.
    proof_attempts: Vec<(Hash, u8)>,
    tree_config: tree::Config,
    warp_owner: Option<usize>,
    warp_revision: u64,
    /// Refusals apply only to this exact finalized root, by distinct peers.
    root_refusals: Option<(Hash, u8)>,
    peer_count: usize,
    discovery: Discovery,
}

/// A peer-reported header's claim about its parent's posterior state. The
/// claim lets the prototype ask CE 129 for a useful live state before header
/// verification/finality catches up; only the CE 129 response is proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerStateAnchor {
    parent: Hash,
    prior_state_root: Hash,
    header: Hash,
    slot: u32,
}

/// A block hash the connected peer says it can use as a CE129 state target.
/// It has no authenticated state root and is intentionally kept separate from
/// [`PeerStateAnchor`], whose root is used by the proof-verified read path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerStateTarget {
    block: Hash,
    slot: u32,
    source: PeerAttestationSource,
}

/// Errors surfaced by one browser-requested network diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiagnosticError {
    InvalidBlockDirection,
    BlockTransport(net::RequestError),
    StateTransport(net::RequestError),
    FinalityDiagnosticBusy,
    FinalityDiagnosticTransport(net::RequestError),
    /// The selected static key is not part of this prototype.
    UnsupportedStateKey,
    /// The requested service range or byte limit is invalid.
    InvalidStateRange,
    /// Another CE128 diagnostic is already waiting for a response.
    Busy,
    /// The shared CE129 state-read slot is occupied by another read.
    StateReadBusy,
    /// The connected peer did not complete the requested message.
    Unavailable,
    /// The peer response did not match the bounded diagnostic request.
    Malformed,
}

struct PendingFinalityDiagnostic {
    request: net::FinalityRequest,
    owner: Option<usize>,
    send_back: futures_channel::oneshot::Sender<Result<FinalityDiagnostic, DiagnosticError>>,
}

pub(crate) enum ExchangeRpcError {
    Invalid(smoldot::jam::exchange::ExchangeError),
    Busy,
    Unavailable,
    Transport(net::RequestError),
}

type ExchangeResult = Result<Vec<Vec<u8>>, ExchangeRpcError>;
type ExchangeReply = futures_channel::oneshot::Sender<ExchangeResult>;

struct PendingExchange {
    kind: u8,
    messages: Vec<Vec<u8>>,
    send_back: ExchangeReply,
}

pub(crate) struct FinalityDiagnostic {
    pub request: net::FinalityRequest,
    pub peer: Option<String>,
    pub elapsed_ms: u64,
    pub request_wire: Vec<u8>,
    pub response_wire: Vec<u8>,
    /// Structurally decoded, peer-reported proof(s); no consensus verification.
    pub proofs: Result<Vec<finality::Justification>, String>,
}

/// A completed CE128 diagnostic. The header is peer-provided and is not
/// imported or treated as a verification/finality result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ce128Diagnostic {
    pub target: Hash,
    pub parent: Hash,
    pub returned_slot: u32,
    pub encoded_header: Vec<u8>,
    /// Wire bytes in the order documented by `smoldot::jam::codec::split_extrinsic`.
    pub encoded_extrinsics: [Vec<u8>; 5],
    pub response_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ce128Request {
    pub block: BlockRequest,
    pub capture: bool,
    pub projection: Option<BlockProjection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockProjection {
    Blocks,
    Headers,
}

impl Ce128Request {
    pub(crate) fn new(
        hash: Hash,
        direction: Option<u8>,
        max_blocks: Option<u32>,
    ) -> Result<Self, DiagnosticError> {
        let capture = direction.is_some() || max_blocks.is_some();
        let direction = match direction.unwrap_or(1) {
            0 => Direction::AscendingExclusive,
            1 => Direction::DescendingInclusive,
            _ => return Err(DiagnosticError::InvalidBlockDirection),
        };
        Ok(Self {
            block: BlockRequest {
                hash,
                direction,
                max_blocks: max_blocks.unwrap_or(1),
            },
            capture,
            projection: None,
        })
    }
}

#[derive(Debug)]
pub(crate) enum Ce128Response {
    Legacy(Ce128Diagnostic),
    Public {
        payload: Vec<u8>,
        items: Vec<Vec<u8>>,
        empty_reason: Option<&'static str>,
    },
    Exchange {
        request: BlockRequest,
        peer: Option<String>,
        elapsed_ms: u64,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
        blocks: Result<Vec<Ce128Diagnostic>, String>,
    },
}

/// One peer's bounded CE129 reply, captured before any proof verification.
#[derive(Debug)]
pub(crate) struct Ce129RangeDiagnostic {
    pub request: StateRequest,
    pub peer: Option<String>,
    pub elapsed_ms: u64,
    pub response: Result<trie::StateResponse, Ce129RangeError>,
    pub request_wire: Vec<u8>,
    pub response_wire: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct Ce129RangeError {
    pub kind: net::ProtocolError,
    pub diagnostic: String,
}

/// A completed exact-key CE129 diagnostic. The target is supplied by the
/// browser, and the diagnostic route intentionally does not check a trie
/// proof or infer state provenance for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ce129Diagnostic {
    pub key: u8,
    pub block: Hash,
    pub value: Vec<u8>,
    /// Exact JAM CE application-substream frames; not WebTransport, QUIC, or
    /// TLS packets, and never proof-verified by this diagnostic route.
    pub request_wire: Vec<u8>,
    pub response_wire: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct ServicesStateRange {
    pub block: Hash,
    pub entries: Vec<(trie::StateKey, Vec<u8>)>,
}

struct PendingCe128Diagnostic {
    request: Ce128Request,
    owner: Option<usize>,
    send_back: futures_channel::oneshot::Sender<Result<Ce128Response, DiagnosticError>>,
}

#[derive(Debug)]
enum InsertFailure {
    ResourceLimit,
    Tree(tree::InsertError),
}

impl State {
    fn retain_peer_state_target(&mut self, block: Hash, slot: u32, source: PeerAttestationSource) {
        let target = PeerStateTarget {
            block,
            slot,
            source,
        };
        let destination = match source {
            PeerAttestationSource::AnnouncedHead => &mut self.peer_attested_target,
            PeerAttestationSource::AdvertisedAvailability => &mut self.peer_availability_target,
            // Direct diagnostic inputs are deliberately never retained as a
            // peer-announced target for automatic snapshot work.
            PeerAttestationSource::UserSupplied => return,
        };
        if destination.is_none_or(|current| target.slot > current.slot) {
            *destination = Some(target);
        }
    }

    fn retain_peer_advertised_target(&mut self, final_: &Final) {
        self.retain_peer_state_target(
            final_.hash,
            final_.slot,
            PeerAttestationSource::AdvertisedAvailability,
        );
    }

    /// Retains the newest peer-reported header claim. Ties keep the existing
    /// anchor so another fork at the same slot cannot churn an in-flight read.
    fn retain_peer_state_anchor(&mut self, header: &Header) {
        self.retain_peer_state_anchor_with_hash(header, header.hash(&self.params));
    }

    fn retain_peer_state_anchor_with_hash(&mut self, header: &Header, hash: Hash) {
        let candidate = PeerStateAnchor {
            parent: header.parent,
            prior_state_root: header.prior_state_root,
            header: hash,
            slot: header.slot,
        };
        if self
            .peer_state_anchor
            .is_none_or(|current| candidate.slot > current.slot)
        {
            self.peer_state_anchor = Some(candidate);
        }
        self.retain_peer_state_target(
            // `prior_state_root` and a CE129 response both describe the
            // posterior state of this header's parent, not the just-announced
            // child. Querying the child is normally one block too new for a
            // node's retained state.
            header.parent,
            header.slot,
            PeerAttestationSource::AnnouncedHead,
        );
    }

    /// Retains a CE 128 header selected by a connected peer as a state
    /// availability hint. This is peer-reported provenance, not finality or
    /// header-tree verification.
    fn retain_peer_served_state_anchor(&mut self, header: &Header) {
        let hash = header.hash(&self.params);
        self.peer_served_state_anchor = Some(PeerStateAnchor {
            parent: header.parent,
            prior_state_root: header.prior_state_root,
            header: hash,
            slot: header.slot,
        });
        self.retain_peer_state_target(
            hash,
            header.slot,
            PeerAttestationSource::AdvertisedAvailability,
        );
    }

    fn start_ce128_diagnostic(
        &mut self,
        request: Ce128Request,
    ) -> Result<
        futures_channel::oneshot::Receiver<Result<Ce128Response, DiagnosticError>>,
        DiagnosticError,
    > {
        if self.announcement_only && !request.capture {
            return Err(DiagnosticError::Unavailable);
        }
        if self.peer_count == 0 && request.projection.is_some() {
            return Err(DiagnosticError::Unavailable);
        }
        if self
            .diagnostic_ce128
            .as_ref()
            .is_some_and(|p| p.owner.is_none() && p.send_back.is_canceled())
        {
            self.diagnostic_ce128 = None;
        }
        if self.diagnostic_ce128.is_some() {
            return Err(DiagnosticError::Busy);
        }
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.diagnostic_ce128 = Some(PendingCe128Diagnostic {
            request,
            owner: None,
            send_back,
        });
        Ok(rx)
    }

    /// Reserves the user-requested CE128 probe for one connected peer. A
    /// failed attempt completes the diagnostic rather than changing sync.
    pub(super) fn reserve_ce128_diagnostic(&mut self, peer: usize) -> Option<Ce128Request> {
        if self
            .diagnostic_ce128
            .as_ref()
            .is_some_and(|p| p.owner.is_none() && p.send_back.is_canceled())
        {
            self.diagnostic_ce128 = None;
        }
        let pending = self.diagnostic_ce128.as_mut()?;
        if pending.owner.is_some() {
            return None;
        }
        pending.owner = Some(peer);
        Some(pending.request.clone())
    }

    pub(super) fn release_ce128_diagnostic(&mut self, peer: usize) {
        if self
            .diagnostic_ce128
            .as_ref()
            .is_some_and(|pending| pending.owner == Some(peer))
        {
            self.diagnostic_ce128.as_mut().unwrap().owner = None;
        }
    }

    pub(super) fn complete_ce128_diagnostic(
        &mut self,
        peer: usize,
        result: Result<Ce128Response, DiagnosticError>,
    ) {
        let complete = self
            .diagnostic_ce128
            .as_ref()
            .is_some_and(|pending| pending.owner == Some(peer));
        if complete {
            if let Some(pending) = self.diagnostic_ce128.take() {
                let _ = pending.send_back.send(result);
            }
        }
    }

    pub(super) fn cancel_ce128_diagnostic(&mut self, peer: usize) {
        self.complete_ce128_diagnostic(peer, Err(DiagnosticError::Unavailable));
    }

    /// Header bytes in the snapshot are canonical JAM encodings.
    fn subscribe(&mut self, buffer_size: usize, runtime_interest: bool) -> SubscribeAll {
        self.subscribers.retain(|s| !s.is_closed());
        let queue_limit = (1024 * 1024 / self.header_bytes).clamp(1, 16);
        let (tx, rx) = async_channel::bounded(buffer_size.clamp(1, queue_limit));
        if !runtime_interest && !self.stopped && self.subscribers.len() < MAX_SUBSCRIBERS {
            self.subscribers.push(tx);
        }
        SubscribeAll {
            finalized_block_scale_encoded_header: self.tree.finalized().encoded().to_vec(),
            finalized_block_runtime: None,
            non_finalized_blocks_ancestry_order: self
                .tree
                .ancestry_order()
                .skip(1)
                .map(|b| BlockNotification {
                    is_new_best: b.hash() == self.tree.best().hash(),
                    scale_encoded_header: b.encoded().to_vec(),
                    parent_hash: b.parent(),
                })
                .collect(),
            new_blocks: rx,
        }
    }

    /// Reports a new block to subscribers with its canonical JAM encoding.
    fn insert(&mut self, header: Header, now: u64) -> Result<(), InsertFailure> {
        if self.stopped || header.encode(&self.params).len() > self.header_bytes {
            return Err(InsertFailure::ResourceLimit);
        }
        if self.header_imports_paused {
            return Err(InsertFailure::Tree(tree::InsertError::Full));
        }
        let hash = header.hash(&self.params);
        let extends_root = header.parent == self.tree.finalized().hash();
        let result =
            self.tree
                .verify(header.parent, header, now)
                .and_then(|verified| match verified {
                    tree::VerifySuccess::Verified(verified) => self.tree.insert_verified(verified),
                    tree::VerifySuccess::AlreadyKnown => Ok(tree::Insert::AlreadyKnown),
                });
        match result {
            Ok(tree::Insert::AlreadyKnown) => {
                if extends_root {
                    self.root_refusals = None;
                }
                Ok(())
            }
            Ok(tree::Insert::Inserted { evicted, .. }) => {
                if extends_root {
                    self.root_refusals = None;
                }
                if !evicted.is_empty() {
                    self.subscribers.clear();
                }
                if let Some(block) = self.tree.get(&hash) {
                    let notification = Notification::Block(BlockNotification {
                        is_new_best: self.tree.best().hash() == hash,
                        scale_encoded_header: block.encoded().to_vec(),
                        parent_hash: block.parent(),
                    });
                    self.subscribers
                        .retain(|tx| tx.try_send(notification.clone()).is_ok());
                }
                Ok(())
            }
            Err(tree::InsertError::Full) => {
                if self.params.protocol_version == smoldot::jam::params::ProtocolVersion::V081 {
                    self.header_imports_paused = true;
                } else {
                    self.stopped = true;
                    self.subscribers.clear();
                }
                Err(InsertFailure::Tree(tree::InsertError::Full))
            }
            Err(error) => Err(InsertFailure::Tree(error)),
        }
    }
}

/// Handle to the header sync of a JAM chain. Subscriptions have the shape of a
/// Substrate [`SyncService`](super::SyncService)'s, and that is all it offers: the
/// driver dials its own peers, so there is no network service to query, and
/// JAM has no runtime and no Substrate peer or warp sync state.
pub(crate) struct JamSyncService {
    to_background: async_channel::Sender<ForegroundRequest>,
    announcement_only: bool,
}

/// See [`JamSyncService::subscribe_all`].
struct SubscribeRequest {
    send_back: futures_channel::oneshot::Sender<SubscribeAll>,
    buffer_size: usize,
    runtime_interest: bool,
}

/// A narrow browser-facing snapshot. The two values are proven against the
/// exact same peer-reported posterior state root with CE 129. The response
/// proof is verified, while `trust` makes the anchor provenance explicit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StateSnapshot {
    /// Parent block whose posterior state is represented.
    pub block: Hash,
    /// Peer-reported posterior state root for `block`; CE 129 proves entries
    /// against this root but does not authenticate the reporting header.
    pub state_root: Hash,
    /// Peer-reported child whose prior-state root supplied `state_root`.
    pub proof_header: Hash,
    /// Provenance of the header anchor used for this prototype snapshot.
    pub trust: Trust,
    /// C(11), a little-endian `u32` timeslot.
    pub timeslot: u32,
    /// C(6), four 32-byte entropy hashes in Gray Paper order.
    pub entropy: [[u8; 32]; 4],
}

impl StateSnapshot {
    /// Stable JSON-facing label for the provenance of this snapshot's anchor.
    pub(crate) const fn anchor_trust(&self) -> &'static str {
        match self.trust {
            Trust::Finalized => "finalized",
            Trust::Authenticated => "authenticated",
            Trust::PeerReported => "peer-reported",
        }
    }
}

/// A small state snapshot decoded from a peer's CE129 response without trie
/// proof verification. It is deliberately distinct from [`StateSnapshot`] so
/// callers must make its caveated provenance explicit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerAttestedStateSnapshot {
    /// The CE129 block target named by a connected peer.
    pub block: Hash,
    /// Slot on the peer message that supplied the target. For a target derived
    /// from a header this is the announcing header's slot, which need not be
    /// the parent target block's slot.
    pub slot: u32,
    /// Whether the target came from a fresh announcement or availability hint.
    pub source: PeerAttestationSource,
    /// C(11), decoded structurally from an exact singleton CE129 response.
    pub timeslot: u32,
    /// C(6), decoded structurally from an exact singleton CE129 response.
    pub entropy: [[u8; 32]; 4],
}

impl PeerAttestedStateSnapshot {
    pub(crate) const fn proof_status(&self) -> &'static str {
        "peer-attested-unproven"
    }
}

/// Snapshot failures are deliberately coarse: the browser retries while the
/// light client is catching up or another internal state read owns the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateSnapshotError {
    /// No CE 128/announcement header has supplied a prototype anchor yet.
    NoPeerAnchor,
    /// No peer has supplied even a CE129 target block. This is separate from
    /// the root-bearing anchor needed by the proof-verified path.
    NoPeerTarget,
    /// A peer header anchor exists, but CE 129 could not complete its proof.
    StateReadUnavailable,
    Malformed,
}

enum ForegroundRequest {
    Exchange(PendingExchange),
    Subscribe(SubscribeRequest),
    StateSnapshot {
        send_back: futures_channel::oneshot::Sender<Result<StateSnapshot, StateSnapshotError>>,
    },
    PeerAttestedStateSnapshot {
        send_back:
            futures_channel::oneshot::Sender<Result<PeerAttestedStateSnapshot, StateSnapshotError>>,
    },
    DiagnosticCe128 {
        request: Ce128Request,
        send_back: futures_channel::oneshot::Sender<Result<Ce128Response, DiagnosticError>>,
    },
    DiagnosticCe129 {
        block: Hash,
        state_key: u8,
        send_back: futures_channel::oneshot::Sender<Result<Ce129Diagnostic, DiagnosticError>>,
    },
    ServicesCe129 {
        request: StateRequest,
        send_back: futures_channel::oneshot::Sender<Result<ServicesStateRange, DiagnosticError>>,
    },
    DiagnosticCe129Range {
        request: StateRequest,
        public: bool,
        send_back: futures_channel::oneshot::Sender<Result<Ce129RangeDiagnostic, DiagnosticError>>,
    },
    FinalityDiagnostic {
        request: net::FinalityRequest,
        send_back: futures_channel::oneshot::Sender<Result<FinalityDiagnostic, DiagnosticError>>,
    },
}

impl JamSyncService {
    pub(crate) async fn exchange(&self, kind: u8, messages: Vec<Vec<u8>>) -> ExchangeResult {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::Exchange(PendingExchange {
                kind,
                messages,
                send_back,
            }))
            .await
            .map_err(|_| ExchangeRpcError::Unavailable)?;
        rx.await.unwrap_or(Err(ExchangeRpcError::Unavailable))
    }

    /// Spawns the driver of the chain `config` describes.
    pub(crate) fn new<P: PlatformRef>(platform: P, log_name: String, config: Config) -> Self {
        let (to_background, from_foreground) = async_channel::bounded(16);
        let announcement_only = config.announcement_only;
        platform.spawn_task(
            alloc::format!("jam-sync-{log_name}").into(),
            run(platform.clone(), log_name, config, from_foreground),
        );
        Self {
            to_background,
            announcement_only,
        }
    }

    pub(crate) fn announcement_only(&self) -> bool {
        self.announcement_only
    }

    /// Like [`SyncService::subscribe_all`](super::SyncService::subscribe_all). A
    /// JAM chain has no runtime: with `runtime_interest`, the snapshot comes with
    /// a closed notification channel.
    pub(crate) async fn subscribe_all(
        &self,
        buffer_size: usize,
        runtime_interest: bool,
    ) -> SubscribeAll {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::Subscribe(SubscribeRequest {
                send_back,
                buffer_size,
                runtime_interest,
            }))
            .await
            .unwrap();
        rx.await.unwrap()
    }

    /// Obtains C(6) and C(11) from the same peer-reported state anchor.
    /// Each exact-key read is a CE 129 range and its response proof is checked
    /// before this method returns. It can be temporarily unavailable before a
    /// peer reports a header, or while another bounded state read is in flight.
    pub(crate) async fn state_snapshot(&self) -> Result<StateSnapshot, StateSnapshotError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::StateSnapshot { send_back })
            .await
            .map_err(|_| StateSnapshotError::StateReadUnavailable)?;
        rx.await
            .unwrap_or(Err(StateSnapshotError::StateReadUnavailable))
    }

    /// Decodes the two explorer entries from peer CE129 responses without
    /// checking a trie proof. This is intentionally an explicit, separate
    /// method; it must never be substituted for [`Self::state_snapshot`].
    pub(crate) async fn peer_attested_state_snapshot(
        &self,
    ) -> Result<PeerAttestedStateSnapshot, StateSnapshotError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::PeerAttestedStateSnapshot { send_back })
            .await
            .map_err(|_| StateSnapshotError::StateReadUnavailable)?;
        rx.await
            .unwrap_or(Err(StateSnapshotError::StateReadUnavailable))
    }

    /// Runs exactly one CE128 request for a browser-supplied block hash. The
    /// response is diagnostic evidence only and never updates the header tree.
    pub(crate) async fn diagnostic_ce128(
        &self,
        request: Ce128Request,
    ) -> Result<Ce128Response, DiagnosticError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::DiagnosticCe128 { request, send_back })
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        rx.await.unwrap_or(Err(DiagnosticError::Unavailable))
    }

    /// Runs one exact singleton CE129 request for a browser-supplied block and
    /// one fixed Appendix-C key, C(1) through C(16). The result is a raw peer
    /// response, not proof-verified.
    pub(crate) async fn diagnostic_ce129(
        &self,
        block: Hash,
        state_key: u8,
    ) -> Result<Ce129Diagnostic, DiagnosticError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::DiagnosticCe129 {
                block,
                state_key,
                send_back,
            })
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        rx.await.unwrap_or(Err(DiagnosticError::Unavailable))
    }

    pub(crate) async fn diagnostic_finality(
        &self,
        request: net::FinalityRequest,
    ) -> Result<FinalityDiagnostic, DiagnosticError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::FinalityDiagnostic { request, send_back })
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        rx.await.unwrap_or(Err(DiagnosticError::Unavailable))
    }

    pub(crate) async fn diagnostic_ce129_range(
        &self,
        request: StateRequest,
        public: bool,
    ) -> Result<Ce129RangeDiagnostic, DiagnosticError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::DiagnosticCe129Range {
                request,
                public,
                send_back,
            })
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        rx.await.unwrap_or(Err(DiagnosticError::Unavailable))
    }

    /// Requests a bounded peer-attested range from one block for the services view.
    pub(crate) async fn services_ce129(
        &self,
        request: StateRequest,
    ) -> Result<ServicesStateRange, DiagnosticError> {
        let (send_back, rx) = futures_channel::oneshot::channel();
        self.to_background
            .send(ForegroundRequest::ServicesCe129 { request, send_back })
            .await
            .map_err(|_| DiagnosticError::Unavailable)?;
        rx.await.unwrap_or(Err(DiagnosticError::Unavailable))
    }
}

/// Starts one user-targeted CE128 probe and waits without holding the shared
/// state lock. The connection driver completes the receiver when the matching
/// response or failure arrives.
async fn read_ce128_diagnostic(
    state: &Arc<async_lock::Mutex<State>>,
    request: Ce128Request,
) -> Result<Ce128Response, DiagnosticError> {
    let rx = state.lock().await.start_ce128_diagnostic(request)?;
    rx.await.unwrap_or(Err(DiagnosticError::Unavailable))
}

/// Starts one exact-key CE 129 read and waits for the peer driver's verified
/// result without holding the shared state lock.
async fn static_state_read(
    state: &Arc<async_lock::Mutex<State>>,
    read: StateRead,
) -> Result<StateReadResult, StateSnapshotError> {
    let rx = {
        let mut state = state.lock().await;
        state
            .reads
            .start(read)
            .map_err(|_| StateSnapshotError::StateReadUnavailable)?
    };
    rx.await
        .map_err(|_| StateSnapshotError::StateReadUnavailable)?
        .map_err(|error| match error {
            StateReadError::Unavailable => StateSnapshotError::StateReadUnavailable,
            StateReadError::Malformed => StateSnapshotError::Malformed,
        })
}

fn singleton_read(anchor: &StateRead, index: u8) -> StateRead {
    let key = trie::state_key(index);
    StateRead {
        request: StateRequest {
            block: anchor.at,
            start: key,
            end: key,
            max_size: STATE_READ_BYTES,
        },
        ..anchor.clone()
    }
}

fn required_entry(
    result: StateReadResult,
    key: trie::StateKey,
) -> Result<Vec<u8>, StateSnapshotError> {
    // An exact-key range must prove through its endpoint. A missing entry is a
    // valid proof of absence, but neither selected Appendix-C entry is optional.
    if result.range.complete_to != key {
        return Err(StateSnapshotError::Malformed);
    }
    result
        .range
        .entries
        .into_iter()
        .find_map(|(entry, value)| (entry == key).then_some(value))
        .ok_or(StateSnapshotError::Malformed)
}

/// Gets a small static-state snapshot without widening the range between C(6)
/// and C(11): C(8) can be large, and a CE 129 range is contiguous. Both
/// singleton requests reuse the captured `(block, root, proof_header)` anchor.
async fn read_state_snapshot(
    state: &Arc<async_lock::Mutex<State>>,
) -> Result<StateSnapshot, StateSnapshotError> {
    let anchors = {
        let state = state.lock().await;
        let key = trie::state_key(6);
        state.peer_reported_reads(key, key, STATE_READ_BYTES)
    };
    if anchors.is_empty() {
        return Err(StateSnapshotError::NoPeerAnchor);
    }

    for anchor in anchors {
        let proof_header = anchor.root_header.ok_or(StateSnapshotError::Malformed)?;
        let entropy_key = trie::state_key(6);
        let snapshot = async {
            let entropy = required_entry(
                static_state_read(state, singleton_read(&anchor, 6)).await?,
                entropy_key,
            )?;
            let timeslot_key = trie::state_key(11);
            let timeslot = required_entry(
                static_state_read(state, singleton_read(&anchor, 11)).await?,
                timeslot_key,
            )?;

            Ok(StateSnapshot {
                block: anchor.at,
                state_root: anchor.root,
                proof_header,
                trust: anchor.trust,
                entropy: codec::decode_entropy(&entropy)
                    .map_err(|_| StateSnapshotError::Malformed)?,
                timeslot: codec::decode_slot(&timeslot)
                    .map_err(|_| StateSnapshotError::Malformed)?,
            })
        }
        .await;
        match snapshot {
            Err(StateSnapshotError::StateReadUnavailable) => continue,
            result => return result,
        }
    }

    Err(StateSnapshotError::StateReadUnavailable)
}

/// Starts one exact singleton CE129 read and returns its peer-attested value.
/// The network layer has already bounded and structurally decoded the response;
/// this intentionally does not authenticate its trie proof.
async fn peer_attested_static_state_read(
    state: &Arc<async_lock::Mutex<State>>,
    read: PeerAttestedStateRead,
) -> Result<PeerAttestedStateReadResult, StateSnapshotError> {
    let rx = {
        let mut state = state.lock().await;
        state
            .reads
            .start_peer_attested(read)
            .map_err(|_| StateSnapshotError::StateReadUnavailable)?
    };
    rx.await
        .map_err(|_| StateSnapshotError::StateReadUnavailable)?
        .map_err(|error| match error {
            StateReadError::Unavailable => StateSnapshotError::StateReadUnavailable,
            StateReadError::Malformed => StateSnapshotError::Malformed,
        })
}

/// Starts one diagnostic CE129 read while preserving whether the single
/// shared state-read slot was unavailable locally or the peer failed it.
async fn diagnostic_peer_attested_static_state_read(
    state: &Arc<async_lock::Mutex<State>>,
    read: PeerAttestedStateRead,
) -> Result<PeerAttestedStateReadResult, DiagnosticError> {
    let rx = {
        let mut state = state.lock().await;
        state
            .reads
            .start_peer_attested(read)
            .map_err(|error| match error {
                net::Error::Limit => DiagnosticError::StateReadBusy,
                _ => DiagnosticError::Unavailable,
            })?
    };
    rx.await
        .map_err(|_| DiagnosticError::Unavailable)?
        .map_err(|error| match error {
            StateReadError::Unavailable => DiagnosticError::Unavailable,
            StateReadError::Malformed => DiagnosticError::Malformed,
        })
}

fn peer_attested_singleton_read(
    target: &PeerAttestedStateRead,
    index: u8,
) -> PeerAttestedStateRead {
    let key = trie::state_key(index);
    PeerAttestedStateRead {
        request: StateRequest {
            block: target.block,
            start: key,
            end: key,
            max_size: STATE_READ_BYTES,
        },
        ..target.clone()
    }
}

/// Obtains the two prototype entries directly from one peer's CE129 responses.
/// Exact keys and binary shape are checked before decoding, but no trie proof,
/// state root, header authentication, or finality claim is made.
async fn read_peer_attested_state_snapshot(
    state: &Arc<async_lock::Mutex<State>>,
) -> Result<PeerAttestedStateSnapshot, StateSnapshotError> {
    let targets = {
        let state = state.lock().await;
        let key = trie::state_key(6);
        state.peer_attested_reads(key, key, STATE_READ_BYTES)
    };
    if targets.is_empty() {
        return Err(StateSnapshotError::NoPeerTarget);
    }

    for target in targets {
        let snapshot = async {
            let entropy =
                peer_attested_static_state_read(state, peer_attested_singleton_read(&target, 6))
                    .await?;
            let timeslot =
                peer_attested_static_state_read(state, peer_attested_singleton_read(&target, 11))
                    .await?;
            if entropy.block != target.block
                || entropy.slot != target.slot
                || entropy.source != target.source
                || timeslot.block != target.block
                || timeslot.slot != target.slot
                || timeslot.source != target.source
            {
                return Err(StateSnapshotError::Malformed);
            }
            Ok(PeerAttestedStateSnapshot {
                block: entropy.block,
                slot: entropy.slot,
                source: entropy.source,
                entropy: codec::decode_entropy(&entropy.value)
                    .map_err(|_| StateSnapshotError::Malformed)?,
                timeslot: codec::decode_slot(&timeslot.value)
                    .map_err(|_| StateSnapshotError::Malformed)?,
            })
        }
        .await;
        match snapshot {
            Err(StateSnapshotError::StateReadUnavailable | StateSnapshotError::Malformed) => {
                continue;
            }
            result => return result,
        }
    }

    Err(StateSnapshotError::StateReadUnavailable)
}

/// Sends one selected static key directly to a browser-supplied block hash.
/// This shares `StateReads` with the automatic snapshot so contention is
/// surfaced distinctly instead of running concurrent state reads.
async fn read_ce129_diagnostic(
    state: &Arc<async_lock::Mutex<State>>,
    block: Hash,
    key_index: u8,
) -> Result<Ce129Diagnostic, DiagnosticError> {
    if !(1..=16).contains(&key_index) {
        return Err(DiagnosticError::UnsupportedStateKey);
    }
    let key = trie::state_key(key_index);
    // `slot` is intentionally not exposed for a user-supplied target: no peer
    // announcement authenticated or even asserted a slot for this input.
    let read = PeerAttestedStateRead {
        block,
        slot: 0,
        source: PeerAttestationSource::UserSupplied,
        request: StateRequest {
            block,
            start: key,
            end: key,
            max_size: STATE_READ_BYTES,
        },
    };
    match diagnostic_peer_attested_static_state_read(state, read).await {
        Ok(result)
            if result.block == block && result.source == PeerAttestationSource::UserSupplied =>
        {
            Ok(Ce129Diagnostic {
                key: key_index,
                block: result.block,
                value: result.value,
                request_wire: result.request_wire,
                response_wire: result.response_wire,
            })
        }
        Ok(_) => Err(DiagnosticError::Malformed),
        Err(error) => Err(error),
    }
}

async fn read_services_ce129(
    state: &Arc<async_lock::Mutex<State>>,
    request: StateRequest,
) -> Result<ServicesStateRange, DiagnosticError> {
    let rx = state
        .lock()
        .await
        .reads
        .start_services(request)
        .map_err(|error| match error {
            net::Error::InvalidRequest => DiagnosticError::InvalidStateRange,
            net::Error::Limit => DiagnosticError::StateReadBusy,
            _ => DiagnosticError::Unavailable,
        })?;
    rx.await
        .map_err(|_| DiagnosticError::Unavailable)?
        .map_err(|error| match error {
            StateReadError::Unavailable => DiagnosticError::Unavailable,
            StateReadError::Malformed => DiagnosticError::Malformed,
        })
}

async fn run<P: PlatformRef>(
    platform: P,
    log_name: String,
    config: Config,
    rx: async_channel::Receiver<ForegroundRequest>,
) {
    // Slots keep their index for life; only their candidate changes.
    let slots = if config.peers.is_empty() && config.genesis.is_empty() {
        0
    } else {
        MAX_PEERS
    };
    let pool = Pool::new(
        config.peers,
        config.genesis,
        usize::from(config.params.max_validators),
    );
    // Bounded by 16 bootnodes plus `max_validators`, once per start.
    let count = |source| pool.candidates().filter(|p| p.source == source).count();
    log!(
        &platform,
        Debug,
        &log_name,
        "jam-pool-initial",
        bootnodes = count(Source::Bootnode),
        genesis = count(Source::Genesis),
        max_discovered = config.params.max_validators,
        slots = slots
    );
    for (index, peer) in pool.candidates().enumerate() {
        log!(
            &platform,
            Debug,
            &log_name,
            "jam-pool-candidate",
            index = index,
            source = peer.source.as_str(),
            address = peer.address(),
            p256 = peer.identity.to_text()
        );
    }
    let state = Arc::new(async_lock::Mutex::new(State {
        announcement_only: config.announcement_only,
        capture_up0: config.capture_up0,
        reads: {
            let mut reads = StateReads::new(slots);
            reads.manual_ranges_only = config.announcement_only;
            reads
        },
        tree: config.tree,
        peer_state_anchor: None,
        peer_served_state_anchor: None,
        peer_attested_target: None,
        peer_availability_target: None,
        diagnostic_ce128: None,
        exchange: None,
        manual_finality: None,
        params: config.params.clone(),
        subscribers: Vec::new(),
        stopped: false,
        header_imports_paused: false,
        header_bytes: config.header_bytes,
        authorities: config.authorities,
        max_blocks: config.max_blocks,
        proof_owner: None,
        proof_attempts: Vec::new(),
        tree_config: config.tree_config,
        warp_owner: None,
        warp_revision: 0,
        root_refusals: None,
        peer_count: slots,
        discovery: Discovery::new(pool),
    }));
    let foreground = async {
        while let Ok(request) = rx.recv().await {
            match request {
                ForegroundRequest::Exchange(PendingExchange {
                    kind,
                    messages,
                    mut send_back,
                }) => {
                    use smoldot::jam::exchange::{
                        ExchangeKind, ExchangeLimits, MAX_EXCHANGE_MESSAGES, validate_request,
                    };
                    let mut state = state.lock().await;
                    let checked = ExchangeKind::new(kind).and_then(|kind| {
                        validate_request(
                            &state.params,
                            kind,
                            &messages,
                            ExchangeLimits {
                                max_bytes: smoldot::jam::exchange::MAX_EXCHANGE_BYTES,
                                max_messages: MAX_EXCHANGE_MESSAGES,
                            },
                        )
                    });
                    if let Err(reason) = checked {
                        let _ = send_back.send(Err(ExchangeRpcError::Invalid(reason)));
                        continue;
                    }
                    if state.peer_count == 0 || state.stopped {
                        let _ = send_back.send(Err(ExchangeRpcError::Unavailable));
                        continue;
                    }
                    if state
                        .exchange
                        .as_ref()
                        .is_some_and(|p| !p.send_back.is_canceled())
                    {
                        let _ = send_back.send(Err(ExchangeRpcError::Busy));
                        continue;
                    }
                    let (reply, result) = futures_channel::oneshot::channel();
                    state.exchange = Some(PendingExchange {
                        kind,
                        messages,
                        send_back: reply,
                    });
                    drop(state);
                    let timeout = platform.sleep(TIMEOUT);
                    platform.spawn_task("jam-exchange-result".into(), async move {
                        let outcome = future::or(
                            async {
                                Some(result.await.unwrap_or(Err(ExchangeRpcError::Unavailable)))
                            },
                            future::or(
                                async {
                                    timeout.await;
                                    Some(Err(ExchangeRpcError::Transport(
                                        net::RequestError::Timeout,
                                    )))
                                },
                                async {
                                    send_back.cancellation().await;
                                    None
                                },
                            ),
                        )
                        .await;
                        if let Some(outcome) = outcome {
                            let _ = send_back.send(outcome);
                        }
                    });
                }
                ForegroundRequest::Subscribe(request) => {
                    let snapshot = state
                        .lock()
                        .await
                        .subscribe(request.buffer_size, request.runtime_interest);
                    let _ = request.send_back.send(snapshot);
                }
                ForegroundRequest::StateSnapshot { send_back } => {
                    // A CE 129 response can take a network round trip. Run it
                    // independently so subscription requests and their live
                    // header notifications keep flowing through this loop.
                    let state = state.clone();
                    platform.spawn_task("jam-static-snapshot".into(), async move {
                        let _ = send_back.send(read_state_snapshot(&state).await);
                    });
                }
                ForegroundRequest::PeerAttestedStateSnapshot { send_back } => {
                    // This separate route intentionally has no proof gate. It
                    // remains serialized through `StateReads` and is marked as
                    // peer-attested all the way to the JSON-RPC response.
                    let state = state.clone();
                    platform.spawn_task("jam-peer-attested-snapshot".into(), async move {
                        let _ = send_back.send(read_peer_attested_state_snapshot(&state).await);
                    });
                }
                ForegroundRequest::DiagnosticCe128 { request, send_back } => {
                    let state = state.clone();
                    let timeout = request
                        .projection
                        .is_some()
                        .then(|| platform.sleep(TIMEOUT));
                    platform.spawn_task("jam-diagnostic-ce128".into(), async move {
                        let read = read_ce128_diagnostic(&state, request);
                        let result = if let Some(timeout) = timeout {
                            future::or(read, async {
                                timeout.await;
                                Err(DiagnosticError::BlockTransport(net::RequestError::Timeout))
                            })
                            .await
                        } else {
                            read.await
                        };
                        let _ = send_back.send(result);
                    });
                }
                ForegroundRequest::DiagnosticCe129 {
                    block,
                    state_key,
                    send_back,
                } => {
                    let state = state.clone();
                    platform.spawn_task("jam-diagnostic-ce129".into(), async move {
                        let _ =
                            send_back.send(read_ce129_diagnostic(&state, block, state_key).await);
                    });
                }
                ForegroundRequest::FinalityDiagnostic { request, send_back } => {
                    let mut state = state.lock().await;
                    if !state.announcement_only {
                        let _ = send_back.send(Err(DiagnosticError::Unavailable));
                    } else if state.manual_finality.is_some() {
                        let _ = send_back.send(Err(DiagnosticError::FinalityDiagnosticBusy));
                    } else {
                        state.manual_finality = Some(PendingFinalityDiagnostic {
                            request,
                            owner: None,
                            send_back,
                        });
                    }
                }
                ForegroundRequest::DiagnosticCe129Range {
                    request,
                    public,
                    send_back,
                } => {
                    if request.start > request.end {
                        let _ = send_back.send(Err(DiagnosticError::InvalidStateRange));
                    } else if !public {
                        state
                            .lock()
                            .await
                            .reads
                            .start_diagnostic_range(request, false, send_back);
                    } else {
                        let (tx, rx) = futures_channel::oneshot::channel();
                        state
                            .lock()
                            .await
                            .reads
                            .start_diagnostic_range(request, true, tx);
                        let timeout = platform.sleep(TIMEOUT);
                        platform.spawn_task("jam-ce129-range-result".into(), async move {
                            let result = future::or(
                                async { rx.await.unwrap_or(Err(DiagnosticError::Unavailable)) },
                                async {
                                    timeout.await;
                                    Err(DiagnosticError::StateTransport(net::RequestError::Timeout))
                                },
                            )
                            .await;
                            let _ = send_back.send(result);
                        });
                    }
                }
                ForegroundRequest::ServicesCe129 { request, send_back } => {
                    let state = state.clone();
                    platform.spawn_task("jam-services-ce129".into(), async move {
                        let _ = send_back.send(read_services_ce129(&state, request).await);
                    });
                }
            }
        }
    };
    // Peer drivers must yield to the platform executor, not to a FuturesUnordered
    // that can immediately repoll the same child within one outer task poll.
    let (shutdown, cancelled) = async_channel::bounded::<()>(1);
    let mut peers_done = futures_util::stream::FuturesUnordered::new();
    let origin = platform.now();
    for slot in 0..slots {
        // Assign in slot order so the first bootnodes go to the first slots.
        let initial = state
            .lock()
            .await
            .acquire_candidate(slot, Duration::ZERO)
            .ok();
        let (done, finished) = futures_channel::oneshot::channel();
        peers_done.push(finished);
        let platform_ref = platform.clone();
        let log_name = log_name.clone();
        let params = config.params.clone();
        let state = state.clone();
        let cancelled = cancelled.clone();
        let origin = origin.clone();
        platform.spawn_task(alloc::format!("jam-peer-{log_name}").into(), async move {
            future::or(
                slot_loop(
                    &platform_ref,
                    &log_name,
                    slot,
                    &params,
                    state,
                    origin,
                    initial,
                ),
                async {
                    let _ = cancelled.recv().await;
                },
            )
            .await;
            let _ = done.send(());
        });
    }
    foreground.await;
    // Closing the sole sender cancels all drivers, including pending connect,
    // stream-opening, readiness and backoff waits. Await transport cleanup.
    drop(shutdown);
    while peers_done.next().await.is_some() {}
}

mod blocks;
mod connection;
mod discovery;
mod grandpa;
mod log;
mod reads;
mod warp;

#[cfg(all(test, feature = "std"))]
mod tests;
