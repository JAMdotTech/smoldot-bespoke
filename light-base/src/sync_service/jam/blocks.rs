// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! Header sync over one connection: CE 128 requests for ascending batches and
//! for the parents of announced headers, and importing what they return.

use super::{
    InsertFailure, REPAIR_LIMIT, State,
    connection::{Conn, InFlight},
    log::{End, Hex, Opt, Tag, Token, direction_str, elapsed_ms, event, request_ended},
    warp::warp_token,
};
use crate::{log, platform::PlatformRef};
use alloc::vec::Vec;
use smoldot::jam::{
    net, tree,
    types::{Announcement, Block, BlockRequest, Direction, Handshake, Hash},
};

impl<P: PlatformRef> Conn<'_, P> {
    fn diagnostic_block(
        &self,
        block: Block,
    ) -> Result<super::Ce128Diagnostic, smoldot::jam::codec::DecodeError> {
        let encoded_header = block.header.encode(self.params);
        let response_bytes = encoded_header.len() + block.body.len();
        let groups = smoldot::jam::codec::split_extrinsic(self.params, &block.body)?;
        Ok(super::Ce128Diagnostic {
            target: smoldot::jam::codec::header_hash(&encoded_header),
            parent: block.header.parent,
            returned_slot: block.header.slot,
            encoded_header,
            encoded_extrinsics: groups.map(<[u8]>::to_vec),
            response_bytes,
        })
    }

    pub(super) async fn diagnostic_block_response(
        &mut self,
        id: net::RequestId,
        blocks: Result<Vec<Block>, net::ProtocolError>,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    ) -> Result<(), End> {
        let Some(r) = self
            .requested
            .take()
            .filter(|r| r.id == id && r.tag.purpose == "diagnostic-ce128-probe")
        else {
            return Err(End::UnexpectedResponse);
        };
        let elapsed_ms = u64::try_from(elapsed_ms(self.platform, &r.queued)).unwrap_or(u64::MAX);
        let projection = self
            .state
            .lock()
            .await
            .diagnostic_ce128
            .as_ref()
            .and_then(|pending| pending.request.projection);
        if let Some(projection) = projection {
            let peer_knows_anchor = self
                .advertised
                .as_ref()
                .is_some_and(|head| head.hash == r.expected.hash)
                || self.advertised_leaves.contains(&r.expected.hash);
            // A successful network decode established framing, FIN, count and ancestry.
            // Slice the captured payload itself so no header or body is re-encoded.
            let result = blocks
                .and_then(|_| {
                    let payload = response_wire
                        .get(4..)
                        .ok_or(net::ProtocolError::UnexpectedFin)?;
                    let spans = smoldot::jam::requests::block_spans(
                        self.params,
                        &r.expected,
                        payload,
                        super::FRAME_BYTES,
                    )?;
                    let empty_reason = smoldot::jam::requests::empty_reason(
                        &r.expected,
                        spans.len(),
                        peer_knows_anchor,
                    );
                    let items: Vec<Vec<u8>> = spans
                        .into_iter()
                        .map(|span| match projection {
                            super::BlockProjection::Blocks => span.block.to_vec(),
                            super::BlockProjection::Headers => span.header.to_vec(),
                        })
                        .collect();
                    let payload = match projection {
                        super::BlockProjection::Blocks => payload.to_vec(),
                        super::BlockProjection::Headers => items.concat(),
                    };
                    Ok(super::Ce128Response::Public {
                        payload,
                        items,
                        empty_reason,
                    })
                })
                .map_err(|error| match error {
                    net::ProtocolError::MessageTooLarge | net::ProtocolError::AllocationFailed => {
                        super::DiagnosticError::BlockTransport(net::RequestError::ResponseTooLarge)
                    }
                    _ => super::DiagnosticError::Malformed,
                });
            self.state
                .lock()
                .await
                .complete_ce128_diagnostic(self.peer_index, result);
            return Ok(());
        }
        let blocks = blocks
            .map_err(|error| alloc::format!("{error:?}"))
            .and_then(|blocks| {
                blocks
                    .into_iter()
                    .map(|block| {
                        self.diagnostic_block(block)
                            .map_err(|error| alloc::format!("{error:?}"))
                    })
                    .collect()
            });
        event!(
            self,
            "jam-diagnostic-ce128-ended",
            slot = self.peer_index,
            req = r.tag.req,
            outcome = if blocks.is_ok() { "ok" } else { "malformed" },
            hash = Hex(&r.expected.hash),
            elapsed_ms = elapsed_ms
        );
        self.state.lock().await.complete_ce128_diagnostic(
            self.peer_index,
            Ok(super::Ce128Response::Exchange {
                request: r.expected,
                peer: self.peer_address.clone(),
                elapsed_ms,
                request_wire,
                response_wire,
                blocks,
            }),
        );
        Ok(())
    }

    /// Takes the peer's handshake: its finalized head and leaves.
    pub(super) async fn handshake(&mut self, h: Handshake) {
        if let Some(peer) = self.state.lock().await.discovery.pool.held(self.peer_index) {
            event!(
                self,
                "jam-peer-connected",
                slot = self.peer_index,
                source = peer.source.as_str(),
                address = peer.address(),
                final_slot = h.final_.slot,
                handshake_ms = elapsed_ms(self.platform, &self.started)
            );
        }
        self.advertisement_revision = 1;
        self.handshaken = true;
        // This is a state-availability target advertised by the peer. It is
        // not treated as finalized by the peer-attested snapshot path.
        self.state
            .lock()
            .await
            .retain_peer_advertised_target(&h.final_);
        self.advertised = Some(h.final_.clone());
        self.advertised_leaves = h.leaves.iter().map(|leaf| leaf.hash).collect();
        self.peer_slot = h
            .leaves
            .iter()
            .map(|leaf| leaf.slot)
            .chain(core::iter::once(h.final_.slot))
            .max()
            .unwrap_or(0);
    }

    /// Takes an announcement: a new head and the peer's finalized head.
    pub(super) async fn announcement(&mut self, a: Announcement) -> Result<(), End> {
        let Some(revision) = self.advertisement_revision.checked_add(1) else {
            return Err(End::Limit);
        };
        self.advertisement_revision = revision;
        // The explorer prototype deliberately uses the received header's
        // prior-state root before header-tree verification catches up. Record
        // it before logging the announcement: the frontend retries its CE 129
        // snapshot in response to that log event.
        let encoded = a.header.encode(self.params);
        let hash = smoldot::jam::codec::header_hash(&encoded);
        self.advertised_leaves.clear();
        self.advertised_leaves.push(hash);
        // State anchors retain only fixed-size header fields. They must not be
        // coupled to the bounded full-header repair queue below.
        let within_header_limit = {
            let mut state = self.state.lock().await;
            if !state.announcement_only {
                state.retain_peer_state_anchor_with_hash(&a.header, hash);
                state.retain_peer_advertised_target(&a.final_);
            }
            encoded.len() <= state.header_bytes
        };
        // Keep the announcement metadata even if the full header exceeds the repair limit.
        let header = Hex(&encoded);
        self.platform.log(
            crate::platform::LogLevel::Debug,
            self.log_name,
            "jam-announcement",
            crate::log_inner!(
                slot = self.peer_index,
                block_slot = a.header.slot,
                final_slot = a.final_.slot,
                hash = Hex(&hash),
                parent = Hex(&a.header.parent),
            )
            .chain(within_header_limit.then_some(("header", &header as &dyn core::fmt::Display))),
        );
        self.peer_slot = self.peer_slot.max(a.header.slot).max(a.final_.slot);
        if self
            .waiting_for_finality
            .is_some_and(|slot| a.final_.slot > slot)
        {
            self.cursor = Some(self.state.lock().await.tree.finalized().hash());
            self.fallback = true;
            self.waiting_for_finality = None;
        }
        self.advertised = Some(a.final_);
        let s = self.state.lock().await;
        if !s.announcement_only
            && !s.header_imports_paused
            && a.header.slot > s.tree.finalized().slot()
            && within_header_limit
            && self.announcements.len() < REPAIR_LIMIT
            && !self.announcements.contains(&a.header)
        {
            self.announcements.push_back(a.header);
        }
        Ok(())
    }

    /// Handles a CE 128 response: a root probe's answer, the warp join's
    /// head, else headers to repair or import.
    pub(super) async fn block_response(
        &mut self,
        request_id: net::RequestId,
        blocks: Vec<Block>,
    ) -> Result<(), End> {
        let Some(r) = self.requested.take().filter(|r| r.id == request_id) else {
            return Err(End::UnexpectedResponse);
        };
        request_ended!(
            self,
            "jam-block-request-ended",
            r,
            "ok",
            blocks = blocks.len(),
            bytes = blocks
                .iter()
                .map(|block| block.header.encode(self.params).len() + block.body.len())
                .sum::<usize>()
        );
        let request = r.expected;
        if r.tag.purpose == "diagnostic-ce128" {
            let diagnostic = if request.direction != Direction::DescendingInclusive
                || request.max_blocks != 1
                || blocks.len() != 1
            {
                Err(super::DiagnosticError::Malformed)
            } else {
                let block = blocks.into_iter().next().unwrap();
                self.diagnostic_block(block)
                    .ok()
                    .filter(|block| block.target == request.hash)
                    .map(super::Ce128Response::Legacy)
                    .ok_or(super::DiagnosticError::Malformed)
            };
            let outcome = if diagnostic.is_ok() {
                "ok"
            } else {
                "malformed"
            };
            self.state
                .lock()
                .await
                .complete_ce128_diagnostic(self.peer_index, diagnostic);
            event!(
                self,
                "jam-diagnostic-ce128-ended",
                slot = self.peer_index,
                req = r.tag.req,
                outcome = outcome,
                hash = Hex(&request.hash)
            );
            return Ok(());
        }
        if r.tag.purpose == "peer-state-anchor" {
            if request.direction != Direction::DescendingInclusive
                || request.max_blocks != 1
                || blocks.len() != 1
            {
                return Err(End::UnexpectedResponse);
            }
            let header = blocks.into_iter().next().unwrap().header;
            let hash = header.hash(self.params);
            if hash != request.hash {
                return Err(End::UnexpectedResponse);
            }
            let block_slot = header.slot;
            let parent = header.parent;
            // This header is selected by the connected peer as an availability
            // hint. Keep only its fixed-size state provenance; do not repair,
            // import, or treat it as independently verified/finalized.
            self.state
                .lock()
                .await
                .retain_peer_served_state_anchor(&header);
            event!(
                self,
                "jam-peer-state-anchor",
                slot = self.peer_index,
                req = r.tag.req,
                source = "ce128-peer-hint",
                block_slot = block_slot,
                hash = Hex(&hash),
                parent = Hex(&parent)
            );
            return Ok(());
        }
        if *self.root_probe == Some(request.hash)
            && request.direction == Direction::DescendingInclusive
        {
            *self.root_probe = None;
            self.state.lock().await.root_refusals = None;
            self.waiting_for_finality = Some(self.advertised.as_ref().map_or(0, |f| f.slot));
            return Ok(());
        }
        if let Some(warp) = &mut self.warp {
            if request.direction != Direction::DescendingInclusive || request.max_blocks != 1 {
                return Err(End::UnexpectedResponse);
            }
            if let Err(error) =
                warp.receive_headers(self.params, blocks, self.state.lock().await.header_bytes)
            {
                event!(
                    self,
                    "jam-warp-rejected",
                    slot = self.peer_index,
                    step = "head",
                    req = r.tag.req,
                    error = warp_token(&error)
                );
                return Err(End::WarpRejected);
            }
            event!(
                self,
                "jam-warp-head-fetched",
                slot = self.peer_index,
                req = r.tag.req,
                hash = Hex(&request.hash),
                block_slot = Opt(warp.head.as_ref().map(|head| head.slot)),
                authenticated = if warp.finalized.is_some() {
                    "by-fragment"
                } else {
                    "needs-justification"
                }
            );
            return Ok(());
        }
        if self.state.lock().await.header_imports_paused {
            return Ok(());
        }
        let mut bytes = 0;
        for block in blocks {
            let header_len = block.header.encode(self.params).len();
            {
                let mut state = self.state.lock().await;
                if header_len > state.header_bytes {
                    return Err(End::Limit);
                }
                // CE 128 can provide headers before the verifier imports the
                // batch. Keep the newest peer claim available to CE 129.
                state.retain_peer_state_anchor(&block.header);
            }
            bytes += header_len + block.body.len();
            drop(block.body);
            if request.direction == Direction::DescendingInclusive {
                let parent = block.header.parent;
                self.repair.push(block.header);
                self.repair_ready = self.state.lock().await.tree.get(&parent).is_some();
                if !self.repair_ready && self.repair.len() >= REPAIR_LIMIT {
                    self.repair.clear();
                }
            } else {
                self.imports.push_back(block.header);
            }
        }
        if request.direction == Direction::AscendingExclusive {
            self.fetch_size.received(bytes);
        }
        Ok(())
    }

    /// Handles a failed CE 128 request.
    pub(super) async fn block_failed(
        &mut self,
        request_id: net::RequestId,
        reason: net::RequestError,
    ) -> Result<(), End> {
        let Some(r) = self.requested.take().filter(|r| r.id == request_id) else {
            return Err(End::UnexpectedResponse);
        };
        request_ended!(self, "jam-block-request-ended", r, "failed", error = ?reason);
        let request = r.expected;
        if matches!(r.tag.purpose, "diagnostic-ce128" | "diagnostic-ce128-probe") {
            let error = if r.tag.purpose == "diagnostic-ce128-probe" {
                super::DiagnosticError::BlockTransport(reason)
            } else {
                super::DiagnosticError::Unavailable
            };
            self.state
                .lock()
                .await
                .complete_ce128_diagnostic(self.peer_index, Err(error));
            event!(
                self,
                "jam-diagnostic-ce128-ended",
                slot = self.peer_index,
                req = r.tag.req,
                outcome = "failed",
                reason = ?reason,
                hash = Hex(&request.hash)
            );
            return Ok(());
        }
        if r.tag.purpose == "peer-state-anchor" {
            // State availability is optional for a live explorer. A CE 128
            // refusal must not disturb normal repair/import work or force the
            // browser to reconnect just because this peer retained no anchor.
            event!(
                self,
                "jam-peer-state-anchor-unavailable",
                slot = self.peer_index,
                req = r.tag.req,
                reason = ?reason,
                hash = Hex(&request.hash)
            );
            return Ok(());
        }
        if reason == net::RequestError::ResponseTooLarge && self.warp.is_none() {
            if request.direction == Direction::AscendingExclusive && request.max_blocks > 1 {
                self.fetch_size.oversized();
                event!(
                    self,
                    "jam-block-size-halved",
                    slot = self.peer_index,
                    req = r.tag.req,
                    max_blocks = request.max_blocks,
                    next_max_blocks = self.fetch_size.count,
                    ceiling = self.fetch_size.ceiling
                );
            } else if request.direction == Direction::AscendingExclusive {
                self.oversized_ascending = Some(request.hash);
            } else {
                self.oversized_descending = Some(request.hash);
                self.repair.clear();
                self.repair_ready = false;
            }
            return Ok(());
        }
        if self.warp.is_some()
            || !matches!(
                reason,
                net::RequestError::NoData | net::RequestError::ResetWithoutCode
            )
        {
            return Err(End::BlockFailed);
        }
        if *self.root_probe == Some(request.hash)
            && request.direction == Direction::DescendingInclusive
        {
            let mut s = self.state.lock().await;
            if let Err(error) = s.refuse_root(self.peer_index, request.hash) {
                log!(
                    self.platform,
                    Warn,
                    self.log_name,
                    "jam-anchor-unserved",
                    reason = ?reason,
                    error = error,
                    hash = ?request.hash,
                    slot = s.tree.finalized().slot()
                );
                return Err(End::AnchorUnserved);
            }
            return Err(End::RootRefused);
        }
        if request.direction == Direction::AscendingExclusive {
            let s = self.state.lock().await;
            if request.hash == s.tree.finalized().hash() {
                *self.root_probe = Some(request.hash);
                self.local_progress = true;
                return Ok(());
            }
        }
        if request.direction == Direction::DescendingInclusive {
            self.repair.clear();
            self.repair_ready = false;
        } else if !self.fallback {
            self.cursor = Some(self.state.lock().await.tree.finalized().hash());
            self.fallback = true;
        } else if request.hash == self.state.lock().await.tree.finalized().hash() {
            // This peer cannot extend our authenticated root.
            return Err(End::RootUnextendable);
        } else {
            // First-child selection can repeat a dead branch. Wait for
            // an announcement repair or for the server to prune it.
            self.waiting_for_finality = Some(self.advertised.as_ref().map_or(0, |f| f.slot));
        }
        Ok(())
    }

    /// Imports the next header of an ascending batch.
    pub(super) async fn import_next(&mut self, now: &P::Instant) -> Result<(), End> {
        if let Some(header) = self.imports.pop_front() {
            let hash = header.hash(self.params);
            let block_slot = header.slot;
            let mut s = self.state.lock().await;
            let known = s.tree.get(&hash).is_some();
            // Another peer may have finalized this prefix while the batch
            // was in flight. Its pruned ancestors need no re-import.
            let result = if header.slot <= s.tree.finalized().slot() {
                Ok(())
            } else {
                s.insert(header, self.platform.now_from_unix_epoch().as_secs())
            };
            match result {
                Ok(()) => {
                    self.cursor = self.fallback.then_some(hash);
                    self.last_activity = now.clone();
                    event!(
                        self,
                        "jam-header-inserted",
                        slot = self.peer_index,
                        via = "ascending",
                        block_slot = block_slot,
                        hash = Hex(&hash),
                        known = known || block_slot <= s.tree.finalized().slot()
                    );
                }
                Err(error) => {
                    self.log_header_insert_failure(&s, "ascending", block_slot, &hash, &error);
                    if s.header_imports_paused {
                        self.imports.clear();
                    } else if matches!(error, InsertFailure::Tree(tree::InsertError::Verify(_)))
                        && !self.fallback
                    {
                        self.imports.clear();
                        self.cursor = Some(s.tree.finalized().hash());
                        self.fallback = true;
                    } else {
                        return Err(End::InsertFailed);
                    }
                }
            }
            self.local_progress = true;
        }
        Ok(())
    }

    /// Inserts a repair header whose parent is known, else an announced one.
    pub(super) async fn import_repaired(&mut self, now: &P::Instant) -> Result<(), End> {
        let (header, via) = if self.repair_ready {
            (self.repair.pop(), "repair")
        } else if self.repair.is_empty() {
            (self.announcements.pop_front(), "announcement")
        } else {
            (None, "")
        };
        if let Some(header) = header {
            let mut s = self.state.lock().await;
            if header.slot > s.tree.finalized().slot() {
                let hash = header.hash(self.params);
                let known = s.tree.get(&hash).is_some();
                match s.insert(
                    header.clone(),
                    self.platform.now_from_unix_epoch().as_secs(),
                ) {
                    Ok(()) => {
                        self.cursor = None;
                        self.fallback = false;
                        self.waiting_for_finality = None;
                        self.last_activity = now.clone();
                        event!(
                            self,
                            "jam-header-inserted",
                            slot = self.peer_index,
                            via = via,
                            block_slot = header.slot,
                            hash = Hex(&hash),
                            known = known
                        );
                    }
                    Err(InsertFailure::Tree(tree::InsertError::UnknownParent)) => {
                        // Finality from another peer may have pruned the
                        // parent since the repair was marked ready.
                        self.repair_ready = false;
                        self.repair.push(header);
                        if self.repair.len() >= REPAIR_LIMIT {
                            self.repair.clear();
                        }
                    }
                    Err(error) => {
                        self.log_header_insert_failure(&s, via, header.slot, &hash, &error);
                        if !s.header_imports_paused {
                            return Err(End::InsertFailed);
                        }
                        self.repair.clear();
                    }
                }
            }
            self.repair_ready = !self.repair.is_empty() && self.repair_ready;
            self.local_progress = true;
        }
        Ok(())
    }

    fn log_header_insert_failure(
        &self,
        state: &State,
        via: &'static str,
        block_slot: u32,
        hash: &Hash,
        error: &InsertFailure,
    ) {
        event!(
            self,
            "jam-header-insert-failed",
            slot = self.peer_index,
            via = via,
            block_slot = block_slot,
            hash = Hex(hash),
            error = Token(error),
            epoch_records = state.tree.epoch_records(),
            epoch_limit = state.tree_config.max_epoch_records,
            paused = state.header_imports_paused
        );
    }

    /// Fetches the full header named by the peer's advertised retained head.
    /// The `Final` field is used only as a peer state-availability hint: the
    /// returned header remains `PeerReported` and never advances finality.
    pub(super) async fn request_peer_state_anchor(&mut self) -> Result<(), End> {
        let Some(hash) = self.advertised.as_ref().map(|advertised| advertised.hash) else {
            return Ok(());
        };
        if self.requested.is_some() || self.state_anchor_attempt == Some(hash) {
            return Ok(());
        }
        let request = BlockRequest {
            hash,
            direction: Direction::DescendingInclusive,
            max_blocks: 1,
        };
        // An optional availability hint must yield to any temporarily full
        // request budget instead of terminating a healthy live connection.
        let Ok(id) = self.connection.request_blocks(request.clone()) else {
            return Ok(());
        };
        self.state_anchor_attempt = Some(hash);
        let tag = Tag::new("peer-state-anchor");
        event!(
            self,
            "jam-block-request-queued",
            slot = self.peer_index,
            req = tag.req,
            purpose = tag.purpose,
            hash = Hex(&request.hash),
            direction = direction_str(&request.direction),
            max_blocks = request.max_blocks
        );
        self.requested = Some(InFlight::new(id, request, self.platform.now(), tag));
        self.local_progress = true;
        Ok(())
    }

    /// Runs an explicit, bounded CE128 diagnostic at the browser-supplied
    /// block hash. Unlike sync requests, the returned header is not repaired,
    /// imported or otherwise allowed to alter the light-client tree.
    pub(super) async fn request_diagnostic_ce128(&mut self) -> Result<(), End> {
        let Some(probe) = self
            .state
            .lock()
            .await
            .reserve_ce128_diagnostic(self.peer_index)
        else {
            return Ok(());
        };
        let request = probe.block;
        let started = if probe.capture {
            self.connection.request_diagnostic_blocks(request.clone())
        } else {
            self.connection.request_blocks(request.clone())
        };
        let Ok(id) = started else {
            self.state
                .lock()
                .await
                .release_ce128_diagnostic(self.peer_index);
            return Ok(());
        };
        let tag = Tag::new(if probe.capture {
            "diagnostic-ce128-probe"
        } else {
            "diagnostic-ce128"
        });
        event!(
            self,
            "jam-diagnostic-ce128-queued",
            slot = self.peer_index,
            req = tag.req,
            hash = Hex(&request.hash),
            direction = direction_str(&request.direction),
            max_blocks = request.max_blocks
        );
        self.requested = Some(InFlight::new(id, request, self.platform.now(), tag));
        self.local_progress = true;
        Ok(())
    }

    /// Requests the next blocks: the finalized root, the parent of a repair
    /// header, or an ascending batch from the cursor or the best block.
    pub(super) async fn request_blocks(&mut self) -> Result<(), End> {
        let s = self.state.lock().await;
        if s.header_imports_paused || s.tree.len() >= s.max_blocks {
            return Ok(());
        }
        if s.tree.len() + 1 >= s.max_blocks && s.proof_owner.is_some() {
            // The proof already in flight must get a turn before more imports.
            return Ok(());
        }
        let request = if let Some(hash) = *self.root_probe {
            Some((
                BlockRequest {
                    hash,
                    direction: Direction::DescendingInclusive,
                    max_blocks: 1,
                },
                "root-probe",
            ))
        } else if let Some(header) = self.repair.last() {
            Some((
                BlockRequest {
                    hash: header.parent,
                    direction: Direction::DescendingInclusive,
                    max_blocks: 1,
                },
                "repair",
            ))
        } else if self.waiting_for_finality.is_none() && self.announcements.is_empty() {
            let head = self
                .cursor
                .and_then(|hash| s.tree.get(&hash))
                .unwrap_or_else(|| s.tree.best());
            (self.peer_slot > head.slot()).then_some((
                BlockRequest {
                    hash: head.hash(),
                    direction: Direction::AscendingExclusive,
                    max_blocks: self.fetch_size.count,
                },
                "ascending",
            ))
        } else {
            None
        };
        if let Some((request, purpose)) = request {
            // Keep the byte cap even at one block, without repeatedly pulling the same branch.
            match request.direction {
                Direction::AscendingExclusive if self.oversized_ascending == Some(request.hash) => {
                    return Ok(());
                }
                Direction::DescendingInclusive
                    if self.oversized_descending == Some(request.hash) =>
                {
                    if !self.repair.is_empty() {
                        self.repair.clear();
                        self.repair_ready = false;
                        self.local_progress = true;
                    }
                    return Ok(());
                }
                _ => {}
            }
            let Ok(id) = self.connection.request_blocks(request.clone()) else {
                return Err(End::RequestRefused);
            };
            let tag = Tag::new(purpose);
            let (hash, direction, max_blocks) = (
                request.hash,
                direction_str(&request.direction),
                request.max_blocks,
            );
            self.requested = Some(InFlight::new(id, request, self.platform.now(), tag));
            self.local_progress = true;
            event!(
                self,
                "jam-block-request-queued",
                slot = self.peer_index,
                req = tag.req,
                purpose = tag.purpose,
                hash = Hex(&hash),
                direction = direction,
                max_blocks = max_blocks
            );
        }
        Ok(())
    }
}
