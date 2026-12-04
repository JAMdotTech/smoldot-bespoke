// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! GRANDPA finality: one shared proof reservation across connections, the
//! CE 130 justification requests, and verifying a justification against the
//! header tree to advance the finalized root.

use super::{
    FRAME_BYTES, Notification, State,
    connection::{Conn, InFlight},
    log::{End, Hex, Opt, Tag, Token, event, request_ended},
    warp::warp_token,
};
use crate::{log, platform::PlatformRef};
use alloc::{string::String, vec::Vec};
use smoldot::jam::{
    finality::{self, Justification},
    net,
    types::{Final, Hash},
};

fn diagnostic_target(request: &net::FinalityRequest) -> (u8, String) {
    match request {
        net::FinalityRequest::Justification(hash) => (130, alloc::format!("{}", Hex(hash))),
        net::FinalityRequest::Warp(set) => (153, alloc::format!("{set}")),
    }
}

fn decode_manual_proofs(
    request: &net::FinalityRequest,
    params: &smoldot::jam::params::Params,
    bytes: &[u8],
    limits: &finality::WarpLimits,
) -> Result<Vec<Justification>, String> {
    match request {
        net::FinalityRequest::Justification(hash) => {
            let proof = Justification::decode(params, bytes, limits.proof)
                .map_err(|error| alloc::format!("{error}"))?;
            if proof.target().hash != *hash {
                return Err("justification targets a different header".into());
            }
            Ok(alloc::vec![proof])
        }
        net::FinalityRequest::Warp(start) => {
            let fragments = finality::decode_warp_response(params, bytes, limits)
                .map_err(|error| alloc::format!("{error}"))?;
            let mut proofs = Vec::with_capacity(fragments.len());
            for (index, fragment) in fragments.into_iter().enumerate() {
                let expected =
                    start.checked_add(u32::try_from(index).expect("at most 32 fragments"));
                let proof = fragment.justification;
                if expected != Some(proof.set_id())
                    || fragment.header.hash(params) != proof.target().hash
                    || fragment.header.slot != proof.target().slot
                {
                    return Err(
                        "warp fragment header or authority set does not match its justification"
                            .into(),
                    );
                }
                proofs.push(proof);
            }
            Ok(proofs)
        }
    }
}

impl State {
    pub(super) fn complete_manual_finality(
        &mut self,
        peer: usize,
        result: Result<super::FinalityDiagnostic, super::DiagnosticError>,
    ) {
        if self
            .manual_finality
            .as_ref()
            .is_some_and(|pending| pending.owner == Some(peer))
        {
            let pending = self.manual_finality.take().unwrap();
            let _ = pending.send_back.send(result);
        }
    }

    pub(super) fn proof_limits(&self) -> finality::Limits {
        let witnesses = (FRAME_BYTES / self.header_bytes).max(1);
        finality::Limits {
            max_bytes: FRAME_BYTES,
            max_ancestry_headers: witnesses,
            max_ancestry_steps: self
                .tree
                .len()
                .saturating_add(witnesses)
                .saturating_mul(usize::from(self.params.max_validators))
                .saturating_mul(2),
        }
    }

    /// Select an authenticated target, stopping at the first unfinalized epoch
    /// mark. Advertisements trigger fetching but never supply authority state.
    pub(super) fn reserve_proof(&mut self, peer: usize, advertised: &Final) -> Option<Hash> {
        if self.stopped
            || self.warp_owner.is_some()
            || self.proof_owner.is_some()
            || advertised.slot <= self.tree.finalized().slot()
        {
            return None;
        }
        let tip = self
            .tree
            .get(&advertised.hash)
            .unwrap_or_else(|| self.tree.best());
        let path: Vec<_> = self
            .tree
            .ancestors(&tip.hash())
            .take_while(|b| b.hash() != self.tree.finalized().hash())
            .collect();
        let candidate = path
            .iter()
            .rev()
            .find(|b| b.epoch_changed())
            .copied()
            .or_else(|| path.first().copied())?;
        if candidate.slot() > advertised.slot {
            return None;
        }
        let target = candidate.hash();
        self.proof_attempts.retain(|(hash, _)| {
            self.tree.get(hash).is_some() && *hash != self.tree.finalized().hash()
        });
        let bit = 1u8 << peer;
        if let Some((_, attempts)) = self
            .proof_attempts
            .iter_mut()
            .find(|(hash, _)| *hash == target)
        {
            if *attempts & bit != 0 {
                return None;
            }
            *attempts |= bit;
        } else {
            self.proof_attempts.push((target, bit));
        }
        self.proof_owner = Some((peer, target));
        Some(target)
    }

    pub(super) fn finalize(&mut self, target: Hash, bytes: &[u8]) -> Result<(), finality::Error> {
        let before = self.tree.finalized().slot();
        let limits = self.proof_limits();
        let proof = Justification::decode(&self.params, bytes, limits)?;
        let verified = proof.verify(
            &self.params,
            self.authorities.set_id(),
            self.authorities.current(),
            &target,
            limits,
            |hash| self.tree.get(hash).and_then(finality::ancestry_link),
        )?;
        let result = self.tree.finalize(&verified, &mut self.authorities)?;
        if result.finalized.is_empty() {
            return Ok(());
        }
        self.header_imports_paused = false;
        // The active set changes only with an epoch mark, and every epoch's
        // first block carries one; comparing epochs also covers skipped ones.
        let after = self.tree.finalized().slot();
        let epoch_len = self.params.epoch_len.max(1);
        if before / epoch_len != after / epoch_len {
            self.discovery.stale = true;
        }
        if self.discovery.stale {
            self.discovery.due = true;
        }
        let notification = Notification::Finalized {
            finalized_blocks_hashes: result.finalized,
            pruned_blocks: result.pruned,
            best_block_hash_if_changed: result.best_changed.then(|| self.tree.best().hash()),
        };
        self.subscribers
            .retain(|tx| tx.try_send(notification.clone()).is_ok());
        self.proof_attempts.retain(|(hash, _)| {
            self.tree.get(hash).is_some() && *hash != self.tree.finalized().hash()
        });
        Ok(())
    }
}

impl<P: PlatformRef> Conn<'_, P> {
    pub(super) async fn request_manual_finality(&mut self) -> Result<(), End> {
        let mut state = self.state.lock().await;
        let Some(pending) = state.manual_finality.as_mut() else {
            return Ok(());
        };
        if pending.owner.is_some() {
            return Ok(());
        }
        if pending.send_back.is_canceled() {
            state.manual_finality = None;
            return Ok(());
        }
        let request = pending.request.clone();
        let id = match self.connection.request_diagnostic_finality(request.clone()) {
            Ok(id) => id,
            Err(_) => {
                let pending = state.manual_finality.take().unwrap();
                let _ = pending
                    .send_back
                    .send(Err(super::DiagnosticError::Unavailable));
                return Ok(());
            }
        };
        pending.owner = Some(self.peer_index);
        drop(state);
        let tag = Tag::new("manual-finality");
        let (kind, target) = diagnostic_target(&request);
        event!(
            self,
            "jam-finality-diagnostic-queued",
            slot = self.peer_index,
            req = tag.req,
            kind = kind,
            target = target
        );
        self.finality_diagnostic = Some(InFlight::new(id, request, self.platform.now(), tag));
        self.local_progress = true;
        Ok(())
    }

    pub(super) async fn manual_finality_failed(
        &mut self,
        id: net::RequestId,
        reason: net::RequestError,
    ) -> Result<(), End> {
        let flight = self
            .finality_diagnostic
            .take()
            .filter(|flight| flight.id == id)
            .ok_or(End::UnexpectedResponse)?;
        let (kind, target) = diagnostic_target(&flight.expected);
        request_ended!(self, "jam-finality-diagnostic-ended", flight, "failed",
            kind = kind, target = target, reason = ?reason);
        self.state.lock().await.complete_manual_finality(
            self.peer_index,
            Err(super::DiagnosticError::FinalityDiagnosticTransport(reason)),
        );
        Ok(())
    }

    pub(super) async fn manual_finality_response(
        &mut self,
        id: net::RequestId,
        payload: Result<Vec<u8>, net::ProtocolError>,
        request_wire: Vec<u8>,
        response_wire: Vec<u8>,
    ) -> Result<(), End> {
        let flight = self
            .finality_diagnostic
            .take()
            .filter(|flight| flight.id == id)
            .ok_or(End::UnexpectedResponse)?;
        let elapsed_ms = u64::try_from(super::log::elapsed_ms(self.platform, &flight.queued))
            .unwrap_or(u64::MAX);
        let limits = {
            let state = self.state.lock().await;
            finality::WarpLimits {
                max_fragments: 32,
                max_header_bytes: state.header_bytes,
                proof: state.proof_limits(),
            }
        };
        let proofs = payload
            .map_err(|error| alloc::format!("{error:?}"))
            .and_then(|bytes| decode_manual_proofs(&flight.expected, self.params, &bytes, &limits));
        let (kind, target) = diagnostic_target(&flight.expected);
        let outcome = if proofs.is_ok() { "ok" } else { "malformed" };
        request_ended!(
            self,
            "jam-finality-diagnostic-ended",
            flight,
            outcome,
            kind = kind,
            target = target,
            bytes = response_wire.len()
        );
        self.state.lock().await.complete_manual_finality(
            self.peer_index,
            Ok(super::FinalityDiagnostic {
                request: flight.expected,
                peer: self.peer_address.clone(),
                elapsed_ms,
                request_wire,
                response_wire,
                proofs,
            }),
        );
        Ok(())
    }

    /// Handles a CE 130 response: the justification of the warp join's head,
    /// else of a finality target.
    pub(super) async fn justification_response(
        &mut self,
        request_id: net::RequestId,
        target: Hash,
        justification: Vec<u8>,
    ) -> Result<(), End> {
        let Some(r) = self
            .proof_requested
            .take()
            .filter(|r| r.id == request_id && r.expected == target)
        else {
            return Err(End::UnexpectedResponse);
        };
        request_ended!(
            self,
            "jam-justification-request-ended",
            r,
            "ok",
            bytes = justification.len()
        );
        let mut s = self.state.lock().await;
        if let Some(warp) = &mut self.warp {
            if let Err(error) = warp.authenticate(self.params, &justification, s.proof_limits()) {
                event!(
                    self,
                    "jam-warp-rejected",
                    slot = self.peer_index,
                    step = "justification",
                    req = r.tag.req,
                    error = warp_token(&error)
                );
                return Err(End::WarpRejected);
            }
            event!(
                self,
                "jam-warp-justification-verified",
                slot = self.peer_index,
                req = r.tag.req,
                hash = Hex(&target),
                set_id = warp.authorities.set_id()
            );
            return Ok(());
        }
        s.proof_owner = None;
        if let Err(error) = s.finalize(target, &justification) {
            event!(
                self,
                "jam-finality-rejected",
                slot = self.peer_index,
                req = r.tag.req,
                target = Hex(&target),
                set_id = s.authorities.set_id(),
                error = Token(&error)
            );
            return Err(End::FinalityRejected);
        }
        event!(
            self,
            "jam-finalized",
            slot = s.tree.finalized().slot(),
            set_id = s.authorities.set_id(),
            retained = s.tree.len(),
            conn = self.peer_index,
            req = r.tag.req,
            hash = Hex(&s.tree.finalized().hash())
        );
        Ok(())
    }

    /// Handles a failed CE 130 request.
    pub(super) async fn justification_failed(
        &mut self,
        reason: net::RequestError,
    ) -> Result<(), End> {
        if let Some(r) = self.proof_requested.take() {
            request_ended!(
                self,
                "jam-justification-request-ended",
                r,
                "failed",
                error = ?reason
            );
        }
        if self.warp.is_some() {
            return Err(End::JustificationFailed);
        }
        self.state.lock().await.proof_owner = None;
        Ok(())
    }

    /// Requests a justification for the target [`State::reserve_proof`] picks
    /// against the peer's advertised finalized head.
    pub(super) async fn request_justification(&mut self) -> Result<(), End> {
        let Some(advertised) = &self.advertised else {
            return Ok(());
        };
        let mut s = self.state.lock().await;
        if let Some(target) = s.reserve_proof(self.peer_index, advertised) {
            let Ok(id) = self.connection.request_justification(target) else {
                return Err(End::RequestRefused);
            };
            let tag = Tag::new("finality");
            self.proof_requested = Some(InFlight::new(id, target, self.platform.now(), tag));
            self.local_progress = true;
            event!(
                self,
                "jam-justification-request-queued",
                slot = self.peer_index,
                req = tag.req,
                purpose = tag.purpose,
                target = Hex(&target),
                target_slot = Opt(s.tree.get(&target).map(|block| block.slot())),
                set_id = s.authorities.set_id()
            );
        }
        Ok(())
    }
}
