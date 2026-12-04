// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::{Event, FinalityRequest, Limits, ProtocolError, RequestId, framing};
use alloc::vec::Vec;

const RESPONSE_BYTES: usize = 1024 * 1024;

pub(super) struct Exchange {
    pub(super) id: RequestId,
    pub(super) writer: framing::Writer,
    pub(super) fin_sent: bool,
    max_response: usize,
    reader: framing::Reader,
    request_wire: Vec<u8>,
    response_wire: Option<Vec<u8>>,
    trailing: bool,
}

impl Exchange {
    pub(super) fn new(
        id: RequestId,
        request: &FinalityRequest,
        limits: &Limits,
    ) -> Result<Self, ProtocolError> {
        let (writer, transport_limit) = match request {
            FinalityRequest::Justification(hash) => (
                framing::Writer::new(Some(130), hash, limits.max_message_size)?,
                limits.max_message_size,
            ),
            FinalityRequest::Warp(start) => (
                framing::Writer::new(
                    Some(153),
                    &start.to_le_bytes(),
                    limits.max_warp_message_size,
                )?,
                limits.max_warp_message_size,
            ),
        };
        let request_wire = writer.snapshot()?;
        Ok(Self {
            id,
            writer,
            fin_sent: false,
            max_response: transport_limit.min(RESPONSE_BYTES),
            reader: framing::Reader::default(),
            request_wire,
            response_wire: None,
            trailing: false,
        })
    }

    pub(super) fn read(
        &mut self,
        input: &mut &[u8],
        fin: bool,
    ) -> Result<Option<Event>, ProtocolError> {
        if !self.fin_sent {
            return Ok(None);
        }
        if self.response_wire.is_none() {
            self.response_wire = self.reader.read_framed(input, self.max_response)?;
        }
        let Some(response_wire) = &mut self.response_wire else {
            if !fin {
                return Ok(None);
            }
            let partial = self.reader.take_framed()?;
            return Ok(Some(
                self.finish(Err(ProtocolError::UnexpectedFin), partial),
            ));
        };
        if !input.is_empty() {
            framing::append_trailing(response_wire, input, self.max_response)?;
            self.trailing = true;
        }
        if !fin {
            return Ok(None);
        }

        let wire = self.response_wire.take().unwrap();
        let payload = if self.trailing {
            Err(ProtocolError::TrailingResponse)
        } else {
            let frame_payload = &wire[4..];
            let mut payload = Vec::new();
            payload
                .try_reserve_exact(frame_payload.len())
                .map_err(|_| ProtocolError::AllocationFailed)?;
            payload.extend_from_slice(frame_payload);
            Ok(payload)
        };
        Ok(Some(self.finish(payload, wire)))
    }

    fn finish(&mut self, payload: Result<Vec<u8>, ProtocolError>, response_wire: Vec<u8>) -> Event {
        Event::DiagnosticFinalityResponse {
            request_id: self.id,
            payload,
            request_wire: core::mem::take(&mut self.request_wire),
            response_wire,
        }
    }
}
