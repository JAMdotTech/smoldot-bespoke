// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::{Event, ProtocolError, RequestId, StateResponseMode, framing};
use crate::jam::trie::{ResponseLimits, StateRequest, StateResponse};
use alloc::vec::Vec;

pub(super) struct Ce129 {
    pub(super) id: RequestId,
    pub(super) writer: framing::Writer,
    pub(super) fin_sent: bool,
    mode: StateResponseMode,
    reader: framing::Reader,
    request_wire: Vec<u8>,
    nodes_frame: Option<Vec<u8>>,
    entries_frame: Option<Vec<u8>>,
    trailing: bool,
}

impl Ce129 {
    pub(super) fn new(
        id: RequestId,
        request: &StateRequest,
        max: usize,
        mode: StateResponseMode,
    ) -> Result<Self, ProtocolError> {
        let writer = framing::Writer::new(Some(129), &request.encode(), max)?;
        let request_wire = writer.snapshot()?;
        Ok(Self {
            id,
            writer,
            fin_sent: false,
            mode,
            reader: framing::Reader::default(),
            request_wire,
            nodes_frame: None,
            entries_frame: None,
            trailing: false,
        })
    }

    pub(super) fn is_diagnostic(&self) -> bool {
        self.mode != StateResponseMode::Standard
    }

    pub(super) fn read(
        &mut self,
        input: &mut &[u8],
        fin: bool,
        max: usize,
    ) -> Result<Option<Event>, ProtocolError> {
        if !self.fin_sent {
            return Ok(None);
        }
        let frame_max = max.min(1024 * 1024);
        if self.nodes_frame.is_none() {
            self.nodes_frame = self.reader.read_framed(input, frame_max.min(496 * 64))?;
            if self.nodes_frame.is_none() {
                return self.incomplete_response(fin);
            }
        }
        // The exact API shares one local payload budget across both messages.
        // Legacy reads have a per-frame budget plus room for boundary nodes.
        let total_max = if self.mode == StateResponseMode::Exact {
            max
        } else {
            frame_max + 496 * 64
        };
        let nodes_size = self.nodes_frame.as_ref().unwrap().len() - 4;
        let entries_max = frame_max.min(total_max - nodes_size);
        if self.entries_frame.is_none() {
            self.entries_frame = self.reader.read_framed(input, entries_max)?;
            if self.entries_frame.is_none() {
                return self.incomplete_response(fin);
            }
        }
        if !input.is_empty() {
            if !self.is_diagnostic() {
                return Err(ProtocolError::TrailingResponse);
            }
            framing::append_trailing(self.entries_frame.as_mut().unwrap(), input, entries_max)?;
            self.trailing = true;
        }
        if !fin {
            return Ok(None);
        }

        let nodes_frame = self.nodes_frame.take().unwrap();
        let entries_frame = self.entries_frame.take().unwrap();
        let response = if self.trailing {
            Err(ProtocolError::TrailingResponse)
        } else {
            StateResponse::decode(
                &nodes_frame[4..],
                &entries_frame[4..],
                &ResponseLimits {
                    max_nodes: 496,
                    max_entries: entries_max / 32,
                    max_value_bytes: entries_max,
                    max_total_bytes: total_max,
                },
            )
            .map_err(ProtocolError::Decode)
        };
        if self.is_diagnostic() {
            let response_wire = join_frames(nodes_frame, &entries_frame)?;
            return Ok(Some(self.diagnostic_event(response, response_wire)));
        }
        let response = response?;
        let response_wire = join_frames(nodes_frame, &entries_frame)?;
        Ok(Some(Event::StateResponse {
            request_id: self.id,
            response,
            request_wire: core::mem::take(&mut self.request_wire),
            response_wire,
        }))
    }

    fn incomplete_response(&mut self, fin: bool) -> Result<Option<Event>, ProtocolError> {
        if !fin {
            return Ok(None);
        }
        if !self.is_diagnostic() {
            return Err(ProtocolError::UnexpectedFin);
        }
        let fragment = self.reader.take_framed()?;
        let response_wire = match self.nodes_frame.take() {
            Some(nodes) => join_frames(nodes, &fragment)?,
            None => fragment,
        };
        Ok(Some(self.diagnostic_event(
            Err(ProtocolError::UnexpectedFin),
            response_wire,
        )))
    }

    fn diagnostic_event(
        &mut self,
        response: Result<StateResponse, ProtocolError>,
        response_wire: Vec<u8>,
    ) -> Event {
        Event::DiagnosticStateResponse {
            request_id: self.id,
            response,
            request_wire: core::mem::take(&mut self.request_wire),
            response_wire,
        }
    }
}

fn join_frames(mut first: Vec<u8>, second: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    first
        .try_reserve_exact(second.len())
        .map_err(|_| ProtocolError::AllocationFailed)?;
    first.extend_from_slice(second);
    Ok(first)
}
