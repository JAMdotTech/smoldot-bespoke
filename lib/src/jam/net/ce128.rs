// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use alloc::{boxed::Box, vec::Vec};

use super::{Event, Limits, ProtocolError, RequestError, RequestId, framing};
use crate::jam::{
    codec::DecodeError,
    params::Params,
    types::{Block, BlockRequest, Direction},
};

pub(super) struct Ce128 {
    pub(super) id: RequestId,
    request: BlockRequest,
    pub(super) writer: framing::Writer,
    reader: framing::Reader,
    // Frame completion is independent of whether the sequence contains a block.
    response_received: bool,
    blocks: Vec<Block>,
    diagnostic: Option<Box<Diagnostic>>,
    pub(super) fin_sent: bool,
}

struct Diagnostic {
    request_wire: Vec<u8>,
    response_wire: Vec<u8>,
    error: Option<ProtocolError>,
}

impl Ce128 {
    pub(super) fn new(
        id: RequestId,
        request: BlockRequest,
        max: usize,
        diagnostic: bool,
    ) -> Result<Self, ProtocolError> {
        let writer = framing::Writer::new(Some(128), &request.encode(), max)?;
        let diagnostic = if diagnostic {
            Some(Box::new(Diagnostic {
                request_wire: writer.snapshot()?,
                response_wire: Vec::new(),
                error: None,
            }))
        } else {
            None
        };
        Ok(Self {
            writer,
            id,
            request,
            reader: framing::Reader::default(),
            response_received: false,
            blocks: Vec::new(),
            diagnostic,
            fin_sent: false,
        })
    }

    pub(super) fn read(
        &mut self,
        input: &mut &[u8],
        fin: bool,
        params: &Params,
        limits: &Limits,
    ) -> Result<Option<Event>, ProtocolError> {
        if !self.fin_sent {
            return Ok(None);
        }
        if let Some(diagnostic) = &mut self.diagnostic {
            if !self.response_received {
                match self.reader.read_framed(input, limits.max_message_size)? {
                    Some(frame) => {
                        match decode_response(
                            &self.request,
                            params,
                            limits,
                            &frame[4..],
                            DecodeError::BlockCountLimit,
                        ) {
                            Ok(blocks) => self.blocks = blocks,
                            Err(error) => diagnostic.error = Some(error),
                        }
                        diagnostic.response_wire = frame;
                        self.response_received = true;
                    }
                    None if fin => {
                        diagnostic.response_wire = self.reader.take_framed()?;
                        diagnostic.error = Some(ProtocolError::UnexpectedFin);
                    }
                    None => return Ok(None),
                }
            }
            if !input.is_empty() {
                framing::append_trailing(
                    &mut diagnostic.response_wire,
                    input,
                    limits.max_message_size,
                )?;
                diagnostic.error = Some(ProtocolError::TrailingResponse);
            }
            if fin {
                let diagnostic = self.diagnostic.take().unwrap();
                return Ok(Some(Event::DiagnosticBlockResponse {
                    request_id: self.id,
                    blocks: diagnostic
                        .error
                        .map_or_else(|| Ok(core::mem::take(&mut self.blocks)), Err),
                    request_wire: diagnostic.request_wire,
                    response_wire: diagnostic.response_wire,
                }));
            }
            return Ok(None);
        }

        if !self.response_received {
            let Some(payload) = self.reader.read(input, limits.max_message_size)? else {
                return if fin {
                    Err(ProtocolError::UnexpectedFin)
                } else {
                    Ok(None)
                };
            };
            self.blocks = decode_response(
                &self.request,
                params,
                limits,
                &payload,
                DecodeError::LengthLimit,
            )?;
            self.response_received = true;
        }
        if !input.is_empty() {
            return Err(ProtocolError::TrailingResponse);
        }
        if fin {
            return Ok(Some(if self.blocks.is_empty() {
                Event::RequestFailed {
                    request_id: self.id,
                    reason: RequestError::NoBlocks,
                }
            } else {
                Event::BlockResponse {
                    request_id: self.id,
                    blocks: core::mem::take(&mut self.blocks),
                }
            }));
        }
        Ok(None)
    }
}

fn decode_response(
    request: &BlockRequest,
    params: &Params,
    limits: &Limits,
    payload: &[u8],
    count_error: DecodeError,
) -> Result<Vec<Block>, ProtocolError> {
    let blocks = Block::decode_sequence_with_count_error(
        params,
        payload,
        limits.max_body_bytes,
        usize::try_from(request.max_blocks)
            .map_err(|_| ProtocolError::Decode(DecodeError::LengthLimit))?,
        count_error,
    )
    .map_err(ProtocolError::Decode)?;
    let mut expected = request.hash;
    for block in &blocks {
        let hash = block.header.hash(params);
        expected = match request.direction {
            Direction::AscendingExclusive if block.header.parent == expected => hash,
            Direction::DescendingInclusive if hash == expected => block.header.parent,
            _ => return Err(ProtocolError::ResponseMismatch),
        };
    }
    Ok(blocks)
}
