// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::{Error, Event, Progress, ProtocolError, RequestId, framing};
use crate::jam::{
    exchange::{
        ExchangeError, ExchangeKind, ExchangeLimits, MAX_EXCHANGE_MESSAGES, ResponseShape,
        validate_request, validate_response,
    },
    params::Params,
};
use alloc::vec::Vec;

/// One caller-initiated CE131–152 exchange. All request messages precede
/// local FIN, then the peer sends the prescribed number of messages and FIN.
pub(super) struct Exchange {
    pub(super) kind: ExchangeKind,
    writer: framing::Writer,
    sent_fin: bool,
    reader: framing::Reader,
    shape: ResponseShape,
    response: Vec<Vec<u8>>,
    limits: ExchangeLimits,
    remaining_bytes: usize,
}

impl Exchange {
    pub(super) fn new(
        kind: u8,
        messages: &[Vec<u8>],
        params: &Params,
        max_bytes: usize,
    ) -> Result<Self, Error> {
        let kind = ExchangeKind::new(kind).map_err(|_| Error::InvalidRequest)?;
        let limits = ExchangeLimits {
            max_bytes,
            max_messages: MAX_EXCHANGE_MESSAGES,
        };
        let shape = validate_request(params, kind, messages, limits).map_err(|e| match e {
            ExchangeError::ResourceLimit => Error::Limit,
            _ => Error::InvalidRequest,
        })?;
        let writer =
            framing::Writer::messages(kind.id(), messages, max_bytes).map_err(Error::Protocol)?;
        Ok(Self {
            kind,
            writer,
            sent_fin: false,
            reader: framing::Reader::default(),
            shape,
            response: Vec::new(),
            limits,
            remaining_bytes: max_bytes,
        })
    }

    pub(super) fn drive(
        &mut self,
        id: RequestId,
        params: &Params,
        remaining: &mut &[u8],
        peer_fin: bool,
        output: &mut [u8],
        progress: &mut Progress,
    ) -> Result<Option<Event>, ProtocolError> {
        if !self.sent_fin {
            progress.written = self.writer.write(output);
            if self.writer.is_empty() {
                self.sent_fin = true;
                progress.finish_write = true;
            }
            // Return to the host before accepting a reply so it can commit FIN.
            return Ok(None);
        }
        while self.response.len() < self.shape.message_count() {
            let Some(message) = self.reader.read(remaining, self.remaining_bytes)? else {
                return if peer_fin {
                    Err(ProtocolError::UnexpectedFin)
                } else {
                    Ok(None)
                };
            };
            self.remaining_bytes -= message.len();
            self.response
                .try_reserve(1)
                .map_err(|_| ProtocolError::AllocationFailed)?;
            self.response.push(message);
        }
        if !remaining.is_empty() {
            return Err(ProtocolError::TrailingResponse);
        }
        if !peer_fin {
            return Ok(None);
        }
        validate_response(params, &self.shape, &self.response, self.limits).map_err(
            |e| match e {
                ExchangeError::ResourceLimit => ProtocolError::MessageTooLarge,
                ExchangeError::Decode(e) => ProtocolError::Decode(e),
                _ => ProtocolError::ResponseMismatch,
            },
        )?;
        Ok(Some(Event::ExchangeResponse {
            request_id: id,
            kind: self.kind.id(),
            messages: core::mem::take(&mut self.response),
        }))
    }
}
