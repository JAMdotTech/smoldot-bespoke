// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::{Event, Limits, ProtocolError, Up0Capture, framing};
use crate::jam::{
    params::Params,
    types::{Announcement, Handshake},
};

pub(super) struct Up0 {
    pub(super) writer: framing::Writer,
    reader: framing::Reader,
    handshake_received: bool,
    handshake_sent: bool,
    peer_kind: Option<u8>,
}

impl Up0 {
    pub(super) fn new(
        payload: &[u8],
        peer_kind: Option<u8>,
        max: usize,
    ) -> Result<Self, ProtocolError> {
        Ok(Self {
            writer: framing::Writer::new(peer_kind.is_none().then_some(0), payload, max)?,
            reader: framing::Reader::default(),
            handshake_received: false,
            handshake_sent: false,
            peer_kind,
        })
    }

    pub(super) fn write(
        &mut self,
        output: &mut [u8],
        capture: &mut Option<&mut dyn FnMut(Up0Capture<'_>)>,
    ) -> usize {
        if let Some(capture) = capture.as_deref_mut() {
            self.writer.write_observed(output, |wire| {
                capture(Up0Capture {
                    send: true,
                    handshake: !self.handshake_sent,
                    includes_kind: !self.handshake_sent && self.peer_kind.is_none(),
                    wire,
                });
                self.handshake_sent = true;
            })
        } else {
            let written = self.writer.write(output);
            self.handshake_sent |= self.writer.is_empty();
            written
        }
    }

    pub(super) fn read(
        &mut self,
        input: &mut &[u8],
        fin: bool,
        params: &Params,
        limits: &Limits,
        capture: &mut Option<&mut dyn FnMut(Up0Capture<'_>)>,
    ) -> Result<Option<Event>, ProtocolError> {
        let frame = if let Some(capture) = capture.as_deref_mut() {
            self.reader
                .read_framed(input, limits.max_message_size)?
                .map(|mut wire| {
                    let kind = self.peer_kind.filter(|_| !self.handshake_received);
                    if let Some(kind) = kind {
                        wire.try_reserve_exact(1)
                            .map_err(|_| ProtocolError::AllocationFailed)?;
                        wire.insert(0, kind);
                    }
                    capture(Up0Capture {
                        send: false,
                        handshake: !self.handshake_received,
                        includes_kind: kind.is_some(),
                        wire: &wire,
                    });
                    Ok::<_, ProtocolError>((wire, 4 + usize::from(kind.is_some())))
                })
                .transpose()?
        } else {
            self.reader
                .read(input, limits.max_message_size)?
                .map(|payload| (payload, 0))
        };
        if let Some((bytes, offset)) = frame {
            let payload = &bytes[offset..];
            return if self.handshake_received {
                Ok(Some(Event::Announcement(
                    Announcement::decode(params, payload).map_err(ProtocolError::Decode)?,
                )))
            } else {
                let handshake = Handshake::decode(payload, limits.max_leaves_in_handshake)
                    .map_err(ProtocolError::Decode)?;
                self.handshake_received = true;
                Ok(Some(Event::HandshakeReceived(handshake)))
            };
        }
        if fin {
            return Err(ProtocolError::UnexpectedFin);
        }
        Ok(None)
    }
}
