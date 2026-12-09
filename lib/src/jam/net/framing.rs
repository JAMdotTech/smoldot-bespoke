// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

use super::ProtocolError;
use alloc::vec::Vec;

/// Checks the LE32 length before reserving payload memory.
#[derive(Default)]
pub(super) struct Reader {
    prefix: [u8; 4],
    prefix_len: usize,
    length: Option<usize>,
    payload: Vec<u8>,
}

impl Reader {
    pub(super) fn read(
        &mut self,
        input: &mut &[u8],
        max: usize,
    ) -> Result<Option<Vec<u8>>, ProtocolError> {
        self.read_inner(input, max, false)
    }

    /// Reads one length-prefixed message while retaining its four-byte prefix.
    ///
    /// Diagnostics use this to expose a completed frame
    /// exactly as it was received. Other callers only need the payload and use
    /// [`Self::read`] instead.
    pub(super) fn read_framed(
        &mut self,
        input: &mut &[u8],
        max: usize,
    ) -> Result<Option<Vec<u8>>, ProtocolError> {
        self.read_inner(input, max, true)
    }

    fn read_inner(
        &mut self,
        input: &mut &[u8],
        max: usize,
        framed: bool,
    ) -> Result<Option<Vec<u8>>, ProtocolError> {
        while self.prefix_len < 4 {
            let Some((&byte, rest)) = input.split_first() else {
                return Ok(None);
            };
            self.prefix[self.prefix_len] = byte;
            self.prefix_len += 1;
            *input = rest;
        }
        let length = match self.length {
            Some(length) => length,
            None => {
                let length = usize::try_from(u32::from_le_bytes(self.prefix))
                    .map_err(|_| ProtocolError::MessageTooLarge)?;
                if length > max {
                    return Err(ProtocolError::MessageTooLarge);
                }
                self.payload
                    .try_reserve_exact(length)
                    .map_err(|_| ProtocolError::AllocationFailed)?;
                self.length = Some(length);
                length
            }
        };
        let count = input.len().min(length - self.payload.len());
        self.payload.extend_from_slice(&input[..count]);
        *input = &input[count..];
        if self.payload.len() != length {
            return Ok(None);
        }
        if framed {
            return self.take_framed().map(Some);
        }
        self.prefix_len = 0;
        self.length = None;
        Ok(Some(core::mem::take(&mut self.payload)))
    }

    /// Takes the exact prefix and payload read so far, including a partial
    /// frame when FIN arrived before the declared payload length.
    pub(super) fn take_framed(&mut self) -> Result<Vec<u8>, ProtocolError> {
        let mut bytes = core::mem::take(&mut self.payload);
        let payload_len = bytes.len();
        let prefix_len = self.prefix_len;
        bytes
            .try_reserve_exact(prefix_len)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        bytes.resize(payload_len + prefix_len, 0);
        bytes.copy_within(0..payload_len, prefix_len);
        bytes[..prefix_len].copy_from_slice(&self.prefix[..prefix_len]);
        self.prefix_len = 0;
        self.length = None;
        Ok(bytes)
    }
}

/// Retains malformed trailing bytes while respecting the original frame's
/// memory budget, including its length prefix.
pub(super) fn append_trailing(
    frame: &mut Vec<u8>,
    input: &mut &[u8],
    max_payload: usize,
) -> Result<(), ProtocolError> {
    let remaining = max_payload
        .checked_add(4)
        .and_then(|wire_limit| wire_limit.checked_sub(frame.len()))
        .filter(|remaining| *remaining >= input.len())
        .ok_or(ProtocolError::MessageTooLarge)?;
    frame
        .try_reserve_exact(remaining)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    frame.extend_from_slice(input);
    *input = &[];
    Ok(())
}

#[derive(Default)]
pub(super) struct Writer {
    bytes: Vec<u8>,
    position: usize,
}

impl Writer {
    /// Encodes one kind byte followed by separately framed messages. The
    /// aggregate payload budget excludes the kind and four-byte prefixes.
    pub(super) fn messages(
        kind: u8,
        messages: &[Vec<u8>],
        max: usize,
    ) -> Result<Self, ProtocolError> {
        let payload = messages
            .iter()
            .try_fold(0usize, |total, message| total.checked_add(message.len()))
            .filter(|&total| total <= max)
            .ok_or(ProtocolError::MessageTooLarge)?;
        let capacity = messages
            .len()
            .checked_mul(4)
            .and_then(|prefixes| prefixes.checked_add(1))
            .and_then(|prefixes| prefixes.checked_add(payload))
            .ok_or(ProtocolError::MessageTooLarge)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        bytes.push(kind);
        for message in messages {
            let length =
                u32::try_from(message.len()).map_err(|_| ProtocolError::MessageTooLarge)?;
            bytes.extend_from_slice(&length.to_le_bytes());
            bytes.extend_from_slice(message);
        }
        Ok(Self { bytes, position: 0 })
    }

    pub(super) fn new(kind: Option<u8>, payload: &[u8], max: usize) -> Result<Self, ProtocolError> {
        if payload.len() > max {
            return Err(ProtocolError::MessageTooLarge);
        }
        let length = u32::try_from(payload.len()).map_err(|_| ProtocolError::MessageTooLarge)?;
        let capacity = payload
            .len()
            .checked_add(5)
            .ok_or(ProtocolError::MessageTooLarge)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| ProtocolError::AllocationFailed)?;
        bytes.extend(kind);
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(payload);
        Ok(Self { bytes, position: 0 })
    }

    pub(super) fn write(&mut self, output: &mut [u8]) -> usize {
        self.write_observed(output, |_| {})
    }

    /// Exposes the original frame after its last byte has been written.
    pub(super) fn write_observed(
        &mut self,
        output: &mut [u8],
        completed: impl FnOnce(&[u8]),
    ) -> usize {
        let count = output.len().min(self.bytes.len() - self.position);
        output[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
        self.position += count;
        if self.position == self.bytes.len() {
            if count != 0 {
                completed(&self.bytes);
            }
            self.bytes = Vec::new();
            self.position = 0;
        }
        count
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Copies the exact bytes remaining in this writer before it is sent.
    pub(super) fn snapshot(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(self.bytes.len())
            .map_err(|_| ProtocolError::AllocationFailed)?;
        bytes.extend_from_slice(&self.bytes);
        Ok(bytes)
    }
}
