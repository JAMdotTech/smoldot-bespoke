// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

//! JAMNP main CE131–148 and the GRANDPA proposal CE149–152.
//!
//! The caller retains ordered, deframed message bytes. FIN belongs to the stream
//! protocol and never represents an empty message. This layer checks encoding,
//! request/response cardinality and content addresses. Authority, signatures,
//! shard commitments, execution and chain inclusion require external state.

use super::{
    codec::{DecodeError, Decoder, fixed, skip_work_report},
    params::Params,
};

#[cfg(test)]
mod tests;

const SEGMENT_BYTES: usize = 4104;
const MAX_SEGMENTS: usize = 3072;
const MAX_WORK_PACKAGE: usize = 200 * 1024;
const SIGNED_VOTE_BYTES: usize = 32 + 32 + 4 + 64 + 32;

/// One CE140 shard message followed by a co-path for each of up to 2W_M shards.
pub const MAX_EXCHANGE_MESSAGES: usize = 1 + 2 * MAX_SEGMENTS;

/// Absolute limit on all deframed bytes in either direction of one exchange.
pub const MAX_EXCHANGE_BYTES: usize = 32 * 1024 * 1024;

/// Aggregate deframed bytes and number of messages per half stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExchangeLimits {
    pub max_bytes: usize,
    pub max_messages: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    ResourceLimit,
    UnsupportedKind(u8),
    InvalidMessageCount { expected: usize, actual: usize },
    InvalidData(&'static str),
    Decode(DecodeError),
}

impl core::fmt::Display for ExchangeError {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ResourceLimit => out.write_str("exchange exceeds local resource limits"),
            Self::UnsupportedKind(kind) => write!(out, "unsupported exchange kind {kind}"),
            Self::InvalidMessageCount { expected, actual } => {
                write!(out, "expected {expected} messages, received {actual}")
            }
            Self::InvalidData(reason) => out.write_str(reason),
            Self::Decode(error) => write!(out, "invalid JAM encoding: {error}"),
        }
    }
}

impl core::error::Error for ExchangeError {}

impl From<DecodeError> for ExchangeError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

// Name, request frames, fixed response frames. CE140's proofs are added below.
const STREAMS: [(&str, usize, usize); 22] = [
    ("Safrole ticket to proxy", 1, 0),
    ("Safrole ticket distribution", 1, 0),
    ("Work-package submission", 2, 0),
    ("Work-package sharing", 2, 1),
    ("Work-report distribution", 1, 0),
    ("Work-report request", 1, 1),
    ("Shard distribution", 1, 3),
    ("Audit shard request", 1, 2),
    ("Segment shard request", 1, 1),
    ("Justified segment shard request", 1, 1),
    ("Assurance distribution", 1, 0),
    ("Preimage announcement", 1, 0),
    ("Preimage request", 1, 1),
    ("Audit announcement", 1, 0),
    ("Judgment publication", 1, 0),
    ("Work-package bundle submission", 5, 0),
    ("Bundle request", 1, 1),
    ("Segment request", 1, 2),
    ("GRANDPA vote", 1, 0),
    ("GRANDPA commit", 1, 0),
    ("GRANDPA state", 1, 0),
    ("GRANDPA catch-up", 1, 1),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExchangeKind(u8);

impl ExchangeKind {
    pub fn new(kind: u8) -> Result<Self, ExchangeError> {
        if (131..=152).contains(&kind) {
            Ok(Self(kind))
        } else {
            Err(ExchangeError::UnsupportedKind(kind))
        }
    }
    pub fn id(self) -> u8 {
        self.0
    }
    pub fn name(self) -> &'static str {
        self.contract().0
    }
    pub fn is_proposal(self) -> bool {
        self.0 >= 149
    }
    fn contract(self) -> (&'static str, usize, usize) {
        STREAMS[usize::from(self.0 - 131)]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseShape {
    kind: ExchangeKind,
    segments: usize,
    single_root: bool,
    content_hash: Option<[u8; 32]>,
}

impl ResponseShape {
    pub fn message_count(&self) -> usize {
        self.kind.contract().2
            + if self.kind.id() == 140 {
                self.segments
            } else {
                0
            }
    }
}

fn check_frames(
    messages: &[impl AsRef<[u8]>],
    expected: usize,
    limits: ExchangeLimits,
) -> Result<(), ExchangeError> {
    if messages.len() > limits.max_messages.min(MAX_EXCHANGE_MESSAGES) {
        return Err(ExchangeError::ResourceLimit);
    }
    if messages.len() != expected {
        return Err(ExchangeError::InvalidMessageCount {
            expected,
            actual: messages.len(),
        });
    }
    let mut remaining = limits.max_bytes.min(MAX_EXCHANGE_BYTES);
    for msg in messages {
        remaining = remaining
            .checked_sub(msg.as_ref().len())
            .ok_or(ExchangeError::ResourceLimit)?;
    }
    Ok(())
}

fn index(input: &mut Decoder<'_>, limit: u16) -> Result<(), ExchangeError> {
    if input.u16()? >= limit {
        return Err(ExchangeError::InvalidData(
            "JAM index outside the chain's configured bounds",
        ));
    }
    Ok(())
}

fn signatures(params: &Params, input: &mut Decoder<'_>) -> Result<(), ExchangeError> {
    let n = input.length(3)?;
    if n < 2 {
        return Err(ExchangeError::InvalidData(
            "a guarantee needs two or three signatures",
        ));
    }
    for _ in 0..n {
        index(input, params.max_validators)?;
        input.take(64)?;
    }
    Ok(())
}

fn import_proofs(bytes: &[u8], count: usize) -> Result<(), ExchangeError> {
    let mut input = Decoder::new(bytes);
    for _ in 0..count {
        let max = input.remaining().len() / 32;
        fixed(&mut input, max, 32)?;
    }
    Ok(input.finish()?)
}

fn segment_groups(
    params: &Params,
    input: &mut Decoder<'_>,
    shape: &mut ResponseShape,
) -> Result<(), ExchangeError> {
    let shards = shape.kind.id() != 148;
    let mut first_root = None;
    let limit = if shards {
        2 * MAX_SEGMENTS
    } else {
        MAX_SEGMENTS
    };
    while !input.remaining().is_empty() {
        let root = input.array::<32>()?;
        if first_root.is_some_and(|first| first != root) {
            shape.single_root = false;
        }
        first_root.get_or_insert(root);
        if shards {
            index(input, params.max_validators)?;
        }
        let count = input.length(limit - shape.segments)?;
        input.take(count * 2)?;
        shape.segments += count;
    }
    if shape.segments == 0 {
        return Err(ExchangeError::InvalidData(
            "at least one segment index is required",
        ));
    }
    Ok(())
}

fn work_package(bytes: &[u8]) -> Result<(), ExchangeError> {
    if bytes.is_empty() || bytes.len() > MAX_WORK_PACKAGE {
        return Err(ExchangeError::InvalidData(
            "work-package must contain 1 to 204800 bytes",
        ));
    }
    Ok(())
}

/// Checks the message boundaries and all understood JAMNP fields. GP work
/// packages, bundles and their concatenated extrinsic data retain their opaque
/// original encoding. The package's embedded extrinsic descriptors and the
/// chain state are the guarantor's responsibility.
pub fn validate_request(
    params: &Params,
    kind: ExchangeKind,
    messages: &[impl AsRef<[u8]>],
    limits: ExchangeLimits,
) -> Result<ResponseShape, ExchangeError> {
    check_frames(messages, kind.contract().1, limits)?;
    let mut shape = ResponseShape {
        kind,
        segments: 0,
        single_root: true,
        content_hash: None,
    };
    let bytes = messages[0].as_ref();
    let mut input = Decoder::new(bytes);
    match kind.id() {
        131 | 132 => {
            input.take(4)?;
            if input.array::<1>()?[0] > 1 {
                return Err(ExchangeError::InvalidData("invalid Safrole ticket attempt"));
            }
            input.take(784)?;
        }
        133 => {
            index(&mut input, params.core_count)?;
            work_package(input.take(input.remaining().len())?)?;
        }
        134 | 146 => {
            index(&mut input, params.core_count)?;
            if kind.id() == 134 && !params.is_valid_validator_count(usize::from(input.u16()?)) {
                return Err(ExchangeError::InvalidData("invalid erasure shard count"));
            }
            let max = input.remaining().len() / 64;
            fixed(&mut input, max, 64)?;
            if kind.id() == 146 {
                work_package(messages[1].as_ref())?;
                let len = messages[3].as_ref().len();
                if !len.is_multiple_of(SEGMENT_BYTES) {
                    return Err(ExchangeError::InvalidData("partial imported segment"));
                }
                import_proofs(messages[4].as_ref(), len / SEGMENT_BYTES)?;
            } else if messages[1].as_ref().is_empty() {
                return Err(ExchangeError::InvalidData("empty work-package bundle"));
            }
        }
        135 => {
            skip_work_report(params, &mut input)?;
            input.take(4)?;
            signatures(params, &mut input)?;
        }
        136 | 143 => shape.content_hash = Some(input.array()?),
        137 | 138 => {
            input.take(32)?;
            index(&mut input, params.max_validators)?;
        }
        139 | 140 | 148 => segment_groups(params, &mut input, &mut shape)?,
        141 => {
            input.take(32 + usize::from(params.core_count).div_ceil(8) + 64)?;
        }
        142 => {
            input.take(4 + 32 + 4)?;
        }
        144 => {
            while !input.remaining().is_empty() {
                input.take(32)?;
                index(&mut input, params.max_validators)?;
                match input.array::<1>()?[0] {
                    0 => {}
                    1 => index(&mut input, params.core_count)?,
                    tag => return Err(DecodeError::InvalidDiscriminant(tag).into()),
                }
                input.take(96)?;
            }
        }
        145 => {
            while !input.remaining().is_empty() {
                input.take(4)?;
                index(&mut input, params.max_validators)?;
                match input.array::<1>()?[0] {
                    0 => {
                        input.take(4)?;
                        signatures(params, &mut input)?;
                    }
                    1 => {}
                    tag => return Err(DecodeError::InvalidDiscriminant(tag).into()),
                }
                input.take(32 + 64)?;
            }
        }
        147 => {
            input.take(32)?;
        }
        149 => {
            input.take(8 + 4)?;
            if input.array::<1>()?[0] > 2 {
                return Err(ExchangeError::InvalidData("invalid GRANDPA message type"));
            }
            input.take(SIGNED_VOTE_BYTES)?;
        }
        150 => {
            input.take(8 + 4 + 64 + 4)?;
            fixed(
                &mut input,
                2 * usize::from(params.max_validators),
                SIGNED_VOTE_BYTES,
            )?;
        }
        151 => {
            input.take(8 + 4 + 4)?;
        }
        152 => {
            input.take(8 + 4)?;
        }
        _ => unreachable!(),
    }
    input.finish()?;
    if shape.message_count() > limits.max_messages.min(MAX_EXCHANGE_MESSAGES) {
        return Err(ExchangeError::ResourceLimit);
    }
    Ok(shape)
}

fn shard_widths(params: &Params) -> impl Iterator<Item = usize> {
    // The erasure-root can refer to an older validator set. The actual count
    // is not part of a CE137–140 request. GP permits multiples of three.
    (6..=usize::from(params.max_validators))
        .step_by(3)
        .map(|v| SEGMENT_BYTES / (v / 3 + 1))
}

fn proof_with_width(bytes: &[u8], segment_width: Option<usize>) -> Result<(), ExchangeError> {
    let mut proof = Decoder::new(bytes);
    while !proof.remaining().is_empty() {
        let size = match proof.array::<1>()?[0] {
            0 => 32,
            1 => 64,
            2 => segment_width.ok_or(DecodeError::InvalidDiscriminant(2))?,
            tag => return Err(DecodeError::InvalidDiscriminant(tag).into()),
        };
        proof.take(size)?;
    }
    Ok(())
}

fn segment_proof(params: &Params, proof: &[u8], width: Option<usize>) -> Result<(), ExchangeError> {
    if let Some(width) = width {
        return proof_with_width(proof, Some(width));
    }
    // Skip the unambiguous prefix once. Only a tag-2 leaf needs the width
    // of the historical root in this particular proof.
    let mut input = Decoder::new(proof);
    while !input.remaining().is_empty() {
        match input.remaining()[0] {
            0 => {
                input.take(33)?;
            }
            1 => {
                input.take(65)?;
            }
            2 => {
                // A proof traverses a validator tree (u16 indices), a bundle
                // shard hash and a segment tree (u16 indices). Bounding the
                // ambiguous tail prevents repeated scans of oversized input.
                let tail = input.remaining();
                if tail.len() > 33 * (1 + SEGMENT_BYTES / 3) {
                    return Err(ExchangeError::InvalidData("oversized shard co-path"));
                }
                if shard_widths(params).any(|w| proof_with_width(tail, Some(w)).is_ok()) {
                    return Ok(());
                }
                return Err(ExchangeError::InvalidData(
                    "malformed segment shard co-path",
                ));
            }
            tag => return Err(DecodeError::InvalidDiscriminant(tag).into()),
        }
    }
    Ok(())
}

/// Validates the peer's original response, without accepting an unverified
/// signature, work-report, GRANDPA vote or shard co-path as consensus evidence.
pub fn validate_response(
    params: &Params,
    request: &ResponseShape,
    messages: &[impl AsRef<[u8]>],
    limits: ExchangeLimits,
) -> Result<(), ExchangeError> {
    check_frames(messages, request.message_count(), limits)?;
    let kind = request.kind.id();
    match kind {
        134 => {
            let mut r = Decoder::new(messages[0].as_ref());
            r.take(32 + 64)?;
            r.finish()?;
        }
        136 | 143 => {
            let bytes = messages[0].as_ref();
            if kind == 136 {
                let mut r = Decoder::new(bytes);
                skip_work_report(params, &mut r)?;
                r.finish()?;
            }
            let hash = blake2_rfc::blake2b::blake2b(32, &[], bytes);
            if Some(hash.as_bytes()) != request.content_hash.as_ref().map(|h| h.as_slice()) {
                return Err(ExchangeError::InvalidData(
                    "response does not match the requested hash",
                ));
            }
        }
        137 => {
            let shards = messages[1].as_ref().len();
            if !shard_widths(params).any(|w| w != 0 && shards.is_multiple_of(w)) {
                return Err(ExchangeError::InvalidData("partial segment shard"));
            }
            proof_with_width(messages[2].as_ref(), None)?;
        }
        138 => proof_with_width(messages[1].as_ref(), None)?,
        139 | 140 => {
            let size = messages[0].as_ref().len();
            let count = request.segments;
            let width = if request.single_root {
                let width = size / count;
                if !size.is_multiple_of(count)
                    || width == 0
                    || !shard_widths(params).any(|w| w == width)
                {
                    return Err(ExchangeError::InvalidData(
                        "unexpected segment shard payload size",
                    ));
                }
                Some(width)
            } else {
                // Multiple roots can have different recovery thresholds. Their
                // concatenation carries no delimiters for individual shards.
                let min = shard_widths(params)
                    .last()
                    .ok_or(ExchangeError::InvalidData("invalid shard parameters"))?;
                if size < count * min || size > count * (SEGMENT_BYTES / 3) {
                    return Err(ExchangeError::InvalidData(
                        "unexpected mixed-root shard payload size",
                    ));
                }
                None
            };
            for proof in &messages[1..] {
                segment_proof(params, proof.as_ref(), width)?;
            }
        }
        147 if messages[0].as_ref().is_empty() => {
            return Err(ExchangeError::InvalidData("empty work-package bundle"));
        }
        148 => {
            if messages[0].as_ref().len() != request.segments * SEGMENT_BYTES {
                return Err(ExchangeError::InvalidData(
                    "unexpected segment payload size",
                ));
            }
            import_proofs(messages[1].as_ref(), request.segments)?;
        }
        152 => {
            let mut r = Decoder::new(messages[0].as_ref());
            r.take(8)?;
            for _ in 0..2 {
                fixed(
                    &mut r,
                    2 * usize::from(params.max_validators),
                    SIGNED_VOTE_BYTES,
                )?;
            }
            r.take(64 + 4)?;
            r.finish()?;
        }
        _ => {}
    }
    Ok(())
}
