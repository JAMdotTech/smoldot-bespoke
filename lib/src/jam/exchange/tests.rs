use super::*;
use crate::jam::{codec::encode_natural, test_support::tiny_params};
use alloc::{vec, vec::Vec};

const LIMITS: ExchangeLimits = ExchangeLimits {
    max_bytes: 64 * 1024,
    max_messages: MAX_EXCHANGE_MESSAGES,
};

fn digest(bytes: &[u8]) -> Vec<u8> {
    blake2_rfc::blake2b::blake2b(32, &[], bytes)
        .as_bytes()
        .to_vec()
}

fn group(root: u8, shards: bool, indices: &[u16]) -> Vec<u8> {
    let mut group = vec![root; 32];
    if shards {
        group.extend(0u16.to_le_bytes());
    }
    group.extend(encode_natural(indices.len() as u64));
    for &index in indices {
        group.extend(index.to_le_bytes());
    }
    group
}

fn minimal_report() -> Vec<u8> {
    // Availability spec, context, empty dependencies, core=0, authorizer,
    // zero gas, empty authorization output/mappings/results.
    vec![0; 104 + 168 + 1 + 1 + 32 + 1 + 1 + 1 + 1]
}

type Frames = Vec<Vec<u8>>;

fn sample(id: u8) -> (Frames, Frames) {
    match id {
        131 | 132 => (vec![vec![0; 4 + 1 + 784]], vec![]),
        133 => (vec![vec![0, 0, 17], vec![]], vec![]),
        134 => (vec![vec![0, 0, 6, 0, 0], vec![17]], vec![vec![42; 96]]),
        135 => {
            let mut r = minimal_report();
            r.extend([0, 0, 0, 0, 2]);
            r.extend([0; 66]);
            r.extend([0; 66]);
            (vec![r], vec![])
        }
        136 => {
            let r = minimal_report();
            (vec![digest(&r)], vec![r])
        }
        137 => (
            vec![vec![0; 34]],
            vec![vec![17], vec![0; 1368], vec![0; 33]],
        ),
        138 => (vec![vec![0; 34]], vec![vec![17], vec![0; 33]]),
        139 => (vec![group(1, true, &[2, 1])], vec![vec![0; 2 * 1368]]),
        140 => (
            vec![group(1, true, &[1, 2])],
            vec![vec![0; 2 * 1368], vec![0; 33], vec![1; 65]],
        ),
        141 => (vec![vec![0; 32 + 1 + 64]], vec![]),
        142 => (vec![vec![0xff; 40]], vec![]),
        143 => (vec![digest(&[])], vec![vec![]]),
        144 => (vec![vec![0; 32 + 2 + 1 + 96]], vec![]),
        145 => (vec![[&[0; 6][..], &[1], &[0; 96]].concat()], vec![]),
        146 => (
            vec![vec![0, 0, 0], vec![17], vec![], vec![0; 4104], vec![0]],
            vec![],
        ),
        147 => (vec![vec![0; 32]], vec![vec![17]]),
        148 => (
            vec![group(1, false, &[7, 4])],
            vec![vec![0; 2 * 4104], vec![0, 0]],
        ),
        149 => (vec![vec![0; 12 + 1 + 164]], vec![]),
        150 => (vec![[&[0; 12 + 68][..], &[1], &[0; 164]].concat()], vec![]),
        151 => (vec![vec![0xff; 16]], vec![]),
        152 => (
            vec![vec![0xff; 12]],
            vec![[&[0; 8][..], &[1], &[0; 164], &[1], &[0; 164], &[0; 68]].concat()],
        ),
        _ => unreachable!(),
    }
}

#[test]
fn all_streams_enforce_ordered_request_and_response_counts() {
    let params = tiny_params();
    assert!(matches!(
        ExchangeKind::new(130),
        Err(ExchangeError::UnsupportedKind(130))
    ));
    assert!(matches!(
        ExchangeKind::new(153),
        Err(ExchangeError::UnsupportedKind(153))
    ));
    for id in 131..=152 {
        let kind = ExchangeKind::new(id).unwrap();
        assert_eq!(kind.is_proposal(), id >= 149);
        assert!(!kind.name().is_empty());
        let (mut req, mut res) = sample(id);
        let shape = validate_request(&params, kind, &req, LIMITS).unwrap();
        assert_eq!(shape.message_count(), res.len());
        validate_response(&params, &shape, &res, LIMITS).unwrap();
        assert!(validate_request(&params, kind, &req[1..], LIMITS).is_err());
        if !res.is_empty() {
            assert!(validate_response(&params, &shape, &res[1..], LIMITS).is_err());
        }
        req.push(vec![]);
        res.push(vec![]);
        assert!(validate_request(&params, kind, &req, LIMITS).is_err());
        assert!(validate_response(&params, &shape, &res, LIMITS).is_err());
    }
}

#[test]
fn validation_bounds_aggregate_bytes_and_response_cardinality() {
    let p = tiny_params();
    let k = ExchangeKind::new(133).unwrap();
    let request = [vec![0, 0, 42], vec![0; 6]];
    let tight = ExchangeLimits {
        max_bytes: 8,
        max_messages: 2,
    };
    assert_eq!(
        validate_request(&p, k, &request, tight),
        Err(ExchangeError::ResourceLimit)
    );
    assert!(
        validate_request(
            &p,
            k,
            &request,
            ExchangeLimits {
                max_bytes: 9,
                ..tight
            }
        )
        .is_ok()
    );
    let ask = [group(3, true, &[1, 2, 3])];
    assert_eq!(
        validate_request(
            &p,
            ExchangeKind::new(140).unwrap(),
            &ask,
            ExchangeLimits {
                max_messages: 3,
                ..LIMITS
            }
        ),
        Err(ExchangeError::ResourceLimit)
    );
    let limit_indices = vec![2; 2 * MAX_SEGMENTS];
    let full = [group(5, true, &limit_indices)];
    let shape = validate_request(&p, ExchangeKind::new(140).unwrap(), &full, LIMITS).unwrap();
    assert_eq!(shape.message_count(), 6145);
    let excess = [group(5, true, &vec![2; 2 * MAX_SEGMENTS + 1])];
    assert!(validate_request(&p, ExchangeKind::new(140).unwrap(), &excess, LIMITS).is_err());
    let k = ExchangeKind::new(146).unwrap();
    let (mut req, _) = sample(146);
    req[1] = vec![0; MAX_WORK_PACKAGE + 1];
    assert!(matches!(
        validate_request(
            &p,
            k,
            &req,
            ExchangeLimits {
                max_bytes: MAX_WORK_PACKAGE + 8192,
                ..LIMITS
            }
        ),
        Err(ExchangeError::InvalidData(_))
    ));
}

#[test]
fn malformed_nested_values_are_rejected_without_fabricating_peer_data() {
    let p = tiny_params();
    for (id, offset, bad) in [
        (131, 4, 2),
        (135, 314, 1),
        (137, 32, 6),
        (144, 34, 2),
        (145, 6, 2),
        (149, 12, 3),
    ] {
        let (mut req, _) = sample(id);
        req[0][offset] = bad;
        assert!(
            validate_request(&p, ExchangeKind::new(id).unwrap(), &req, LIMITS).is_err(),
            "CE{id}"
        );
    }
    for id in [136, 143] {
        let (mut req, res) = sample(id);
        req[0][0] ^= 1;
        let shape = validate_request(&p, ExchangeKind::new(id).unwrap(), &req, LIMITS).unwrap();
        assert!(matches!(
            validate_response(&p, &shape, &res, LIMITS),
            Err(ExchangeError::InvalidData(_))
        ));
    }
    for id in [139, 140, 148] {
        let k = ExchangeKind::new(id).unwrap();
        let (mut req, _) = sample(id);
        req[0].pop();
        assert!(validate_request(&p, k, &req, LIMITS).is_err());
        let empty = [group(0, id != 148, &[])];
        assert!(validate_request(&p, k, &empty, LIMITS).is_err());
    }
    for id in [134, 136, 137, 138, 140, 148, 152] {
        let (req, mut res) = sample(id);
        let shape = validate_request(&p, ExchangeKind::new(id).unwrap(), &req, LIMITS).unwrap();
        res.last_mut().unwrap().pop();
        assert!(
            validate_response(&p, &shape, &res, LIMITS).is_err(),
            "CE{id}"
        );
    }
}

#[test]
fn variable_batches_and_historical_shard_widths() {
    let p = tiny_params();
    let (mut req, _) = sample(144);
    // A later-tranche announcement in the same frame.
    req[0].extend([0; 34]);
    req[0].extend([1, 1, 0]);
    req[0].extend([0; 96]);
    validate_request(&p, ExchangeKind::new(144).unwrap(), &req, LIMITS).unwrap();
    let (mut req, _) = sample(145);
    req[0].extend([0; 6]);
    req[0].extend([0, 0, 0, 0, 0, 2]);
    req[0].extend([0; 2 * 66 + 96]);
    validate_request(&p, ExchangeKind::new(145).unwrap(), &req, LIMITS).unwrap();

    let mut historical = p;
    historical.max_validators = 1023;
    let request = [group(1, true, &[1, 2])];
    let k = ExchangeKind::new(140).unwrap();
    let shape = validate_request(&historical, k, &request, LIMITS).unwrap();
    let mut proof = vec![2];
    proof.extend([0; 1368]);
    proof.extend([0; 33]);
    let res = [vec![0; 2 * 1368], proof, vec![]];
    validate_response(&historical, &shape, &res, LIMITS).unwrap();
    let mixed = [[group(1, true, &[0]), group(2, true, &[1])].concat()];
    let shape = validate_request(&historical, k, &mixed, LIMITS).unwrap();
    let mut short = vec![2];
    short.extend([0; 12]);
    let mut long = vec![2];
    long.extend([0; 1368]);
    validate_response(
        &historical,
        &shape,
        &[vec![0; 12 + 1368], short, long],
        LIMITS,
    )
    .unwrap();
}
