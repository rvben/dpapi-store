//! Bridge wire frames: a `u32` little-endian body length, then the body.
//!
//! Request body: magic `DPSQ`, protocol version, op, distro name, then the
//! op's fields. Response body: magic `DPSR`, protocol version, op, status,
//! then the fields that op and status define. Each side accepts exactly the
//! fields its pair defines; a missing or extra field is a malformed frame.
//!
//! | op       | request fields                      | response (status: fields)          |
//! |----------|-------------------------------------|------------------------------------|
//! | identify | (none)                              | ok: guid                           |
//! | get      | binding                             | ok: envelope, version; missing     |
//! | get_locked | binding                           | ok: envelope, version; missing     |
//! | set      | binding                             | ok: version                        |
//! | set_if   | binding, expected                   | ok: version; changed               |
//! | delete   | binding                             | ok; missing                        |
//! | probe    | tool                                | ok: rename, delete, root flush     |
//!
//! Every op may also answer with an error status and no fields. `expected` is
//! a byte string: empty for "absent", or a 32-byte version.
//!
//! `get_locked` is `get` under the entry's Windows mutation lock, for a
//! caller that holds the entry guard: it waits until a mutation whose
//! caller died after committing has been applied, so a read under the
//! guard never sees the entry from before it.
//!
//! A mutation (`set`, `set_if`, `delete`) takes two steps. The bridge
//! checks the request and takes the entry's Windows mutation lock, then
//! answers with the `ready` status and no fields. Only then does the caller
//! send a commit frame: magic `DPSC`, protocol version, op, and for `set`
//! and `set_if` the secret. The bridge applies the mutation once it has
//! the whole commit and the end of its input, still holding the lock. A
//! caller that dies before committing changes nothing, and one that dies
//! after has its mutation applied before any later caller's, which waits
//! for the lock. Before `ready` the bridge may answer for good: with an
//! error, `changed` (`set_if`, checked under the lock) or `missing`
//! (`delete`); `ok` comes only after a commit.

use zeroize::Zeroizing;

use crate::codec::{Malformed, Reader, Writer};
use crate::entry::{Expected, ProbeReport, VERSION_LEN, Version};
use crate::error::ErrorKind;
use crate::limits::{ENVELOPE_MAX, FIELD_MAX, FRAME_MAX};

const PROTOCOL: u8 = 1;
const REQUEST_MAGIC: &[u8; 4] = b"DPSQ";
const COMMIT_MAGIC: &[u8; 4] = b"DPSC";
const RESPONSE_MAGIC: &[u8; 4] = b"DPSR";

/// The handshake line the bridge writes before it reads a request.
pub(crate) const HANDSHAKE: &[u8] = b"dpapi-store-bridge 1 ready\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Identify = 1,
    Get = 2,
    Set = 3,
    SetIf = 4,
    Delete = 5,
    Probe = 6,
    GetLocked = 7,
}

impl Op {
    #[cfg(any(test, feature = "test-support"))]
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Identify,
            2 => Self::Get,
            3 => Self::Set,
            4 => Self::SetIf,
            5 => Self::Delete,
            6 => Self::Probe,
            7 => Self::GetLocked,
            _ => return None,
        })
    }

    pub(crate) fn is_mutation(self) -> bool {
        matches!(self, Self::Set | Self::SetIf | Self::Delete)
    }
}

const STATUS_OK: u8 = 0;
const STATUS_MISSING: u8 = 1;
const STATUS_CHANGED: u8 = 2;
const STATUS_READY: u8 = 3;

/// Error kinds a bridge may report. Launch, transport, lock and outcome
/// kinds are decided on the Rust side only.
const ERROR_STATUSES: [(u8, ErrorKind); 8] = [
    (16, ErrorKind::Unavailable),
    (17, ErrorKind::Locked),
    (18, ErrorKind::AccessDenied),
    (19, ErrorKind::Io),
    (20, ErrorKind::Corrupt),
    (21, ErrorKind::TooLarge),
    (22, ErrorKind::Busy),
    (23, ErrorKind::WrongEnvironment),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request<'a> {
    Identify,
    /// `locked`: wait for the entry's Windows mutation lock (`get_locked`).
    Get {
        binding: &'a [u8],
        locked: bool,
    },
    Set {
        binding: &'a [u8],
        secret: &'a [u8],
    },
    SetIf {
        binding: &'a [u8],
        expected: Expected,
        secret: &'a [u8],
    },
    Delete {
        binding: &'a [u8],
    },
    Probe {
        tool: &'a str,
    },
}

impl Request<'_> {
    pub(crate) fn op(&self) -> Op {
        match self {
            Self::Identify => Op::Identify,
            Self::Get { locked: false, .. } => Op::Get,
            Self::Get { locked: true, .. } => Op::GetLocked,
            Self::Set { .. } => Op::Set,
            Self::SetIf { .. } => Op::SetIf,
            Self::Delete { .. } => Op::Delete,
            Self::Probe { .. } => Op::Probe,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Response {
    Identified(String),
    /// The envelope is wiped when dropped: it carries the sealed secret,
    /// in the clear on WSL, where the store is only a file mask.
    Found {
        envelope: Zeroizing<Vec<u8>>,
        version: Version,
    },
    Missing,
    Stored(Version),
    Changed,
    Deleted,
    Probed(ProbeReport),
    Error(ErrorKind),
}

/// Prefixes a body with its length. Both buffers may hold a secret, so both
/// are wiped when dropped, and the frame is allocated at its final size.
fn frame(body: Writer) -> Zeroizing<Vec<u8>> {
    let body = Zeroizing::new(body.finish());
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() + 4));
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Encodes a request frame; a mutation's secret goes in its commit frame.
/// Callers have checked every limit, so the body fits the writer's initial
/// capacity and is never moved.
pub(crate) fn encode_request(distro: &str, request: &Request<'_>) -> Zeroizing<Vec<u8>> {
    let mut w = Writer::with_capacity(FRAME_MAX);
    w.raw(REQUEST_MAGIC)
        .u8(PROTOCOL)
        .u8(request.op() as u8)
        .str(distro);
    match request {
        Request::Identify => {}
        Request::Probe { tool } => {
            w.str(tool);
        }
        Request::Get { binding, .. }
        | Request::Delete { binding }
        | Request::Set { binding, .. } => {
            w.bytes(binding);
        }
        Request::SetIf {
            binding, expected, ..
        } => {
            w.bytes(binding);
            match expected {
                Expected::Absent => w.bytes(&[]),
                Expected::Version(v) => w.bytes(&v.0),
            };
        }
    }
    debug_assert!(w.len() <= FRAME_MAX);
    frame(w)
}

/// Encodes a mutation's commit frame, sent once the bridge is ready; `None`
/// for any other request. Sized like `encode_request`.
pub(crate) fn encode_commit(request: &Request<'_>) -> Option<Zeroizing<Vec<u8>>> {
    if !request.op().is_mutation() {
        return None;
    }
    let mut w = Writer::with_capacity(FRAME_MAX);
    w.raw(COMMIT_MAGIC).u8(PROTOCOL).u8(request.op() as u8);
    if let Request::Set { secret, .. } | Request::SetIf { secret, .. } = request {
        w.bytes(secret);
    }
    debug_assert!(w.len() <= FRAME_MAX);
    Some(frame(w))
}

/// Whether a response body is the bridge's `ready` for `op`'s commit.
pub(crate) fn is_ready(op: Op, body: &[u8]) -> bool {
    op.is_mutation() && body == [&RESPONSE_MAGIC[..], &[PROTOCOL, op as u8, STATUS_READY]].concat()
}

/// Decodes a response body (without its length prefix) to `op`'s request.
pub(crate) fn decode_response(op: Op, body: &[u8]) -> Result<Response, Malformed> {
    if body.len() > FRAME_MAX {
        return Err(Malformed("response too large"));
    }
    let mut r = Reader::new(body);
    if r.take(4, "response magic")? != RESPONSE_MAGIC {
        return Err(Malformed("response magic"));
    }
    if r.u8("response protocol")? != PROTOCOL {
        return Err(Malformed("response protocol"));
    }
    if r.u8("response op")? != op as u8 {
        return Err(Malformed("response op"));
    }
    let status = r.u8("response status")?;
    let response = match (op, status) {
        (_, s) if s >= 16 => {
            let kind = ERROR_STATUSES
                .iter()
                .find(|(code, _)| *code == s)
                .map(|(_, k)| *k)
                .ok_or(Malformed("response error status"))?;
            Response::Error(kind)
        }
        (Op::Identify, STATUS_OK) => {
            Response::Identified(r.str(FIELD_MAX, "identify guid")?.to_owned())
        }
        (Op::Get | Op::GetLocked, STATUS_OK) => {
            let envelope = Zeroizing::new(r.bytes(ENVELOPE_MAX, "get envelope")?.to_vec());
            let version = read_version(&mut r)?;
            Response::Found { envelope, version }
        }
        (Op::Get | Op::GetLocked | Op::Delete, STATUS_MISSING) => Response::Missing,
        (Op::Set | Op::SetIf, STATUS_OK) => Response::Stored(read_version(&mut r)?),
        (Op::SetIf, STATUS_CHANGED) => Response::Changed,
        (Op::Delete, STATUS_OK) => Response::Deleted,
        (Op::Probe, STATUS_OK) => Response::Probed(ProbeReport {
            posix_rename: read_flag(&mut r)?,
            posix_delete: read_flag(&mut r)?,
            root_flush: read_flag(&mut r)?,
        }),
        _ => return Err(Malformed("response status for op")),
    };
    r.finish("response trailing bytes")?;
    Ok(response)
}

fn read_version(r: &mut Reader<'_>) -> Result<Version, Malformed> {
    let bytes = r.bytes(VERSION_LEN, "version")?;
    let arr: [u8; VERSION_LEN] = bytes.try_into().map_err(|_| Malformed("version"))?;
    Ok(Version(arr))
}

fn read_flag(r: &mut Reader<'_>) -> Result<bool, Malformed> {
    match r.u8("probe flag")? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Malformed("probe flag")),
    }
}

/// The bridge side of the protocol, for the fake bridge and frame tests.
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod bridge_side {
    use super::*;
    use crate::limits::{BINDING_MAX, SECRET_MAX};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct OwnedRequest {
        pub(crate) distro: String,
        pub(crate) op: Op,
        pub(crate) binding: Option<Vec<u8>>,
        pub(crate) expected: Option<Expected>,
        pub(crate) tool: Option<String>,
    }

    pub(crate) fn decode_request(body: &[u8]) -> Result<OwnedRequest, Malformed> {
        if body.len() > FRAME_MAX {
            return Err(Malformed("request too large"));
        }
        let mut r = Reader::new(body);
        if r.take(4, "request magic")? != REQUEST_MAGIC || r.u8("request protocol")? != PROTOCOL {
            return Err(Malformed("request header"));
        }
        let op = Op::from_u8(r.u8("request op")?).ok_or(Malformed("request op"))?;
        let distro = r.str(FIELD_MAX, "request distro")?.to_owned();
        let mut req = OwnedRequest {
            distro,
            op,
            binding: None,
            expected: None,
            tool: None,
        };
        if op == Op::Probe {
            req.tool = Some(r.str(FIELD_MAX, "request tool")?.to_owned());
        }
        if !matches!(op, Op::Identify | Op::Probe) {
            req.binding = Some(r.bytes(BINDING_MAX, "request binding")?.to_vec());
        }
        if op == Op::SetIf {
            let e = r.bytes(VERSION_LEN, "request expected")?;
            req.expected = Some(match e.len() {
                0 => Expected::Absent,
                VERSION_LEN => Expected::Version(Version(e.try_into().expect("length checked"))),
                _ => return Err(Malformed("request expected")),
            });
        }
        r.finish("request trailing bytes")?;
        Ok(req)
    }

    /// Decodes `op`'s commit body: the secret for `set` and `set_if`, none
    /// for `delete`.
    pub(crate) fn decode_commit(op: Op, body: &[u8]) -> Result<Option<Vec<u8>>, Malformed> {
        let mut r = Reader::new(body);
        if r.take(4, "commit magic")? != COMMIT_MAGIC
            || r.u8("commit protocol")? != PROTOCOL
            || r.u8("commit op")? != op as u8
        {
            return Err(Malformed("commit header"));
        }
        let secret = match op {
            Op::Set | Op::SetIf => Some(r.bytes(SECRET_MAX, "commit secret")?.to_vec()),
            Op::Delete => None,
            _ => return Err(Malformed("commit for an op that is not a mutation")),
        };
        r.finish("commit trailing bytes")?;
        Ok(secret)
    }

    /// The `ready` frame for `op`.
    pub(crate) fn encode_ready(op: Op) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(RESPONSE_MAGIC)
            .u8(PROTOCOL)
            .u8(op as u8)
            .u8(STATUS_READY);
        frame(w)
    }

    pub(crate) fn encode_response(op: Op, response: &Response) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(RESPONSE_MAGIC).u8(PROTOCOL).u8(op as u8);
        match response {
            Response::Identified(guid) => {
                w.u8(STATUS_OK).str(guid);
            }
            Response::Found { envelope, version } => {
                w.u8(STATUS_OK).bytes(envelope).bytes(&version.0);
            }
            Response::Missing => {
                w.u8(STATUS_MISSING);
            }
            Response::Stored(v) => {
                w.u8(STATUS_OK).bytes(&v.0);
            }
            Response::Changed => {
                w.u8(STATUS_CHANGED);
            }
            Response::Deleted => {
                w.u8(STATUS_OK);
            }
            Response::Probed(p) => {
                w.u8(STATUS_OK)
                    .u8(p.posix_rename.into())
                    .u8(p.posix_delete.into())
                    .u8(p.root_flush.into());
            }
            Response::Error(kind) => {
                let code = ERROR_STATUSES
                    .iter()
                    .find(|(_, k)| k == kind)
                    .map(|(c, _)| *c)
                    .expect("bridge-reportable kind");
                w.u8(code);
            }
        }
        frame(w)
    }
}

#[cfg(test)]
mod tests {
    use super::bridge_side::*;
    use super::*;
    use crate::limits::{BINDING_MAX, SECRET_MAX};

    fn body(frame: &[u8]) -> &[u8] {
        let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        &frame[4..]
    }

    fn requests() -> Vec<Request<'static>> {
        let v = Version([7; 32]);
        vec![
            Request::Identify,
            Request::Get {
                binding: b"bind",
                locked: false,
            },
            Request::Get {
                binding: b"bind",
                locked: true,
            },
            Request::Set {
                binding: b"bind",
                secret: b"s3",
            },
            Request::SetIf {
                binding: b"bind",
                expected: Expected::Absent,
                secret: b"s3",
            },
            Request::SetIf {
                binding: b"bind",
                expected: Expected::Version(v),
                secret: b"",
            },
            Request::Delete { binding: b"bind" },
            Request::Probe { tool: "demo-cli" },
        ]
    }

    #[test]
    fn every_request_round_trips() {
        for req in requests() {
            let f = encode_request("Ubuntu", &req);
            let got = decode_request(body(&f)).unwrap();
            assert_eq!(got.op, req.op());
            assert_eq!(got.distro, "Ubuntu");
            match req {
                Request::SetIf { expected, .. } => assert_eq!(got.expected, Some(expected)),
                _ => assert_eq!(got.expected, None),
            }
        }
    }

    #[test]
    fn a_mutation_carries_its_secret_in_the_commit_only() {
        for req in requests() {
            let request = encode_request("Ubuntu", &req);
            let commit = encode_commit(&req);
            let secret = match req {
                Request::Set { secret, .. } | Request::SetIf { secret, .. } => Some(secret),
                _ => None,
            };
            assert_eq!(commit.is_some(), req.op().is_mutation(), "{req:?}");
            if let Some(commit) = commit {
                assert_eq!(
                    decode_commit(req.op(), body(&commit)).unwrap().as_deref(),
                    secret,
                    "{req:?}"
                );
            }
            if let Some(secret) = secret.filter(|s| !s.is_empty()) {
                assert!(
                    !request.windows(secret.len()).any(|w| w == secret),
                    "{req:?} request holds the secret"
                );
            }
        }
    }

    /// The writer is sized to FRAME_MAX so a secret is never copied by a
    /// reallocation: the largest request and commit must fit it, and each
    /// frame must be allocated at its final size.
    #[test]
    fn the_largest_request_and_commit_fit_the_writer_and_their_frames_exactly() {
        let binding = vec![b'b'; BINDING_MAX];
        let secret = vec![b's'; SECRET_MAX];
        let req = Request::SetIf {
            binding: &binding,
            expected: Expected::Version(Version([7; 32])),
            secret: &secret,
        };
        let f = encode_request(&"d".repeat(256), &req);
        assert!(f.len() - 4 <= FRAME_MAX, "{} over {FRAME_MAX}", f.len() - 4);
        assert_eq!(f.capacity(), f.len());
        assert_eq!(decode_request(body(&f)).unwrap().binding.unwrap(), binding);
        let c = encode_commit(&req).unwrap();
        assert!(c.len() - 4 <= FRAME_MAX, "{} over {FRAME_MAX}", c.len() - 4);
        assert_eq!(c.capacity(), c.len());
        assert_eq!(decode_commit(Op::SetIf, body(&c)).unwrap().unwrap(), secret);
    }

    #[test]
    fn every_request_and_commit_with_an_extra_or_missing_field_is_rejected() {
        for req in requests() {
            let f = encode_request("Ubuntu", &req);
            let mut extra = body(&f).to_vec();
            extra.extend_from_slice(&0u32.to_le_bytes());
            assert!(decode_request(&extra).is_err(), "{req:?} extra");
            let b = body(&f);
            // Dropping the last byte truncates the last field.
            let short = &b[..b.len() - 1];
            assert!(decode_request(short).is_err(), "{req:?} short");
            let Some(c) = encode_commit(&req) else {
                continue;
            };
            let mut extra = body(&c).to_vec();
            extra.push(0);
            assert!(
                decode_commit(req.op(), &extra).is_err(),
                "{req:?} commit extra"
            );
            let b = body(&c);
            assert!(
                decode_commit(req.op(), &b[..b.len() - 1]).is_err(),
                "{req:?} commit short"
            );
        }
    }

    #[test]
    fn a_commit_for_another_op_is_rejected() {
        let c = encode_commit(&Request::Set {
            binding: b"bind",
            secret: b"s3",
        })
        .unwrap();
        assert!(decode_commit(Op::SetIf, body(&c)).is_err());
        assert!(decode_commit(Op::Get, body(&c)).is_err());
    }

    #[test]
    fn ready_is_recognised_for_its_mutation_only_and_is_never_a_final_response() {
        for op in [Op::Set, Op::SetIf, Op::Delete] {
            let f = encode_ready(op);
            assert!(is_ready(op, body(&f)), "{op:?}");
            assert!(decode_response(op, body(&f)).is_err(), "{op:?}");
            for other in [
                Op::Identify,
                Op::Get,
                Op::Set,
                Op::SetIf,
                Op::Delete,
                Op::Probe,
                Op::GetLocked,
            ] {
                assert_eq!(
                    is_ready(other, body(&f)),
                    other == op,
                    "{op:?} as {other:?}"
                );
            }
            let mut extra = body(&f).to_vec();
            extra.push(0);
            assert!(!is_ready(op, &extra), "{op:?} extra");
        }
        // A non-mutation never has a commit step, even with the status.
        let mut get = body(&encode_ready(Op::Set)).to_vec();
        get[5] = Op::Get as u8;
        assert!(!is_ready(Op::Get, &get));
        assert!(!is_ready(
            Op::Set,
            body(&encode_response(Op::Set, &Response::Changed))
        ));
    }

    fn responses() -> Vec<(Op, Response)> {
        let v = Version([9; 32]);
        vec![
            (Op::Identify, Response::Identified("g".into())),
            (
                Op::Get,
                Response::Found {
                    envelope: Zeroizing::new(vec![1, 2, 3]),
                    version: v,
                },
            ),
            (Op::Get, Response::Missing),
            (
                Op::GetLocked,
                Response::Found {
                    envelope: Zeroizing::new(vec![4, 5]),
                    version: v,
                },
            ),
            (Op::GetLocked, Response::Missing),
            (Op::Set, Response::Stored(v)),
            (Op::SetIf, Response::Stored(v)),
            (Op::SetIf, Response::Changed),
            (Op::Delete, Response::Deleted),
            (Op::Delete, Response::Missing),
            (
                Op::Probe,
                Response::Probed(ProbeReport {
                    posix_rename: true,
                    posix_delete: false,
                    root_flush: true,
                }),
            ),
            (Op::Get, Response::Error(ErrorKind::Corrupt)),
            (Op::Set, Response::Error(ErrorKind::Busy)),
        ]
    }

    #[test]
    fn every_response_round_trips_and_rejects_extra_or_missing_fields() {
        for (op, resp) in responses() {
            let f = encode_response(op, &resp);
            assert_eq!(decode_response(op, body(&f)), Ok(resp.clone()));
            let mut extra = body(&f).to_vec();
            extra.push(0);
            assert!(
                decode_response(op, &extra).is_err(),
                "{op:?} {resp:?} extra"
            );
            let b = body(&f);
            assert!(
                decode_response(op, &b[..b.len() - 1]).is_err(),
                "{op:?} {resp:?} short"
            );
        }
    }

    #[test]
    fn a_status_outside_the_op_is_malformed() {
        let pairs = [
            (Op::Get, Response::Changed),
            (Op::GetLocked, Response::Changed),
            (Op::Set, Response::Missing),
            (Op::Set, Response::Changed),
            (Op::Delete, Response::Changed),
            (Op::Identify, Response::Missing),
        ];
        for (op, resp) in pairs {
            // Encode under a neighbouring op that allows the status, then
            // relabel the op byte.
            let carrier = match resp {
                Response::Changed => Op::SetIf,
                _ => Op::Get,
            };
            let mut b = body(&encode_response(carrier, &resp)).to_vec();
            b[5] = op as u8;
            assert!(decode_response(op, &b).is_err(), "{op:?} {resp:?}");
        }
    }

    #[test]
    fn a_response_for_another_op_is_malformed() {
        let f = encode_response(Op::Set, &Response::Stored(Version([1; 32])));
        assert!(decode_response(Op::SetIf, body(&f)).is_err());
    }

    #[test]
    fn unknown_error_status_and_bad_expected_length_are_malformed() {
        let mut b = body(&encode_response(Op::Get, &Response::Error(ErrorKind::Io))).to_vec();
        b[6] = 99;
        assert!(decode_response(Op::Get, &b).is_err());

        let mut w = Writer::new();
        w.raw(REQUEST_MAGIC)
            .u8(PROTOCOL)
            .u8(Op::SetIf as u8)
            .str("Ubuntu")
            .bytes(b"bind")
            .bytes(&[1; 5]);
        assert!(decode_request(w.as_slice()).is_err());
    }
}
