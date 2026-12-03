//! The plaintext that DPAPI encrypts: format version, canonical binding,
//! secret, and a SHA-256 over all of it. `CryptUnprotectData` can succeed on
//! damaged input, so a read is trusted only after the digest verifies.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::binding::Binding;
use crate::codec::Reader;
#[cfg(any(windows, test, feature = "test-support"))]
use crate::codec::Writer;
use crate::error::{Error, ErrorKind, Result};
use crate::limits::{BINDING_MAX, ENVELOPE_MAX, SECRET_MAX};

const MAGIC: &[u8; 4] = b"DPSE";
const FORMAT: u8 = 1;
const DIGEST_LEN: usize = 32;

pub(crate) fn check_secret(secret: &[u8]) -> Result<()> {
    if secret.len() > SECRET_MAX {
        return Err(Error::new(
            ErrorKind::TooLarge,
            format!(
                "secret is {} bytes, over the {SECRET_MAX}-byte limit",
                secret.len()
            ),
        ));
    }
    Ok(())
}

/// Encodes an envelope for `binding` and `secret`.
#[cfg(any(windows, test, feature = "test-support"))]
pub(crate) fn seal(binding: &Binding, secret: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_secret(secret)?;
    // Sized for the largest envelope, so the secret is never copied by a
    // reallocation; the buffer is wiped once wrapped below.
    let mut w = Writer::with_capacity(ENVELOPE_MAX);
    w.raw(MAGIC)
        .u8(FORMAT)
        .bytes(binding.canonical())
        .bytes(secret);
    let digest = Sha256::digest(w.as_slice());
    w.raw(&digest);
    let out = Zeroizing::new(w.finish());
    debug_assert!(out.len() <= ENVELOPE_MAX);
    Ok(out)
}

/// Verifies an envelope's format and digest and that it belongs to
/// `binding`, returning the secret. Any failure is `Corrupt`.
pub(crate) fn open(binding: &Binding, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let corrupt = |what: &str| Error::new(ErrorKind::Corrupt, format!("entry {what}"));
    if envelope.len() > ENVELOPE_MAX || envelope.len() < DIGEST_LEN {
        return Err(corrupt("envelope has an invalid length"));
    }
    let (body, digest) = envelope.split_at(envelope.len() - DIGEST_LEN);
    if Sha256::digest(body).as_slice() != digest {
        return Err(corrupt("fails its digest check"));
    }
    let mut r = Reader::new(body);
    let header_ok =
        r.take(4, "magic").is_ok_and(|m| m == MAGIC) && r.u8("format").is_ok_and(|f| f == FORMAT);
    if !header_ok {
        return Err(corrupt("has an unknown envelope format"));
    }
    let stored_binding = r
        .bytes(BINDING_MAX, "binding")
        .map_err(|_| corrupt("binding is malformed"))?;
    let secret = r
        .bytes(SECRET_MAX, "secret")
        .map_err(|_| corrupt("secret is malformed"))?;
    r.finish("envelope")
        .map_err(|_| corrupt("has trailing bytes"))?;
    if stored_binding != binding.canonical() {
        return Err(corrupt("belongs to a different binding"));
    }
    Ok(Zeroizing::new(secret.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::tests::{fields, identity};

    fn binding() -> Binding {
        Binding::wsl(fields(), identity()).unwrap()
    }

    #[test]
    fn round_trips_a_maximum_secret_with_a_maximum_binding() {
        let mut f = fields();
        let fixed = Binding::wsl(
            crate::BindingFields {
                resource: Some(String::new()),
                ..f.clone()
            },
            identity(),
        )
        .unwrap()
        .canonical()
        .len();
        let room = BINDING_MAX - fixed;
        f.resource = Some("r".repeat(room / 2));
        f.account = Some(format!(
            "user@example.invalid{}",
            "a".repeat(room - room / 2)
        ));
        let b = Binding::wsl(f, identity()).unwrap();
        assert_eq!(b.canonical().len(), BINDING_MAX);
        let secret = vec![0xa5; SECRET_MAX];
        let env = seal(&b, &secret).unwrap();
        assert!(env.len() <= ENVELOPE_MAX);
        assert_eq!(*open(&b, &env).unwrap(), secret);
        assert_eq!(
            seal(&b, &vec![0; SECRET_MAX + 1]).unwrap_err().kind(),
            ErrorKind::TooLarge
        );
    }

    #[test]
    fn altered_secret_bytes_are_corrupt_even_when_lengths_parse() {
        let b = binding();
        let mut env = seal(&b, b"hunter2").unwrap().to_vec();
        let secret_at = env.len() - DIGEST_LEN - 7;
        env[secret_at] ^= 1;
        assert_eq!(open(&b, &env).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn trailing_bytes_under_a_valid_digest_are_corrupt() {
        let b = binding();
        let env = seal(&b, b"s").unwrap();
        let mut body = env[..env.len() - DIGEST_LEN].to_vec();
        body.push(0);
        let digest = Sha256::digest(&body);
        body.extend_from_slice(&digest);
        let err = open(&b, &body).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt);
        assert!(err.detail().contains("trailing bytes"), "{err}");
    }

    #[test]
    fn a_different_binding_is_corrupt() {
        let env = seal(&binding(), b"s").unwrap();
        let other = Binding::windows(fields()).unwrap();
        let err = open(&other, &env).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Corrupt);
        assert!(err.detail().contains("different binding"));
    }

    #[test]
    fn truncated_and_empty_envelopes_are_corrupt() {
        let b = binding();
        let env = seal(&b, b"s").unwrap();
        for len in [0, 1, DIGEST_LEN, env.len() - 1] {
            assert_eq!(
                open(&b, &env[..len]).unwrap_err().kind(),
                ErrorKind::Corrupt
            );
        }
    }

    /// A fixed vector shared with the PowerShell bridge and the native
    /// Windows store: the same input must give these bytes everywhere.
    #[test]
    fn envelope_vector_is_stable() {
        let env = seal(&binding(), b"secret").unwrap();
        let digest = crate::binding::hex(&Sha256::digest(&*env));
        assert_eq!(
            digest,
            include_str!("../tests/vectors/envelope.sha256").trim()
        );
    }
}
