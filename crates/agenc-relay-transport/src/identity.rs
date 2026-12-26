//! What an endpoint presents in a handshake: its private key and its certificates.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ParsedCertificate;

use crate::TlsConfigError;

/// Bytes of the seed of a self-signed identity.
pub const TLS_SEED_BYTES: usize = 32;
/// Longest certificate or key document accepted from disk.
pub const MAX_TLS_DOCUMENT_BYTES: usize = 65_536;
/// Most certificates in one chain: the leaf and three intermediates.
pub const MAX_CHAIN_CERTIFICATES: usize = 4;

/// The DER `SEQUENCE` tag that opens every certificate and key document.
const SEQUENCE: u8 = 0x30;
/// `AlgorithmIdentifier` of id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), which takes no parameters.
const ML_DSA_65: [u8; 13] = [
    SEQUENCE, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];
/// The name `CN=arcd`, as issuer and as subject.
const NAME: [u8; 17] = [
    SEQUENCE, 0x0F, 0x31, 0x0D, SEQUENCE, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, b'a',
    b'r', b'c', b'd',
];
/// Valid from 1970 without an end: the key is what counts, and it is replaced, never renewed.
const VALIDITY: [u8; 34] = *b"\x30\x20\x17\x0D700101000000Z\x18\x0F99991231235959Z";

/// The private key of a TLS endpoint with its certificates, leaf first.
pub struct TlsIdentity {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    key_sha256: [u8; 32],
}

impl TlsIdentity {
    /// Reads certificates that an authority issued, as PEM or as one DER certificate, and their
    /// private key as PEM or DER.
    pub fn from_documents(certificates: &[u8], private_key: &[u8]) -> Result<Self, TlsConfigError> {
        let chain = parse_certificates(certificates)?;
        let key_sha256 = chain
            .first()
            .and_then(certificate_key_sha256)
            .ok_or(TlsConfigError::InvalidCertificate)?;
        Ok(Self {
            chain,
            key: parse_private_key(private_key)?,
            key_sha256,
        })
    }

    /// Makes the ML-DSA-65 key of `seed` and lets it sign its own certificate.
    ///
    /// Whoever connects has to know the key ([`TlsIdentity::key_sha256`]); nothing else in the
    /// certificate means anything.
    pub fn self_signed(seed: &[u8; TLS_SEED_BYTES]) -> Result<Self, TlsConfigError> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| TlsConfigError::InvalidPrivateKey)?;
        let public_key = pair
            .public_key()
            .as_der()
            .map_err(|_| TlsConfigError::InvalidPrivateKey)?;
        let certificate = certificate(&pair, public_key.as_ref(), &[])
            .map_err(|_| TlsConfigError::InvalidPrivateKey)?;
        let key = pair
            .to_pkcs8v1()
            .map_err(|_| TlsConfigError::InvalidPrivateKey)?;
        Ok(Self {
            chain: vec![certificate],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.as_ref().to_vec())),
            key_sha256: sha256(public_key.as_ref()),
        })
    }

    /// SHA-256 of the public key as the certificate carries it (its SubjectPublicKeyInfo): what a
    /// peer has to know to recognise this endpoint.
    #[must_use]
    pub const fn key_sha256(&self) -> &[u8; 32] {
        &self.key_sha256
    }
}

/// Writes a certificate for a public key and signs it. `extensions` is empty or the complete
/// `[3] EXPLICIT Extensions` element.
fn certificate(
    issuer: &PqdsaKeyPair,
    public_key: &[u8],
    extensions: &[u8],
) -> Result<CertificateDer<'static>, Unspecified> {
    let content = der(
        SEQUENCE,
        &[
            // Version 3 and serial number 1.
            &[0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01],
            &ML_DSA_65,
            &NAME,
            &VALIDITY,
            &NAME,
            public_key,
            extensions,
        ],
    );
    let mut signature = vec![0_u8; ML_DSA_65_SIGNING.signature_len()];
    issuer.sign(&content, &mut signature)?;
    let signature = der(0x03, &[&[0], &signature]);
    Ok(der(SEQUENCE, &[&content, &ML_DSA_65, &signature]).into())
}

/// Returns SHA-256 of the SubjectPublicKeyInfo of a certificate.
#[must_use]
pub fn certificate_key_sha256(certificate: &CertificateDer<'_>) -> Option<[u8; 32]> {
    let parsed = ParsedCertificate::try_from(certificate).ok()?;
    Some(sha256(parsed.subject_public_key_info().as_ref()))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(digest(&SHA256, bytes).as_ref());
    hash
}

fn parse_certificates(document: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsConfigError> {
    if document.is_empty() || document.len() > MAX_TLS_DOCUMENT_BYTES {
        return Err(TlsConfigError::InvalidCertificate);
    }
    if document.first() == Some(&SEQUENCE) {
        return Ok(vec![CertificateDer::from(document.to_vec())]);
    }
    let certificates = CertificateDer::pem_slice_iter(document)
        .take(MAX_CHAIN_CERTIFICATES + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsConfigError::InvalidCertificate)?;
    if certificates.is_empty() || certificates.len() > MAX_CHAIN_CERTIFICATES {
        return Err(TlsConfigError::InvalidCertificate);
    }
    Ok(certificates)
}

fn parse_private_key(document: &[u8]) -> Result<PrivateKeyDer<'static>, TlsConfigError> {
    if document.is_empty() || document.len() > MAX_TLS_DOCUMENT_BYTES {
        return Err(TlsConfigError::InvalidPrivateKey);
    }
    if document.first() == Some(&SEQUENCE) {
        return PrivateKeyDer::try_from(document.to_vec())
            .map_err(|_| TlsConfigError::InvalidPrivateKey);
    }
    PrivateKeyDer::from_pem_slice(document).map_err(|_| TlsConfigError::InvalidPrivateKey)
}

/// One DER element: its tag, the length and the joined contents.
fn der(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let length: usize = contents.iter().map(|part| part.len()).sum();
    let mut element = vec![tag];
    let bytes = length.to_be_bytes();
    let significant = bytes
        .iter()
        .copied()
        .skip_while(|byte| *byte == 0)
        .collect::<Vec<_>>();
    match significant.as_slice() {
        [] => element.push(0),
        [short] if *short < 0x80 => element.push(*short),
        long => {
            // A `usize` has at most eight bytes.
            element.push(0x80 | u8::try_from(long.len()).unwrap_or(0));
            element.extend_from_slice(long);
        }
    }
    for part in contents {
        element.extend_from_slice(part);
    }
    element
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The certificate of an authority and an identity that it issued for one DNS name.
    pub(crate) fn issue(
        authority: u8,
        subject: u8,
        name: &str,
    ) -> (CertificateDer<'static>, TlsIdentity) {
        let pair = |seed: u8| PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[seed; 32]);
        let authority = pair(authority).expect("authority key");
        let subject_key = pair(subject)
            .and_then(|pair| pair.public_key().as_der().map_err(Into::into))
            .expect("public key");
        // Extensions: one, subjectAltName (2.5.29.17), with one dNSName.
        let names = der(SEQUENCE, &[&der(0x82, &[name.as_bytes()])]);
        let extension = der(
            SEQUENCE,
            &[&[0x06, 0x03, 0x55, 0x1D, 0x11], &der(0x04, &[&names])],
        );
        let extensions = der(0xA3, &[&der(SEQUENCE, &[&extension])]);
        let leaf = certificate(&authority, subject_key.as_ref(), &extensions).expect("leaf");
        let own_key = authority.public_key().as_der().expect("public key");
        let root = certificate(&authority, own_key.as_ref(), &[]).expect("root");
        let mut identity = TlsIdentity::self_signed(&[subject; 32]).expect("identity");
        identity.chain = vec![leaf];
        (root, identity)
    }

    #[test]
    fn a_seed_always_gives_the_same_key() {
        let one = TlsIdentity::self_signed(&[7; 32]).expect("identity");
        let same = TlsIdentity::self_signed(&[7; 32]).expect("identity");
        let other = TlsIdentity::self_signed(&[8; 32]).expect("identity");
        assert_eq!(one.key_sha256(), same.key_sha256());
        assert_ne!(one.key_sha256(), other.key_sha256());
        assert_eq!(
            certificate_key_sha256(&one.chain[0]).as_ref(),
            Some(one.key_sha256())
        );
    }

    #[test]
    fn lengths_are_written_in_the_shortest_form() {
        assert_eq!(der(0x04, &[]), [0x04, 0x00]);
        assert_eq!(der(0x04, &[&[1; 127]])[..2], [0x04, 0x7F]);
        assert_eq!(der(0x04, &[&[1; 128]])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(
            der(0x04, &[&[1; 200], &[2; 100]])[..4],
            [0x04, 0x82, 0x01, 0x2C]
        );
    }

    #[test]
    fn a_file_with_a_certificate_or_a_key_has_one_and_is_not_too_long() {
        for certificates in [
            &b""[..],
            b"no certificate",
            b"-----BEGIN CERTIFICATE-----\nAA\n",
            &[0x20; MAX_TLS_DOCUMENT_BYTES + 1],
        ] {
            assert_eq!(
                TlsIdentity::from_documents(certificates, b"key").err(),
                Some(TlsConfigError::InvalidCertificate)
            );
        }
        let identity = TlsIdentity::self_signed(&[7; 32]).expect("identity");
        for key in [&b""[..], b"no key", &[0x20; MAX_TLS_DOCUMENT_BYTES + 1]] {
            assert_eq!(
                TlsIdentity::from_documents(&identity.chain[0], key).err(),
                Some(TlsConfigError::InvalidPrivateKey)
            );
        }
        let read = TlsIdentity::from_documents(&identity.chain[0], identity.key.secret_der())
            .expect("the same identity from its documents");
        assert_eq!(read.key_sha256(), identity.key_sha256());
    }
}
