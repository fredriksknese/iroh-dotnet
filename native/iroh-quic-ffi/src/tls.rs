//! TLS configuration matching iroh's: RFC 7250 raw public keys with Ed25519.
//!
//! This is the part that makes wire compatibility possible at all. iroh does not use X.509 —
//! there is no certificate chain, no name, no CA. The "certificate" a peer presents is its Ed25519
//! public key in SubjectPublicKeyInfo form, and the peer's identity *is* that key. .NET's TLS
//! stack cannot express this, which is why the transport lives here instead.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

/// Length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;

/// DER prefix of a SubjectPublicKeyInfo wrapping an Ed25519 key: `SEQUENCE { SEQUENCE { OID
/// 1.3.101.112 }, BIT STRING }`. The key follows immediately, so an SPKI is always 44 bytes.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// PKCS#8 v1 prefix for an Ed25519 private key, used to hand the key to the crypto provider.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Wraps a raw Ed25519 public key in SubjectPublicKeyInfo DER.
pub fn public_key_to_spki(public_key: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + PUBLIC_KEY_LEN);
    spki.extend_from_slice(&ED25519_SPKI_PREFIX);
    spki.extend_from_slice(public_key);
    spki
}

/// Extracts the Ed25519 public key from SubjectPublicKeyInfo DER.
///
/// This is how a peer's endpoint id is learned: the key it proved possession of during the
/// handshake is its identity, with nothing else to check it against.
pub fn spki_to_public_key(spki: &[u8]) -> Option<[u8; PUBLIC_KEY_LEN]> {
    if spki.len() != ED25519_SPKI_PREFIX.len() + PUBLIC_KEY_LEN
        || spki[..ED25519_SPKI_PREFIX.len()] != ED25519_SPKI_PREFIX
    {
        return None;
    }

    let mut key = [0u8; PUBLIC_KEY_LEN];
    key.copy_from_slice(&spki[ED25519_SPKI_PREFIX.len()..]);
    Some(key)
}

/// The crypto provider, chosen explicitly rather than inferred from crate features.
///
/// rustls refuses to guess when more than one provider is compiled in, and quinn pulls one in of
/// its own — naming it here means the choice cannot drift with a dependency change.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();

    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// Wraps a raw Ed25519 private key in PKCS#8 DER.
fn secret_key_to_pkcs8(secret_key: &[u8; 32]) -> Vec<u8> {
    let mut der = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + 32);
    der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    der.extend_from_slice(secret_key);
    der
}

/// Builds the raw-public-key `CertifiedKey` this endpoint presents.
fn certified_key(
    secret_key: &[u8; 32],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<Arc<rustls::sign::CertifiedKey>, Error> {
    let provider = provider();

    let key_der = PrivateKeyDer::Pkcs8(secret_key_to_pkcs8(secret_key).into());
    let signing_key = provider.key_provider.load_private_key(key_der)?;

    // For raw public keys the "certificate" is the SPKI itself; there is no chain.
    let spki = CertificateDer::from(public_key_to_spki(public_key));

    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        vec![spki],
        signing_key,
    )))
}

/// Verifies a peer by extracting its Ed25519 key and checking the handshake signature.
///
/// There is no chain to build and no name to match. What is verified is exactly what matters:
/// that the peer holds the private key for the identity it presented. The caller then decides
/// whether that identity is the one it wanted.
#[derive(Debug)]
pub struct RawPublicKeyVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// When set, the handshake fails unless the peer proves this exact identity.
    expected: Option<[u8; PUBLIC_KEY_LEN]>,
}

impl RawPublicKeyVerifier {
    pub fn new(expected: Option<[u8; PUBLIC_KEY_LEN]>) -> Self {
        Self {
            provider: provider(),
            expected,
        }
    }

    fn check_identity(&self, end_entity: &CertificateDer<'_>) -> Result<(), Error> {
        let key = spki_to_public_key(end_entity.as_ref()).ok_or_else(|| {
            Error::General("the peer did not present an Ed25519 raw public key".into())
        })?;

        match self.expected {
            Some(expected) if expected != key => Err(Error::General(
                "the peer proved a different identity than the one dialled".into(),
            )),
            _ => Ok(()),
        }
    }

    fn verify_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for RawPublicKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check_identity(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // iroh is TLS 1.3 only.
        Err(Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for RawPublicKeyVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check_identity(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Builds the client-side TLS configuration for dialling `expected`.
pub fn client_config(
    secret_key: &[u8; 32],
    public_key: &[u8; PUBLIC_KEY_LEN],
    expected: [u8; PUBLIC_KEY_LEN],
    alpn: &[Vec<u8>],
) -> Result<rustls::ClientConfig, Error> {
    let key = certified_key(secret_key, public_key)?;

    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RawPublicKeyVerifier::new(Some(expected))))
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(key),
        ));

    config.alpn_protocols = alpn.to_vec();
    Ok(config)
}

/// Builds the server-side TLS configuration.
///
/// Any identity is accepted; which peers are allowed is a decision for the layer above, which is
/// the same split iroh uses.
pub fn server_config(
    secret_key: &[u8; 32],
    public_key: &[u8; PUBLIC_KEY_LEN],
    alpn: &[Vec<u8>],
) -> Result<rustls::ServerConfig, Error> {
    let key = certified_key(secret_key, public_key)?;

    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(RawPublicKeyVerifier::new(None)))
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(key),
        ));

    config.alpn_protocols = alpn.to_vec();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_round_trips() {
        let key = [7u8; PUBLIC_KEY_LEN];
        let spki = public_key_to_spki(&key);

        assert_eq!(spki.len(), 44);
        assert_eq!(spki_to_public_key(&spki), Some(key));
    }

    #[test]
    fn rejects_spki_that_is_not_ed25519() {
        assert_eq!(spki_to_public_key(&[]), None);
        assert_eq!(spki_to_public_key(&[0u8; 44]), None);

        // An SPKI of the right length whose algorithm identifier is something else.
        let mut wrong = public_key_to_spki(&[1u8; PUBLIC_KEY_LEN]);
        wrong[6] = 0x2a;
        assert_eq!(spki_to_public_key(&wrong), None);
    }

    #[test]
    fn builds_both_configs() {
        let secret = [9u8; 32];
        let public = [3u8; PUBLIC_KEY_LEN];
        let alpn = vec![b"iroh-example/echo/0".to_vec()];

        client_config(&secret, &public, [4u8; PUBLIC_KEY_LEN], &alpn).expect("client config");
        server_config(&secret, &public, &alpn).expect("server config");
    }
}
