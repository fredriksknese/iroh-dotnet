//! TLS configuration matching iroh's: RFC 7250 raw public keys with Ed25519.
//!
//! This is the part that makes wire compatibility possible at all. iroh does not use X.509 —
//! there is no certificate chain, no name, no CA. The "certificate" a peer presents is its Ed25519
//! public key in SubjectPublicKeyInfo form, and the peer's identity *is* that key. .NET's TLS
//! stack cannot express this, which is why the transport lives here instead.
//!
//! What binds a key to the identity a client asked for is the server name: the client puts the
//! identity it wants into the SNI, and [`ServerCertificateVerifier`] checks that the key the
//! server proved possession of is that identity. There is nothing else to check it against.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key};
use rustls::pki_types::CertificateDer;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
    SupportedProtocolVersion,
};
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer, UnixTime, alg_id,
};

use crate::name;

/// Length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;

/// iroh is TLS 1.3 only.
pub const PROTOCOL_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

const ED25519_DALEK: Ed25519Dalek = Ed25519Dalek;

/// Ed25519 and nothing else, which is what iroh offers and accepts.
const SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ED25519_DALEK],
    mapping: &[(SignatureScheme::ED25519, &[&ED25519_DALEK])],
};

/// The crypto provider, chosen explicitly rather than inferred from crate features.
///
/// rustls refuses to guess when more than one provider is compiled in, and the QUIC layer pulls
/// one in of its own — naming it here means the choice cannot drift with a dependency change.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();

    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// Wraps a raw Ed25519 public key in SubjectPublicKeyInfo DER.
pub fn public_key_to_spki(public_key: &[u8; PUBLIC_KEY_LEN]) -> SubjectPublicKeyInfoDer<'static> {
    rustls::sign::public_key_to_spki(&alg_id::ED25519, public_key)
}

/// Extracts the Ed25519 public key from SubjectPublicKeyInfo DER.
pub fn spki_to_public_key(spki: &[u8]) -> Option<[u8; PUBLIC_KEY_LEN]> {
    // An Ed25519 SPKI is a fixed 44 bytes, of which the last 32 are the key, so comparing against
    // a freshly built one is both the length check and the algorithm check.
    let key: [u8; PUBLIC_KEY_LEN] = spki.get(spki.len().checked_sub(PUBLIC_KEY_LEN)?..)?
        .try_into()
        .ok()?;

    (public_key_to_spki(&key).as_ref() == spki).then_some(key)
}

/// The endpoint's own key, presented as a raw public key to both peers.
#[derive(Debug)]
pub struct ResolveRawPublicKeyCert {
    key: Arc<rustls::sign::CertifiedKey>,
}

impl ResolveRawPublicKeyCert {
    pub fn new(secret_key: &[u8; 32]) -> Self {
        let signing_key = Arc::new(Ed25519SigningKey::new(secret_key));
        // For raw public keys the "certificate" is the SPKI itself; there is no chain.
        let spki = CertificateDer::from(signing_key.spki_public_key().to_vec());

        Self {
            key: Arc::new(rustls::sign::CertifiedKey::new(vec![spki], signing_key)),
        }
    }
}

impl rustls::client::ResolvesClientCert for ResolveRawPublicKeyCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.key))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl rustls::server::ResolvesServerCert for ResolveRawPublicKeyCert {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.key))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// Checks that the server proved the identity the client put in the server name.
#[derive(Debug, Default)]
pub struct ServerCertificateVerifier;

impl ServerCertVerifier for ServerCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let rustls::pki_types::ServerName::DnsName(dns_name) = server_name else {
            return Err(Error::UnsupportedNameType);
        };

        let Some(expected) = name::decode(dns_name.as_ref()) else {
            return Err(Error::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        };

        // A raw public key comes alone. Anything presenting a chain is not speaking this protocol.
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }

        if public_key_to_spki(&expected).as_ref() != end_entity.as_ref() {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &SUPPORTED_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Accepts any client identity, leaving to the layer above the question of which peers may connect.
///
/// The handshake still proves the client holds the key it presented; that is what makes the
/// identity worth acting on. This is the same split iroh makes.
#[derive(Debug, Default)]
pub struct ClientCertificateVerifier;

impl ClientCertVerifier for ClientCertificateVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }

        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &SUPPORTED_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Builds the client-side TLS configuration.
///
/// The identity to expect is not passed here: it travels in the server name, which is where the
/// verifier reads it from.
pub fn client_config(secret_key: &[u8; 32], alpn: &[Vec<u8>]) -> Result<rustls::ClientConfig, Error> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ServerCertificateVerifier))
        .with_client_cert_resolver(Arc::new(ResolveRawPublicKeyCert::new(secret_key)));

    config.alpn_protocols = alpn.to_vec();
    Ok(config)
}

/// Builds the server-side TLS configuration.
pub fn server_config(secret_key: &[u8; 32], alpn: &[Vec<u8>]) -> Result<rustls::ServerConfig, Error> {
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(PROTOCOL_VERSIONS)?
        .with_client_cert_verifier(Arc::new(ClientCertificateVerifier))
        .with_cert_resolver(Arc::new(ResolveRawPublicKeyCert::new(secret_key)));

    config.alpn_protocols = alpn.to_vec();
    Ok(config)
}

/// The endpoint's Ed25519 key, wired into rustls as a signing key.
#[derive(Debug)]
struct Ed25519SigningKey {
    key: ed25519_dalek::SigningKey,
}

impl Ed25519SigningKey {
    fn new(secret_key: &[u8; 32]) -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(secret_key),
        }
    }

    fn spki_public_key(&self) -> SubjectPublicKeyInfoDer<'static> {
        public_key_to_spki(&self.key.verifying_key().to_bytes())
    }
}

impl rustls::sign::SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            Box::new(Ed25519Signer {
                key: self.key.clone(),
            }) as Box<dyn rustls::sign::Signer>
        })
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ED25519
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki_public_key())
    }
}

#[derive(Debug)]
struct Ed25519Signer {
    key: ed25519_dalek::SigningKey,
}

impl rustls::sign::Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        use ed25519_dalek::Signer as _;
        Ok(self.key.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Ed25519 verification, supplied by the same library iroh uses so that acceptance matches.
#[derive(Debug)]
struct Ed25519Dalek;

impl SignatureVerificationAlgorithm for Ed25519Dalek {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        use ed25519_dalek::Verifier as _;

        let public_key: [u8; PUBLIC_KEY_LEN] =
            public_key.try_into().map_err(|_| InvalidSignature)?;
        let public_key =
            ed25519_dalek::VerifyingKey::from_bytes(&public_key).map_err(|_| InvalidSignature)?;
        let signature =
            ed25519_dalek::Signature::from_slice(signature).map_err(|_| InvalidSignature)?;

        public_key
            .verify(message, &signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn fips(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_round_trips() {
        let key = [7u8; PUBLIC_KEY_LEN];
        let spki = public_key_to_spki(&key);

        assert_eq!(spki.as_ref().len(), 44);
        assert_eq!(spki_to_public_key(spki.as_ref()), Some(key));
    }

    #[test]
    fn rejects_spki_that_is_not_ed25519() {
        assert_eq!(spki_to_public_key(&[]), None);
        assert_eq!(spki_to_public_key(&[0u8; 44]), None);

        // An SPKI of the right length whose algorithm identifier is something else.
        let mut wrong = public_key_to_spki(&[1u8; PUBLIC_KEY_LEN]).to_vec();
        wrong[6] = 0x2a;
        assert_eq!(spki_to_public_key(&wrong), None);
    }

    #[test]
    fn builds_both_configs() {
        let secret = [9u8; 32];
        let alpn = vec![b"iroh-example/echo/0".to_vec()];

        client_config(&secret, &alpn).expect("client config");
        server_config(&secret, &alpn).expect("server config");
    }

    #[test]
    fn the_key_we_present_is_the_identity_we_are_dialled_by() {
        // The verifier reads the expected identity out of the server name, so the name and the
        // key we present have to agree or every handshake fails.
        let secret = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let public = secret.verifying_key().to_bytes();

        let resolver = ResolveRawPublicKeyCert::new(&[3u8; 32]);
        let presented = resolver.key.cert[0].as_ref();

        assert_eq!(spki_to_public_key(presented), Some(public));
        assert_eq!(name::decode(&name::encode(&public)), Some(public));
    }
}
