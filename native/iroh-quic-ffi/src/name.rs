//! Encoding an endpoint id as the TLS server name, exactly as iroh does it.
//!
//! The server name is not decoration. A client puts the identity it means to reach into the SNI,
//! and the verifier checks the key the server presents against it — so getting this encoding wrong
//! means every handshake fails with a name mismatch rather than anything that names the real
//! problem.
//!
//! Hex would need 64 characters and a DNS label allows 63, which is why the identity is spelled in
//! base32 with the DNSSEC alphabet. The `.invalid` tld is reserved by RFC 2606 and never resolves,
//! unlike `.localhost`, which is allowed to resolve to a loopback address.

use data_encoding::BASE32_DNSSEC;

/// The suffix every endpoint name ends in.
const SUFFIX: &str = ".iroh.invalid";

/// Renders an endpoint id as a TLS server name.
pub fn encode(endpoint_id: &[u8; 32]) -> String {
    format!("{}{SUFFIX}", BASE32_DNSSEC.encode(endpoint_id))
}

/// Recovers the endpoint id from a name produced by [`encode`].
pub fn decode(name: &str) -> Option<[u8; 32]> {
    let [label, "iroh", "invalid"] = name.split('.').collect::<Vec<_>>()[..] else {
        return None;
    };

    BASE32_DNSSEC.decode(label.as_bytes()).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// iroh's own snapshot: the identity behind an all-zero secret key.
    #[test]
    fn matches_irohs_snapshot() {
        let secret = ed25519_dalek::SigningKey::from_bytes(&[0u8; 32]);
        let public = secret.verifying_key().to_bytes();

        assert_eq!(
            encode(&public),
            "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid"
        );
    }

    #[test]
    fn round_trips() {
        let key = [7u8; 32];
        assert_eq!(decode(&encode(&key)), Some(key));
    }

    #[test]
    fn rejects_names_that_are_not_endpoint_names() {
        assert_eq!(decode("relay.example.com"), None);
        assert_eq!(decode("short.iroh.invalid"), None);
        assert_eq!(decode("a.b.iroh.invalid"), None);
    }
}
