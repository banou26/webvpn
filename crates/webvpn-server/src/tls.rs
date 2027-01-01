//! The TLS settings both carriers serve with, and the key exchange they offer first: X25519MLKEM768, which *ring* does
//! not have.

use std::sync::Arc;

use ml_kem::{Encapsulate, EncapsulationKey768};
use rustls::crypto::ring::{self, kx_group};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion, ServerConfig, SupportedProtocolVersion};

/// The settings of a listener that takes `versions` of TLS and speaks `protocol` (its ALPN name) over it.
pub(crate) fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    versions: &[&'static SupportedProtocolVersion],
    protocol: &[u8],
) -> Result<ServerConfig, Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![protocol.to_vec()];
    Ok(config)
}

/// *ring* with [`X25519MlKem768`], and without P-384. From 0.23.49 on, rustls picks P-384 over X25519 for a client that
/// takes both, in whatever order they stand here and whichever of them the client sent a key for: a browser without
/// X25519MLKEM768 sends one for X25519, so it would be asked for another and lose a round trip. Every TLS 1.3 client
/// has P-256 (RFC 8446, 9.1).
fn provider() -> CryptoProvider {
    let kx_groups = vec![&X25519MlKem768 as _, kx_group::X25519, kx_group::SECP256R1];
    with_groups(kx_groups)
}

/// *ring* with these groups in place of its own, for whose lack of a post-quantum one rustls deprecates it.
#[allow(deprecated)]
fn with_groups(kx_groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    CryptoProvider { kx_groups, ..ring::default_provider() }
}

/// The server's half of X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): what is sent stays secret unless both X25519 and
/// ML-KEM-768 are broken, so what is recorded today does not open to a quantum computer later.
#[derive(Debug)]
struct X25519MlKem768;

/// The length of an ML-KEM-768 encapsulation key, which a client's share starts with. Its X25519 share follows.
const ENCAPSULATION_KEY: usize = 1184;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Err(Error::General("this X25519MLKEM768 is a server's only".into()))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let invalid = || Error::from(PeerMisbehaved::InvalidKeyShare);
        let (key, x25519) = client_share.split_at_checked(ENCAPSULATION_KEY).ok_or_else(invalid)?;
        let key = EncapsulationKey768::new(key.try_into().map_err(|_| invalid())?).map_err(|_| invalid())?;
        // it refuses a share that is not 32 bytes long, and one whose secret would be zero whatever the relay's key
        let x25519 = kx_group::X25519.start_and_complete(x25519)?;
        let (ciphertext, secret) = key.encapsulate();
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [&ciphertext[..], &x25519.pub_key].concat(),
            secret: SharedSecret::from([&secret[..], x25519.secret.secret_bytes()].concat()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConnection, ALL_VERSIONS};
    use rustls_graviola::kx;

    use super::*;

    /// What a client with these groups encrypts with.
    pub(crate) fn offering(kx_groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
        Arc::new(with_groups(kx_groups.to_vec()))
    }

    /// The group that `client`'s handshake with the relay's settings used, and whether it took a HelloRetryRequest.
    fn handshake(client: Arc<CryptoProvider>, versions: &[&'static SupportedProtocolVersion]) -> (NamedGroup, bool) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let key = PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
        let server = server_config(vec![cert.der().clone()], key, ALL_VERSIONS, b"test").unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = ClientConfig::builder_with_provider(client).with_protocol_versions(versions).unwrap();
        let client = Arc::new(client.with_root_certificates(roots).with_no_client_auth());
        let mut client = ClientConnection::new(client, ServerName::try_from("localhost").unwrap()).unwrap();
        for _ in 0..4 {
            let mut sent = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sent).unwrap();
            }
            read(&sent, |unread| server.read_tls(unread));
            server.process_new_packets().unwrap();
            let mut sent = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut sent).unwrap();
            }
            read(&sent, |unread| client.read_tls(unread));
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking(), "the handshake did not end");
        let retried = server.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
        (server.negotiated_key_exchange_group().unwrap().name(), retried)
    }

    fn read(mut sent: &[u8], mut take: impl FnMut(&mut &[u8]) -> std::io::Result<usize>) {
        while !sent.is_empty() {
            take(&mut sent).unwrap();
        }
    }

    #[test]
    fn a_client_that_sends_a_key_for_x25519mlkem768_gets_it_at_once() {
        // a browser's groups, in its order, and a client that knows nothing else
        let browser = [kx::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
        for groups in [&browser[..], &browser[..1]] {
            assert_eq!(handshake(offering(groups), ALL_VERSIONS), (NamedGroup::X25519MLKEM768, false));
        }
    }

    #[test]
    fn a_client_without_x25519mlkem768_gets_the_group_it_sent_a_key_for_at_once() {
        let groups = [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
        assert_eq!(handshake(offering(&groups), ALL_VERSIONS), (NamedGroup::X25519, false));
        assert_eq!(handshake(offering(&groups[1..]), ALL_VERSIONS), (NamedGroup::secp256r1, false));
        assert_eq!(handshake(offering(&groups), &[&rustls::version::TLS12]), (NamedGroup::X25519, false));
        assert!(!X25519MlKem768.usable_for_version(ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn both_halves_of_the_secret_are_the_client_s_and_a_share_that_is_none_is_refused() {
        let client = kx::X25519MLKEM768.start().unwrap();
        let share = client.pub_key().to_vec();
        let CompletedKeyExchange { group, pub_key, secret } = X25519MlKem768.start_and_complete(&share).unwrap();
        assert_eq!((group, pub_key.len()), (NamedGroup::X25519MLKEM768, 1088 + 32));
        assert_eq!(client.complete(&pub_key).unwrap().secret_bytes(), secret.secret_bytes());

        let mut unreduced = share.clone();
        unreduced[..2].fill(0xff); // a coefficient of 4095, where ML-KEM's are under 3329
        let mut zero_secret = share.clone();
        zero_secret[ENCAPSULATION_KEY..].fill(0); // X25519's secret is zero with it, whatever the relay's key
        let long = [&share[..], &[0]].concat();
        let shares = [&[], &share[..ENCAPSULATION_KEY - 1], &share[..share.len() - 1], &long, &unreduced, &zero_secret];
        for share in shares {
            let refused = X25519MlKem768.start_and_complete(share).err();
            assert_eq!(refused, Some(PeerMisbehaved::InvalidKeyShare.into()), "a share of {} bytes", share.len());
        }
    }
}
