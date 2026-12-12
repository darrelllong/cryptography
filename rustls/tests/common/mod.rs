//! Shared by the test files: certificates, the two stacks, and an in-memory
//! transport.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    SignatureAlgorithm,
};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, Error, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};

/// Which implementation an endpoint runs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stack {
    /// This crate.
    Ours,
    /// rustls's aws-lc-rs provider.
    AwsLc,
}

pub fn provider(stack: Stack) -> CryptoProvider {
    match stack {
        Stack::Ours => cryptography_rustls::provider(),
        Stack::AwsLc => aws_lc_rs::default_provider(),
    }
}

/// A certificate authority, and one end-entity certificate with its key.
pub struct Identity {
    pub roots: Arc<RootCertStore>,
    pub chain: Vec<CertificateDer<'static>>,
    pub key_der: Vec<u8>,
}

impl Identity {
    /// A CA and a leaf for `localhost`, both with keys of `algorithm`.
    pub fn new(algorithm: &'static SignatureAlgorithm) -> Self {
        let ca_key = KeyPair::generate_for(algorithm).unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CommonName, "test root");
        ca.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);

        let leaf_key = KeyPair::generate_for(algorithm).unwrap();
        let mut leaf = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        leaf.distinguished_name
            .push(DnType::CommonName, "localhost");
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        Self {
            roots: Arc::new(roots),
            chain: vec![leaf_cert.der().clone()],
            key_der: leaf_key.serialize_der(),
        }
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

pub fn server_config(provider: CryptoProvider, identity: &Identity) -> ServerConfig {
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(identity.chain.clone(), identity.key())
        .unwrap()
}

pub fn client_config(provider: CryptoProvider, identity: &Identity) -> ClientConfig {
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(identity.roots.clone())
        .with_no_client_auth()
}

/// Move every pending TLS byte from `from` to `to`; true if any moved.
pub fn transfer<A, B>(from: &mut A, to: &mut B) -> Result<bool, Error>
where
    A: core::ops::DerefMut<Target = rustls::ConnectionCommon<<A as Side>::Data>> + Side,
    B: core::ops::DerefMut<Target = rustls::ConnectionCommon<<B as Side>::Data>> + Side,
{
    let mut moved = false;
    while from.wants_write() {
        let mut wire = Vec::new();
        from.write_tls(&mut wire).unwrap();
        let mut wire = &wire[..];
        while !wire.is_empty() {
            to.read_tls(&mut wire).unwrap();
            to.process_new_packets()?;
        }
        moved = true;
    }
    Ok(moved)
}

/// Names the connection data type of each side, for `transfer`.
pub trait Side {
    type Data;
}
impl Side for ClientConnection {
    type Data = rustls::client::ClientConnectionData;
}
impl Side for ServerConnection {
    type Data = rustls::server::ServerConnectionData;
}

/// Run the handshake to completion.
pub fn handshake(
    client: ClientConfig,
    server: ServerConfig,
) -> Result<(ClientConnection, ServerConnection), Error> {
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    // The tests write whole payloads before moving any bytes.
    client.set_buffer_limit(None);
    server.set_buffer_limit(None);
    for _ in 0..16 {
        let a = transfer(&mut client, &mut server)?;
        let b = transfer(&mut server, &mut client)?;
        if !a && !b {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Ok((client, server))
}

/// Send `data` one way and check that it arrives: written whole, so that
/// rustls fragments it into records, and drained as it is delivered.
pub fn send<A, B>(from: &mut A, to: &mut B, data: &[u8])
where
    A: core::ops::DerefMut<Target = rustls::ConnectionCommon<<A as Side>::Data>> + Side,
    B: core::ops::DerefMut<Target = rustls::ConnectionCommon<<B as Side>::Data>> + Side,
{
    from.writer().write_all(data).unwrap();
    let mut received = Vec::new();
    while from.wants_write() {
        // One read's worth of TLS bytes at a time, as a socket would give.
        let mut wire = Vec::new();
        from.write_tls(&mut wire).unwrap();
        for piece in wire.chunks(4096) {
            let mut piece = piece;
            while !piece.is_empty() {
                to.read_tls(&mut piece).unwrap();
                let state = to.process_new_packets().unwrap();
                let mut plain = vec![0u8; state.plaintext_bytes_to_read()];
                to.reader().read_exact(&mut plain).unwrap();
                received.extend_from_slice(&plain);
            }
        }
    }
    assert_eq!(received, data);
}

/// Send `data` from the client to the server and back, and check it.
pub fn echo(client: &mut ClientConnection, server: &mut ServerConnection, data: &[u8]) {
    send(client, server, data);
    send(server, client, data);
}

/// Payloads around the record boundaries: empty, one byte, one full record
/// (2^14 bytes), one byte more, and several records.
pub fn payloads() -> Vec<Vec<u8>> {
    [0usize, 1, 15, 16, 17, 16_383, 16_384, 16_385, 100_000]
        .iter()
        .map(|&len| (0..len).map(|i| (i * 31 + len) as u8).collect())
        .collect()
}

pub const PAIRINGS: [(Stack, Stack); 3] = [
    (Stack::Ours, Stack::Ours),
    (Stack::Ours, Stack::AwsLc),
    (Stack::AwsLc, Stack::Ours),
];

pub const SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

pub const GROUPS: [NamedGroup; 2] = [NamedGroup::X25519MLKEM768, NamedGroup::X25519];

/// `provider` cut down to one cipher suite and one key exchange group.
pub fn only(mut provider: CryptoProvider, suite: CipherSuite, group: NamedGroup) -> CryptoProvider {
    provider.cipher_suites.retain(|s| s.suite() == suite);
    provider.kx_groups.retain(|g| g.name() == group);
    assert_eq!(provider.cipher_suites.len(), 1, "{suite:?}");
    assert_eq!(provider.kx_groups.len(), 1, "{group:?}");
    provider
}

/// A small deterministic generator for the tests' mutations (SplitMix64).
pub struct Mix(pub u64);

impl Mix {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Between `least` and `least + spread - 1` bytes.
    pub fn some(&mut self, least: usize, spread: usize) -> Vec<u8> {
        let len = least + self.below(spread);
        self.bytes(len)
    }
}
