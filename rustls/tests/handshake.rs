//! Handshakes in memory between this provider and stock rustls on aws-lc-rs,
//! in both directions, and between this provider and itself.
//!
//! The certificates are generated when the tests run (rcgen on aws-lc-rs), so
//! the private keys this provider loads are ones another implementation
//! encoded.

mod common;

use std::io::Write;
use std::sync::Arc;

use common::*;
use rcgen::KeyPair;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, Error, NamedGroup, ServerConfig, SignatureScheme};

#[test]
fn every_suite_and_group_in_every_pairing() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for (client_stack, server_stack) in PAIRINGS {
        for suite in SUITES {
            for group in GROUPS {
                let case = format!("{client_stack:?} -> {server_stack:?}, {suite:?}, {group:?}");
                // The client is restricted; the server has everything, so the
                // choice is the client's.
                let client = client_config(only(provider(client_stack), suite, group), &identity);
                let server = server_config(provider(server_stack), &identity);
                let (mut client, mut server) =
                    handshake(client, server).unwrap_or_else(|e| panic!("{case}: {e}"));
                for conn_suite in [
                    client.negotiated_cipher_suite().unwrap().suite(),
                    server.negotiated_cipher_suite().unwrap().suite(),
                ] {
                    assert_eq!(conn_suite, suite, "{case}");
                }
                assert_eq!(
                    client.negotiated_key_exchange_group().unwrap().name(),
                    group,
                    "{case}"
                );
                assert_eq!(
                    client.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3),
                    "{case}"
                );
                for data in payloads() {
                    echo(&mut client, &mut server, &data);
                }
            }
        }
    }
}

#[test]
fn defaults_negotiate_the_hybrid() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for (client_stack, server_stack) in PAIRINGS {
        let (client, _server) = handshake(
            client_config(provider(client_stack), &identity),
            server_config(provider(server_stack), &identity),
        )
        .unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768,
            "{client_stack:?} -> {server_stack:?}"
        );
    }
}

/// A client that offers the hybrid to a server that has only X25519 uses
/// the X25519 share it sent alongside, with no HelloRetryRequest.
#[test]
fn hybrid_client_falls_back_to_its_x25519_component() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for (client_stack, server_stack) in PAIRINGS {
        let mut server_provider = provider(server_stack);
        server_provider
            .kx_groups
            .retain(|g| g.name() == NamedGroup::X25519);
        let (mut client, mut server) = handshake(
            client_config(provider(client_stack), &identity),
            server_config(server_provider, &identity),
        )
        .unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );
        echo(&mut client, &mut server, b"fallback");
    }
}

/// A client that leads with X25519 but also supports the hybrid, against a
/// server with only the hybrid: the server sends a HelloRetryRequest and the
/// client answers with the hybrid share.
#[test]
fn hello_retry_request_reaches_the_hybrid() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for (client_stack, server_stack) in PAIRINGS {
        // The client prefers X25519 but also supports the hybrid.
        let mut client_provider = provider(client_stack);
        client_provider
            .kx_groups
            .sort_by_key(|g| g.name() != NamedGroup::X25519);
        client_provider
            .kx_groups
            .retain(|g| GROUPS.contains(&g.name()));
        assert_eq!(client_provider.kx_groups[0].name(), NamedGroup::X25519);
        let mut server_provider = provider(server_stack);
        server_provider
            .kx_groups
            .retain(|g| g.name() == NamedGroup::X25519MLKEM768);
        let (mut client, mut server) = handshake(
            client_config(client_provider, &identity),
            server_config(server_provider, &identity),
        )
        .unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        echo(&mut client, &mut server, b"after a retry");
    }
}

/// Every certificate key type this provider can sign with, as the server's
/// certificate, in every pairing.
#[test]
fn ed25519_and_mldsa_server_certificates() {
    for algorithm in [
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_ML_DSA_44,
        &rcgen::PKCS_ML_DSA_65,
        &rcgen::PKCS_ML_DSA_87,
    ] {
        let identity = Identity::new(algorithm);
        for (client_stack, server_stack) in PAIRINGS {
            let (mut client, mut server) = handshake(
                client_config(provider(client_stack), &identity),
                server_config(provider(server_stack), &identity),
            )
            .unwrap_or_else(|e| panic!("{algorithm:?} {client_stack:?} -> {server_stack:?}: {e}"));
            echo(&mut client, &mut server, b"signed");
        }
    }
}

/// Certificates this provider only verifies: ECDSA and RSA, held by an
/// aws-lc-rs server.
#[test]
fn ecdsa_and_rsa_server_certificates_are_verified() {
    for algorithm in [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ECDSA_P521_SHA512,
        &rcgen::PKCS_RSA_SHA256,
        &rcgen::PKCS_RSA_SHA384,
        &rcgen::PKCS_RSA_SHA512,
    ] {
        let identity = Identity::new(algorithm);
        let (mut client, mut server) = handshake(
            client_config(provider(Stack::Ours), &identity),
            server_config(provider(Stack::AwsLc), &identity),
        )
        .unwrap_or_else(|e| panic!("{algorithm:?}: {e}"));
        echo(&mut client, &mut server, b"verified");
    }
}

/// The provider refuses to load the keys it will not sign with.
#[test]
fn ecdsa_and_rsa_private_keys_are_refused() {
    let key_provider = cryptography_rustls::provider().key_provider;
    for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_RSA_SHA256] {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        assert!(key_provider.load_private_key(der).is_err(), "{algorithm:?}");
    }
    for garbage in [&[][..], &[0x30, 0x00], &[0xff; 64]] {
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(garbage.to_vec()));
        assert!(key_provider.load_private_key(der).is_err());
    }
}

/// A loaded key reports the same SubjectPublicKeyInfo as its certificate.
#[test]
fn loaded_keys_match_their_certificates() {
    let ours = cryptography_rustls::provider();
    for algorithm in [
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_ML_DSA_44,
        &rcgen::PKCS_ML_DSA_65,
        &rcgen::PKCS_ML_DSA_87,
    ] {
        let identity = Identity::new(algorithm);
        let certified =
            rustls::sign::CertifiedKey::from_der(identity.chain.clone(), identity.key(), &ours)
                .unwrap();
        certified.keys_match().unwrap();
        // And not another identity's certificate.
        let other = Identity::new(algorithm);
        let mismatched = rustls::sign::CertifiedKey::from_der(other.chain, identity.key(), &ours);
        assert!(mismatched.is_err(), "{algorithm:?}");
    }
}

/// Client certificates: each stack signs the client's CertificateVerify and
/// the other checks it.
#[test]
fn client_authentication() {
    for algorithm in [
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_ML_DSA_44,
        &rcgen::PKCS_ML_DSA_65,
        &rcgen::PKCS_ML_DSA_87,
    ] {
        let identity = Identity::new(algorithm);
        for (client_stack, server_stack) in PAIRINGS {
            let server_provider = Arc::new(provider(server_stack));
            let verifier = WebPkiClientVerifier::builder_with_provider(
                identity.roots.clone(),
                server_provider.clone(),
            )
            .build()
            .unwrap();
            let server = ServerConfig::builder_with_provider(server_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(identity.chain.clone(), identity.key())
                .unwrap();
            let client = ClientConfig::builder_with_provider(Arc::new(provider(client_stack)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(identity.roots.clone())
                .with_client_auth_cert(identity.chain.clone(), identity.key())
                .unwrap();
            let (mut client, mut server) = handshake(client, server).unwrap_or_else(|e| {
                panic!("{algorithm:?} {client_stack:?} -> {server_stack:?}: {e}")
            });
            assert_eq!(server.peer_certificates().unwrap(), &identity.chain[..]);
            echo(&mut client, &mut server, b"mutual");
        }
    }
}

/// A certificate from another authority is refused by this provider's
/// verifiers, for every key type.
#[test]
fn a_certificate_from_another_root_is_refused() {
    for algorithm in [
        &rcgen::PKCS_ED25519,
        &rcgen::PKCS_ML_DSA_65,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_RSA_SHA256,
    ] {
        let identity = Identity::new(algorithm);
        let stranger = Identity::new(algorithm);
        let result = handshake(
            client_config(provider(Stack::Ours), &stranger),
            server_config(provider(Stack::AwsLc), &identity),
        );
        assert!(
            matches!(result, Err(Error::InvalidCertificate(_))),
            "{algorithm:?}: {:?}",
            result.err()
        );
    }
}

/// Keys rotate in both directions and the connection carries on.
#[test]
fn key_update() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for (client_stack, server_stack) in PAIRINGS {
        let (mut client, mut server) = handshake(
            client_config(provider(client_stack), &identity),
            server_config(provider(server_stack), &identity),
        )
        .unwrap();
        for round in 0..3u8 {
            echo(&mut client, &mut server, &[round; 1000]);
            client.refresh_traffic_keys().unwrap();
            echo(&mut client, &mut server, &[round; 1000]);
            server.refresh_traffic_keys().unwrap();
        }
        echo(&mut client, &mut server, b"after the updates");
    }
}

/// A record changed in transit is refused, under every suite.
#[test]
fn a_modified_record_is_refused() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for suite in SUITES {
        for position in [5usize, 6, 20, usize::MAX] {
            let client = client_config(
                only(provider(Stack::AwsLc), suite, NamedGroup::X25519),
                &identity,
            );
            let (mut client, mut server) =
                handshake(client, server_config(provider(Stack::Ours), &identity)).unwrap();
            client.writer().write_all(&[0x5a; 64]).unwrap();
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            // Past the 5-byte record header: the ciphertext and, last, the tag.
            let index = position.min(wire.len() - 1);
            wire[index] ^= 0x01;
            let mut wire = &wire[..];
            server.read_tls(&mut wire).unwrap();
            assert_eq!(
                server.process_new_packets().unwrap_err(),
                Error::DecryptError,
                "{suite:?}, byte {index}"
            );
        }
    }
}

/// The experimental HQC hybrid between two endpoints of this crate.
#[test]
fn hqc_hybrid_with_itself() {
    let hqc = NamedGroup::Unknown(cryptography_rustls::kx::X25519HQC1_CODEPOINT);
    let identity = Identity::new(&rcgen::PKCS_ML_DSA_65);
    for suite in SUITES {
        let mut client_provider = cryptography_rustls::provider_with_hqc();
        client_provider.cipher_suites.retain(|s| s.suite() == suite);
        let (mut client, mut server) = handshake(
            client_config(client_provider, &identity),
            server_config(cryptography_rustls::provider_with_hqc(), &identity),
        )
        .unwrap();
        assert_eq!(client.negotiated_key_exchange_group().unwrap().name(), hqc);
        for data in payloads() {
            echo(&mut client, &mut server, &data);
        }
    }
}

/// A peer that has never heard of the HQC codepoint still connects, with
/// X25519: a client offering HQC sends an X25519 share alongside, and a
/// server offering it accepts a standard client's X25519.
#[test]
fn hqc_hybrid_does_not_break_standard_peers() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for standard in [Stack::AwsLc, Stack::Ours] {
        for hqc_is_client in [true, false] {
            let hqc = cryptography_rustls::provider_with_hqc();
            let (client, server) = if hqc_is_client {
                (hqc, provider(standard))
            } else {
                (provider(standard), hqc)
            };
            let (mut client, mut server) = handshake(
                client_config(client, &identity),
                server_config(server, &identity),
            )
            .unwrap();
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::X25519,
                "{standard:?}, HQC on the client: {hqc_is_client}"
            );
            echo(&mut client, &mut server, b"hqc declined");
        }
    }
}

/// The signature schemes the provider advertises, in its order of
/// preference.
#[test]
fn advertised_signature_schemes() {
    let schemes = cryptography_rustls::provider()
        .signature_verification_algorithms
        .supported_schemes();
    assert_eq!(
        &schemes[..4],
        &[
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ED25519,
        ]
    );
    assert_eq!(schemes.len(), 13);
}

/// Certificates outside their validity period, or for another name, are
/// refused when the chain's signatures are checked by this provider.
#[test]
fn expired_and_misnamed_certificates_are_refused() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyUsagePurpose};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{CertificateError, RootCertStore};

    for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ML_DSA_44] {
        let ca_key = KeyPair::generate_for(algorithm).unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name.push(DnType::CommonName, "test root");
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let roots = Arc::new(roots);

        let day = |year: i32| rcgen::date_time_ymd(year, 1, 1);
        let cases: [(&str, i32, i32, CertificateError); 3] = [
            ("localhost", 2020, 2021, CertificateError::Expired),
            ("localhost", 2090, 2091, CertificateError::NotValidYet),
            (
                "elsewhere.example",
                2020,
                2090,
                CertificateError::NotValidForName,
            ),
        ];
        for (name, from, to, expected) in cases {
            let key = KeyPair::generate_for(algorithm).unwrap();
            let mut leaf = CertificateParams::new(vec![name.to_string()]).unwrap();
            leaf.not_before = day(from);
            leaf.not_after = day(to);
            let cert = leaf.signed_by(&key, &issuer).unwrap();
            let identity = Identity {
                roots: roots.clone(),
                chain: vec![cert.der().clone()],
                key_der: key.serialize_der(),
            };
            for server_stack in [Stack::Ours, Stack::AwsLc] {
                let server = ServerConfig::builder_with_provider(Arc::new(provider(server_stack)))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        identity.chain.clone(),
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone())),
                    )
                    .unwrap();
                let result = handshake(client_config(provider(Stack::Ours), &identity), server);
                match result {
                    Err(Error::InvalidCertificate(error)) => {
                        // rustls adds context to these errors; compare kinds.
                        let got = format!("{error:?}");
                        let want = format!("{expected:?}");
                        assert!(got.starts_with(&want), "{name} {from}-{to}: {got}");
                    }
                    other => panic!("{name} {from}-{to}: {:?}", other.err()),
                }
            }
        }
    }
}
