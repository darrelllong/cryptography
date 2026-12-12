//! Fetch a page over TLS 1.3 with this provider and report what was
//! negotiated.
//!
//! ```text
//! cargo run --release --example https_get -- www.cloudflare.com
//! cargo run --release --example https_get -- [OPTIONS] HOST...
//!
//!   --connect ADDR:PORT   connect there instead of HOST:443
//!   --ca FILE             trust the certificates in FILE, not the Mozilla roots
//!   --cert FILE --key FILE  present a client certificate
//!   --path /PATH          request that path with GET (default: HEAD /)
//!   --expect-bytes N      require a body of N bytes of the `serve` pattern
//!   --group NAME          offer only X25519MLKEM768, X25519 or X25519HQC1
//!   --suite NAME          offer only AES256, AES128 or CHACHA20
//!   --aws-lc              use rustls's aws-lc-rs provider instead, with the
//!                         same suites and groups, as a reference
//! ```
//!
//! Without `--ca` the server's certificate is checked against the Mozilla
//! roots (`webpki-roots`) with this crate's verifiers.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{CipherSuite, ClientConfig, ClientConnection, NamedGroup, RootCertStore, Stream};

type Failure = Box<dyn std::error::Error>;

#[derive(Default)]
struct Options {
    connect: Option<String>,
    ca: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    path: Option<String>,
    expect_bytes: Option<usize>,
    group: Option<NamedGroup>,
    suite: Option<CipherSuite>,
    aws_lc: bool,
    hosts: Vec<String>,
}

fn options() -> Result<Options, Failure> {
    let mut options = Options::default();
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().ok_or("missing option value");
        match argument.as_str() {
            "--connect" => options.connect = Some(value()?),
            "--ca" => options.ca = Some(value()?),
            "--cert" => options.cert = Some(value()?),
            "--key" => options.key = Some(value()?),
            "--path" => options.path = Some(value()?),
            "--expect-bytes" => options.expect_bytes = Some(value()?.parse()?),
            "--group" => {
                options.group = Some(match value()?.as_str() {
                    "X25519MLKEM768" => NamedGroup::X25519MLKEM768,
                    "X25519" => NamedGroup::X25519,
                    "X25519HQC1" => {
                        NamedGroup::Unknown(cryptography_rustls::kx::X25519HQC1_CODEPOINT)
                    }
                    other => return Err(format!("unknown group {other}").into()),
                })
            }
            "--suite" => {
                options.suite = Some(match value()?.as_str() {
                    "AES256" => CipherSuite::TLS13_AES_256_GCM_SHA384,
                    "AES128" => CipherSuite::TLS13_AES_128_GCM_SHA256,
                    "CHACHA20" => CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                    other => return Err(format!("unknown suite {other}").into()),
                })
            }
            "--aws-lc" => options.aws_lc = true,
            host if !host.starts_with("--") => options.hosts.push(host.to_string()),
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    if options.hosts.is_empty() {
        return Err("usage: https_get [OPTIONS] HOST...".into());
    }
    Ok(options)
}

fn provider(options: &Options) -> CryptoProvider {
    let ours = cryptography_rustls::provider_with_hqc();
    let mut provider = if options.aws_lc {
        // The reference: aws-lc-rs cut down to what this provider offers.
        let mut aws = rustls::crypto::aws_lc_rs::default_provider();
        let ours = cryptography_rustls::provider();
        aws.cipher_suites
            .retain(|s| ours.cipher_suites.iter().any(|o| o.suite() == s.suite()));
        aws.kx_groups
            .retain(|g| ours.kx_groups.iter().any(|o| o.name() == g.name()));
        aws
    } else if options
        .group
        .is_some_and(|g| matches!(g, NamedGroup::Unknown(_)))
    {
        ours
    } else {
        cryptography_rustls::provider()
    };
    if let Some(group) = options.group {
        provider.kx_groups.retain(|g| g.name() == group);
    }
    if let Some(suite) = options.suite {
        provider.cipher_suites.retain(|s| s.suite() == suite);
    }
    provider
}

fn config(options: &Options) -> Result<ClientConfig, Failure> {
    let mut roots = RootCertStore::empty();
    match &options.ca {
        Some(file) => {
            for certificate in CertificateDer::pem_file_iter(file)? {
                roots.add(certificate?)?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(provider(options)))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots);
    Ok(match (&options.cert, &options.key) {
        (Some(cert), Some(key)) => builder.with_client_auth_cert(
            CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?,
            PrivateKeyDer::from_pem_file(key)?,
        )?,
        _ => builder.with_no_client_auth(),
    })
}

fn fetch(config: Arc<ClientConfig>, options: &Options, host: &str) -> Result<String, Failure> {
    let name = ServerName::try_from(host.to_string())?;
    let mut connection = ClientConnection::new(config, name)?;
    let address = match &options.connect {
        Some(address) => address.clone(),
        None => format!("{host}:443"),
    };
    let address = address
        .to_socket_addrs()?
        .next()
        .ok_or("the name has no address")?;
    let timeout = Duration::from_secs(15);
    let mut socket = TcpStream::connect_timeout(&address, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    let mut tls = Stream::new(&mut connection, &mut socket);
    let (method, path) = match &options.path {
        Some(path) => ("GET", path.as_str()),
        None => ("HEAD", "/"),
    };
    write!(
        tls,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: cryptography-rustls\r\nAccept: */*\r\n\r\n"
    )?;

    let mut response = Vec::new();
    // A server that closes without close_notify ends the read with an error
    // after the response has arrived. With a body to check, that is a
    // failure; with only a status line to report, it is not.
    let read = tls.read_to_end(&mut response);
    if connection.is_handshaking() {
        read?;
        return Err("the handshake did not finish".into());
    }
    let status = String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap_or("(no response)")
        .to_string();
    let mut checked = String::new();
    if let Some(expected) = options.expect_bytes {
        read?;
        let start = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("no end of headers")?
            + 4;
        let body = &response[start..];
        if body.len() != expected {
            return Err(format!("body of {} bytes, expected {expected}", body.len()).into());
        }
        if let Some(i) = (0..expected).find(|&i| body[i] != ((7 * i + 3) % 251) as u8) {
            return Err(format!("body differs at byte {i}").into());
        }
        checked = format!(", {expected} bytes verified");
    }

    let suite = connection
        .negotiated_cipher_suite()
        .ok_or("no cipher suite was negotiated")?
        .suite();
    let group = connection
        .negotiated_key_exchange_group()
        .ok_or("no key exchange group was negotiated")?
        .name();
    Ok(format!("{suite:?}, {group:?}, {status}{checked}"))
}

fn main() {
    let options = match options() {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let config = match config(&options) {
        Ok(config) => Arc::new(config),
        Err(error) => {
            eprintln!("configuration: {error}");
            std::process::exit(2);
        }
    };
    let mut failed = false;
    for host in &options.hosts {
        match fetch(config.clone(), &options, host) {
            Ok(line) => println!("{host}: {line}"),
            Err(error) => {
                failed = true;
                println!("{host}: failed: {error}");
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
