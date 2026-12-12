//! A small TLS 1.3 server on this provider, for testing against other TLS
//! implementations.
//!
//! ```text
//! cargo run --release --example serve -- PORT CHAIN.pem KEY.pem
//!     [--client-ca CA.pem] [--hqc] [--early-data] [--count N]
//! ```
//!
//! It answers `GET /N` with `N` bytes of a fixed pattern (byte `i` is
//! `(7 i + 3) mod 251`) and anything else with a short page, and prints one
//! line per connection. `--client-ca` requires a client certificate issued
//! by that authority. `--early-data` accepts a resumed client's 0-RTT data as
//! the start of its request. `--count` stops after that many connections.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

type Failure = Box<dyn std::error::Error + Send + Sync>;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((7 * i + 3) % 251) as u8).collect()
}

fn serve(config: Arc<ServerConfig>, socket: TcpStream) -> Result<String, Failure> {
    let connection = ServerConnection::new(config)?;
    let mut tls = StreamOwned::new(connection, socket);

    // The request head, up to the blank line. Early data, if the client
    // sent any and it was accepted, is the start of it.
    let mut head = Vec::new();
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    let mut early_note = "";
    if let Some(mut early) = tls.conn.early_data() {
        early.read_to_end(&mut head)?;
        if !head.is_empty() {
            early_note = ", early data";
        }
    }
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        if tls.read(&mut byte)? == 0 {
            break;
        }
        head.push(byte[0]);
        if head.len() > 16_384 {
            return Err("request head too long".into());
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let target = head.split_whitespace().nth(1).unwrap_or("/");
    let body = match target.trim_start_matches('/').parse::<usize>() {
        Ok(len) if len <= 1 << 30 => pattern(len),
        _ => b"cryptography-rustls\n".to_vec(),
    };
    write!(
        tls,
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    tls.write_all(&body)?;
    tls.conn.send_close_notify();
    tls.flush()?;

    let suite = tls
        .conn
        .negotiated_cipher_suite()
        .ok_or("no suite")?
        .suite();
    let group = tls
        .conn
        .negotiated_key_exchange_group()
        .ok_or("no group")?
        .name();
    let client = match tls.conn.peer_certificates() {
        Some(chain) if !chain.is_empty() => ", client certificate",
        _ => "",
    };
    Ok(format!(
        "{suite:?}, {group:?}, {:?}{client}{early_note}, {target} -> {} bytes",
        tls.conn.handshake_kind().ok_or("no handshake")?,
        body.len()
    ))
}

fn main() -> Result<(), Failure> {
    let mut arguments = std::env::args().skip(1);
    let usage = "usage: serve PORT CHAIN.pem KEY.pem [--client-ca CA.pem] [--hqc] [--early-data] [--count N]";
    let port: u16 = arguments.next().ok_or(usage)?.parse()?;
    let chain_file = arguments.next().ok_or(usage)?;
    let key_file = arguments.next().ok_or(usage)?;
    let mut client_ca = None;
    let mut hqc = false;
    let mut early_data = false;
    let mut count = usize::MAX;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--client-ca" => client_ca = Some(arguments.next().ok_or(usage)?),
            "--hqc" => hqc = true,
            "--early-data" => early_data = true,
            "--count" => count = arguments.next().ok_or(usage)?.parse()?,
            _ => return Err(usage.into()),
        }
    }

    let provider = Arc::new(if hqc {
        cryptography_rustls::provider_with_hqc()
    } else {
        cryptography_rustls::provider()
    });
    let chain = CertificateDer::pem_file_iter(&chain_file)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&key_file)?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match client_ca {
        Some(file) => {
            let mut roots = RootCertStore::empty();
            for certificate in CertificateDer::pem_file_iter(&file)? {
                roots.add(certificate?)?;
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(chain, key)?;
    if early_data {
        config.max_early_data_size = 16_384;
    }
    let config = Arc::new(config);

    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("listening on {}", listener.local_addr()?);
    let mut handlers = Vec::new();
    for socket in listener.incoming().take(count) {
        let config = config.clone();
        let socket = socket?;
        handlers.push(std::thread::spawn(move || match serve(config, socket) {
            Ok(line) => println!("ok: {line}"),
            Err(error) => println!("failed: {error}"),
        }));
    }
    for handler in handlers {
        let _ = handler.join();
    }
    Ok(())
}
