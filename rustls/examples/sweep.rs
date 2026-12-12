//! Connect to many public servers with this provider and, as a reference,
//! with rustls's aws-lc-rs provider cut down to the same cipher suites and
//! key exchange groups, and compare the two outcomes host by host.
//!
//! ```text
//! cargo run --release --example sweep -- interop/hosts.txt
//!     [--suite AES256|AES128|CHACHA20] [--group X25519MLKEM768|X25519]
//!     [--workers N]
//! ```
//!
//! Each line of the file is `HOST` or `HOST:PORT`; `#` starts a comment.
//! `NAME=HOST` connects to `HOST` but asks for, and validates against,
//! `NAME`: a certificate for the wrong name, which both must refuse.
//! `--suite` and `--group` cut both providers down to one choice.
//! `--workers` is how many hosts are tried at once, 24 unless given: some
//! home gateways reset new connections when many are opened together.
//! Both providers validate the server's certificate against the Mozilla
//! roots. A host where the reference connects and this provider does not is
//! a defect in this provider; the exit status is then 1.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, Stream};

/// What one provider got from one host.
#[derive(Clone, Debug, PartialEq)]
enum Outcome {
    /// Suite, group and HTTP status class.
    Connected(String, String, String),
    /// The handshake failed, with rustls's error.
    Tls(String),
    /// No TCP connection, or the name did not resolve.
    Network(String),
}

fn reference_provider() -> CryptoProvider {
    let ours = cryptography_rustls::provider();
    let mut aws = rustls::crypto::aws_lc_rs::default_provider();
    aws.cipher_suites
        .retain(|s| ours.cipher_suites.iter().any(|o| o.suite() == s.suite()));
    aws.kx_groups
        .retain(|g| ours.kx_groups.iter().any(|o| o.name() == g.name()));
    // The same order of preference, so the two send the same offers.
    aws.cipher_suites.sort_by_key(|s| {
        ours.cipher_suites
            .iter()
            .position(|o| o.suite() == s.suite())
    });
    aws.kx_groups
        .sort_by_key(|g| ours.kx_groups.iter().position(|o| o.name() == g.name()));
    aws
}

fn config(provider: CryptoProvider) -> Arc<ClientConfig> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("TLS 1.3 is supported")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

fn fetch(config: &Arc<ClientConfig>, target: &str) -> Outcome {
    let (asked, target) = match target.split_once('=') {
        Some((asked, target)) => (Some(asked), target),
        None => (None, target),
    };
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().unwrap_or(443)),
        None => (target, 443),
    };
    let Ok(name) = ServerName::try_from(asked.unwrap_or(host).to_string()) else {
        return Outcome::Network("not a server name".into());
    };
    let address = match (host, port).to_socket_addrs() {
        Ok(mut addresses) => match addresses.find(|a| a.is_ipv4()) {
            Some(address) => address,
            None => return Outcome::Network("no IPv4 address".into()),
        },
        Err(error) => return Outcome::Network(format!("resolve: {error}")),
    };
    let timeout = Duration::from_secs(12);
    let mut socket = match TcpStream::connect_timeout(&address, timeout) {
        Ok(socket) => socket,
        Err(error) => {
            // SWEEP_TRACE: which address refused, for telling a network's
            // doing from a server's.
            if std::env::var_os("SWEEP_TRACE").is_some() {
                eprintln!("trace: {host} at {address}: {error}");
            }
            return Outcome::Network(format!("connect: {}", error.kind()));
        }
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let _ = socket.set_write_timeout(Some(timeout));
    let mut connection = match ClientConnection::new(config.clone(), name) {
        Ok(connection) => connection,
        Err(error) => return Outcome::Tls(error.to_string()),
    };
    // Drive the handshake to its end first, so that its error is reported
    // as rustls gave it.
    while connection.is_handshaking() {
        if let Err(error) = connection.complete_io(&mut socket) {
            return match error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>())
            {
                Some(tls) => Outcome::Tls(tls.to_string()),
                None => Outcome::Network(format!("handshake: {}", error.kind())),
            };
        }
    }
    let mut tls = Stream::new(&mut connection, &mut socket);
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: cryptography-rustls\r\nAccept: */*\r\n\r\n"
    );
    let mut response = Vec::new();
    if tls.write_all(request.as_bytes()).is_ok() {
        // Up to 256 KiB of the page, to exercise record protection in the
        // receiving direction on real traffic.
        let mut chunk = [0u8; 16_384];
        while response.len() < 262_144 {
            match tls.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => response.extend_from_slice(&chunk[..n]),
            }
        }
    }
    let status = String::from_utf8_lossy(&response[..response.len().min(12)]).into_owned();
    let status = if status.starts_with("HTTP/1.") {
        // The class only: two requests may be answered 200 and 429.
        "HTTP".to_string()
    } else {
        "no HTTP response".to_string()
    };
    let suite = connection
        .negotiated_cipher_suite()
        .map_or("?".into(), |s| format!("{:?}", s.suite()));
    let group = connection
        .negotiated_key_exchange_group()
        .map_or("?".into(), |g| format!("{:?}", g.name()));
    Outcome::Connected(suite, group, status)
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let option = |name: &str| {
        arguments
            .iter()
            .position(|a| a == name)
            .and_then(|i| arguments.get(i + 1))
            .cloned()
    };
    let (suite, group) = (option("--suite"), option("--group"));
    if let Some(unknown) = arguments
        .iter()
        .find(|a| a.starts_with("--") && !["--suite", "--group", "--workers"].contains(&a.as_str()))
    {
        eprintln!("unknown option {unknown:?}");
        std::process::exit(2);
    }
    let Some(file) = arguments.first().filter(|a| !a.starts_with("--")) else {
        eprintln!("usage: sweep HOSTS-FILE [--suite NAME] [--group NAME] [--workers N]");
        std::process::exit(2);
    };
    let restrict = |mut provider: CryptoProvider| {
        if let Some(suite) = &suite {
            let wanted = match suite.as_str() {
                "AES256" => rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                "AES128" => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                "CHACHA20" => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                other => panic!("unknown suite {other}"),
            };
            provider.cipher_suites.retain(|s| s.suite() == wanted);
        }
        if let Some(group) = &group {
            let wanted = match group.as_str() {
                "X25519MLKEM768" => rustls::NamedGroup::X25519MLKEM768,
                "X25519" => rustls::NamedGroup::X25519,
                other => panic!("unknown group {other}"),
            };
            provider.kx_groups.retain(|g| g.name() == wanted);
        }
        provider
    };
    let text = std::fs::read_to_string(file).expect("the hosts file is readable");
    let hosts: Vec<String> = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    let ours = config(restrict(cryptography_rustls::provider()));
    let reference = config(restrict(reference_provider()));

    let queue = Arc::new(Mutex::new(hosts.into_iter().collect::<Vec<_>>()));
    let rows = Arc::new(Mutex::new(Vec::new()));
    let worker_count: usize = option("--workers")
        .map(|n| n.parse().expect("--workers takes a number"))
        .unwrap_or(24);
    let workers: Vec<_> = (0..worker_count)
        .map(|_| {
            let (queue, rows) = (queue.clone(), rows.clone());
            let (ours, reference) = (ours.clone(), reference.clone());
            std::thread::spawn(move || loop {
                let Some(host) = queue.lock().unwrap().pop() else {
                    break;
                };
                let mut mine = fetch(&ours, &host);
                let mut theirs = fetch(&reference, &host);
                // Retry both when they differ, the reference first on odd
                // attempts: servers behind a load balancer do not all
                // answer alike, and some throttle a second connection.
                for attempt in 1..4 {
                    if mine == theirs {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500 * attempt));
                    if attempt % 2 == 1 {
                        theirs = fetch(&reference, &host);
                        mine = fetch(&ours, &host);
                    } else {
                        mine = fetch(&ours, &host);
                        theirs = fetch(&reference, &host);
                    }
                }
                rows.lock().unwrap().push((host, mine, theirs));
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }

    let mut rows = Arc::try_unwrap(rows).unwrap().into_inner().unwrap();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let (mut agree, mut both_refused, mut unreachable, mut defects, mut differences) =
        (0, 0, 0, 0, 0);
    let mut negotiated = std::collections::BTreeMap::<String, usize>::new();
    for (host, mine, theirs) in &rows {
        let verdict = match (mine, theirs) {
            (Outcome::Connected(a, b, _), Outcome::Connected(c, d, _)) if a == c && b == d => {
                agree += 1;
                *negotiated.entry(format!("{a}, {b}")).or_default() += 1;
                "agree"
            }
            (Outcome::Tls(a), Outcome::Tls(b)) if a == b => {
                both_refused += 1;
                "both refused"
            }
            // Only when neither got through: a network failure for one
            // provider alone, on every attempt, is a difference.
            (Outcome::Network(_), Outcome::Network(_)) => {
                unreachable += 1;
                "unreachable"
            }
            (Outcome::Tls(_), Outcome::Connected(..)) => {
                defects += 1;
                "DEFECT"
            }
            _ => {
                differences += 1;
                "DIFFERENT"
            }
        };
        match (mine, theirs) {
            (a, b) if a == b => println!("{verdict:12} {host}: {a:?}"),
            (a, b) => println!("{verdict:12} {host}: ours {a:?}; reference {b:?}"),
        }
    }
    println!();
    for (what, count) in &negotiated {
        println!("{count:5}  {what}");
    }
    println!(
        "\n{} hosts: {agree} agree, {both_refused} refused by both, {unreachable} unreachable, \
         {differences} different, {defects} defects",
        rows.len()
    );
    if defects + differences > 0 {
        std::process::exit(1);
    }
}
