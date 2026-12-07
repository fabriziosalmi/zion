// SPDX-License-Identifier: Apache-2.0
//! `zion_tls_handshake_key_exchange_total{group}` on the wire: the real binary, and one counted
//! handshake per key-exchange group a client can agree with it.
//!
//! Each client is a rustls client that offers exactly one group, then asks the same connection
//! for `/metrics`: zion counts the handshake before it serves the request, so the answer (rendered
//! in a later second than the previous one, past the one-second render cache) already holds it. No `openssl` version has to support the hybrid post-quantum group.
//!
//! Unix only, and skipped when `openssl` is not installed (it makes the certificate).
#![cfg(unix)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

mod common;
use common::free_port;

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A listener that accepts and says nothing: the route needs an upstream to exist.
fn idle_upstream() -> u16 {
    let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || for _ in l.incoming() {});
    port
}

/// A client that offers only `group`, over `versions`, trusting the test certificate.
fn client(
    dir: &Path,
    group: &'static dyn SupportedKxGroup,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&fs::read(dir.join("c.pem")).unwrap()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![group];
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// What one connection made with `config` gets for `GET /metrics`, and how its handshake went
/// (`None` when it failed). zion renders `/metrics` at most once per wall-clock second, so this
/// first waits 1.1 s: the answer is rendered after this connection's handshake was counted.
fn scrape(
    port: u16,
    config: &Arc<rustls::ClientConfig>,
) -> Option<(String, rustls::HandshakeKind)> {
    std::thread::sleep(Duration::from_millis(1100));
    let mut conn =
        rustls::ClientConnection::new(config.clone(), "localhost".try_into().unwrap()).unwrap();
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    if conn.complete_io(&mut tcp).is_err() || conn.is_handshaking() {
        return None;
    }
    let kind = conn.handshake_kind()?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut body = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            // A close without close_notify after the whole answer is fine here.
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) => panic!("read /metrics: {e}"),
        }
    }
    Some((String::from_utf8_lossy(&body).into_owned(), kind))
}

/// The count for `group` in a `/metrics` answer.
fn count(metrics: &str, group: &str) -> u64 {
    let prefix = format!("zion_tls_handshake_key_exchange_total{{group=\"{group}\"}} ");
    metrics
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {prefix} in:\n{metrics}"))
        .trim()
        .parse()
        .unwrap()
}

const GROUPS: [&str; 6] = [
    "X25519MLKEM768",
    "X25519",
    "secp256r1",
    "secp384r1",
    "other",
    "none",
];

fn counts(metrics: &str) -> [u64; 6] {
    GROUPS.map(|g| count(metrics, g))
}

#[test]
fn each_handshake_is_counted_under_the_group_it_agreed() {
    let dir = std::env::temp_dir().join(format!("zion-kx-{}-{}", std::process::id(), free_port()));
    fs::create_dir_all(&dir).unwrap();
    let made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec"])
        .args([
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
        ])
        .args(["-subj", "/CN=localhost"])
        .args(["-addext", "subjectAltName=DNS:localhost"])
        // a self-signed certificate is a CA by default; rustls refuses a CA as a server certificate
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-keyout")
        .arg(dir.join("k.pem"))
        .arg("-out")
        .arg(dir.join("c.pem"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !made {
        common::skip("openssl could not make a certificate");
        let _ = fs::remove_dir_all(&dir);
        return;
    }
    let https = free_port();
    fs::write(
        dir.join("zion.toml"),
        format!(
            "[server]\nlisten_http = \"127.0.0.1:{}\"\nlisten_https = \"127.0.0.1:{https}\"\n\n\
             [tls]\ncert_path = \"{}\"\nkey_path = \"{}\"\nhot_reload = false\nmin_version = \"1.2\"\n\n\
             [upstreams]\nbackend = \"http://127.0.0.1:{}\"\n\n\
             [[route]]\npath = \"/{{*rest}}\"\nupstream = \"backend\"\n",
            free_port(),
            dir.join("c.pem").display(),
            dir.join("k.pem").display(),
            idle_upstream()
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_zion"))
        .env("ZION_CONFIG", dir.join("zion.toml"))
        .env("ZION_BOOT_FAST", "1")
        .env("ZION_LAST_GASP_PATH", dir.join("gasp.jsonl"))
        .stdout(Stdio::null())
        .stderr(fs::File::create(dir.join("daemon.log")).unwrap())
        .spawn()
        .expect("spawn zion");
    let _zion = Proc(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", https)).is_err() {
        assert!(Instant::now() < deadline, "zion never listened");
        std::thread::sleep(Duration::from_millis(100));
    }

    let tls13: &[&'static rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let mut want = [0u64; 6];
    // One TLS 1.3 handshake per group zion offers, each seen in its own answer.
    for (i, group) in [
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ]
    .into_iter()
    .enumerate()
    {
        let (metrics, kind) =
            scrape(https, &client(&dir, group, tls13)).expect("a group zion offers");
        assert_eq!(kind, rustls::HandshakeKind::Full);
        want[i] += 1;
        assert_eq!(
            counts(&metrics),
            want,
            "after a {:?} handshake",
            group.name()
        );
    }

    // A group zion does not offer: no handshake, nothing counted.
    assert!(
        scrape(https, &client(&dir, kx_group::SECP256R1MLKEM768, tls13)).is_none(),
        "zion does not offer secp256r1MLKEM768"
    );

    // TLS 1.2: a full handshake agrees on a group; resuming its session agrees on none.
    let tls12 = client(&dir, kx_group::X25519, &[&rustls::version::TLS12]);
    let (metrics, kind) = scrape(https, &tls12).expect("TLS 1.2 is open");
    assert_eq!(kind, rustls::HandshakeKind::Full);
    want[1] += 1;
    assert_eq!(counts(&metrics), want, "after the full TLS 1.2 handshake");
    let (metrics, kind) = scrape(https, &tls12).expect("TLS 1.2 resumption");
    assert_eq!(
        kind,
        rustls::HandshakeKind::Resumed,
        "the session was resumed"
    );
    want[5] += 1;
    assert_eq!(
        counts(&metrics),
        want,
        "after the resumed TLS 1.2 handshake (no key exchange)"
    );
    eprintln!("counted per group {GROUPS:?}: {want:?}");
    let _ = fs::remove_dir_all(&dir);
}
