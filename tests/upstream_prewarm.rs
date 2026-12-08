// SPDX-License-Identifier: Apache-2.0
//! The boot pre-warm of the upstream connection pool (#851), with the real binary and an
//! in-process TLS upstream behind a private CA (`[upstream.x] ca_path`).
//!
//! At boot zion sends one request to each upstream, so that the first proxied request finds a
//! connection ready. That request has to go through the client the upstream's own requests use:
//! through the default client, the handshake with a private-CA upstream fails (zion sends
//! `unknown_ca`), and the first proxied request opens a connection of its own anyway. Over
//! HTTP/1.1 the response also has to be read to the end: dropped unread, a body that did not
//! arrive with the headers gets the connection closed instead of put back in the pool. Measured:
//! with a 2-byte body the connection was reused either way, with 256 KiB only when it was read.
//!
//! The upstream counts the handshakes that fail and records which connection served which
//! request. A second upstream that nothing listens on checks that a failed pre-warm is logged.
//!
//! Unix only; skipped when `openssl` or `curl` is not installed.
#![cfg(unix)]

use std::fs;
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

mod common;
use common::free_port;

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Large enough not to arrive with the response headers, so that an HTTP/1.1 pre-warm that drops
/// it unread loses its connection (see the module comment).
const BODY: usize = 256 * 1024;

/// What the upstream saw: TLS handshakes that failed, and `(connection number, path)` for every
/// request it answered, in order.
#[derive(Default)]
struct Seen {
    failed_handshakes: AtomicU64,
    served: Mutex<Vec<(u64, String)>>,
}

/// A TLS upstream that speaks only HTTP/2 (`h2`) or only HTTP/1.1 with keep-alive, and answers
/// every request with [`BODY`]. Runs on its own thread for the life of the test.
fn upstream(cert: &Path, key: &Path, h2: bool) -> (u16, Arc<Seen>) {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&fs::read(cert).unwrap())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_slice(&fs::read(key).unwrap()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let seen = Arc::new(Seen::default());
    let port = free_port();
    let seen_by_server = seen.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .unwrap();
            let mut next_conn = 0u64;
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                next_conn += 1;
                let conn = next_conn;
                let acceptor = acceptor.clone();
                let seen = seen_by_server.clone();
                tokio::spawn(async move {
                    let tls = match acceptor.accept(tcp).await {
                        Ok(tls) => tls,
                        Err(_) => {
                            seen.failed_handshakes.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    };
                    let seen_by_service = seen.clone();
                    let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let seen = seen_by_service.clone();
                        async move {
                            seen.served
                                .lock()
                                .unwrap()
                                .push((conn, req.uri().path().to_string()));
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::from(vec![b'x'; BODY]),
                            )))
                        }
                    });
                    let io = TokioIo::new(tls);
                    if h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });
    });
    (port, seen)
}

fn openssl(args: &[&str]) -> bool {
    Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn the_first_request_finds_a_warmed_connection(h2: bool) {
    if Command::new("curl").arg("--version").output().is_err() {
        common::skip("curl not available");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "zion-upstream-prewarm-{}-{}",
        std::process::id(),
        free_port()
    ));
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    let made = openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        // OpenSSL 3 makes a self-signed certificate a CA by default, which rustls refuses
        // as a server certificate (LibreSSL does not).
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-keyout",
        &key.to_string_lossy(),
        "-out",
        &cert.to_string_lossy(),
    ]);
    if !made {
        common::skip("openssl could not make a certificate");
        return;
    }
    let (backend, seen) = upstream(&cert, &key, h2);
    // Nothing listens here: its pre-warm fails, and zion has to say so.
    let dead = free_port();
    let https = free_port();
    let d = dir.to_string_lossy();
    fs::write(
        dir.join("zion.toml"),
        format!(
            "[server]\nlisten_http = \"127.0.0.1:{}\"\nlisten_https = \"127.0.0.1:{https}\"\n\n\
             [tls]\ncert_path = \"{d}/c.pem\"\nkey_path = \"{d}/k.pem\"\nhot_reload = false\n\n\
             [upstream.backend]\nurl = \"https://localhost:{backend}\"\nca_path = \"{d}/c.pem\"\n\n\
             [upstreams]\ndead = \"http://127.0.0.1:{dead}\"\n\n\
             [[route]]\npath = \"/dead/{{*rest}}\"\nupstream = \"dead\"\n\n\
             [[route]]\npath = \"/{{*rest}}\"\nupstream = \"backend\"\n",
            free_port()
        ),
    )
    .unwrap();
    let log_path = dir.join("daemon.log");
    let _z = Proc(
        Command::new(env!("CARGO_BIN_EXE_zion"))
            .env("ZION_CONFIG", dir.join("zion.toml"))
            .env("ZION_BOOT_FAST", "1")
            .env("ZION_LAST_GASP_PATH", dir.join("gasp.jsonl"))
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log_path).unwrap())
            .spawn()
            .expect("spawn zion"),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(("127.0.0.1", https)).is_err() {
        assert!(Instant::now() < deadline, "zion never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
    let log = common::wait_for_log(&log_path, "pre-warmed", Duration::from_secs(20));

    // The first request a client sends through zion to the backend.
    let out = Command::new("curl")
        .args([
            "-sk",
            "--max-time",
            "10",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
        ])
        .arg(format!("https://127.0.0.1:{https}/first"))
        .output()
        .expect("curl");
    assert_eq!(
        out.stdout, b"200",
        "the first request was not proxied\n{log}"
    );

    let failed = seen.failed_handshakes.load(Ordering::SeqCst);
    let served = seen.served.lock().unwrap().clone();
    eprintln!(
        "measured (h2={h2}): failed handshakes {failed}; served {served:?}; summary: {:?}",
        log.lines().find(|l| l.contains("pre-warmed"))
    );
    assert_eq!(
        failed, 0,
        "{failed} TLS handshake(s) with the private-CA backend failed; served: {served:?}\n{log}"
    );
    let first = served
        .iter()
        .position(|(_, path)| path == "/first")
        .expect("the backend saw /first");
    let conn = served[first].0;
    assert!(
        served[..first].iter().any(|(c, _)| *c == conn),
        "/first came on connection {conn}, which served nothing before it: the pre-warm did not \
         leave a connection in the pool the request uses; served: {served:?}\n{log}"
    );
    assert!(
        log.contains("pre-warmed 1 of 2 upstream connections"),
        "the summary does not count the failed pre-warm\n{log}"
    );
    assert!(
        log.lines()
            .any(|l| l.contains("pre-warm") && l.contains(&format!("127.0.0.1:{dead}"))),
        "the failed pre-warm of the dead upstream is not logged\n{log}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn the_first_request_to_an_http1_upstream_behind_a_private_ca_finds_a_warmed_connection() {
    the_first_request_finds_a_warmed_connection(false);
}

#[test]
fn the_first_request_to_an_h2_upstream_behind_a_private_ca_finds_a_warmed_connection() {
    the_first_request_finds_a_warmed_connection(true);
}
