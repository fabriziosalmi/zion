// SPDX-License-Identifier: Apache-2.0
//! Over HTTP/3, a response whose upstream body breaks part of the way is never a whole one.
//!
//! The end of an HTTP/3 stream is the end of the message (RFC 9114 section 4.1), so a response
//! without a `Content-Length` that zion finishes after its upstream broke is, for the client, a
//! complete one that happens to be shorter. The stream has to be reset instead, as HTTP/2 resets
//! it and HTTP/1.1 closes without the last chunk.
//!
//! Needs `--features http3` (CI's all-features test job) and `openssl` (skipped without).
#![cfg(all(unix, feature = "http3"))]

use bytes::Buf;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;
use common::free_port;

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Debug)]
struct AnyCert;
impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// An upstream that answers `hello`, chunked: whole on `/whole`; on `/cut` the connection closes
/// after the chunk, without the last one, and on `/late` a second later, so that the client has
/// had the answer begin before it breaks.
fn upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                loop {
                    let mut first = String::new();
                    if r.read_line(&mut first).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut line = String::new();
                    while r.read_line(&mut line).unwrap_or(0) > 2 {
                        line.clear();
                    }
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n\
                          transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
                    );
                    if first.contains("/cut") || first.contains("/late") {
                        if first.contains("/late") {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                        let _ = s.shutdown(std::net::Shutdown::Both);
                        return;
                    }
                    let _ = s.write_all(b"0\r\n\r\n");
                }
            });
        }
    });
    port
}

fn boot(dir: &std::path::Path, upstream: u16) -> Option<(Daemon, u16)> {
    let ok = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days"])
        .args(["1", "-subj", "/CN=localhost", "-addext"])
        .arg("subjectAltName=DNS:localhost")
        .arg("-keyout")
        .arg(dir.join("k.pem"))
        .arg("-out")
        .arg(dir.join("c.pem"))
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        common::skip("openssl not available");
        return None;
    }
    let https = free_port();
    let d = dir.to_string_lossy();
    std::fs::write(
        dir.join("zion.toml"),
        format!(
            "[server]\nlisten_http = \"127.0.0.1:{}\"\nlisten_https = \"127.0.0.1:{https}\"\n\
             [tls]\ncert_path = \"{d}/c.pem\"\nkey_path = \"{d}/k.pem\"\nhot_reload = false\n\
             [upstreams]\nbe = \"http://127.0.0.1:{upstream}\"\n\
             [[route]]\npath = \"/{{*rest}}\"\nupstream = \"be\"\n",
            free_port()
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_zion"))
        .env("ZION_CONFIG", dir.join("zion.toml"))
        .env("ZION_BOOT_FAST", "1")
        .env("ZION_LAST_GASP_PATH", dir.join("gasp.jsonl"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("daemon.log")).unwrap())
        .spawn()
        .expect("spawn zion");
    let daemon = Daemon(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let log = std::fs::read_to_string(dir.join("daemon.log")).unwrap_or_default();
        if log.contains("listening HTTP/3") {
            return Some((daemon, https));
        }
        assert!(Instant::now() < deadline, "no HTTP/3 listener:\n{log}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `GET path` over HTTP/3: the status, the body received, and how its stream ended: `Ok` for a
/// FIN, the error otherwise.
async fn h3_get(port: u16, path: &str) -> (Option<u16>, Vec<u8>, Result<(), String>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCert))
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
    let conn = ep
        .connect(format!("127.0.0.1:{port}").parse().unwrap(), "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let _drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = hyper::Request::get(format!("https://localhost{path}"))
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let status = match stream.recv_response().await {
        Ok(r) => r.status().as_u16(),
        Err(e) => return (None, Vec::new(), Err(e.to_string())),
    };
    let mut body = Vec::new();
    loop {
        match stream.recv_data().await {
            Ok(Some(mut data)) => body.extend_from_slice(&data.copy_to_bytes(data.remaining())),
            Ok(None) => return (Some(status), body, Ok(())),
            Err(e) => return (Some(status), body, Err(e.to_string())),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_h3_response_whose_upstream_breaks_is_reset_and_never_ends_as_a_whole_one() {
    let dir = std::env::temp_dir().join(format!(
        "zion-h3-cut-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let Some((_daemon, port)) = boot(&dir, upstream()) else {
        return;
    };
    let get = |path: &'static str| async move {
        // under the 30 s of QUIC's idle timeout, whose error would pass for the reset
        tokio::time::timeout(Duration::from_secs(25), h3_get(port, path))
            .await
            .unwrap_or_else(|_| panic!("{path}: no answer"))
    };

    // the control: a whole body ends with a FIN
    let (status, body, end) = get("/whole").await;
    assert_eq!((status, body.as_slice()), (Some(200), &b"hello"[..]));
    assert_eq!(end, Ok(()), "a whole response ends the stream");
    for path in ["/late", "/cut"] {
        let (status, body, end) = get(path).await;
        assert!(
            end.is_err(),
            "{path}: a broken response ended as a whole one: {status:?} {body:?}"
        );
        // the client had the answer begin: it is this stream that was reset, for this reason
        if path == "/late" {
            assert_eq!((status, body.as_slice()), (Some(200), &b"hello"[..]));
            let end = end.unwrap_err();
            assert!(end.contains("H3_INTERNAL_ERROR"), "{path}: {end}");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
