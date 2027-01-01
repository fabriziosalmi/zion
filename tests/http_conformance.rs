// SPDX-License-Identifier: Apache-2.0
//! HTTP/HTTPS conformance matrix on the real listener (#741): the real binary, a raw TLS client
//! that sends bytes exactly as written, and an origin that records the head of every request it
//! receives. Where the smuggling corpus (#697) proves the *negative* (no desync form reaches the
//! upstream), this is the *positive* matrix: for each request shape, what zion does (forward,
//! refuse, re-frame). Each case states its expectation before it runs, and the suite prints an
//! outcome table so the HTTP contract is visible and cannot drift from behaviour.
//!
//! Slice 1 (#741): HTTP/1.1 methods, body framing, and hop-by-hop header stripping on a proxy
//! route. Later slices add request-target forms, encoding/compression, conditional/range, HTTP/2.
//!
//! Unix only, and skipped when `openssl` is not installed (it makes the certificate and is the TLS
//! client: `s_client` sends the bytes exactly as written, which no HTTP client library will).
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod common;
use common::free_port;

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn have_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn have_curl() -> bool {
    Command::new("curl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// One HTTP/2 request via curl over TLS (ALPN h2; `-k` for the self-signed cert). Returns the
/// status code and the response head block (so the caller can confirm the `HTTP/2` protocol line
/// and read headers). `body` is sent only when non-empty.
fn curl_h2(port: u16, method: &str, path: &str, headers: &[&str], body: &str) -> (u16, String) {
    let url = format!("https://127.0.0.1:{port}{path}");
    let mut cmd = Command::new("curl");
    cmd.args(["-sk", "--http2", "-X", method, "-D", "-", "-o", "/dev/null"]);
    for h in headers {
        cmd.arg("-H").arg(h);
    }
    if !body.is_empty() {
        cmd.arg("--data-binary").arg(body);
    }
    cmd.arg(&url);
    let out = cmd.output().expect("curl");
    let head = String::from_utf8_lossy(&out.stdout).to_string();
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, head)
}

/// An origin that parses a keep-alive stream of HTTP/1.1 requests, records the head (start-line and
/// header lines) of each, consumes its body (Content-Length or chunked) so the next request starts
/// at a boundary, and answers `ok`.
///
/// Between two requests it waits as long as zion keeps the connection open; only the reads inside
/// a request are bounded. An origin that closes an idle connection races zion reusing it: zion
/// pools upstream connections, and a request it writes on one as the close arrives fails with a
/// `502`, which none of these cases is about.
fn origin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { continue };
            let log = log.clone();
            std::thread::spawn(move || {
                let mut w = match s.try_clone() {
                    Ok(w) => w,
                    Err(_) => return,
                };
                let mut r = BufReader::new(s);
                loop {
                    r.get_ref().set_read_timeout(None).ok();
                    let mut start = String::new();
                    if r.read_line(&mut start).unwrap_or(0) == 0 {
                        break;
                    }
                    r.get_ref()
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .ok();
                    let start = start.trim_end().to_string();
                    if start.is_empty() {
                        continue;
                    }
                    // The request path drives the origin's reply, so conformance cases can ask the
                    // origin for a specific status (`/status/NNN`) or a Vary header (`/vary`).
                    let req_path = start.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let mut head = start;
                    let mut content_length = 0usize;
                    let mut chunked = false;
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 {
                            break;
                        }
                        let h = h.trim_end();
                        if h.is_empty() {
                            break;
                        }
                        head.push('\n');
                        head.push_str(h);
                        let lower = h.to_ascii_lowercase();
                        if let Some(v) = lower.strip_prefix("content-length:") {
                            content_length = v.trim().parse().unwrap_or(0);
                        } else if lower.starts_with("transfer-encoding:")
                            && lower.contains("chunked")
                        {
                            chunked = true;
                        }
                    }
                    let is_ws_upgrade = head.to_ascii_lowercase().contains("upgrade: websocket");
                    log.lock().unwrap().push(head);
                    if chunked {
                        loop {
                            let mut size_line = String::new();
                            if r.read_line(&mut size_line).unwrap_or(0) == 0 {
                                break;
                            }
                            let hex = size_line.trim().split(';').next().unwrap_or("0");
                            let n = usize::from_str_radix(hex.trim(), 16).unwrap_or(0);
                            if n == 0 {
                                let mut trailer = String::new();
                                let _ = r.read_line(&mut trailer);
                                break;
                            }
                            let mut body = vec![0u8; n];
                            if r.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut crlf = String::new();
                            let _ = r.read_line(&mut crlf);
                        }
                    } else if content_length > 0 {
                        let mut body = vec![0u8; content_length];
                        let _ = r.read_exact(&mut body);
                    }
                    // A WebSocket upgrade: answer 101 and stop parsing (the socket becomes a
                    // tunnel). The Sec-WebSocket-Accept is the RFC 6455 example value for the key
                    // the slice-5 client sends.
                    if is_ws_upgrade {
                        let _ = w.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                              Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                        );
                        break;
                    }
                    // Choose the reply from the request path.
                    let reply = if let Some(rest) = req_path.strip_prefix("/status/") {
                        let n: u16 = rest
                            .split(['/', '?'])
                            .next()
                            .unwrap_or("")
                            .parse()
                            .unwrap_or(200);
                        format!("HTTP/1.1 {n} X\r\nContent-Length: 2\r\n\r\nok")
                    } else if req_path.contains("vary") {
                        "HTTP/1.1 200 OK\r\nVary: Accept-Encoding\r\nContent-Length: 2\r\n\r\nok"
                            .to_string()
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
                    };
                    if w.write_all(reply.as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    (port, seen)
}

/// The origin answers a second request on a keep-alive connection that sat idle for longer than
/// its read bound inside a request (500 ms), as `origin` says it does.
#[test]
fn the_origin_keeps_an_idle_keep_alive_connection_open() {
    let (port, seen) = origin();
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut r = BufReader::new(c.try_clone().unwrap());
    // One request on the connection; its status line, with the head and the 2-byte body consumed.
    let mut ask = |path: &str| -> String {
        let _ = c.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes());
        let mut status = String::new();
        let _ = r.read_line(&mut status);
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim_end().is_empty() {
                break;
            }
        }
        let mut body = [0u8; 2];
        let _ = r.read_exact(&mut body);
        status.trim_end().to_string()
    };
    assert_eq!(ask("/first"), "HTTP/1.1 200 OK");
    std::thread::sleep(Duration::from_millis(800));
    let second = ask("/second");
    assert_eq!(
        second, "HTTP/1.1 200 OK",
        "the origin closed a keep-alive connection that sat idle for 800 ms"
    );
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// zion's response to `raw`: the status line and the full header block, read until the blank line.
/// An empty status means zion hung (a timeout), which is itself a failure for the caller to assert.
struct Resp {
    status: String,
    /// The response header block (status line + headers); callers read individual headers from it
    /// via `header_val` (encoding, conditional, range).
    head: String,
}

fn send(port: u16, raw: &[u8]) -> Resp {
    let mut child = Command::new("openssl")
        .args([
            "s_client",
            "-quiet",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-alpn",
            "http/1.1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl s_client");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(raw).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        // Read the response head: lines until the first blank line.
        let mut r = BufReader::new(out);
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let trimmed = line.trim_end().to_string();
            if trimmed.is_empty() {
                break;
            }
            lines.push(trimmed);
        }
        let _ = tx.send(lines);
    });
    let lines = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
    let _ = stdin;
    let _ = child.kill();
    let _ = child.wait();
    let status = lines.first().cloned().unwrap_or_default();
    Resp {
        status,
        head: lines.join("\n"),
    }
}

/// The 3-digit status code zion returned (0 if it hung / sent no status line).
fn code(resp: &Resp) -> u16 {
    resp.status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Boot zion for a test and return it with its HTTPS port once it serves. A boot that finds the
/// port taken is repeated on fresh ports (see `boot`).
fn start(dir: &Path, origin_port: u16) -> (Proc, u16) {
    let (zion, https_port, _) = start_with_http(dir, origin_port);
    (zion, https_port)
}

/// [`start`], also returning the port of the plaintext listener.
fn start_with_http(dir: &Path, origin_port: u16) -> (Proc, u16, u16) {
    boot_on(dir, origin_port, free_port)
}

/// `start`, with the HTTPS port of each boot taken from `next_port`.
fn start_on(dir: &Path, origin_port: u16, next_port: impl FnMut() -> u16) -> (Proc, u16) {
    let (zion, https_port, _) = boot_on(dir, origin_port, next_port);
    (zion, https_port)
}

/// Boot zion with the HTTPS port of each boot taken from `next_port` and a fresh plaintext port,
/// and return it with both ports once it serves.
fn boot_on(dir: &Path, origin_port: u16, mut next_port: impl FnMut() -> u16) -> (Proc, u16, u16) {
    prepare(dir);
    let mut taken = Vec::new();
    for _ in 0..3 {
        let (https_port, http_port) = (next_port(), free_port());
        match boot(dir, origin_port, https_port, http_port) {
            Ok(z) => return (z, https_port, http_port),
            Err(log) => {
                eprintln!(
                    "zion could not bind port {https_port} or {http_port}; booting it on fresh ports"
                );
                taken.push(format!("ports {https_port} and {http_port}:\n{log}"));
            }
        }
    }
    panic!(
        "zion could not bind its ports on three boots in a row:\n{}",
        taken.join("\n")
    );
}

/// The certificate and the static files every boot in `dir` serves.
fn prepare(dir: &Path) {
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                cert.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false),
        "openssl cert generation failed"
    );
    // A static file served by the /s/ (plain) and /c/ (compress-enabled) routes. Compressible text
    // so Accept-Encoding has an effect; big enough to be above the compress min_bytes.
    let www = dir.join("www");
    fs::create_dir_all(&www).unwrap();
    let doc = "the quick brown fox jumps over the lazy dog\n".repeat(60);
    fs::write(www.join("doc.txt"), &doc).unwrap();
    // The file `boot` asks for to know zion serves; named after this test's directory.
    fs::write(www.join(ready_file(dir)), "ready").unwrap();
}

/// The name of the file only the static routes of a zion booted in `dir` serve.
fn ready_file(dir: &Path) -> String {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    format!("ready-{name}.txt")
}

/// Start zion on `https_port` and `http_port` with the files `prepare` wrote in `dir`, and return
/// it once it serves: its log says it bound both ports, and it answers 200 for the file only `dir`
/// holds.
///
/// A port that accepts a TCP connection is not enough. `free_port` releases the port before zion
/// binds it, and on macOS this process can lose it in between: the standard library marks a new
/// socket close-on-exec in a second call after creating it, so a process that a parallel test
/// spawns in that gap (zion, openssl, curl) inherits the socket `free_port` is about to bind, and
/// keeps it listening on that port after `free_port` has closed its own copy, until that process
/// exits. Zion then fails to bind the port and exits, while a connection to it still succeeds. A
/// build with `http3` also binds the same port number over UDP, which `free_port` does not
/// reserve, so another process can hold that one.
///
/// Zion exits with code 4 when it cannot bind its HTTPS listener, and with code 3 and
/// `bind QUIC on <addr>: Address already in use` when the UDP port is taken: either returns
/// `Err` with its log, for `start` to boot again on fresh ports. Any other exit fails the test.
/// A plaintext port it cannot bind does not stop zion (it logs a warning and serves HTTPS alone),
/// so that warning also returns `Err`, after this stops the zion that logged it.
fn boot(dir: &Path, origin_port: u16, https_port: u16, http_port: u16) -> Result<Proc, String> {
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    let www = dir.join("www");
    fs::write(
        dir.join("zion.toml"),
        format!(
            "[server]\nlisten_http = \"127.0.0.1:{http_port}\"\nlisten_https = \"127.0.0.1:{https_port}\"\n\n\
             [tls]\ncert_path = \"{}\"\nkey_path = \"{}\"\nhot_reload = false\n\n\
             [upstream.backend]\nurl = \"http://127.0.0.1:{origin_port}\"\n\n\
             [upstream.ph]\nurl = \"http://127.0.0.1:{origin_port}\"\npreserve_host = true\n\n\
             [[route]]\npath = \"/ph/{{*rest}}\"\nupstream = \"ph\"\nmode = \"standard\"\n\n\
             [[route]]\npath = \"/s/{{*rest}}\"\nmode = \"static\"\nserve_dir = \"{www}\"\n\n\
             [[route]]\npath = \"/c/{{*rest}}\"\nmode = \"static\"\nserve_dir = \"{www}\"\ncompress = {{ enabled = true, min_bytes = 100 }}\n\n\
             [cache_profile.short]\nmode = \"memory\"\nttl_seconds = 60\n\n\
             [[route]]\npath = \"/cache/{{*rest}}\"\nupstream = \"backend\"\nmode = \"standard\"\ncache_profile = \"short\"\n\n\
             [[route]]\npath = \"/ws/{{*rest}}\"\nupstream = \"backend\"\nmode = \"websocket\"\n\n\
             [[route]]\npath = \"/{{*rest}}\"\nupstream = \"backend\"\nmode = \"standard\"\n",
            cert.to_string_lossy(),
            key.to_string_lossy(),
            www = www.to_string_lossy(),
            origin_port = origin_port,
        ),
    )
    .unwrap();
    let log_path = dir.join("daemon.log");
    let child = Command::new(env!("CARGO_BIN_EXE_zion"))
        .env("ZION_CONFIG", dir.join("zion.toml"))
        .env("ZION_BOOT_FAST", "1")
        .env("ZION_LAST_GASP_PATH", dir.join("gasp.jsonl"))
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log_path).unwrap())
        .spawn()
        .expect("spawn zion");
    let mut z = Proc(child);
    // Printed with `eprintln!` right after the bind, so it is in the file once the port is zion's.
    let bound = format!("listening HTTPS on 127.0.0.1:{https_port}");
    let bound_http = format!("listening HTTP  on 127.0.0.1:{http_port}");
    let http_taken = format!("HTTP listener on 127.0.0.1:{http_port} unavailable");
    let ready = format!(
        "GET /s/{} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ready_file(dir)
    );
    let quic_taken = format!("bind QUIC on 127.0.0.1:{https_port}: Address already in use");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(Some(status)) = z.0.try_wait() {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            if status.code() == Some(4) || log.contains(&quic_taken) {
                return Err(log);
            }
            panic!("zion exited at boot ({status}):\n{log}");
        }
        let log = fs::read_to_string(&log_path).unwrap_or_default();
        if log.contains(&http_taken) {
            drop(z);
            return Err(log);
        }
        if log.contains(&bound)
            && log.contains(&bound_http)
            && code(&send(https_port, ready.as_bytes())) == 200
        {
            return Ok(z);
        }
        assert!(
            Instant::now() < deadline,
            "zion did not serve on port {https_port} within 20 s:\n{log}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The readiness of `start`: when another socket listens on the port zion is given, zion cannot
/// bind it, and `start` returns a zion that serves on a fresh port. A listener of this test
/// stands in for the inherited socket described on `boot`: a TCP connect to that port succeeds,
/// so a readiness check that only connects takes it for zion.
#[test]
fn a_boot_that_finds_its_port_taken_boots_again_on_a_fresh_one() {
    if !have_openssl() {
        common::skip("http_conformance boot readiness: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, _seen) = origin();
    let squatter = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let taken = squatter.local_addr().unwrap().port();
    let mut ports = [taken].into_iter();
    let (_zion, port) = start_on(&dir, origin_port, || ports.next().unwrap_or_else(free_port));
    assert_ne!(
        port, taken,
        "start returned port {taken}, which another socket held: zion never bound it"
    );
    let c = code(&send(
        port,
        b"GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    assert_eq!(c, 200, "zion booted on fresh port {port} did not serve");
    drop(squatter);
}

/// As above, for the UDP port a build with `http3` binds for QUIC: when another socket holds it,
/// `start` returns a zion that serves on a fresh port.
#[cfg(feature = "http3")]
#[test]
fn a_boot_that_finds_its_quic_port_taken_boots_again_on_a_fresh_one() {
    if !have_openssl() {
        common::skip("http_conformance boot readiness: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, _seen) = origin();
    let squatter = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let taken = squatter.local_addr().unwrap().port();
    let mut ports = [taken].into_iter();
    let (_zion, port) = start_on(&dir, origin_port, || ports.next().unwrap_or_else(free_port));
    assert_ne!(
        port, taken,
        "start returned port {taken}, whose UDP side another socket held"
    );
    let c = code(&send(
        port,
        b"GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    assert_eq!(c, 200, "zion booted on fresh port {port} did not serve");
    drop(squatter);
}

/// Did the origin receive a request whose start-line begins with `method ` and targets `/marker`?
/// Waits briefly for the proxied request to arrive.
fn origin_saw_method(seen: &Arc<Mutex<Vec<String>>>, method: &str, marker: &str) -> bool {
    let needle_start = format!("{method} /{marker}");
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        if seen.lock().unwrap().iter().any(|h| {
            h.lines()
                .next()
                .is_some_and(|l| l.starts_with(&needle_start))
        }) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn http1_methods_framing_and_hop_by_hop_on_a_proxy_route() {
    if !have_openssl() {
        common::skip("http_conformance: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, seen) = origin();
    let (_zion, port) = start(&dir, origin_port);

    // A header line that must reach the origin, to confirm a case forwarded at all.
    let host = "Host: localhost\r\n";

    let mut matrix: Vec<(String, String)> = Vec::new();
    let mut record = |case: &str, outcome: String| matrix.push((case.to_string(), outcome));

    // ---- Methods ----
    // Expectation: the standard methods are forwarded to the origin unchanged; zion returns the
    // origin's 200. A body-less method carries no body.
    for m in ["GET", "HEAD", "DELETE", "OPTIONS"] {
        let marker = format!("m-{}", m.to_ascii_lowercase());
        let raw = format!("{m} /{marker} HTTP/1.1\r\n{host}Connection: close\r\n\r\n");
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        let saw = origin_saw_method(&seen, m, &marker);
        // Contract: a safe/standard method is forwarded unchanged and zion returns the origin's 200.
        assert_eq!(
            c, 200,
            "{m}: expected zion to forward and return 200, got {c}"
        );
        assert!(saw, "{m}: did not reach the origin");
        record(m, format!("zion {c}, origin forwarded"));
    }

    // Body-bearing methods with a Content-Length body.
    for m in ["POST", "PUT", "PATCH"] {
        let marker = format!("m-{}", m.to_ascii_lowercase());
        let raw = format!(
            "{m} /{marker} HTTP/1.1\r\n{host}Content-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        let saw = origin_saw_method(&seen, m, &marker);
        assert_eq!(
            c, 200,
            "{m}: expected zion to forward and return 200, got {c}"
        );
        assert!(saw, "{m}: did not reach the origin");
        record(m, format!("zion {c}, origin forwarded"));
    }

    // Uncommon / unknown methods. Measured contract: zion refuses TRACE and an unknown method with
    // 405 BEFORE any origin round-trip (TRACE is a reflection risk; an unknown verb is not routed).
    // Pinned here so forwarding one again becomes a deliberate, visible change.
    for m in ["TRACE", "FROB"] {
        let marker = format!("m-{}", m.to_ascii_lowercase());
        let raw = format!("{m} /{marker} HTTP/1.1\r\n{host}Connection: close\r\n\r\n");
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        let saw = origin_saw_method(&seen, m, &marker);
        assert_eq!(c, 405, "{m}: expected zion to refuse with 405, got {c}");
        assert!(
            !saw,
            "{m}: reached the origin but should have been refused at the edge"
        );
        record(m, format!("zion {c}, refused before origin"));
    }

    // ---- Framing: a chunked request body is re-framed by zion ----
    // Expectation (measured, not assumed): zion parses the chunked body and re-serializes it
    // upstream through its own HTTP client. The client's raw framing bytes never pass through (that
    // is the #697 invariant), but the upstream request is legitimately re-framed: hyper may send it
    // chunked again or with a Content-Length. We assert the strong invariant (forwarded once, final
    // response, no 5xx) and RECORD which upstream framing zion chose, as documentation.
    {
        let before = seen.lock().unwrap().len();
        let raw = format!(
            "POST /fr-chunked HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        );
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        assert!(c != 0 && c < 500, "chunked: zion hung or 5xx ({c})");
        let saw = origin_saw_method(&seen, "POST", "fr-chunked");
        let recorded = {
            let g = seen.lock().unwrap();
            g.iter()
                .skip(before)
                .find(|h| {
                    h.lines()
                        .next()
                        .is_some_and(|l| l.starts_with("POST /fr-chunked"))
                })
                .cloned()
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let upstream_framing = if recorded.contains("transfer-encoding") {
            "re-chunked"
        } else if recorded.contains("content-length") {
            "content-length"
        } else {
            "none"
        };
        record(
            "POST chunked body",
            format!(
                "zion {c}, origin {}, upstream framing: {upstream_framing}",
                if saw { "forwarded" } else { "not reached" }
            ),
        );
        assert!(saw, "a chunked POST was not forwarded to the origin");
    }

    // ---- Framing: a Content-Length request body is forwarded intact ----
    {
        let before = seen.lock().unwrap().len();
        let raw = format!(
            "POST /fr-cl HTTP/1.1\r\n{host}Content-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        assert!(c != 0 && c < 500, "content-length: zion hung or 5xx ({c})");
        let saw = origin_saw_method(&seen, "POST", "fr-cl");
        let recorded = {
            let g = seen.lock().unwrap();
            g.iter()
                .skip(before)
                .find(|h| {
                    h.lines()
                        .next()
                        .is_some_and(|l| l.starts_with("POST /fr-cl"))
                })
                .cloned()
                .unwrap_or_default()
                .to_ascii_lowercase()
        };
        let upstream_framing = if recorded.contains("content-length") {
            "content-length"
        } else if recorded.contains("transfer-encoding") {
            "re-chunked"
        } else {
            "none"
        };
        record(
            "POST content-length body",
            format!(
                "zion {c}, origin {}, upstream framing: {upstream_framing}",
                if saw { "forwarded" } else { "not reached" }
            ),
        );
        assert!(saw, "a Content-Length POST was not forwarded to the origin");
    }

    // ---- Hop-by-hop header stripping ----
    // Expectation: Connection, Keep-Alive, Upgrade and the headers named by Connection are not
    // forwarded to the origin.
    {
        let before = seen.lock().unwrap().len();
        let raw = format!(
            "GET /hbh HTTP/1.1\r\n{host}Connection: keep-alive, x-conn-token\r\nKeep-Alive: timeout=5\r\nUpgrade: h2c\r\nX-Conn-Token: secret\r\nX-Keep: keep-me\r\nConnection: close\r\n\r\n"
        );
        // Note: two Connection lines (one closing the socket) is intentional; the first lists tokens.
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        assert!(c != 0 && c < 500, "hop-by-hop: zion hung or 5xx ({c})");
        origin_saw_method(&seen, "GET", "hbh");
        // Inspect the head the origin recorded for THIS request (the newest one).
        let recorded = {
            let g = seen.lock().unwrap();
            g.iter()
                .skip(before)
                .find(|h| h.lines().next().is_some_and(|l| l.starts_with("GET /hbh")))
                .cloned()
        };
        let head = recorded.unwrap_or_default().to_ascii_lowercase();
        let forwarded_keepalive = head.contains("keep-alive:");
        let forwarded_upgrade = head.contains("upgrade:");
        let forwarded_conn_token = head.contains("x-conn-token:");
        let forwarded_kept = head.contains("x-keep:");
        record(
            "hop-by-hop strip",
            format!(
                "keep-alive fwd:{forwarded_keepalive} upgrade fwd:{forwarded_upgrade} conn-named fwd:{forwarded_conn_token} (X-Keep fwd:{forwarded_kept})"
            ),
        );
        assert!(!forwarded_keepalive, "Keep-Alive leaked to the origin");
        assert!(!forwarded_upgrade, "Upgrade leaked to the origin");
        assert!(
            !forwarded_conn_token,
            "a header named by Connection (X-Conn-Token) leaked to the origin"
        );
    }

    // ---- Print the slice-1 outcome matrix ----
    eprintln!("\n=== HTTP/1.1 conformance matrix (slice 1: methods, framing, hop-by-hop) ===");
    for (case, outcome) in &matrix {
        eprintln!("  {case:22}  {outcome}");
    }
    eprintln!("=== end matrix ===\n");
}

/// The lowercased head (start-line + headers) the origin recorded for the first request after
/// `before` whose start-line begins with `prefix`, waiting briefly for it to arrive; empty if none.
fn recorded_head(seen: &Arc<Mutex<Vec<String>>>, before: usize, prefix: &str) -> String {
    let deadline = Instant::now() + Duration::from_millis(800);
    loop {
        {
            let g = seen.lock().unwrap();
            if let Some(h) = g
                .iter()
                .skip(before)
                .find(|h| h.lines().next().is_some_and(|l| l.starts_with(prefix)))
            {
                return h.to_ascii_lowercase();
            }
        }
        if Instant::now() >= deadline {
            return String::new();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn http1_request_targets_host_and_expect_continue() {
    if !have_openssl() {
        common::skip("http_conformance slice 2: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, seen) = origin();
    let (_zion, port) = start(&dir, origin_port);
    let upstream_host = format!("127.0.0.1:{origin_port}");

    let mut matrix: Vec<(String, String)> = Vec::new();
    let mut record = |case: &str, outcome: String| matrix.push((case.to_string(), outcome));

    // ---- Host rewriting (default) vs preserve_host ----
    // Default: zion rewrites the upstream Host to the upstream's authority; the client's Host does
    // not reach the origin.
    {
        let before = seen.lock().unwrap().len();
        let raw = "GET /h-default HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n";
        let resp = send(port, raw.as_bytes());
        assert_eq!(code(&resp), 200, "default Host route did not return 200");
        let head = recorded_head(&seen, before, "GET /h-default");
        // The Host HEADER is rewritten to the upstream authority; the client's original Host is
        // preserved out-of-band in X-Forwarded-Host (so it is not "leaked" as the Host).
        let host_line = head
            .lines()
            .find(|l| l.starts_with("host:"))
            .unwrap_or("")
            .to_string();
        let has_xfh = head
            .lines()
            .any(|l| l.starts_with("x-forwarded-host:") && l.contains("client.example"));
        record(
            "Host rewrite (default)",
            format!("Host header {host_line:?}, X-Forwarded-Host carries original ({has_xfh})"),
        );
        assert!(
            host_line.contains(&upstream_host),
            "default route did not rewrite the Host header to the upstream authority:\n{head}"
        );
        assert!(
            !host_line.contains("client.example"),
            "the Host header forwarded the client's value on the default route:\n{head}"
        );
    }
    // preserve_host: the client's Host is forwarded as the Host header.
    {
        let before = seen.lock().unwrap().len();
        let raw =
            "GET /ph/h-preserve HTTP/1.1\r\nHost: client.example\r\nConnection: close\r\n\r\n";
        let resp = send(port, raw.as_bytes());
        assert_eq!(code(&resp), 200, "preserve_host route did not return 200");
        let head = recorded_head(&seen, before, "GET /ph/h-preserve");
        let host_line = head
            .lines()
            .find(|l| l.starts_with("host:"))
            .unwrap_or("")
            .to_string();
        record("Host preserve_host", format!("Host header {host_line:?}"));
        assert!(
            host_line.contains("client.example"),
            "preserve_host did not forward the client's Host:\n{head}"
        );
    }

    // ---- Request-target forms ----
    // absolute-form naming the OWN authority: accepted and re-framed to origin-form upstream (the
    // absolute URI and its scheme/authority do not reach the origin). The foreign-authority / no-leak
    // smuggling invariant is pinned in tests/http1_smuggling_corpus.rs (#697); here we document the
    // normal case.
    {
        let before = seen.lock().unwrap().len();
        let raw =
            "GET http://localhost/abs HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        let head = recorded_head(&seen, before, "GET /abs");
        let reached = !head.is_empty();
        let leaked_absolute = head.contains("http://");
        record(
            "absolute-form (own authority)",
            format!("zion {c}, origin saw origin-form ({reached}), absolute URI leaked ({leaked_absolute})"),
        );
        assert!(c != 0 && c < 500, "absolute-form: zion hung or 5xx ({c})");
        assert!(
            reached,
            "absolute-form was not re-framed to origin-form /abs upstream"
        );
        assert!(
            !leaked_absolute,
            "the absolute-form URI leaked to the origin:\n{head}"
        );
    }
    // OPTIONS * and CONNECT are refused at the edge (pinned in #697); recorded here for the matrix.
    {
        let resp = send(
            port,
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let c = code(&resp);
        record("OPTIONS *", format!("zion {c} (refused, see #697)"));
        assert!(
            (400..500).contains(&c),
            "OPTIONS * expected a 4xx refusal, got {c}"
        );
    }
    {
        let resp = send(
            port,
            b"CONNECT example:443 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let c = code(&resp);
        record("CONNECT", format!("zion {c} (refused, see #697)"));
        assert_eq!(c, 405, "CONNECT expected 405, got {c}");
    }

    // ---- Expect: 100-continue ----
    // Document whether zion emits a 100 Continue interim and whether the Expect header reaches the
    // origin. s_client sends the body immediately (it does not wait for 100), so zion sees the body
    // regardless; `send` reads the FIRST response head, which is the 100 block if zion emits one.
    {
        let before = seen.lock().unwrap().len();
        let raw = "POST /exp HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        let resp = send(port, raw.as_bytes());
        let first = code(&resp);
        let head = recorded_head(&seen, before, "POST /exp");
        let expect_to_origin = head.contains("expect:");
        record(
            "Expect: 100-continue",
            format!("first status {first}, Expect forwarded to origin ({expect_to_origin})"),
        );
        // Measured contract: zion answers Expect: 100-continue with a 100 Continue interim and the
        // request is forwarded to the origin. (That it also forwards the Expect header downstream is
        // recorded, not pinned: whether to strip it after answering 100 is a separate decision.)
        assert_eq!(
            first, 100,
            "Expect: zion did not send a 100 Continue interim (got {first})"
        );
        assert!(
            !head.is_empty(),
            "Expect: the request did not reach the origin"
        );
    }

    eprintln!("\n=== HTTP/1.1 conformance matrix (slice 2: request targets, Host, Expect) ===");
    for (case, outcome) in &matrix {
        eprintln!("  {case:30}  {outcome}");
    }
    eprintln!("=== end matrix ===\n");
}

/// The value of response header `name` (case-insensitive) in a head block, or "" if absent.
fn header_val(head: &str, name: &str) -> String {
    let p = format!("{}:", name.to_ascii_lowercase());
    head.lines()
        .find(|l| l.to_ascii_lowercase().starts_with(&p))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

#[test]
fn http_conditional_range_and_encoding() {
    if !have_openssl() {
        common::skip("http_conformance slice 3: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, _seen) = origin();
    let (_zion, port) = start(&dir, origin_port);

    let mut matrix: Vec<(String, String)> = Vec::new();
    let mut record = |case: &str, outcome: String| matrix.push((case.to_string(), outcome));

    // Base GET of the static file: 200 with a validator (ETag) and a length.
    let base = send(
        port,
        b"GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(code(&base), 200, "static GET did not return 200");
    let etag = header_val(&base.head, "etag");
    record(
        "static GET",
        format!(
            "200, etag {etag:?}, len {}",
            header_val(&base.head, "content-length")
        ),
    );
    assert!(!etag.is_empty(), "the static file served no ETag validator");

    // ---- Conditional ----
    {
        let raw = format!(
            "GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n"
        );
        let c = code(&send(port, raw.as_bytes()));
        record("If-None-Match (match)", format!("zion {c}"));
        assert_eq!(
            c, 304,
            "If-None-Match with the current ETag must be 304, got {c}"
        );
    }
    // If-Modified-Since equal to the served Last-Modified -> 304.
    {
        let last_mod = header_val(&base.head, "last-modified");
        assert!(
            !last_mod.is_empty(),
            "the static file served no Last-Modified"
        );
        let raw = format!(
            "GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: {last_mod}\r\nConnection: close\r\n\r\n"
        );
        let c = code(&send(port, raw.as_bytes()));
        record("If-Modified-Since (exact)", format!("zion {c}"));
        assert_eq!(
            c, 304,
            "If-Modified-Since equal to Last-Modified must be 304, got {c}"
        );
    }
    // A strictly LATER If-Modified-Since date returns 304 (RFC 9110 13.1.3: not modified when
    // last-modified <= the date). Fixed in #744; before it, zion compared the date by exact string
    // equality and returned 200 here.
    {
        let raw = "GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nIf-Modified-Since: Sat, 01 Jan 2050 00:00:00 GMT\r\nConnection: close\r\n\r\n";
        let c = code(&send(port, raw.as_bytes()));
        record("If-Modified-Since (later)", format!("zion {c}"));
        assert_eq!(
            c, 304,
            "a later If-Modified-Since date must be 304 (RFC 9110 13.1.3), got {c}"
        );
    }

    // ---- Range ----
    {
        let resp = send(
            port,
            b"GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
        );
        let c = code(&resp);
        let cr = header_val(&resp.head, "content-range");
        record("Range bytes=0-9", format!("zion {c}, Content-Range {cr:?}"));
        assert_eq!(c, 206, "a satisfiable Range must be 206, got {c}");
        assert!(
            cr.starts_with("bytes 0-9/"),
            "Content-Range missing or wrong: {cr:?}"
        );
    }
    {
        let c = code(&send(
            port,
            b"GET /s/doc.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=99999999-\r\nConnection: close\r\n\r\n",
        ));
        record("Range unsatisfiable", format!("zion {c}"));
        assert_eq!(c, 416, "an unsatisfiable Range must be 416, got {c}");
    }

    // ---- Encoding (compression is a build feature; assert it only when built) ----
    #[cfg(feature = "compress")]
    {
        let resp = send(
            port,
            b"GET /c/doc.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
        );
        let c = code(&resp);
        let ce = header_val(&resp.head, "content-encoding");
        let vary = header_val(&resp.head, "vary").to_ascii_lowercase();
        record(
            "Accept-Encoding: br",
            format!("zion {c}, Content-Encoding {ce:?}, Vary {vary:?}"),
        );
        assert_eq!(c, 200);
        assert_eq!(ce, "br", "brotli was not negotiated on a compress route");
        assert!(
            vary.contains("accept-encoding"),
            "Vary did not list accept-encoding: {vary:?}"
        );

        let resp = send(
            port,
            b"GET /c/doc.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let ce = header_val(&resp.head, "content-encoding");
        record(
            "no Accept-Encoding",
            format!("zion {}, Content-Encoding {ce:?}", code(&resp)),
        );
        assert!(
            ce.is_empty(),
            "served a Content-Encoding without Accept-Encoding: {ce:?}"
        );

        let resp = send(
            port,
            b"GET /c/doc.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n",
        );
        let c = code(&resp);
        let ce = header_val(&resp.head, "content-encoding");
        record(
            "Range + br (stays identity)",
            format!("zion {c}, Content-Encoding {ce:?}"),
        );
        assert_eq!(c, 206, "a Range on a compress route must be 206, got {c}");
        assert!(
            ce.is_empty(),
            "a 206 was compressed; it must stay identity: {ce:?}"
        );
    }
    #[cfg(not(feature = "compress"))]
    {
        // Without the feature the compress route serves identity even with Accept-Encoding.
        let resp = send(
            port,
            b"GET /c/doc.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n",
        );
        let ce = header_val(&resp.head, "content-encoding");
        record(
            "Accept-Encoding: br",
            format!(
                "zion {}, Content-Encoding {ce:?} (compress feature not built)",
                code(&resp)
            ),
        );
        assert!(
            ce.is_empty(),
            "compression happened without the compress feature"
        );
    }

    eprintln!("\n=== HTTP conformance matrix (slice 3: conditional, range, encoding) ===");
    for (case, outcome) in &matrix {
        eprintln!("  {case:30}  {outcome}");
    }
    eprintln!("=== end matrix ===\n");
}

#[test]
fn http2_parity_status_and_vary_passthrough() {
    if !have_openssl() || !have_curl() {
        common::skip("http_conformance slice 4: openssl or curl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, seen) = origin();
    let (_zion, port) = start(&dir, origin_port);

    let mut matrix: Vec<(String, String)> = Vec::new();
    let mut record = |case: &str, outcome: String| matrix.push((case.to_string(), outcome));

    // ---- HTTP/2 parity: the h2 request path reaches the HTTP/1.1 origin and returns its status ----
    // curl negotiates h2 via ALPN; the status line reads "HTTP/2" when zion served h2.
    {
        let (c, head) = curl_h2(port, "GET", "/h2-get", &[], "");
        let is_h2 = head.lines().next().unwrap_or("").starts_with("HTTP/2");
        let saw = origin_saw_method(&seen, "GET", "h2-get");
        record(
            "h2 GET",
            format!("zion {c} over {}", if is_h2 { "h2" } else { "NOT h2" }),
        );
        assert!(is_h2, "zion did not serve HTTP/2 to an h2 client:\n{head}");
        assert_eq!(c, 200, "h2 GET did not return 200");
        assert!(saw, "h2 GET did not reach the HTTP/1.1 origin");
    }
    {
        let (c, head) = curl_h2(port, "HEAD", "/h2-head", &[], "");
        let is_h2 = head.lines().next().unwrap_or("").starts_with("HTTP/2");
        record(
            "h2 HEAD",
            format!("zion {c} over {}", if is_h2 { "h2" } else { "NOT h2" }),
        );
        assert!(is_h2 && c == 200, "h2 HEAD: h2={is_h2} code={c}");
    }
    {
        let (c, _head) = curl_h2(port, "POST", "/h2-post", &[], "hello");
        let saw = origin_saw_method(&seen, "POST", "h2-post");
        record(
            "h2 POST (body)",
            format!("zion {c}, origin forwarded ({saw})"),
        );
        assert_eq!(c, 200, "h2 POST did not return 200");
        assert!(saw, "h2 POST did not reach the origin");
    }

    // ---- Status passthrough on HTTP/1.1 and HTTP/2 ----
    // The origin returns the status named in the path; zion forwards it unchanged on both protocols
    // (an origin 5xx is passed through, not rewritten to 502 which is reserved for a dead upstream).
    for status in [200u16, 301, 404, 500] {
        let path = format!("/status/{status}");
        let h1 = code(&send(
            port,
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        ));
        let (h2, _) = curl_h2(port, "GET", &path, &[], "");
        record(
            &format!("status {status} passthrough"),
            format!("h1 {h1}, h2 {h2}"),
        );
        assert_eq!(
            h1, status,
            "HTTP/1.1 did not pass origin status {status} through (got {h1})"
        );
        assert_eq!(
            h2, status,
            "HTTP/2 did not pass origin status {status} through (got {h2})"
        );
    }

    // ---- Vary passthrough ----
    // The origin sets Vary: Accept-Encoding; zion forwards it to the client.
    {
        let resp = send(
            port,
            b"GET /vary HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let vary = header_val(&resp.head, "vary").to_ascii_lowercase();
        record(
            "Vary passthrough",
            format!("zion {}, Vary {vary:?}", code(&resp)),
        );
        assert!(
            vary.contains("accept-encoding"),
            "zion did not forward the origin's Vary header: {vary:?}"
        );
    }

    eprintln!("\n=== HTTP conformance matrix (slice 4: HTTP/2, status, Vary) ===");
    for (case, outcome) in &matrix {
        eprintln!("  {case:30}  {outcome}");
    }
    eprintln!("=== end matrix ===\n");
}

/// Accepts the suite's self-signed certificate.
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

/// One HTTP/2 POST of `body` whose HEADERS carry one `content-length` line per entry of
/// `declared`, as written: hyper's h2 client adds no length to a request that has one, and an
/// empty body ends the stream with the HEADERS. zion's status, or 0 when the stream failed.
async fn h2_post_declaring(port: u16, path: &str, declared: &[&str], body: &'static [u8]) -> u16 {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCert))
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    h2_send_declaring(tls, &format!("https://localhost{path}"), declared, body).await
}

/// [`h2_post_declaring`] in cleartext to the plaintext listener, which speaks HTTP/2 to a client
/// that opens with the connection preface (h2c with prior knowledge).
async fn h2c_post_declaring(port: u16, path: &str, declared: &[&str], body: &'static [u8]) -> u16 {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    h2_send_declaring(tcp, &format!("http://localhost{path}"), declared, body).await
}

/// One HTTP/2 POST to `uri` over `io`, as [`h2_post_declaring`] describes.
async fn h2_send_declaring<T>(io: T, uri: &str, declared: &[&str], body: &'static [u8]) -> u16
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(io),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let mut req = hyper::Request::post(uri);
    for value in declared {
        req = req.header("content-length", *value);
    }
    let req = req
        .body(http_body_util::Full::new(bytes::Bytes::from_static(body)))
        .unwrap();
    match send.send_request(req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(_) => 0,
    }
}

/// The `content-length` lines of the head the origin recorded for `POST /<marker>`.
fn origin_content_lengths(seen: &Arc<Mutex<Vec<String>>>, marker: &str) -> Vec<String> {
    let start = format!("POST /{marker} ");
    seen.lock()
        .unwrap()
        .iter()
        .filter(|h| h.lines().next().is_some_and(|l| l.starts_with(&start)))
        .flat_map(|h| {
            h.lines()
                .skip(1)
                .filter_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().to_string())
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn http2_content_length_is_one_valid_length_and_is_reframed_from_the_body() {
    if !have_openssl() {
        common::skip("http_conformance slice 4: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, seen) = origin();
    let (_zion, port, http_port) = start_with_http(&dir, origin_port);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let post = |path: &str, declared: &[&str], body: &'static [u8]| {
        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                h2_post_declaring(port, path, declared, body),
            )
            .await
            .unwrap_or(0)
        })
    };
    let post_h2c = |path: &str, declared: &[&str], body: &'static [u8]| {
        rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                h2c_post_declaring(http_port, path, declared, body),
            )
            .await
            .unwrap_or(0)
        })
    };

    let mut matrix: Vec<(String, String)> = Vec::new();
    let mut record = |case: &str, outcome: String| matrix.push((case.to_string(), outcome));

    // ---- Refused: lines that do not declare one length (RFC 9113 §8.1.1) ----
    // h2 checks only the first line against the DATA frames; the rest went upstream as written,
    // so `0` then `1000` on a request that ended with its headers told the upstream to wait for
    // 1000 bytes zion never sent.
    for (marker, declared, body) in [
        ("h2cl-zero-then-1000", &["0", "1000"][..], &b""[..]),
        ("h2cl-5-then-1000", &["5", "1000"], b"hello"),
        ("h2cl-5-then-nan", &["5", "five"], b"hello"),
    ] {
        let c = post(&format!("/{marker}"), declared, body);
        let saw = origin_saw_method(&seen, "POST", marker);
        record(
            &format!("h2 Content-Length {declared:?}"),
            format!("zion {c}, forwarded ({saw})"),
        );
        assert_eq!(
            c, 400,
            "{declared:?}: an HTTP/2 request with these lines is malformed"
        );
        assert!(
            !saw,
            "{declared:?}: the malformed request reached the upstream"
        );
    }

    // A first line that is not a number is h2's to refuse, and it does so by resetting the
    // stream (PROTOCOL_ERROR) before zion sees the request: no status, nothing forwarded. A
    // first line of `5, 5` too, which zion's own parser reads as one length.
    for (marker, declared) in [
        ("h2cl-nan-first", &["five"][..]),
        ("h2cl-list-first", &["5, 5"]),
    ] {
        let c = post(&format!("/{marker}"), declared, b"hello");
        let saw = origin_saw_method(&seen, "POST", marker);
        record(
            &format!("h2 Content-Length {declared:?}"),
            format!("zion {c} (0: stream reset), forwarded ({saw})"),
        );
        assert_eq!(c, 0, "{declared:?}: h2 resets the stream");
        assert!(
            !saw,
            "{declared:?}: the malformed request reached the upstream"
        );
    }

    // ---- The plaintext listener, which forwards an ACME challenge it does not hold ----
    // It speaks HTTP/2 to a client that opens with the preface, and its ACME fallback forwards
    // without the HTTPS pipeline: the same lines went upstream from there.
    for (marker, declared, body) in [
        ("h2c-zero-then-1000", &["0", "1000"][..], &b""[..]),
        ("h2c-5-then-1000", &["5", "1000"], b"hello"),
    ] {
        let marker = format!(".well-known/acme-challenge/{marker}");
        let c = post_h2c(&format!("/{marker}"), declared, body);
        let saw = origin_saw_method(&seen, "POST", &marker);
        record(
            &format!("h2c :80 Content-Length {declared:?}"),
            format!("zion {c}, forwarded ({saw})"),
        );
        assert_eq!(
            c, 400,
            "{declared:?} over h2c to the plaintext listener: malformed"
        );
        assert!(
            !saw,
            "{declared:?} over h2c: the malformed request reached the upstream"
        );
    }
    // A well-formed POST is not forwarded either: the fallback takes only a bodyless GET or HEAD
    // (an HTTP-01 fetch) and redirects the rest to HTTPS, where the TLS cases below check the
    // re-framing.
    let marker = ".well-known/acme-challenge/h2c-once";
    let c = post_h2c(&format!("/{marker}"), &["5"], b"hello");
    let saw = origin_saw_method(&seen, "POST", marker);
    record(
        "h2c :80 Content-Length [\"5\"]",
        format!("zion {c}, forwarded ({saw})"),
    );
    assert!(
        (300..400).contains(&c) && !saw,
        "{marker}: a POST to the :80 fallback is redirected, not forwarded (zion {c}, forwarded {saw})"
    );

    // ---- Re-framed: the upstream gets one length, the one of the body zion sends ----
    for (marker, declared) in [("h2cl-once", &["5"][..]), ("h2cl-twice", &["5", "5"])] {
        let c = post(&format!("/{marker}"), declared, b"hello");
        assert!(origin_saw_method(&seen, "POST", marker), "{marker}");
        let forwarded = origin_content_lengths(&seen, marker);
        record(
            &format!("h2 Content-Length {declared:?}"),
            format!("zion {c}, upstream Content-Length {forwarded:?}"),
        );
        assert_eq!(c, 200, "{declared:?}");
        assert_eq!(
            forwarded,
            ["5"],
            "{declared:?}: one line, the body's length"
        );
    }

    eprintln!("\n=== HTTP conformance matrix (slice 4: HTTP/2 Content-Length) ===");
    for (case, outcome) in &matrix {
        eprintln!("  {case:30}  {outcome}");
    }
    eprintln!("=== end matrix ===\n");
}

/// How many requests the origin recorded whose start-line begins with `prefix`.
fn origin_count(seen: &Arc<Mutex<Vec<String>>>, prefix: &str) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|h| h.lines().next().is_some_and(|l| l.starts_with(prefix)))
        .count()
}

#[test]
fn http_cache_variants_and_websocket_upgrade() {
    if !have_openssl() {
        common::skip("http_conformance slice 5: openssl not installed");
        return;
    }
    let dir = tempdir();
    let (origin_port, seen) = origin();
    let (_zion, port) = start(&dir, origin_port);

    let mut matrix: Vec<(String, String)> = Vec::new();
    let mut record = |case: &str, outcome: String| matrix.push((case.to_string(), outcome));

    // ---- Cache + Vary by Accept-Encoding ----
    // A cache_profile route caches a GET 200. The origin marks this path Vary: Accept-Encoding, so
    // zion keys the cache by the Accept-Encoding variant: two identical gzip requests hit the cache
    // (the origin is asked once) and a br request is a separate variant (the origin is asked again).
    // Net: the origin sees /cache/vary exactly twice.
    let get_cv = |ae: &str| {
        format!("GET /cache/vary HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: {ae}\r\nConnection: close\r\n\r\n")
    };
    assert_eq!(code(&send(port, get_cv("gzip").as_bytes())), 200);
    std::thread::sleep(Duration::from_millis(200)); // let zion store the entry
    assert_eq!(code(&send(port, get_cv("gzip").as_bytes())), 200);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(code(&send(port, get_cv("br").as_bytes())), 200);
    std::thread::sleep(Duration::from_millis(200));
    let fetches = origin_count(&seen, "GET /cache/vary");
    record(
        "cache hit + encoding variant",
        format!("origin fetched {fetches}x for 3 requests (gzip,gzip,br)"),
    );
    assert_eq!(
        fetches, 2,
        "expected one origin fetch per Accept-Encoding variant (gzip hit on repeat, br separate), got {fetches}"
    );

    // ---- WebSocket upgrade: 101 Switching Protocols relayed from the origin ----
    {
        // The Sec-WebSocket-Key below is the RFC 6455 example vector, not a secret.
        let raw = "GET /ws/x HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"; // gitleaks:allow
        let resp = send(port, raw.as_bytes());
        let c = code(&resp);
        let head = resp.head.to_ascii_lowercase();
        let upgraded = head.contains("upgrade: websocket");
        // RFC 6455 §4.1: a client fails the connection unless the 101 has `Upgrade: websocket`
        // and a `Connection` field with the `upgrade` token (browsers enforce both).
        let connection_upgrade = head
            .lines()
            .filter_map(|l| l.strip_prefix("connection:"))
            .any(|v| v.split(',').any(|t| t.trim() == "upgrade"));
        let accept = head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=");
        record(
            "WebSocket upgrade (101)",
            format!(
                "zion {c}, Upgrade echoed ({upgraded}), Connection: Upgrade ({connection_upgrade}), Sec-WebSocket-Accept ({accept})"
            ),
        );
        assert_eq!(
            c, 101,
            "a WebSocket upgrade should relay the origin's 101, got {c}"
        );
        assert!(
            upgraded && connection_upgrade && accept,
            "the client's 101 must carry Upgrade: websocket, Connection: Upgrade and the \
             Sec-WebSocket-Accept, or a browser fails the handshake:\n{}",
            resp.head
        );
    }

    eprintln!("\n=== HTTP conformance matrix (slice 5: cache variants, WebSocket 101) ===");
    for (case, outcome) in &matrix {
        eprintln!("  {case:30}  {outcome}");
    }
    eprintln!("=== end matrix ===\n");
}

fn tempdir() -> TempDir {
    // Unique per call: several conformance tests run in the same process in parallel, so a
    // pid-only directory would collide (and one test's cleanup would delete another's config).
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("zion-conf-{}-{n}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    TempDir(base)
}

struct TempDir(std::path::PathBuf);
impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
