// SPDX-License-Identifier: Apache-2.0
//! The key shares of the ClientHello zion sends to a TLS upstream, with the real binary.
//!
//! zion sends `X25519MLKEM768` and `X25519`, the second taken from the hybrid at no cost, and
//! offers the groups `X25519MLKEM768`, `secp384r1`, `X25519`, `secp256r1` in that order. rustls
//! 0.23.49's default key-share selector would send `secp384r1` as the second share, a key
//! exchange of its own, and a classical upstream would then agree P-384 where it agreed X25519
//! (`src/proxy.rs`, `FirstGroupAndComponent`). Both upstream paths are checked: an upstream with
//! no TLS settings (the Mozilla roots) and one with `ca_path`.
//!
//! The upstreams are raw TCP listeners that read the first ClientHello (zion's boot pre-warm
//! sends one to each upstream) and close. Unix only; skipped when `openssl` is not installed.
#![cfg(unix)]

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

mod common;
use common::free_port;

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const X25519MLKEM768: u16 = 0x11ec;
const SECP384R1: u16 = 0x0018;
const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;

/// What one ClientHello offered: `supported_groups`, and `(group, share length)` per key share.
#[derive(Debug, PartialEq)]
struct Offer {
    groups: Vec<u16>,
    key_shares: Vec<(u16, usize)>,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// Parse a ClientHello handshake message (the bytes after the 4-byte handshake header).
fn parse_client_hello(h: &[u8]) -> Offer {
    let mut i = 2 + 32; // legacy_version, random
    i += 1 + h[i] as usize; // session id
    i += 2 + u16_at(h, i) as usize; // cipher suites
    i += 1 + h[i] as usize; // compression methods
    let end = i + 2 + u16_at(h, i) as usize;
    i += 2;
    let mut offer = Offer {
        groups: Vec::new(),
        key_shares: Vec::new(),
    };
    while i < end {
        let (kind, len) = (u16_at(h, i), u16_at(h, i + 2) as usize);
        let data = &h[i + 4..i + 4 + len];
        match kind {
            0x000a => {
                offer.groups = data[2..].chunks(2).map(|c| u16_at(c, 0)).collect();
            }
            0x0033 => {
                let mut j = 2;
                while j < data.len() {
                    let share_len = u16_at(data, j + 2) as usize;
                    offer.key_shares.push((u16_at(data, j), share_len));
                    j += 4 + share_len;
                }
            }
            _ => {}
        }
        i += 4 + len;
    }
    offer
}

/// A listener that reads the first ClientHello sent to it, sends what it offered, and closes.
fn capture(listener: TcpListener, tx: mpsc::Sender<Offer>) {
    std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return;
        };
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // The handshake message may span several records: gather their payloads.
        let mut records = Vec::new();
        let mut handshake = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            while records.len() >= 5 && records.len() >= 5 + u16_at(&records, 3) as usize {
                let len = u16_at(&records, 3) as usize;
                assert_eq!(records[0], 0x16, "not a TLS handshake record");
                handshake.extend_from_slice(&records[5..5 + len]);
                records.drain(..5 + len);
            }
            if handshake.len() >= 4 {
                let len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]);
                if handshake.len() >= 4 + len as usize {
                    assert_eq!(handshake[0], 1, "not a ClientHello");
                    let _ = tx.send(parse_client_hello(&handshake[4..4 + len as usize]));
                    return;
                }
            }
            match s.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => records.extend_from_slice(&buf[..n]),
            }
        }
    });
}

#[test]
fn zion_sends_upstreams_the_hybrid_and_its_x25519_component() {
    let dir = std::env::temp_dir().join(format!(
        "zion-upstream-key-shares-{}-{}",
        std::process::id(),
        free_port()
    ));
    fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    let made = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        ])
        .args(["-subj", "/CN=localhost"])
        .args(["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"])
        .args(["-addext", "basicConstraints=critical,CA:FALSE"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !made {
        common::skip("openssl could not make a certificate");
        return;
    }

    let (public_tx, public_rx) = mpsc::channel();
    let (private_tx, private_rx) = mpsc::channel();
    let public = TcpListener::bind("127.0.0.1:0").unwrap();
    let private = TcpListener::bind("127.0.0.1:0").unwrap();
    let (public_port, private_port) = (
        public.local_addr().unwrap().port(),
        private.local_addr().unwrap().port(),
    );
    capture(public, public_tx);
    capture(private, private_tx);

    let d = dir.to_string_lossy();
    fs::write(
        dir.join("zion.toml"),
        format!(
            "[server]\nlisten_http = \"127.0.0.1:{}\"\nlisten_https = \"127.0.0.1:{}\"\n\n\
             [tls]\ncert_path = \"{d}/c.pem\"\nkey_path = \"{d}/k.pem\"\nhot_reload = false\n\n\
             [upstreams]\npublic = \"https://localhost:{public_port}\"\n\n\
             [upstream.private]\nurl = \"https://localhost:{private_port}\"\nca_path = \"{d}/c.pem\"\n\n\
             [[route]]\npath = \"/private/{{*rest}}\"\nupstream = \"private\"\n\n\
             [[route]]\npath = \"/{{*rest}}\"\nupstream = \"public\"\n",
            free_port(),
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

    let expected = Offer {
        groups: vec![X25519MLKEM768, SECP384R1, X25519, SECP256R1],
        key_shares: vec![(X25519MLKEM768, 1216), (X25519, 32)],
    };
    for (name, rx) in [("public roots", public_rx), ("ca_path", private_rx)] {
        let offer = rx
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| {
                panic!(
                    "no ClientHello reached the {name} upstream\n{}",
                    fs::read_to_string(&log_path).unwrap_or_default()
                )
            });
        eprintln!("measured ({name}): {offer:04x?}");
        assert_eq!(offer, expected, "the ClientHello to the {name} upstream");
    }
    let _ = fs::remove_dir_all(dir);
}
