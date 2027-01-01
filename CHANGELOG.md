# Changelog

All notable changes to Zion Edge Gateway are documented here.

## [Unreleased]

### Dependencies

- **serde, serde_core and serde_derive 1.0.230 and ecdsa 0.17.1, so the supply-chain checks pass again**. crates.io yanked serde, serde_core and serde_derive 1.0.229 and ecdsa 0.17.0, and `cargo audit --deny yanked` and cargo-deny failed on them. serde 1.0.230 raises its MSRV to 1.71, below zion's 1.82. ecdsa 0.17.1 fixes the P-521 prehash conversion and raises its MSRV to 1.87; zion builds no ecdsa (it is only in Cargo.lock, through an optional dependency of snow), so no zion binary changes because of it. cargo-vet exempts the four new versions at safe-to-deploy after a read of their sources and drops the exemptions of the yanked ones.
- **tokio 1.53.4, rustls 0.23.49, socket2 0.6.7, memchr 2.8.4, rcgen 0.14.12, brotli 9.1.6, tracing-core 0.1.37, tracing-subscriber 0.3.24, libc 0.2.192 and the tract crates 0.22.7** (replaces #868). rustls 0.23.49 deprecates the builders that read the process-default crypto provider (`ClientConfig::builder()`, `ServerConfig::builder_with_protocol_versions()`, `WebPkiClientVerifier::builder()`), and with `-D warnings` the build failed on them. Every rustls configuration and verifier zion builds now names its provider through `tls::crypto_provider()`: the process default `main` installs (aws-lc-rs, its FIPS build under `--features fips`), so the provider in use does not change; if none was installed, aws-lc-rs, where the old builders panicked because both aws-lc-rs and ring are in the build. Protocol versions the provider cannot serve are now a configuration error, not a panic. zion's ClientHello to a TLS upstream keeps the key shares it had with 0.23.48, `X25519MLKEM768` and `X25519` (taken from the hybrid at no cost): rustls 0.23.49's default selector sends `secp384r1` as the second share instead, a key exchange of its own, and a classical upstream would then agree P-384 where it agreed X25519. zion now sets its own selector (the group the upstream chose last time, else the first of the list, and its classical component when it is a hybrid), and builds the configuration of upstreams with no TLS settings itself instead of through hyper-rustls' `with_webpki_roots()`, so both upstream paths and the WebSocket dial use it; `rustls` is required at 0.23.49 or later for it. The groups offered and their order do not change (`X25519MLKEM768`, `secp384r1`, `X25519`, `secp256r1`), and the group zion agrees with clients still follows the client's order. `tests/upstream_key_shares.rs` reads the ClientHello of the real binary's boot pre-warm to an upstream with the Mozilla roots and to one with `ca_path`, and fails with rustls' default selector (second share `secp384r1`, 97 bytes). The ACME client (instant-acme) and the JWKS fetch (reqwest) build their own rustls configurations and send rustls' default shares. cargo-vet exempts the 15 new versions that replace exempted ones at safe-to-deploy after a read of their source diffs (no new process, network or file access outside tests; new `unsafe` only in tests, in memchr's SIMD refactor, in tokio's join-waker fix and in socket2's new `IP_MINTTL` options; libc's build script adds one `target_os` name), and audits tracing-core 0.1.36 → 0.1.37 as a delta on the imported audits.
- **hyper 1.13.1** (replaces #861). In HTTP/1 it refuses a chunked body whose trailer lines end in a bare LF, drops `Content-Length` from a parsed message that also has `Transfer-Encoding` (it was already ignored for the body length), reports a body that ends before its `Content-Length` as an error instead of ending the message, and cancels a pending upgrade on a response that is neither `101` nor a successful answer to `CONNECT`. zion's HTTP/1.1 conformance, smuggling-corpus, request-hygiene and WebSocket tests pass unchanged (`cargo test --all-features`, no failure). cargo-vet exempts 1.13.1 at safe-to-deploy after a read of the 1.12.0 → 1.13.1 source diff (25 files; no `unsafe`, no build script, no process, network or file access added), in place of 1.12.0.

## [0.20.1] - 2026-12-08

**The boot pre-warm opens each upstream's connection through the client that upstream's requests use, and the certificate key zion gets from ACME stays ECDSA P-256 with instant-acme 0.8.6.** An upstream with `ca_path` no longer sees a failed handshake from zion at every boot. The `sovereign-aimp` build leaves curve25519-dalek 4.1.3 (RUSTSEC-2026-0620); the release binaries never contained it. No configuration changes.

### Fixed

- **The boot pre-warm opens each upstream's connection through the client that upstream's requests use, and logs a pre-warm that fails** (#851). It went through the default client: for an upstream with `ca_path` the handshake failed (zion sent `unknown_ca`; the upstream logged a failed handshake at every boot), an upstream with a client certificate was offered none, and an upstream with any setting of its own (`ca_path`, a client certificate, `connect_timeout_ms`, `keepalive`, `preserve_host`) had its connection opened in a pool its requests do not use. The failure was discarded and the boot log still said `pre-warmed N upstream connections`. The pre-warm now reads the response to the end (up to 1 MiB), because an HTTP/1.1 connection whose body is dropped unread is closed instead of pooled, and the log says how many of the upstreams were warmed, with a warning for each one that was not. Tested with the real binary against a private-CA upstream over HTTP/1.1 and HTTP/2 (no failed handshake; the first proxied request comes on the pre-warmed connection), and break-tested: through the default client, the upstream sees a failed handshake and the first request opens a new connection; with the body dropped unread, an HTTP/1.1 upstream's first request opens a new connection. The one-shot origin of `tests/static_memory.rs` now says `Connection: close`: it answers one request per connection and then holds it without reading, so once the pre-warm read its 768 KiB answer to the end, the pooled connection took the test's request and no answer came for 30 s.

### Documentation

- **The ASVS mapping and ADR 0008 say the mesh sends Ed25519-signed envelopes over plain UDP, unencrypted, not over Noise** (#856). The threat model already said the payload is not encrypted.

### Dependencies

- **aimp_node 0.5.1 with aimp#32: curve25519-dalek moves from 4.1.3 to 5.1.0, and the advisory gates no longer accept RUSTSEC-2026-0620** (#855). Only `--features sovereign-aimp` pulls aimp in; it is off by default and not in the release binaries. aimp#32 moves ed25519-dalek, x25519-dalek and snow to their releases on curve25519-dalek 5. Measured on 64 seeds against the previous versions: the same Ed25519 public key (the node id zion derives from its stored seed) and the same signatures, and a Noise XX handshake between the old and the new snow in both directions. The pin also brings aimp 0.5.0 and 0.5.1, which, by aimp's changelog, sign DAG nodes and fix a Noise session that panicked on its BLAKE3 pattern (aimp#28); zion's 26 aimp tests pass. cargo-vet: 33 new crate versions are exempted at `safe-to-deploy` after a read of their sources (no proc-macro; the only build scripts, curve25519-dalek's and snow's, read `CARGO_*` variables as before; no file, network, process or environment access), and fiat-crypto 0.3.0 is covered by the ISRG audit. The exemptions of the 15 versions that left the graph, curve25519-dalek 4.1.3 among them, are removed.
- **rustls 0.23.48, rustls-webpki 0.103.17, instant-acme 0.8.6, bytes 1.12.2, sha2 0.11.3, brotli 9.1.5, io-uring 0.7.17 and the tract crates 0.22.6** (#850). The certificate key zion gets from ACME stays ECDSA P-256: instant-acme 0.8.6 makes `Order::finalize()` generate a P-384 key, so zion now generates the key itself and finalizes the order with its CSR. With rustls 0.23.48, zion's ClientHello to an upstream lists `secp384r1` second among its key-exchange groups, after `X25519MLKEM768` (it was last); the group zion agrees with a client still follows the client's own order.

## [0.20.0] - 2026-12-07

**zion warns about certificate chains Chrome will block from 2027-03-15, counts post-quantum key exchanges, and closes a stalled HTTP/1.1 connection at `send_stall_secs`, not up to a deadline later.** A served chain with a CA certificate on an ECDSA P-256 key is reported in the log, on `/metrics` and in `zion doctor`; zion still serves it. Each TLS handshake is counted by the key-exchange group it agreed, hybrid `X25519MLKEM768` included. No upgrade notes: the new log lines and gauges only add information, and `zion doctor` still exits 0 on warnings.

### Added

- **zion checks each served certificate chain against Chrome's ECDSA P-256 CA rule and warns, in the log, on `/metrics` and in `zion doctor`.** The Chrome Root Program announced on 2026-12-03 that from 2027-03-15 Chrome blocks a server certificate whose chain to a Chrome Root Store root has a CA certificate (root, intermediate or cross-certificate) with a P-256 key; the leaf's key does not matter. At boot and at every served reload (file watcher, pre-warm, ACME renewal), each served file's path is built to a root of the Mozilla list zion carries (`webpki-roots`, standing in for the Chrome Root Store, which is a different list) and the key of each intermediate and of the root is read. An affected file is logged as a `WARN` naming the P-256 CA certificates (`ERROR` from 2027-03-15); a chain that does not verify to a root of the list (private CA, self-signed, incomplete, expired) is "not verifiable", logged at `INFO` with the reason, with no warning. New gauges `zion_tls_chain_verifiable{cert_path}` and `zion_tls_chain_p256_ca{cert_path}`, and a `tls chain p-256` check in `zion doctor`. zion serves the certificate either way. Measured on chains received on 2026-12-06: www.google.com's is affected through its intermediate WE2, letsencrypt.org's ECDSA chain (YE2, Root YE, ISRG Root X2) is not; 3 of the 112 roots in `webpki-roots` 1.0.12 have a P-256 key. `rustls-webpki`, already in the build through rustls at the same version, becomes a direct dependency. See [TLS](docs/config/tls.md#chrome-s-ecdsa-p-256-ca-rule).
- **Every TLS handshake completed on the HTTPS listener is counted by the key-exchange group it agreed on, in `zion_tls_handshake_key_exchange_total{group}`**, so the share of hybrid post-quantum (`X25519MLKEM768`) handshakes can be read. Labels: `X25519MLKEM768`, `X25519`, `secp256r1`, `secp384r1`, `other`, and `none` for a resumed TLS 1.2 session (no key exchange). Measured with the real binary and a rustls client offering one group at a time: each of the four groups zion offers is counted once under its own label, a client offering only `secp256r1MLKEM768` fails its handshake and is not counted, and a resumed TLS 1.2 session is counted as `none` (`tests/tls_kx_group.rs`). HTTP/3 handshakes are not counted: quinn does not expose the agreed group outside a private test feature.

### Fixed

- **Over HTTP/3, a response whose body breaks part of the way is reset instead of ended** (`--features http3`, not in the release binaries). When the upstream closed early, zion finished the HTTP/3 stream, and the end of the stream is the end of the message: without a `Content-Length` the client took the part that had come as the whole response. Present since v0.1.0. The stream is now reset with `H3_INTERNAL_ERROR`, and the failure logged. Measured on v0.19.0 with an upstream that sends one chunk and closes: curl reported the cut over HTTP/1.1 (exit 18) and HTTP/2 (exit 92), and an HTTP/3 client got `200`, the chunk and a regular end. `tests/h3_response_cut.rs` fails without the change.
- **Over HTTP/1.1, `send_stall_secs` closes a connection whose client takes nothing at the deadline, not a deadline later.** When the timer set for a piece the client had since taken fired, zion polled the connection though nothing had woken it; the connection could then find room the kernel had made in its socket buffer, hand over one more piece with no byte taken, and start the wait again. Present since v0.19.0. The connection (and each HTTP/2 stream, which runs under the same code) is now polled only when it was woken, and a wake-up of the timer alone moves the timer. Measured on Linux with the debug build and `send_stall_secs = 2`, 128 runs each, the close timed from the client's last read: `a_proxied_http1_download_its_client_stops_reading_is_closed_at_the_deadline` saw the close 2.11 to 5.03 s in, 14 runs at 4.14 s or later, and now 2.11 to 3.02 s in, none late; a second harness saw 5 late of 128 (4.89 to 5.05 s) and none of 128 after. Static HTTP/1.1 (2.49 to 3.00 s before, 2.77 to 3.00 s after), HTTP/2 over TLS and h2c (1.95 to 2.00 s after the last bytes the client received, before and after) had no late close. A unit test with paused time fails without the change (closed at 20 s under a 10 s deadline instead of 11 s), and two more fail when a wake-up of the connection that comes with the timer is lost. Cost, measured: about 0.5 ns more per wake-up in a microbench (`benches/send_deadline.rs`); request rates of a release build, zion on two CPUs, changed by -1.1% (HTTP/1.1, 1 KiB), -0.2% (HTTP/1.1, 1 MiB, nine runs), -0.3% (HTTP/2, 1 KiB) and +1.1% (HTTP/2, 1 MiB), each within the spread of its runs.

### Documentation

- **The ACME, admin mTLS and TLS pages say which CA, key and chain zion's ACME client gets, and which key-exchange group zion agrees with clients and with upstreams** (#844).
- **The reliability metrics table on the observability page shows each metric's description**: three rows showed "counter" or "gauge" in its place (#845).

### Dependencies

- **serde_json moves to 1.0.157 (RUSTSEC-2026-0649, `RawValue` deserialized from a map skips JSON validation)** (#846). The flaw is in `RawValue`, behind serde_json's `raw_value` feature, which no zion build enables (`cargo tree -e features`, release `dist` and `--all-features`): the 0.19.0 binaries are not affected.
- **snow moves to 0.9.7 (RUSTSEC-2026-0626)** (#834). snow comes only with `--features sovereign-aimp`, not in the release binaries.

## [0.19.0] - 2026-11-26

**Security fix: a client that does not read can no longer make zion hold more than the host has.** A client that withheld HTTP/2 or HTTP/3 flow control, or stopped reading an HTTP/1.1 response, kept the response's open file and buffers for as long as it kept the connection, and one address could open enough connections to hold more memory and descriptors than the host has. Static responses now take what they hold from a budget per connection, per client address and for the whole process, and `send_stall_secs` (default 300 s) resets a stream, or closes an HTTP/1.1 connection, whose client takes nothing for that long. Three upgrade notes below.

### Upgrade notes

- **`[server] send_stall_secs` (new, default `300`, `0` = off) resets an HTTP/2 or HTTP/3 stream, and closes an HTTP/1.1 connection, whose response has waited that long for its client to take a piece of it**: a client that leaves a response untaken for 300 s (a player paused with a full buffer, on a static or a proxied route) now has that stream reset or that connection closed. Raise it for clients that pause longer, or set `0` for the previous behaviour.
- **A static `GET` that finds its client address's share of the new static-response budget spent waits at most 10 s, then gets `503`.** One address may hold an eighth of a budget derived from the connection ceiling (256 MiB of 2 GiB on a 16 GiB host, a streamed file counted as 768 KiB, so 341 large downloads at once from one address). Many clients behind one address that is not in `trusted_proxies` share one share, as they share `max_connections_per_ip`. Refusals are counted in `zion_static_budget_refused_total`.
- **One HTTP/2 or HTTP/3 connection streams at most eight static files above 576 KiB at once and holds at most 4.5 MiB of smaller ones**; further requests on it wait for one to finish. A connection from a `trusted_proxies` peer has no such cap.

### Fixed

- **A client that withholds HTTP/2 or HTTP/3 flow control, or does not read over HTTP/1.1, can no longer make zion hold more open files and static data than the host has, on one connection or on many, or hold them for longer than `send_stall_secs`** (security). hyper waits for a client's window with the next chunk of a response in hand and puts no deadline on the wait, and the keep-alive `PING` does not end it: a client that answers PINGs is alive. In v0.18.0 one HTTP/2 connection that opened 128 streams for a 2 MiB static file and no window held 128 descriptors to it, 128 requests for a 576 KiB file grew the server from 5 to 87 MiB, and one address may open an eighth of the connection ceiling (2048 connections on a 16 GiB host), over QUIC any number. Now a static `GET` takes a slot of its HTTP/2 or HTTP/3 connection before its file is opened (one of eight for a streamed file, its length out of 4.5 MiB for one read whole, none on a `trusted_proxies` connection), and on every protocol takes what it may hold from its client address's share of a budget for the whole process (128 KiB per connection of the ceiling, at most an eighth of memory; behind a trusted proxy the address is the client the request resolves to); a request that finds no slot waits holding nothing, at most 10 s for the share or the budget, then `503`. A stream whose response has had a piece waiting `send_stall_secs` for its client is reset (`RST_STREAM(CANCEL)`, `H3_REQUEST_CANCELLED`), an HTTP/1.1 connection closed, and what it held is freed, counted in `zion_streams_stalled_total`; bodies are handed over in pieces of at most 64 KiB, so the deadline counts per 64 KiB the client takes whatever the size of the body's chunks, and on HTTP/2 a static response ends only once its last piece has left, so a small file whose client never reads is reset too. Waits for the budget are counted in `zion_static_budget_waited_total`. Measured on the real binary (debug build, macOS, one run each) against v0.18.0: one connection, 128 requests for a 2 MiB file, windows closed: 8 descriptors instead of 128; 128 requests for a 576 KiB file: 5 to 22 MiB instead of 5 to 87, and with each window opened by one byte 5 to 22 MiB and 8 responses begun instead of 5 to 90 MiB and 128; through a brotli route 12 to 41-85 MiB over three runs and 8 begun instead of 12 to 360 MiB and 128; a `precompressed = true` route, 8 descriptors instead of 64; one address over 16 HTTP/2 connections with `max_connections = 1024` (a 16 MiB share), 21 descriptors and 5 to 30 MiB instead of 128 and 5 to 97 MiB, the other 107 requests answered `503` 10.1 to 10.8 s in; the same over 16 HTTP/3 connections, 21 descriptors and 5 to 28 MiB instead of 128 and 5 to 80 MiB; over 30 HTTP/1.1 connections, 21 instead of 30; one trusted proxy connection served 100 clients at once and each client's share applied (170 begun in all, the budget, where v0.18.0 began all 240). A batch client that reads no body until 30 responses for a 200 KiB file have begun had 23 reset at the 2 s deadline and the other 7 then served, where without the pieces and the held end none was reset in 7 s and the 7 never began; a 20 KiB file to a one-byte window is reset at 2.06 s; a proxied 768 KiB body sent by its upstream in one write, read 64 KiB every 600 ms, completes in 7.3 s under a 2 s deadline, where handed over in the upstream's chunks it was reset 4.3 s in. Over HTTP/1.1, 21 clients of one address that stop reading a 32 MiB file under `send_stall_secs = 3` are closed at the deadline and a 22nd request from the address waiting for the share gets `200` 3.03 s in (without the deadline, `503` at 11.1 s); a proxied 16 MiB download not read for 4 s is closed after 450,917 bytes; a reader taking 64 KiB every 300 ms gets all of a 2 MiB file in 8.1 s under a 2 s deadline. Every bound is break-tested in `tests/static_memory.rs` and in unit tests. Still open, documented in [Hardening](docs/security/hardening.md#http-2-responses-a-client-does-not-read): proxied routes get the deadline but no cap and no budget; about eight addresses that fill their shares spend the budget, after which static `GET`s from every client get `503` until `send_stall_secs` resets the holders (measured: a ninth client got the 2 responses left and 3 `503`s, and was served again after the resets), where before the host ran out of memory; a ninth large static file on one connection waits, without its headers, until one of the eight is sent or reset (8.20 s behind eight 2 MiB downloads read 64 KiB every 250 ms), and a client that wants nine headers before it reads any body waits for the deadline (2.06 s under 2 s, 10.06 s under 10 s).

### Documentation

- **The README performance figures and badge say they were measured on zion 0.3.2 and have not been re-measured since**, the unmeasured `/healthz` latency claim is removed, the feature list names the slow-client bounds, and the README and the site index use no em dash (#824, #825).

## [0.18.0] - 2026-11-26

**Security fixes from a security hunt: the shared cache, the host a request names, request framing and the way upstreams read names.** The response cache no longer stores a response that says `private` on a later `Cache-Control` line, and a hit carries the origin's headers, so a `Content-Disposition` or `Content-Security-Policy` the miss had is no longer lost. A request names one host: a `Host` that differs from the request target, an authority whose port is not a port number or whose host is not a host name, and userinfo in the target get a `400`, and a route-cache hash collision can no longer carry a path into another route's policy. zion frames the upstream body itself, and an HTTP/2 or HTTP/3 request whose `Content-Length` does not hold gets a `400`. The WAF multipart gate, `deny_cookies`, `deny_headers`, the virtual patches and the reserved-header scrub read names and bodies the way PHP, CGI, WSGI, Werkzeug, Django and gunicorn do. The plaintext `:80` ACME fallback forwards only a bodyless `GET` or `HEAD` to a route with nothing to skip. WebSocket handshakes through zion complete in browsers, and a `ktls` build on a kernel without kTLS serves HTTPS on userspace TLS.

### Upgrade notes

- **Boot refuses (exit `2`) a route `hosts` entry or an `[upstream.x] health_host` that is not `host[:port]` as zion reads a request's authority**: a port that is not a number up to 65535 (`api.example.com:x`, `app.example:99999`), a bare IPv6 literal (`::1`, `fe80::1`), or a host with a byte other than ASCII letters, digits, `-`, `.` and `_` outside an IPv6 address in brackets (`api.example.com,x`). A `hosts` entry also refuses an empty port (`api.example.com:`), as it refuses any port. A request that names such an authority is refused with `400`, so no request is routed by that text any more. Write the host alone (`api.example.com`; a `health_host` may keep a port number), and an IPv6 literal in brackets (`[::1]`, `[fe80::1]:8080`).
- **`zion top` sends the URL's authority as its `Host`, an IPv6 address in brackets and the port included** (`Host: [::1]:8080`): this version refuses a bare `Host: ::1` with `400`, so the `zion top` of an earlier version gets `HTTP 400` from it on an IPv6 URL, such as the one the boot banner prints for `listen_http = "[::]:8080"`. Use the `zion top` of this version.
- **A request that names more than one host, or a host zion cannot read, gets `400`** before routing, on every listener and protocol: a `Host` that names another host than the request target (an absolute-form target or an HTTP/2 `:authority`; case and a default port do not count), userinfo in the request target (`http://user@host/`), and an authority whose port is not a number up to 65535 (`a.example:x`, `a.example:+443`), that is a bare IPv6 literal, or whose host has a byte other than ASCII letters, digits, `-`, `.` and `_` (`a.example,x`). `a.example:` is read as `a.example`. A client or monitor that sends such a request must send one valid authority.
- **`X-Forwarded-Host`, and `Host` with `preserve_host`, is the request target's authority when the target has one**, else the `Host` header, as received, and never a value with an `@`.
- **The plaintext `:80` ACME-challenge fallback forwards only a bodyless `GET` or `HEAD` with one valid `Host`**, after the `[virtual_patch]` rules, and only to a route without auth, `internal_only`, static mode, a WAF, restrictions (`methods`, `content_types`, `deny_paths`), `max_in_flight` or `circuit_breaker`. Every other challenge request is redirected to HTTPS, where the route's gates apply.
- **The WAF multipart gate refuses (`400`) shapes that PHP, Werkzeug or Django read differently**, and an honest client could send some of them: a `boundary*=` parameter, an unquoted boundary that is not a token (`boundary=B/C`; quote it), a space or tab after `boundary=`, a second `Content-Disposition`, a second `name` or a `name*` in a part, a folded or indented part header line, a quote that is not the whole value of a `token="..."` parameter or `\\"` inside one, a `--boundary` anywhere but at the start or after the CRLF that ends a part, data other than whitespace after the close delimiter, and a bare CR or LF in part headers. The boundaries of Chrome, Firefox, curl, Python `requests`, Go and .NET pass.
- **A request body with more than one `Content-Type` line is refused**: `400` on a WAF route, `415` on a route with `content_types`. A request without a body is not affected.
- **An HTTP/2 or HTTP/3 request whose `content-length` lines do not declare one valid length gets `400`**, and over HTTP/3 a body that ends short of its declared length or runs past it is refused (`400`) and never reaches the upstream whole. The upstream gets one `Content-Length` that zion computes from the body it sends.
- **In WAF shadow mode, a streamed body over the profile's `max_body_mb` gets `413`**, and a body flagged for a pattern now reaches the upstream whole (it went upstream cut at the flagged frame).
- **`deny_headers` and `strip_headers` match a name under any separator**: `deny_headers = ["X-Debug"]` now also refuses `X_Debug`, `X.Debug` and `X~Debug`. The underscore and other separator spellings of `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto` and `X-Real-IP` are dropped from every forwarded request, a trusted proxy's included.
- **`deny_cookies` and virtual-patch `query` and `cookies` rules also match the names PHP files under the same key** (`?id[]=`, `?+id=`, `XDEBUG.SESSION`, `%20CacheWarmer`), which only adds blocks. The shipped `examples/virtual-patch.toml` adds `wordpress-rest-route-id-param-override`, which refuses any request with both a `rest_route` and an `id` query parameter, a plugin route that takes `id` through `?rest_route=` included.
- **A cache hit carries the origin's headers, its `Date` and `Cache-Control` included** (it carried `public, max-age=<entry lifetime>`, which it still carries when the origin sent none). A response whose origin headers to keep come to more than 32 KiB is streamed through, not stored (`BYPASS`, counted in `zion_cache_too_large`), and an entry's headers now count toward `cache_max_memory_mb`, so a budget holds fewer entries with large headers.
- **The cache reads every `Cache-Control` line as one list**: a lifetime given twice with different values is not stored, a `stale-while-revalidate` given twice with different values gives no window, and the opt-in for a response to a request with `Authorization` needs a whole `public`, `s-maxage` or `must-revalidate` directive.
- **Cache revalidation changes**: a `304` that sets a cookie no longer renews the entry; a `304` to a request with `Authorization` renews it only with its own opt-in, so a bearer-token API whose `304`s carry no `Cache-Control` is revalidated at the origin on every request once the entry expires; a `Range` request that revalidates a stale entry gets the whole object. An answer the cache gives one client alone says `private`, carries the 304's `Set-Cookie`, and drops `*-Cache-Control`, `Surrogate-Control`, `Edge-Control` and `X-Accel-Expires`.
- **A response that varies on `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host`, `Forwarded` or `Via` is no longer cached**, an entry whose `Vary` names a header zion asserts (`X-Auth-Subject`, `X-Client-TLS-JA4`) is not served stale-while-revalidate, and a background refresh the origin refuses (a `401` or `403`, for example) ends the entry's window.
- **Without `--features http3` (the shipped builds), the origin's `Alt-Svc` is removed from every HTTPS answer**, and a compressed answer no longer carries the origin's `Content-Digest`, `Content-MD5` and `Repr-Digest`.

### Fixed

- **A `ktls` build on a kernel without kernel TLS serves HTTPS on userspace TLS instead of closing every connection** (`--features ktls`, Linux). Every HTTPS connection was handshaken for the kTLS upgrade and closed when the upgrade failed; on a kernel without the `tls` module it always fails (`failed to enable TLS ULP ... os error 2`), so such a build answered no HTTPS request, and the coverage workflow failed on runners without the module (master c732f21, c76e014, 7482a11). The kernel is probed once at boot, as before, and its answer now decides each connection before the handshake: when the kernel does not advertise kTLS, zion logs one warning at boot and serves every connection on userspace TLS without attempting the upgrade. When the kernel does advertise kTLS and one connection's upgrade still fails, that connection is still closed, since the upgrade consumes the stream. Behaviour change: none for builds without `ktls`, which include the release binaries. Tested with the real binary on Linux, the kernel's answer forced off by a debug-build-only override (`ZION_TEST_KTLS_UNSUPPORTED=1`, ignored by release builds), and break-tested.
- **The shipped WordPress rules also refuse CVE-2017-1001000 through `?rest_route=`** (security). `wordpress-rest-posts-id-param-override` matched only a path under `/wp-json/wp/v2/posts/`, but WordPress serves the REST route named by the `rest_route` query variable from any path that reaches `index.php`, so `PUT /?rest_route=/wp/v2/posts/1&id=1z` got through zion to the vulnerable permission check of WordPress 4.7.1. `examples/virtual-patch.toml` now also has `wordpress-rest-route-id-param-override`, which refuses a request that carries both a `rest_route` and an `id` query parameter, on any path and any method. The engine cannot compare the start of a value, so the rule does not look at which route `rest_route` names: a plugin route that takes an `id` query parameter through `?rest_route=` is refused too. An `id` in a JSON or form body, which WordPress reads before the query string, stays out of reach of both rules, since the engine does not read bodies (measured in the lab with one-off probes: both get through), and `docs/security/cve-coverage.md` now says so. Tested in a unit test on the shipped pack (five spellings refused, three look-alikes not) and against the real binary with the shipped pack (three spellings get `403`, `rest_route` without `id` is forwarded), and in the lab against WordPress 4.7.1 and 4.7.2 with a new probe and a new benign step (all four WordPress probes `covered`, all six benign steps `ok`, on a debug build); break-tested (without the rule the unit and binary tests fail and the new lab probe is `bypass`).
- **Spaces or tabs around a header value sent over HTTP/2 or HTTP/3 no longer hide it from a virtual-patch rule** (security). A rule's `content_types` compared the start of the raw value, and `headers` `equals` the whole raw value. httparse drops the whitespace around an HTTP/1.1 field value, but h2 and h3 keep it, zion forwards the value as it came, and an HTTP/1.1 upstream drops it: `content-type: \tmultipart/form-data; boundary=B` over HTTP/2 matched no `content_types = ["multipart/form-data"]` rule and reached the upstream as a multipart body. `content_types`, `equals` and `contains` now compare the value without the spaces and tabs around it. Tested in a unit test and against the real binary over HTTP/2 with a hyper client (curl drops the whitespace itself): a leading tab and a leading space in `Content-Type`, a leading tab and a trailing space in a header an `equals` rule names, each next to its control; break-tested (comparing the raw value again, all 4 reached the origin with the whitespace still in the value). HTTP/3 goes through the same check and was not tested on its own.
- **`deny_cookies` and a virtual-patch `cookies` rule also refuse a cookie name that a PHP before 7.2.34, 7.3.23 and 7.4.11 decodes to a denied one** (security). Those versions (the PHP 7.0 of the lab's WordPress image among them) url-decode a cookie name and then file it under its key, so `%20CacheWarmer` and `CacheWarmer%00x` are `$_COOKIE['CacheWarmer']` to them, and `XDEBUG%2ESESSION` and `XDEBUG+SESSION` are `$_COOKIE['XDEBUG_SESSION']`. `deny_cookies` compared the percent-decoded name only as it was, and a virtual-patch `cookies` rule did not decode the name at all (`wp%5Fevil` got past a rule for `wp_evil`). Both now go through one check that compares the name as sent, percent-decoded, and as the PHP key of the name as sent and url-decoded; a name with no `%` or `+` in it is never decoded. Tested in unit tests and a proptest (any percent-encoding of a denied name is refused), and against the real binary (6 such cookies refused, 3 look-alikes in one field forwarded); break-tested three ways (without the url-decoded key comparison 4 of the 6 reached the origin, with the previous `deny_cookies` check 5 of 6, with no decoding, as the previous virtual-patch check, all 6).
- **No underscore, dotted or other separator spelling of a header only zion may set reaches the upstream as that header** (security). The scrub of the reserved headers (`X-Client-Cert-Fingerprint`, `X-Client-Cert-DN`, `X-Client-TLS-JA4`, `X-Client-TLS-Allowlisted`, `X-Auth-Subject`, `X-Auth-Email`, `X-Zion-Mesh-Score`, and the trusted-proxy ones from `X-Original-URL` to `X-Original-Host`) compared names exactly, so `X_Client_Cert_Fingerprint` went through every listener unchanged. An upstream that names headers the CGI way (RFC 3875, as WSGI and Rack do) reads both spellings as `HTTP_X_CLIENT_CERT_FINGERPRINT`: with `client_auth = "optional"`, a client with no certificate made Python's `wsgiref` read a forged mTLS fingerprint. The forwarding headers zion sets itself had the same gap: `X_Real_IP: 203.0.113.66` reached `wsgiref` as `HTTP_X_REAL_IP = 203.0.113.66,127.0.0.1`, the client's claim first. A reserved header is now dropped under any case and with `_` for any `-`, and the underscore spellings of `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto` and `X-Real-IP` are dropped from every request zion forwards, a trusted proxy's included (zion sets its own dashed ones, `X-Forwarded-For` as `xff_mode` says). Tested in unit tests (every table entry under case and underscore spellings, a proptest over random spellings, look-alike names kept) and against the real binary over HTTPS, with a recording origin (none of 19 underscore spellings arrives, and the dashed control is scrubbed) and with `wsgiref` as the upstream; break-tested twice (an exact-name scrub lets 15 of the 19 through and `wsgiref` reads the forged fingerprint; without the forwarding drop the other 4 arrive and `HTTP_X_REAL_IP` starts with the forged address). PHP also turns `.` into `_` when it files a header (`HTTP_` and the name), so `X.Client.Cert.Fingerprint` and `X.Real.IP` reached PHP's built-in server as the headers zion owns, and of two copies it keeps the last: on PHP 7.0.15's `php -S`, `X-Real-IP: zion` then `X.Real.IP: forged` gives `HTTP_X_REAL_IP=forged`. A reserved or forwarding header is now dropped with any byte that is neither a letter nor a digit for any `-` (`_`, `.`, and also `~`, `+` and the other bytes a header name may hold, which PHP keeps as written but which have no use but to pass for the header; a name cannot hold a space). `deny_headers` and `strip_headers` compare names the same way: behaviour change, `deny_headers = ["X-Debug"]` now also refuses `X.Debug` and `X~Debug`. Tested in unit tests and proptests (every separator spelling of every table entry and forwarding header, look-alike names that differ in a letter, digit or length kept) and against the real binary over HTTP/1.1 and HTTP/2, with a recording origin read the way PHP's built-in server reads it; break-tested (with `_` as the only other separator the dotted spellings reach the origin and PHP would read `HTTP_X_REAL_IP`, `HTTP_X_FORWARDED_PROTO`, `HTTP_X_FORWARDED_HOST`, `HTTP_X_CLIENT_CERT_FINGERPRINT`, `HTTP_X_AUTH_SUBJECT` and `HTTP_X_ORIGINAL_URL` as `forged-by-client`, and `deny_headers` forwards `X.Debug` and `X~Debug`).
- **A byte outside ASCII elsewhere in a `Cookie` or `Content-Type` field no longer hides a denied cookie or content type** (security). `deny_cookies`, and a virtual-patch rule's `cookies` and `content_types`, read the field with `to_str()`, which fails on the obs-text bytes (0x80 to 0xFF) that hyper and h2 accept; the check then skipped the field, so `Cookie: a=\x80; CacheWarmer=...` reached the upstream with the denied cookie in it, over HTTP/1.1 and HTTP/2. The fields are now read as bytes, and such a byte only belongs to its own cookie. Tested in unit tests and a proptest (a byte from 0x80 to 0xFF anywhere in another cookie never changes the verdict), and against the real binary: `deny_cookies` over HTTP/1.1 and HTTP/2, and a virtual-patch `cookies` and `content_types` rule over HTTP/1.1, each next to its ASCII control; break-tested (with `to_str()` back, all 4 high-byte requests reached the origin).
- **A virtual-patch `query` or `cookies` rule, and `deny_cookies`, also match the names PHP files under the same key** (security). PHP drops the leading spaces of a request variable's name, turns ` ` and `.` into `_`, reads `name[...]` as the array `name` (an unclosed `[` becomes `_`), and stops at a NUL, so `?+id=1z`, `?%20id=1z`, `?id[]=1z` and `?id%00x=1z` are all `$_GET['id']`. The shipped rule `wordpress-rest-posts-id-param-override` (CVE-2017-1001000) matched only `id` and its percent-encodings and let all four through; likewise `deny_cookies = ["XDEBUG_SESSION"]` let `XDEBUG.SESSION=1` through. A name now also matches when PHP files it under the same key as the rule's name, which only adds blocks; the rules follow `main/php_variables.c` of PHP 8 (PHP 7 also keeps a ` `, `.` or `[` after an unclosed `[`, which the comparison covers too), read from the php-src sources, since no PHP runs in these tests. A rule name that names an array element (`name[x]`) matches that element and the ones inside it under the same rules, never the plain `name` or another element. A rule name that ends in an append index (`name[x][]`) matches every element PHP files in that array, since PHP gives an appended value the next integer key: `name[x][0]`, `name[x][1]`, `name[x][y]` and `name[x][ ]` as well as `name[x][]` (PHP 7.0.15's `parse_str` builds the same array for `[]`, `[0]`, `[ ]`, `[%09]`, `[%0B]` and `[%0C]`), and a request's `[]` matches a rule's integer index (`a[0]`, not `a[00]` or `a[x]`); before, the rule's `[]` was compared literally and `?name[%23post_render][0]=` got through. The docs no longer say PHP percent-decodes cookie names (it stopped in 7.2.34, 7.3.23 and 7.4.11); the percent-decoded comparison stays. Tested in unit tests for the key rules and both criteria, and against the real binary (the shipped pack answers `403` to the new spellings of `id`, and `deny_cookies` and a rule's `cookies` refuse `XDEBUG.SESSION`, `XDEBUG SESSION`, `XDEBUG[SESSION`, `wp.evil` and `wp_evil[x]`, while `XDEBUG-SESSION` is forwarded; a rule for `name[#post_render][]` refuses `?+name[%23post_render][]=` and forwards `?name=bob`, `?name[]=bob` and `?name[x]=bob`); break-tested (without the PHP key comparison every one of them gets through; comparing the keys alone, without the element, refuses the three plain requests).
- **A zero-length DATA frame no longer ends an HTTP/3 request body** (`--features http3`). RFC 9114 does not forbid an empty DATA frame and more DATA may follow one, but h3 0.0.8, the newest release, answers `recv_data` with the same `None` at such a frame as at the end of the stream ([hyperium/h3#372](https://github.com/hyperium/h3/issues/372), open; its fix, hyperium/h3#373, is neither merged nor released), and zion took that as the end of the body. Measured on the real binary before the fix, on streamed, WAF and `require_content_length` routes alike: a body without a `Content-Length` sent as DATA 500, 0, 500 went upstream as a complete 500-byte body; `content-length: 1000` with the same frames was taken as short and never reached the upstream whole; `content-length: 10` with DATA 10, 0, 990 went upstream as a whole 10-byte body and was answered `200`; and on a streamed route `content-length: 0` with DATA 0, 1000 went upstream as an empty request. The WAF, a buffer and the upstream request all read the body from the one task that reads the stream, so each saw the same cut body, and no upstream got the bytes after the empty frame. zion now asks h3 again before it takes a body as ended: at the end of the stream h3 answers `None` again at once, after an empty frame it reads on to the next one, so the body ends at 16 answers of `None` in a row and a run of up to 15 empty DATA frames is read through. Still open, measured: a 16th empty DATA frame in a row still ends the body there (`content-length: 10` with DATA 10, sixteen empty frames and 990 goes upstream as a whole 10-byte body, and a body without a length sent as DATA 500, sixteen empty frames and 500 as a whole 500-byte one), and since h3 answers a trailer section with the same `None`, DATA after one, an invalid frame sequence that RFC 9114 §4.1 makes a connection error (`H3_FRAME_UNEXPECTED`), is now read as more of the body (10 bytes, trailers and 10 more go upstream as a 20-byte body; with `content-length: 10` they are refused with `400`). Tested against the real binary on all three routes, with the frames sent together and, for the short sequences, 300 ms apart: a body with an empty frame inside, with and without a length, one with runs of 15 empty frames, one that ends with an empty frame, one declared `0` that sends one, and one with trailers after an empty frame each reach the upstream whole; DATA past the length after an empty frame or after a run of 15, and DATA after an empty frame on a body declared `0`, are refused with `400` and never taken whole. Break-tested: taking h3's first `None` as the end of the body again, the body without a length sent as DATA 500, 0, 500 goes upstream as a complete 500-byte body and the test fails.
- **In WAF shadow mode, a request body the streaming scan flags for a pattern reaches the upstream whole, and one past `max_body_mb` is refused with `413`** (security). On a route with `waf_shadow = true` and a `streaming = true` profile, a body the scan flagged before its end (an injection pattern in a later frame, or a body past the profile's `max_body_mb`) was logged and then forwarded as only the frames read before the flagged one; the rest was never read. With the client's `Content-Length` copied onto it, the upstream request ended short of that length; a body without a declared length went upstream as a complete, shorter one, and with the `Content-Length` zion now writes from the body it sends (the entry below) so would every such body: the upstream took a truncated upload as a complete request. Shadow mode blocks no pattern, so a body flagged for one now goes on whole: the frames read, the flagged one, then the rest as it arrives, with nothing more buffered, held to `max_body_mb` as it streams (past it the upstream request is cut and the client gets `413`); on a route that also sets `require_content_length`, it is read whole before it goes, held to the profile's `max_body_mb` too, where it had been held to the 10 MiB the body stage reads on a route without a cap of its own, so a flagged body over 10 MiB that the profile allowed was refused with `413`; the would-be block is logged and counted as before. A body flagged for its size is answered `413` and nothing is forwarded, as the buffered path answers it in shadow mode too. Tested end to end in a unit test (the real pipeline in front of an origin that reads each body by its framing): a pattern in the second of three frames, with and without a declared length, reaches the upstream byte for byte under its own length; a 1.5 MiB body on a 1 MiB profile gets `413` and nothing is forwarded; a pattern in the first frame of such a body gets `413` and the upstream never receives it whole; the enforcing route still refuses the pattern with `400` and forwards nothing; on a 12 MiB profile with `require_content_length`, a flagged 11 MiB body, with and without a declared length, reaches the upstream whole with its length, and a 13 MiB one gets `413` and is never forwarded. Break-tested: forwarding only what had been read, the upstream gets 65536 of the 131102 bytes sent, as a complete request with `content-length: 65536`; without the cap on the forwarded body, the 1.5 MiB body goes upstream whole with `200`; without the `413` for a size flag, the 1.5 MiB body is still refused but a request for it reaches the upstream; holding a flagged body under `require_content_length` to the 10 MiB default again, the 11 MiB body with a declared length gets `413` and nothing reaches the upstream.
- **The `Content-Length` zion sends upstream is always the length of the body it sends, so a pooled upstream connection can no longer be made to read the next request as a body** (security). zion forwarded the client's `Content-Length` lines as they were, and hyper writes a request's own lines while it frames the body by itself. Over HTTP/3 (`--features http3`), where h3 checks neither the header nor the DATA against it, a request to a WAF route that declared `content-length: 1000` and ended with no body went upstream with `content-length: 1000` and no body bytes, on a connection hyper then returned to its keep-alive pool: an upstream that answers before it reads the body (nginx `discard_body`, Node, h11) read the next request on that connection, possibly another client's, as the missing 1000 bytes (request smuggling from zion into the upstream). The failover between several upstreams, which also reads the body first, copied the client's lines onto each attempt the same way. A body longer than its declared length (`10` declared, 1000 sent) was cut at 10 bytes and taken upstream as a complete body on a streamed or WAF route, and sent whole under a rewritten length on a `require_content_length` route. On a streamed route that held even when the declared 10 bytes came in a DATA frame of their own and the rest after them, and `content-length: 0` with DATA after it went upstream as an empty request: the upstream request reads a body no further than its declared length, so what came after was never seen. Over HTTP/2, h2 checks only the first `content-length` line against the DATA frames, so a second line with another value (`0` then `1000` on a request that ended with its headers) reached the upstream as written, and repeated equal lines went upstream repeated, from the TLS listener and from the plaintext one, which speaks h2c and forwards an ACME challenge it does not hold. Now every forwarded request (single and failover routes, the cache, the WebSocket handshake) gets its `Content-Length` from the body that goes, on one line: `0` for an empty body the client declared a length for, the length of a body zion read, the client's single valid value for a streamed body (which hyper holds the body to), and none otherwise. An HTTP/2 request (on either listener) or an HTTP/3 request whose `content-length` lines do not declare one valid length is refused with `400` before routing (RFC 9113 §8.1.1, RFC 9114 §4.1.2); over HTTP/2 a first line that is not a number is refused by h2 itself, which resets the stream (`PROTOCOL_ERROR`) and sends no status. The HTTP/3 listener holds a body to its declared length: one that ends short or runs past it, in the DATA frame that completes the length or a later one, never reaches the upstream as a whole body. A route that reads the body first (a WAF, `require_content_length`) refuses it with `400` and forwards nothing; a streamed route aborts the upstream request and answers `400`, unless the upstream answered before it read the body, in which case the client gets that response, status included. The DATA that completes the length is held back until the stream shows whether more follows, and a body declared `0` is read to its end before the request goes on. DATA after a zero-length DATA frame, which h3 0.0.8 reports as the end of the body, is the entry above. Measured on the real binary before the fix: the upstream drained the next request's `POST /waf/y` line as the first request's body, the too-long body arrived as described above, and the HTTP/2 lines `0` then `1000` were forwarded and answered `200`, on the TLS listener and over h2c on the plaintext one. Tested against the real binary over HTTP/3 (the reproduction, kept as a regression test: refused, and the next request reaches the upstream whole; on streamed, WAF and `require_content_length` routes alike, a body that ends with its headers or after 5 of 10 bytes, one that runs past its length in the same DATA frame or 300 ms after the declared bytes, `0` declared with 1000 bytes, and disagreeing lines are each refused with `400` and never taken whole, while a body of its declared length goes through whole in one DATA frame or two; a body past its length on a stream the client keeps open is refused, nothing panics, and zion serves the next request) and over HTTP/2 in the conformance suite (disagreeing lines refused and never forwarded, on the TLS listener and in h2c on the plaintext one; a first line of `five` or `5, 5` reset by h2 and never forwarded; `5`, and `5` and `5`, each forwarded as one `content-length: 5`), and in unit tests. Break-tested layer by layer: with all three changes off the reproduction's desync comes back; without the HTTP/3 check its three tests fail (the re-framing alone already keeps the next request in sync); without the HTTP/2 check the conformance case gets `200`, and without it on the plaintext listener the h2c case does; without the re-framing its unit tests and the repeated-length conformance case fail; without holding back the DATA that completes the length, the streamed route takes the declared 10 bytes as the whole body; without reading a body declared `0` to its end, `0` with 1000 bytes reaches the upstream as an empty request; with h3's `stop_sending` called on a stream whose next read is in flight, h3-quinn panics (`Option::unwrap()` on `None`; the release profile sets `panic = "abort"`) and the streamed route answers `502`, so the stream is dropped instead and quinn sends STOP_SENDING.
- **The WAF multipart gate refuses a body whose boundary, media type or part headers PHP, Werkzeug or Django read differently, in the shapes listed here** (security). After the multipart fix below, a backend could still read another boundary or another field than the gate, so a hidden field or file part skipped `deny_field_names` and `max_file_parts`. (1) The boundary: Werkzeug and Django take an RFC 2231 `boundary*=` over `boundary=`, Werkzeug reads an unquoted boundary only up to the first byte that is not a token character (`B` from `boundary=B/C`), and PHP takes the first `boundary` substring anywhere in the value and keeps a space after the `=`. (2) The media type: with a tab before the `;` (`multipart/form-data<TAB>; boundary=B`), a space or tab before the media type, or a `,` after it, the gate took the body for another multipart type and skipped the field-name rules on a profile with `deny_unknown_content_types = false`, while Werkzeug and Django (PHP for the `,`) parse it as form data. (3) In a part, `filename*=` (RFC 2231) did not count as a file, and a `name*=` or a second `name=` was not read, while Werkzeug and Django take them as the file name and the field name. (4) With two `Content-Disposition` headers in a part the gate read the last, PHP and Werkzeug the first. (5) A part header line that starts with a space or a tab (obs-fold): Werkzeug and PHP join it to the header above and read a second `name` or a `filename` from it, while the gate read it as a header of its own. (6) A VT, a form feed or a Unicode space (Django strips what Python's `str.strip()` strips, PHP what C `isspace` does) before a parameter name or around a value, or a VT before a header name: Django or PHP read the `name` or `filename` behind it, the gate did not. (7) A quoted string that the backends end at different bytes: Werkzeug reads a quoted value only right after `key=`, so a quote after a space, after a non-token key, in the middle of a value, a second time in a parameter or in the disposition type made it take a `;` inside the quotes as the end of the parameter, and `\\"` ends the string for Werkzeug but is an escaped quote for Django and PHP. Measured on a profile with `deny_field_names = ["PHP_SESSION_UPLOAD_PROGRESS"]` and `max_file_parts = 0`: for (1) to (4), 29 bodies hiding that field or a file part were allowed; Werkzeug 3.1.9 or Django 5.1.15 found the hidden part in 22 of them, 6 are PHP shapes read from php-src (not run), and one is a `multipart/mixed` value whose `boundary*` Werkzeug and Django read as its boundary. For (5) to (7), on the same deny list: of the 23 bodies the new unit tests refuse, Werkzeug 3.1.9 or Django 5.1.15 read the hidden field or file in 21, one is a PHP fold read from php-src `main/rfc1867.c` (not run), and in one, an unterminated quote, Werkzeug reads a field where Django reads a file. The gate now refuses a `boundary` in an RFC 2231 form, an unquoted boundary that is not a token (unless it starts with a byte that is not a token character and has no `,`, see below), a space or tab right after the `=`, and a value where PHP would find `boundary` elsewhere first (`malformed multipart boundary`); applies the field-name rules to every media type a backend reads as `multipart/form-data`; refuses a second `Content-Disposition` in a part, a second `name` and a `name*` (`repeated content-disposition in a multipart part`, `repeated multipart field name`, `multipart field name in an extended parameter`); refuses a part header line that starts with whitespace (`folded or indented multipart part header`) and a quote anywhere but as the whole value of a `token="..."` parameter, an unterminated one and `\\"` (`malformed quoted string in a multipart part header`); trims the whitespace Django and PHP strip from parameter names and values; matches `deny_field_names` on the name with its backslash escapes removed (Werkzeug drops a backslash before any byte); and counts a `filename*` as a file. The value is split on `;` outside quoted strings, as the three backends split it, so a browser upload whose quoted file name contains `; name=` or `; name*=` passes and is read as its real field. An unquoted boundary that starts with a byte Werkzeug does not take as a token character, such as `===<millis>===` from codejava.net's `MultipartUtility`, passes: Werkzeug reads no boundary from it and parses no form, Django and PHP read the whole value. A quoted boundary (`boundary="a/b"`) passes, and so do the boundaries of Chrome, Firefox, curl, Python `requests`, Go and .NET (which quotes it and sends `filename*` next to `filename`). Still open, documented in `docs/config/waf.md`: a field name in a malformed parameter value that a backend reads another way (Werkzeug ignores bytes after a closing quote, `name="x"y`; PHP strips single quotes). Unit-tested on the bodies above, the quoted forms, the real client boundaries and the browser file names, all break-tested: each of the 14 rules of the first change and each of the 11 of the second (folding, the wider trim of names and of values, the quote-aware split, the `token="` rule, the second quote, the quote in the disposition type, `\\"`, the unterminated quote, the escape-aware match, and the `===` boundary) reverted on its own fails its test. Checked on the real binary too, in front of gunicorn 23.0.0 and Werkzeug 3.1.9: a tab before the `;`, `boundary=B; boundary*=C`, an unquoted `boundary=B/C`, a `name*`, a `filename*`, two `Content-Disposition` headers, a folded `name` and a folded `filename`, a VT before a `name` and before a header, a space before a quoted `filename`, and an escaped name each get a `400`, while a form under a quoted `boundary="B/C"` or under `boundary====1732530000000===`, a `curl -F` upload and an upload whose file name is `a; name=x.txt` reach the app.
- **A WAF route refuses a request body that comes with more than one `Content-Type` line** (security). The WAF gates read the first `Content-Type` and zion forwards every line, while gunicorn 23 hands the app the last. Measured with gunicorn 23.0.0 and Werkzeug 3.1.9: `Content-Type: multipart/form-data; boundary=Z` then `Content-Type: multipart/form-data; boundary=B`, on a body that is one part under `Z` and carries `PHP_SESSION_UPLOAD_PROGRESS` under `B`, reached the app as that field, while zion read one part under `Z` and allowed it. `Content-Type` is a singleton field (RFC 9110), so a WAF route now answers `400` (`repeated content-type header`) to a body with two lines, in either order and with the same value twice; a request without a body is not affected. Tested in-process through the HTTPS pipeline, with the body under `Z` alone (allowed) and under `B` alone (refused) as the controls, and break-tested: without the check the two-line request reaches the upstream with a `200`. Checked on the real binary too, in front of gunicorn 23.0.0 and Werkzeug 3.1.9: the two-line request gets a `400`, and the same body with only the `Z` line reaches the app as the one field `a`.
- **A route with `content_types` refuses a request body that comes with more than one `Content-Type` line** (security). The route check (#693) read the first line, zion forwards every line, and gunicorn 23 hands the app the last. Measured on the real binary in front of gunicorn 23.0.0 and Werkzeug 3.1.9, on a route with `content_types = ["application/json"]` and no WAF: `Content-Type: application/json` then `Content-Type: multipart/form-data; boundary=B`, on a multipart body, got a `200` and the app read the multipart form, while the multipart line alone got a `415`. The route now answers `415` to a body with more than one line, in either order and with the same type twice, as a WAF route answers `400` since the fix above; a request without a body is not affected. Tested in a unit test and in-process through the HTTPS pipeline, with each line on its own as the controls, and break-tested: with the check reading the first line again, both fail and the two-line request reaches the upstream with a `200`. Checked on the real binary too: the JSON-then-multipart, multipart-then-JSON and JSON-twice requests get a `415`, a JSON body under one JSON line still reaches the app, and so does a bodyless request with two lines.
- **The plaintext `:80` ACME-challenge fallback forwards only a bodyless `GET` or `HEAD`, and only to a route that has nothing for it to skip** (security). A `/.well-known/acme-challenge/*` request that matched no token of zion's own ACME client went to the route's upstream outside the HTTPS pipeline, and the check of which routes may take that shortcut looked only at `auth_profile`, `internal_only` and `mode = "static"`. A route with a WAF profile, restrictions (`methods`, `content_types`, `deny_paths`) or a bulkhead was reached without them, and so were the global method whitelist, the body caps and the virtual patches. Measured with the shipped `examples/multi-site.toml` api route (`waf_profile = "strict"`) plus `methods = ["GET", "POST"]` and `max_body_mb = 1`: Log4Shell and SQLi in the query, a `text/plain` SQLi body, a 2 MiB JSON body, a `DELETE` and a `TRACE` were each refused on `:443` (400, 400, 400, 413, 405, 405) and each reached the upstream with a `200` on `:80`; the path stayed under `/.well-known/acme-challenge/`. Now the shortcut takes only a `GET` with no body, which is what an HTTP-01 validation is (RFC 8555 §8.3), or a `HEAD` with no body, runs the `[virtual_patch]` rules, and serves only a route without auth, `internal_only`, static mode, a WAF (`waf_profile` or `waf = true`), restrictions, or an upstream `max_in_flight` or `circuit_breaker`. Anything else is redirected to HTTPS, where every gate applies; a body cap or `require_content_length` does not rule a route out, as the shortcut takes no body. This completes the earlier fix that kept auth-protected routes out of the fallback. Tested in-process on the real `:80` handler against the HTTPS pipeline as control: the six requests above; a `GET` and a `HEAD` forwarded; `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` and `TRACE`, and a `GET` or `HEAD` with a body (with a `Content-Length`, or of unknown length), redirected; a virtual patch; and `methods`, `content_types`, `deny_paths`, `waf = true`, `waf_profile`, `max_in_flight` and `circuit_breaker`, each next to a route without it. A routing unit test also covers `content_types` and `waf_profile`. All break-tested: each of the six parts of the fix reverted on its own fails its test, and with the whole fix reverted the ported reproduction lists all six requests reaching the upstream again; the `PATCH`, `HEAD`-with-a-body, unknown-length, `content_types` and `waf_profile` cases each fail when the check they pin is loosened (a body judged by `Content-Length`, a method denylist without `PATCH`, a `HEAD` forwarded with its body, restrictions or the WAF not checked). Checked on the real binary too: a Log4Shell query on a WAF route and a `POST` on an open route reached the upstream from `:80` before the fix and get a `301` after it, while a plain challenge `GET` on the open route is still forwarded.
- **The plaintext `:80` ACME-challenge fallback forwards only a request with a `Host` the HTTPS listener accepts** (security). The HTTPS listener answers `400` to an HTTP/1.1 request without exactly one valid `Host` (RFC 9112 §3.2) before routing it. The `:80` fallback never ran that check: it routed such a request on the first `Host` line or on no host at all, and sent the client's value upstream in `X-Forwarded-Host`. Measured on the real binary with a challenge `GET` on an open route: no `Host`, two `Host` lines, `Host: x@localhost` and `Host: exa mple.com` each got a `400` on `:443` and reached the upstream with a `200` on `:80` (with `X-Forwarded-Host: x@localhost` for the third). Such a request is now redirected to HTTPS, like every other request the shortcut does not take; an HTTP/1.0 request without `Host` is still forwarded, as the HTTPS listener serves it. Tested in-process on the `:80` handler, with one valid `Host` and HTTP/1.0 without one as the controls, and break-tested: without the check all four requests reach the upstream with a `200`. Three existing `:80` fallback tests sent no `Host`; they now send one, and the one that pins the path check still fails when that check is removed. Checked on the real binary too: the four requests get a `301` on `:80`, and a challenge `GET` with one valid `Host` is still forwarded.
- **The WAF refuses a multipart body that a common backend would split into parts the gate never read** (security). The multipart structure gate (#694) split parts only on a CRLF before `--boundary` and stopped reading at the first `--boundary--`, while PHP, Werkzeug and Django parse more leniently: PHP and Django read parts after the close delimiter (Django even from an epilogue with no delimiter in it), PHP, Werkzeug and Django split on a bare LF before `--boundary`, Werkzeug and Django on a bare CR, Django on `--boundary` anywhere, and Werkzeug ends a part's headers at `\n\n` or `\r\r`. A part hidden that way skipped `deny_field_names`, `max_file_parts` and the other part limits; the signature scan still covered its bytes. Measured on a profile with `deny_field_names = ["PHP_SESSION_UPLOAD_PROGRESS"]` and `max_file_parts = 0`: eight bodies hiding that field or a file part were allowed, and Werkzeug 3.1.9 and Django 5.1.15 found the hidden parts in the same bytes (PHP's parser was read from its source, not run). The gate now refuses `--boundary` anywhere but at the start and right after the CRLF that ends a part (`ambiguous multipart delimiter`), anything but spaces, tabs, CR and LF after the close delimiter (`data after the multipart close delimiter`), and a CR or LF outside a CRLF in a part's headers (`bare line break in multipart part headers`). Bodies from `curl -F` and Python `requests` end in `--boundary--` and one CRLF, which passes. The streaming and the whole-body WAF run the same gate on the reassembled body, and the `waf_stream_vs_whole` fuzz target now feeds multipart bodies too (1,075,971 runs in 60 s, no disagreement). Unit-tested on the eight bodies, the allowed endings, a stream-versus-whole check and a property test (whatever stray delimiter, line break or byte goes into a well-formed body, an allowed result has every `--boundary` at the start or right after a CRLF, and only whitespace after the close delimiter), all break-tested: each of the three rules reverted on its own fails its tests. Checked on the real binary too: a bare-LF delimiter, an epilogue and a bare-LF header end reached the upstream before the fix and get a `400` after it, while a `curl -F` upload still passes.
- **A request whose authority names a host that is not a host name, such as `admin.example,x`, gets a `400`, so it can no longer reach an `internal_only` host through the shared routes** (security). The parser in the entry below checked a port, but took any other host text whole, and the HTTP/1.1 `Host` check let a `,`, a `;` and a tab through. Such a text was routed by its whole bytes, which no exact host group matches, so the request got the shared routes, or a `*.suffix` wildcard the text ends with (`admin.example.com,x.example.com`), while the upstream was told it in `X-Forwarded-Host`, and as `Host` with `preserve_host`. An upstream can read that header as a list: Express 5 keeps the part before the first `,` (`req.host`, and so `req.hostname`, read from `X-Forwarded-Host` when it trusts the proxy). So `Host: admin.example,x` from a non-internal client, as an HTTP/2 or HTTP/3 `:authority`, in an absolute-form target or on the `:80` ACME fallback, was decided as a shared route and served as the protected host. A host is now a DNS-style name or an IPv4 address (ASCII letters, digits, `-`, `.` and `_`) or an IPv6 address in brackets, and an authority with any other byte in its host (a `,`, a `;`, a `%`, a space or a tab, brackets around something that is not an IPv6 address) is refused with `400` before routing, as the target or as a `Host`, on the HTTPS listener and on the `:80` handler. Tested in-process (11 target and `Host` combinations against a shared route, a `*.example.com` wildcard and two `internal_only` hosts on one `preserve_host` backend, 3 rows on the `:80` fallback, 13 rows in the authority table, 14 in the normalization table, `hosts` and `health_host` entries) and on the real binary (HTTP/1.1 `Host` and absolute-form on the TLS listener, HTTP/2 `:authority` and `host` over h2c on `:80`, an HTTP/3 `:authority`). Break-tested: with the host check removed, `Host: admin.example,x` gets `200` from the shared route (the upstream is told `admin.example,x`), the `:80` fallback forwards `Host: app.example,x` (`200`), the TLS listener answers `Host: a.example,x` with `200`, h2c answers `:authority localhost,x` without a `400`, HTTP/3 answers `https://localhost,x/` with `200`, and `hosts` and `health_host` entries with a `,` are accepted; with the IPv6 check inside brackets removed, `Host: [admin.example]` reaches the backend.
- **A request whose authority has a port that is not a port number gets a `400`, so `admin.example:x` can no longer reach an `internal_only` host through the shared routes or poison the response cache** (security). The one-authority check below compared ports through `http`'s `Authority::port_u16`, which gives no port (so the scheme's default) for `a.example:x` and 443 for `a.example:+443`, while host routing stripped a port only when it was non-empty and all digits. A request whose target was `https://admin.example:/p`, `https://admin.example:x/p` or `https://admin.example:+443/p` and whose `Host` was `admin.example` passed the check, was routed by the whole text, which no host group or wildcard matches, and got the shared routes, while the upstream was told `Host: admin.example`: with a shared catch-all and an `internal_only` host on one `preserve_host` backend, the protected host answered a non-internal client. So did an origin-form `Host: admin.example:x`, and an HTTP/2 or HTTP/3 `:authority` alone: nginx's host parsing cuts at the first `:`, and Go's `ServeMux` serves `admin.example:x`, `admin.example:` and `admin.example:+443` as `admin.example` (checked with Go 1.27.4). With the target `www.victim.example` and `Host: www.victim.example:x`, an origin that answers from `X-Forwarded-Host` had that answer cached under the victim's key. One parser (`security::split_authority`) now reads every authority, for routing and for the check: a host, then nothing or `:` and a port of ASCII digits up to 65535. An empty port is the scheme's default (RFC 3986 §6.2.3), so `admin.example:` is routed, checked and cache-keyed as `admin.example`. Anything else (a non-numeric, signed or out-of-range port, a second `:`, a bare IPv6 literal, text after `]`, userinfo, a `Host` that is not visible ASCII) is refused with `400` before routing, as the target or as a `Host`, with or without the other, on the HTTPS listener over HTTP/1.1, HTTP/2 and HTTP/3 and on the `:80` handler. Over HTTP/2 and HTTP/3 an `:authority` that the `http` crate does not parse at all (a second `:` outside brackets, as in `a.example:1:2` or `::1`) never reaches zion: `h2` resets the stream with `PROTOCOL_ERROR` and `h3` stops it with `H3_MESSAGE_ERROR`; the same text in an HTTP/2 `host` field reaches zion and gets the `400`. A `hosts` entry and an `[upstream.x] health_host` go through the same parser, so one with a port that is not a port or a bare IPv6 literal (`::1`), and a `hosts` entry with an empty port (`api.example.com:`), is now a config error (see the upgrade notes). `zion top` sent its URL's host as the `Host` without brackets (`Host: ::1`), which this check refuses: it now sends the URL's authority (`Host: [::1]:8080`), so the command the boot banner prints for an IPv6 `listen_http` gets the snapshot. Tested in-process against the `:80` handler, for four URL shapes (IPv6 and IPv4, with and without a port), and break-tested: with the old `Host`, `http://[::1]:8080/_zion/snapshot.json` gets `400`. On the real binary with `listen_http = "[::]:PORT"`, `Host: ::1` gets `400` and `Host: [::1]:PORT` gets `200`. Tested in-process (13 target and `Host` combinations against a shared catch-all and an `internal_only` host on one `preserve_host` backend, the cache-poisoning reproduction with `Host: www.victim.example:x`, the `:80` fallback, 26 new rows in the authority table, 8 in the normalization table, 3 `hosts` entries) and on the real binary (HTTP/1.1 absolute-form and `Host` on the TLS listener, HTTP/2 `:authority` and `host` over h2c on `:80`, an HTTP/3 `:authority`). Break-tested per layer: with the old check, `https://admin.example:x/p` with `Host: admin.example` gets `200` from the protected host, the victim gets `O:www.victim.example:x` from the cache, the TLS listener and HTTP/3 answer `200` and h2c answers without a `400`; with the old normalization, `https://admin.example:/p` gets `200` from the protected host instead of `403`, and `api.example.com:` is accepted as a `hosts` entry.
- **A request whose `Host` names another host than its request target gets a `400`, so it can no longer reach an `internal_only` host or poison the response cache** (security). Routing, the route's policy (`internal_only`, auth, WAF) and the response-cache key went by the request target's authority (an HTTP/1.1 absolute-form target such as `GET http://a.example/p`, or the HTTP/2 `:authority`), while the upstream was told the client's `Host` header (in `X-Forwarded-Host`, and as `Host` with `preserve_host`). A client that sent both and made them differ had its request decided as one host and served as another: with two host-bound routes on one `preserve_host` backend, `GET http://public.example/p` with `Host: admin.example` reached the `internal_only` admin host from a non-internal client, and on a cached route an origin that answers from `X-Forwarded-Host` had its answer for the attacker's host stored under the victim's key and served to the victim. Such a request is now refused with `400` before routing, by a pre-routing gate after the method whitelist and by the same check on the `:80` handler (whose ACME fallback routes and forwards on its own), and so is a target authority with userinfo (`user@host`). Hosts compare case-insensitively and an absent port equals the scheme's default, so `GET http://A.example:80/p` with `Host: a.example` is still served. RFC 9113 §8.3.1 makes the HTTP/2 form malformed (HTTP/3 was not affected: the `h3` crate already resets a request stream whose `:authority` and `host` differ by a byte, as RFC 9114 §4.3.1 has it, before zion sees the request); for HTTP/1.1, refusing instead of answering from the target (which RFC 9112 §3.2.2 allows) keeps an authority the client wrote from reaching the upstream at all, so the smuggling corpus case that forwarded a foreign absolute-form target now expects the `400`. Tested in-process (the cache-poisoning and `internal_only` reproductions, the `:80` fallback, the gate order, a table of 22 target and `Host` pairs) and on the real binary (HTTP/1.1 absolute-form on the TLS listener, HTTP/2 `:authority` plus a `host` field over h2c on `:80`). Break-tested: with the gate disabled the victim gets `O:attacker.example` and the admin host answers `200`; with the `:80` check disabled its in-process test gets `200` and the h2c test a `301` instead of the `400`.
- **A crafted route-cache hash collision can no longer serve a path under another route's policy** (security). Each worker thread caches resolved routes in a 256-entry LRU whose slot is an unseeded 64-bit FNV hash of `(host, path)`, and a hit returned whatever route the slot held without comparing the request. FNV is public, so a colliding pair of paths can be computed offline: once the first path of a pair had been requested on a worker thread, the second was served under the first one's cached route, with its `internal_only`, `auth_profile`, WAF, restrictions and upstream. Each entry now keeps the `(host, path)` it was resolved for, in one allocation, and a hit compares it in full: a collision is a miss and the radix tree answers. A key over 512 bytes is not cached, which bounds what each thread's cache holds now that it stores keys. Measured with `cargo bench --bench route_cache`, which runs the real cache module (Apple M4, rustc 1.88.0, the bench profile: thin LTO and 16 codegen units where the release binary has fat LTO and one, two runs while another build was running): a hit costs 20.0 to 20.6 ns without host routing and 36.3 to 36.5 ns with it, a radix lookup in 17 routes 37.9 to 41.1 ns, and a miss (lookup, radix, insert with eviction) 137.9 to 148.8 ns. A one-off run of the master and fixed modules side by side, outside the tree, put the full-key compare at 0.8 to 2.9 ns more per hit without host routing, 6.0 to 7.8 ns more with it, and 24 to 28 ns more per miss. Tested with a colliding pair checked against the real hash, end to end through the pipeline and at the cache level. Break-tested: with the comparison removed, the `internal_only` path of the pair answers `502` (the public route's upstream) instead of `403`, and the cache returns the other path's value.
- **A response with `private`, `no-store` or `no-cache` on a later `Cache-Control` line is no longer stored in the shared cache** (security). hyper keeps each `Cache-Control` field line of an upstream response as its own value, and the cache read only the first: an origin that sent `Cache-Control: max-age=300` and then `Cache-Control: private` (what nginx sends for `expires 5m;` plus `add_header Cache-Control private;`) had its per-user page stored and served to the next user as a `HIT`, although RFC 9110 §5.3 makes the two lines one list. The cache and compression now read every line as one list, byte for byte (a line with a byte that is not ASCII used to count as no `Cache-Control` at all): storability, the freshness lifetime, `stale-while-revalidate`, `must-revalidate`, the opt-in for a response to a request with `Authorization`, the request's own `no-cache`, `no-store`, `max-age=0` and `only-if-cached`, and compression's `no-transform` and BREACH checks. `Pragma` is not read (RFC 9111 §5.4 deprecates it) and `Expires` is still not read for freshness. Behaviour change: the lifetime zion reads (`s-maxage`, else `max-age`) given twice with different values (`max-age=300` and `max-age=60`) makes the response stale, so it is not stored (RFC 9111 §4.2.1), `stale-while-revalidate` given twice with different values gives no window, and the RFC 9111 §3.5 opt-in for a response to a request with `Authorization` needs a whole `public`, `s-maxage` or `must-revalidate` directive (an extension whose name contains `public` no longer counts). Tested against the real binary and break-tested.
- **A cache hit carries the origin's response headers, as the miss did** (security). An answer from the cache was rebuilt from the status, `Content-Type`, `Content-Encoding`, `ETag` and `Last-Modified` alone: an uploaded SVG served on the miss with `Content-Disposition: attachment` and `Content-Security-Policy: sandbox` was served on every hit inline and unsandboxed, scripts included, in the site's origin (stored XSS), and `Vary`, `Link`, `Expires`, CORS headers and the origin's own `Cache-Control` were lost as well. An entry now keeps every end-to-end header of the response it stores and replays them on a hit, a ranged `206` or `416`, and the `STALE`, `STALE-WHILE-REVALIDATE` and `REVALIDATED` answers: a hit leaves with the headers of the miss, plus `Age` and `Accept-Ranges`. Not kept: hop-by-hop headers and the fields `Connection` names, `Content-Length`, `Content-Range`, `Age`, `Set-Cookie` (a response that sets one is still never stored) and the headers zion sets or removes on every response (`X-Zion-Cache`, `X-Request-ID`, `Alt-Svc`, `Server`, `Surrogate-Key`, the security headers). The origin's `Date` is kept, so that `Expires` minus `Date` stays the lifetime the origin gave and a downstream cache does not count the time spent in zion twice. A `304` from the origin brings its own `Date`, to its answer and to the entry it renews (a `304` without one leaves none). A `304` to a client's conditional request carries the stored `Cache-Control`, `Content-Location`, `Date`, `Expires` and `Vary` (RFC 9110 §15.4.5). A `Content-Type` or `Content-Encoding` sent on several lines is kept with the lines joined (a body coded `gzip` then `br` was served as `gzip`), and a `206` or `416` from the cache leaves out `Content-Digest` and `Content-MD5`, digests of the whole body (`Repr-Digest` stays). Behaviour change: a hit carries the origin's headers, its `Date` and `Cache-Control` included (it carried `public, max-age=<entry lifetime>`, which it still carries when the origin sent none), and a response whose origin headers to keep come to more than 32 KiB (each field counted as its name, its value and 32 bytes, `Content-Type`, `Content-Encoding`, `ETag` and `Last-Modified` included) is streamed through, not stored (`BYPASS`, counted in `zion_cache_too_large` when it could otherwise have been stored). Tested against the real binary and break-tested.
- **What an origin says about its own connection and its uncompressed bytes no longer reaches the client** (security). The upstream response scrub read only the first `Connection` line, as text, so a field named on a second line, or on a line with a byte that is not ASCII, reached the client on the miss, and would have been stored for every hit; every line now counts, read as bytes, and `Proxy-Authentication-Info`, meant for zion (RFC 9110 §11.7.3), is removed too. A compressed answer no longer carries the origin's `Content-Digest`, `Content-MD5` and `Repr-Digest`, digests of the uncompressed bytes that a client checking them rejects. Behaviour change: without `--features http3` (the shipped builds), the origin's `Alt-Svc` is removed from every answer the HTTPS listener sends (it reached the client on every answer from the origin but a cache hit), and with the feature zion's own replaces it, as before. A WebSocket upgrade, declined or not, now gets the same: no `Alt-Svc` without the feature, zion's own with it, the `101` included (a declined one passed the upstream's `Alt-Svc` in both builds). Tested against the real binary and in unit tests, and break-tested.
- **A `304` renews the shared entry only when it could have been stored itself, and a revalidation is conditional on zion's own validators alone** (security). Now that an entry keeps the origin's headers, a `304` from the origin updates them (RFC 9111 §4.3.4); and a stale entry is revalidated in the foreground with the client's own request, `Cookie` and `Authorization` included, so the `304` answers that client. It renews the entry, in the foreground or from a background refresh, only when it could have been stored as a `200` is: no `Set-Cookie`, no `private`, `no-store` or `no-cache`, and, after a request with `Authorization`, its own `public`, `s-maxage` or `must-revalidate` (the stored entry's does not count). Otherwise the entry is not renewed, and in the foreground the answer is for that client alone. A `304` kept from renewing it only by the 32 KiB header bound leaves it stale, and its answer is not marked `private`. The renewed lifetime now comes from the updated headers (a bare `304` renewed a `max-age=60` entry for the profile TTL), and the answer carries the 304's `Age`. A revalidation sends the stored `ETag` and `Last-Modified` and none of the client's `If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`, `If-Range` or `Range`: a client's `If-None-Match: *` reached the origin beside zion's `If-Modified-Since`, and for an entry with no `ETag` its `304` renewed, for every client, a version the origin had since replaced. A plain `GET` that waited on another request's revalidation no longer gets a `304` with no body. Behaviour change: a `304` that sets a cookie no longer renews the entry; a `304` to a request with `Authorization` renews it only with its own opt-in, so a bearer-token API whose `304`s carry no `Cache-Control` is revalidated at the origin on every request once the entry expires; and a `Range` request that revalidates a stale entry gets the whole object (the origin's `206` to it used to be passed on). Tested in-process against a live origin and break-tested.
- **An answer the cache gives one client alone says `private` and carries no CDN's own cache field** (security). When a `304` cannot renew the shared entry because it could not have been stored itself (it sets a cookie, says `private`, `no-store` or `no-cache`, lacks the opt-in after a request with `Authorization`, or arrives stale) or because its `Vary` is not the entry's, that client is answered `REVALIDATED` from the entry, with the 304's headers for that user. The answer went out with `public, max-age=<lifetime>`, for any shared cache downstream to keep, and without the 304's `Set-Cookie`, so a session cookie the origin rotated on the `304` never reached the client. Behaviour change: such an answer says `private`, followed only by the `no-store`, `no-cache`, `must-revalidate`, `no-transform` and `max-age` of the entry as the `304` updated it (the 304's `Cache-Control` when it sent one, else the stored one; never `public` or `s-maxage`); it carries the 304's `Set-Cookie`; and it drops the fields a CDN or cache in front of zion obeys in place of `Cache-Control` (RFC 9213 §2.2): any field whose name ends in `-Cache-Control` (`CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Vercel-CDN-Cache-Control`, `Akamai-Cache-Control` and any other CDN's), `Surrogate-Control`, `Edge-Control` and `X-Accel-Expires`. The entry keeps those fields, and a shared answer from it (a hit, a `REVALIDATED` that renewed it) still carries them. Tested in-process and in unit tests, and break-tested.
- **A stale-while-revalidate refresh no longer makes one user's answer the shared entry, and a refresh the origin refuses ends the window** (security). The background refresh left out `Authorization`, `Cookie` and `Proxy-Authorization` but sent what zion asserts about the client that triggered it (`X-Auth-Subject` and `X-Auth-Email` from the auth gate, the mesh score, `X-Client-Cert-*`, `X-Client-TLS-*`), and its answer was judged as one to an anonymous request: an origin that answered that user's refresh with a `200` without `public` had it stored as the shared entry. The refresh now leaves those headers out, and its answer needs the RFC 9111 §3.5 opt-in when the triggering request carried `Authorization`. Behaviour change: an entry whose `Vary` names one of those headers (`Vary: X-Auth-Subject`, `Vary: X-Client-TLS-JA4`) is not served stale-while-revalidate, since a refresh without the header would store another representation under that variant's key; it is revalidated in the foreground with the client's own request (or fetched again when it has no validator). Behaviour change: a refresh answered with something that can neither renew nor replace the entry (any status but `200`, `304`, a 5xx, `429` and `408`, such as the `401` or `403` of an origin that requires the headers above; a `304` that could not renew it, because it sets a cookie, says `private`, `no-store` or `no-cache`, lacks the opt-in, arrives stale or would take the entry's headers over the 32 KiB bound; a `200` that may not be stored or is over `max_object_mb`) ends the entry's window: the entry stays (an answer under another `Vary` removes it instead, see below, and so does a `200` whose `Surrogate-Key` tags the full tag index cannot take), and the next request revalidates it in the foreground with its own headers (or fetches it again when it has no validator). A renewal or a new `200` makes a new entry, with the window its response gives. Left in its window, it was served stale until the window closed, and every request after the previous refresh ended started another refused one. A refresh that cannot reach the origin, gets no answer in time or not the whole body, or gets a 5xx, `429` or `408` keeps the window, as before. Tested in-process against a live origin and break-tested.
- **A response that varies on a header zion writes for the origin is no longer cached, and a `304` under another `Vary` renews nothing** (security). A `Vary` on `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host`, `Forwarded` or `Via` was keyed on what the client sent, not on what zion sent the origin: every client that sends no `X-Real-IP`, every browser, was served the first one's variant as a `HIT`, its address included, and a client could pick a variant with a value the origin never received. `Vary: X-Forwarded-Proto` is still keyed, since zion sends `X-Forwarded-Proto: https` on every request it caches. A `304`, in the foreground or from a background refresh, whose `Vary` (its own, or the entry's when the `304` sends none) is not the one the entry was found under (a header more or less) no longer renews the entry: one user's `304` from an origin that had started to vary on `X-User`, on an entry filed under no `Vary`, would have renewed the entry every user is served, with that user's headers. The stale entry is removed instead, as it now is after such a refreshed `200` too (which was already not stored), so that the next request misses and its `200` is filed under the new `Vary`. The `Vary` is the one read when the request looked the entry up, not one another request filed meanwhile. Behaviour change: a response that varies on one of those five headers is no longer stored, and a stale entry is removed when a `304` to its revalidation, or the `200` of its background refresh, has another `Vary`. Tested in-process against a live origin and break-tested.
- **The origin is told the host a request is routed and cached on, and a target with userinfo is refused** (security). Routing and the cache key take the request's host from the request-target's authority when it has one (an absolute-form `GET http://shop.example/`, as RFC 9112 §3.2.2 has it, or an HTTP/2 or HTTP/3 `:authority`), but the origin was told the `Host` header's, in `X-Forwarded-Host` and, with `preserve_host`, as `Host`. `GET http://shop.example/` sent with `Host: evil.example` had the page the origin built for evil.example (an origin that builds its links from `X-Forwarded-Host`, or a multi-tenant one) stored under shop.example's key and served to every client of shop.example as a `HIT`; inside a stale-while-revalidate window the background refresh did the same without waiting for a miss. A request-target authority with userinfo is refused instead of told: routing finds no host in `GET http://shop.example@evil.example/` and routes it on the shared layer, and its authority as received tells the origin `shop.example@evil.example` (links built from it send browsers to evil.example) or, for `GET http://user:pass@shop.example/`, the password. 0.17.0 forwarded such an authority too when the request had no `Host` header (an HTTP/2 or HTTP/3 `:authority`, an HTTP/1.0 absolute-form target). RFC 9110 §4.2.4 has a recipient treat userinfo in an `http` or `https` URI as an error, and RFC 9113 §8.3.1 and RFC 9114 §4.3.1 forbid it in `:authority`. Behaviour change: on every request zion forwards, `X-Forwarded-Host` (and `Host` with `preserve_host`) is the request-target's authority when the target has one, else the `Host` header, as received (case and port kept), and never a value with an `@`, a `Host` header's included; a request whose request-target authority carries userinfo (an HTTP/1.1 or HTTP/1.0 absolute-form target, an HTTP/2 or HTTP/3 `:authority`) gets a `400` before routing, on the TLS listener (its `/healthz` and `/readyz` fast path included) and on `:80`, the ACME fallback and h2c included. Tested against the real binary on every listener and protocol and in-process, and break-tested.
- **`zion_cache_too_large` counts only what a size limit kept out, and an entry's headers count at their size in memory.** Behaviour change: a response over `max_object_mb` that may not be stored anyway (`private`, a `Set-Cookie`, a request's `no-store`) is no longer counted. A response kept out by the new 32 KiB header bound is counted on every path (a miss, a background refresh, a `304` update), except one that could not have been stored, or a `304` that could not have renewed the entry, anyway; and it is refused before it takes a `Vary` variant slot. Behaviour change: an entry's origin headers, `Content-Type`, `Content-Encoding`, `ETag` and `Last-Modified` included, now count toward `cache_max_memory_mb` at their size in memory (each field's bytes, its slot in the entry and the reference counts of its buffers) and, with the body, toward the per-thread L1 limits, so a budget holds fewer entries with large headers: an `ETag` or `Content-Type` was counted nowhere, however large. Tested in unit tests and in-process, and break-tested.
- **A WebSocket upgrade through zion answers the client with `Connection: Upgrade`, so browsers complete the handshake.** zion removes `Connection` from every response it sends, and did so on the `101 Switching Protocols` of a `mode = "websocket"` route too: the client got `Upgrade: websocket` and `Sec-WebSocket-Accept` without `Connection: Upgrade`. RFC 6455 §4.1 has a client fail the connection then, and browsers do; a client that does not check the field worked. Measured on the real binary before the fix (the client's `101` had no `Connection` field). A `101` now keeps the `Connection: Upgrade` zion builds for it; every other response still loses `Connection`. Tested in the HTTP conformance suite against the real binary (the client's `101` carries all three fields) and in a unit test, both break-tested (removing `Connection` from the `101` again fails both).
- **The HTTP conformance tests wait until the zion they booted serves, and boot it again on fresh ports when its port was taken.** Under load on macOS, a test in `tests/http_conformance.rs` read no status on its first request (`got 0`) in 4 of 85 runs. The test reserved the port by binding and releasing it, and took any TCP connection to it for zion being up. The standard library on macOS marks a new socket close-on-exec in a second call after creating it, so a process that a parallel test spawned in between inherited the reservation socket and kept it listening: `lsof` showed another test's zion listening on a port it was never configured for. Zion then exited on `Address already in use` while the connection check still succeeded. A boot is now ready when zion's log says it bound that port and zion answers `200` for a file only that test's directory holds; an exit on a taken port (code 4 for HTTPS, or the QUIC port with `--features http3`, which surfaced once in 45 runs after the first change) boots it again on fresh ports. Under four `yes` busy loops on a 10-core Mac: 4 failing runs in 85 before, 0 in 90 with this change and the next one. Tested by two harness tests that hold the TCP or the UDP port before zion boots, and break-tested (with the connection check, `start` returns the held port; with one boot, it panics; without the QUIC case, the boot panics on exit code 3).
- **The HTTP conformance origin keeps an idle keep-alive connection open until zion closes it.** It closed every connection that sat idle for 500 ms, and zion pools upstream connections: a request zion wrote on one as the close arrived got a `502` (seen once in 355 loaded runs, on the HTTP/2 `POST` of `http2_parity_status_and_vary_passthrough`, 501 ms after zion's boot pre-warm request to the origin). No case in the suite is about that race. Between requests the origin now waits as long as zion keeps the connection; reads inside a request keep their 500 ms bound. Tested by a harness test (a second request after 800 idle ms is answered), and break-tested (with the 500 ms idle bound, the second request reads nothing).

### Dependencies

- **`url` 2.5.9 and `form_urlencoded` 1.2.3**, so a nested `blob:` URL can no longer overflow the stack in `Url::origin()` (RUSTSEC-2026-0592). `url` reaches zion only through its dependencies; cargo-audit and cargo-deny refused 2.5.8. (#812)
- **`jsonwebtoken` 11.1 → 12.0.** Its HMAC key constructors are now fallible: an HMAC secret it refuses as a key is a configuration error of the profile, not a panic. zion already refused an empty or short secret at boot. (#811)

## [0.17.0] - 2026-11-20

**Security fixes from a code audit and a security hunt, and request spans over OpenTelemetry.** Two crashes are fixed: an h2c request with a raw DEL in its path on the plain-HTTP listener, and the first HTTP/3 handshake after a certificate reload (`--features http3`), each of which stopped the process. HTTP/3 now enforces `client_auth` from boot. Behind a trusted proxy, a client can no longer choose the address the internal-only endpoints and the rate limit go by. JWT profiles require the `aud` and `iss` they name, WebSocket sessions count against the connection limits, audit and ACME misconfigurations stop the boot instead of failing at run time, and the connection ceiling fits the file-descriptor limit.

### Upgrade notes

- **JWT profiles that set `audience` or `issuer` refuse tokens without that claim** (`403`). Add the claim at the issuer, or remove the setting from the profile.
- **A proxied WebSocket session counts against `max_connections` and `max_connections_per_ip` until it ends**, and a graceful shutdown waits for open sessions up to its drain timeout.
- **HTTP/3 (`--features http3`) enforces `[tls] client_auth` from boot**: a client without a certificate that verifies is refused at the QUIC handshake, as on TCP. HTTP/3 runs without 0-RTT.
- **Client IP behind `trusted_proxies`**: a proxy that writes `unknown` in `X-Forwarded-For` (Squid `forwarded_for off`) now makes its clients `0.0.0.0` instead of itself, and `xff_mode = "append"` sends one comma-separated line instead of adding a second line.
- **`zion audit verify` exits `3`** when every segment verifies but events were dropped under back-pressure; `1` still means a verification failure.
- **Boot refuses (exit `2`)** an `[audit]` path that cannot be opened, and, with `[tls.acme]`, a certificate directory zion cannot write. The shipped systemd unit no longer restarts on exit `2` or `3`.
- **Without `max_connections`, the connection ceiling also fits `RLIMIT_NOFILE`** (two descriptors per connection), which lowers it on large hosts under the shipped unit; boot logs the value.
- **`webpki-roots` 1.0.12 removes six roots** (DigiCert Trusted Root G4, QuoVadis Root CA 1 G3 and 3 G3, Buypass Class 2 and Class 3, Certigna). An HTTPS upstream that chains only to one of them needs its CA in `ca_path`.
- **Helm**: the LoadBalancer and NodePort Services render `externalTrafficPolicy: Local` (`service.externalTrafficPolicy`, empty to leave it out), so only nodes running a zion pod take traffic; the unused `ingress.*` values are removed.

### Added

- **`--features otel` exports a span for every request** (#640). The root span, named `request`, carries the SAME trace id and parent span id already in the `traceparent` the request propagates (the client's own, when valid; a freshly generated one otherwise) — the exported trace stitches onto whatever sent the request, with the same trace id already in the access log, the audit record and the latency exemplar. Verified against a real OTLP collector, including client-`traceparent` propagation; an unreachable collector does not slow down or block request serving. A previous attempt (then reverted) saw correctly-built, correctly-sampled spans still ship as empty batches; this rebuild also checks `tracing-opentelemetry`'s `set_parent` `Result` (undiscussed by that attempt's notes, and not something that fails in this configuration), logging rather than discarding it — whether that was the earlier cause was not re-established, since this rebuild worked end to end on its own.
- **A browser `User-Agent` on a tool's TLS fingerprint can be flagged or refused** (#720). With `--features tls-fingerprint`, `[tls.fingerprint.ua_check]` compares the request's `User-Agent` with the connection's JA4: when it claims a browser (`browser_ua`) and the JA4 is one the operator named as a tool (`tool_names`, entries of `[[tls.fingerprint.allowed]]`), `shadow` counts it and `enforce` answers `403`. A soft signal, off by default; zion ships no fingerprint database, a request without a JA4 (HTTP/3, an unfingerprintable ClientHello) is never a mismatch and is counted apart, every `User-Agent` value of a request is considered, and a config that could never fire is refused at boot. New counters `zion_tls_fp_ua_checked`, `zion_tls_fp_ua_mismatch`, `zion_tls_fp_ua_no_ja4`.

### Fixed

- **The boot log says `unlimited` for an unlimited file descriptor limit.** Where the hard `RLIMIT_NOFILE` is unlimited (macOS), raising the soft limit to it logged `raised from 1048576 to 9223372036854775807`, the kernel's value for "no limit"; it now logs `raised from 1048576 to unlimited`. Nothing else changes: the connection ceiling already treated it as no bound. Unit-tested, and checked on the real binary on macOS.
- **An h2c request to the plain-HTTP listener with a raw DEL in its path gets a `400` instead of crashing zion** (security). The `:80` listener also speaks HTTP/2 without TLS (h2c, prior knowledge), and zion's HTTP/2 stack (the `h2` crate with `http` 1.4) lets one byte through in `:path` that HTTP/1.1 parsing refuses and a header value cannot carry, a raw DEL (`0x7F`); h2 itself resets a stream whose path has any other control byte. The redirect to HTTPS copied the path into the `Location` header, `HeaderValue` refused it, and an `unwrap` on the response builder panicked; the release profile aborts on panic, so one unauthenticated request stopped the whole process, with every listener. The redirect now answers such a path with a `400`, and is built without an `unwrap`. Tested against the real binary over h2c (the request gets a `400`, nothing panics, the listener keeps answering) and in a unit test, and break-tested (without the fix the panic hook records the panic at the builder).
- **HTTP/3 keeps working after a certificate hot reload** (security, `--features http3`). With `hot_reload` on (the default), the reload handed the TCP listener's rustls config to the QUIC listener with only its ALPN changed, so it kept that config's `max_early_data_size` of 16384. QUIC allows only 0 or `u32::MAX`, so rustls refused every QUIC connection on the reloaded config and quinn-proto unwrapped that refusal: the first HTTP/3 handshake after a renewal (certbot, ACME, any rewrite of the certificate files), from any client, panicked and the process aborted. The QUIC listener now always runs with early data off, at boot and after a reload. HTTP/3 never took 0-RTT: early data was off in the boot config, and the reloaded one never completed a handshake. Tested against the real binary (HTTP/3 before and after an in-place certificate rewrite) and in a unit test against rustls' own QUIC check, and break-tested (without the fix the daemon dies at the second handshake).
- **HTTP/3 enforces `client_auth` from boot, serves the `[[tls.sni]]` certificates, and attests the client certificate** (security, `--features http3`). The QUIC listener's boot config was built apart from the TCP one, from `cert_path` and `key_path` only: with `client_auth = "required"`, a client without a certificate, refused at the TCP handshake, was served over UDP `:443` (zion has no per-request certificate check; the handshake is the gate), the CRL was not consulted, and every name got the default certificate. With `hot_reload = false` this lasted for the life of the process. The QUIC listener now starts from the TCP listener's config and reloads with it, and a certificate it verified reaches the upstream as `X-Client-Cert-Fingerprint`, as over TCP (the HTTP/3 bridge only dropped the header). Tested against the real binary with `hot_reload = false` (no certificate: refused on TCP and on HTTP/3, nothing reaches the upstream; with a certificate: served on both, with the same fingerprint), and break-tested twice (the separate boot config serves the certificate-less client, `200`; a bridge that does not attest sends no fingerprint).
- **Behind a trusted proxy, a client can no longer choose its own address** (security). With `trusted_proxies` set, the client IP (what `/metrics`, `/_zion/snapshot.json`, `POST /_zion/cache/purge`, `internal_only` routes, the per-IP request rate limit and `X-Real-IP` go by) is the rightmost `X-Forwarded-For` entry that is not a trusted proxy, and six ways around that are closed. (1) Only the first `X-Forwarded-For` field line was read: behind a proxy that adds a line of its own (HAProxy `option forwardfor`) the client's own line won; every line now counts, in order. (2) A byte that is not ASCII anywhere in the header dropped the whole header, and the client became the proxy itself, internal under the default rule; the value is now read as bytes, and such a byte spoils only its own entry. (3) A proxy entry written as `ip:port`, `[ipv6]`, `[ipv6]:port` or `unknown` was skipped, so the walk went on into the client's entries; the first three are now read as the address they carry, and an entry that is not an address stops the walk with the client unidentified, `0.0.0.0`, which no default rule admits (logged, at most three a minute). (4) On a dual-stack `[::]` listener an IPv4 peer arrived as `::ffff:a.b.c.d`, which no IPv4 entry of `trusted_proxies`, `internal_networks` or `handshake_rate_allowlist` matched, so a trusted load balancer's clients were all the balancer, internal by default, and all of IPv4 shared one handshake-rate bucket; the peer is now taken as its IPv4 address everywhere, and a list entry written in the mapped form (`::ffff:10.0.0.5`, `::ffff:10.0.0.0/104`), the only one that used to match such a peer, is read as the IPv4 network it names, so those configurations keep working. (5) The plain-HTTP listener did not resolve the client at all: behind a trusted proxy, `/_zion/snapshot.json` there answered every client as the proxy, the rate limit gave them all one bucket, and an ACME-challenge path forwarded to an upstream told it the proxy; it now resolves the client like the HTTPS pipeline. (6) A client that listed `X-Forwarded-For` in its `Connection` header, passed on by the proxy, had zion drop the header before reading it; `Connection` no longer removes it, since it is zion's own input. Also, `xff_mode = "append"` now sends one `X-Forwarded-For` line (the inbound lines joined, then the client, as nginx's `$proxy_add_x_forwarded_for`), so an upstream that reads only the first line sees zion's entry. Upgrade note: a proxy in `trusted_proxies` that writes `unknown` (Squid with `forwarded_for off`) now makes its clients `0.0.0.0` instead of itself; an upstream that read the last `X-Forwarded-For` line as one address now gets a comma list from `append`. Tested against the real binary (with the test client acting as the trusted proxy on loopback, on both listeners, and on a `[::]` listener reached over IPv4: 22 checks of gate answers, `X-Real-IP` and the `append` line, plus 4 controls) and in unit tests, and break-tested (with the previous code all 22 failed and the 4 controls held; each of the last three fixes was also removed on its own, and its check failed).
- **A profile that sets `audience` or `issuer` refuses a token that has no `aud` or `iss` claim** (security). jsonwebtoken compares `aud` and `iss` only when the token carries them, and zion did not mark them as required, so a token signed by the same key that simply left the claim out (one minted for another service behind the same IdP) passed the profile's scoping; a token with a different value was already refused. A configured `audience` / `issuer` is now a required claim. Upgrade note: a client whose tokens carry no `aud` (or `iss`) on a route whose profile sets it now gets `403`; either add the claim at the issuer or remove the setting from the profile. Unit-tested for both claims and break-tested (dropping either requirement fails its test).
- **A cache fill from an upstream that hangs mid-body no longer holds that URL for every client.** Requests for a key that is being fetched wait for that one fetch (singleflight), and the fill read the upstream body with no deadline: an upstream that sent its headers and then stopped kept every request for the URL waiting until each client's 1 h connection cap. A fill now gets the upstream's `request_timeout_ms` per body frame, the same no-progress window the request had; past it the fill is given up (nothing stored, counted in the new `zion_cache_fill_stalled`) and the waiting requests fetch for themselves. The client that triggered the fetch keeps streaming whatever the upstream sends, as on an uncached route. A fill whose client goes away while the upstream is silent is now released at once, instead of when the next body frame would have had nowhere to go. A download that keeps moving is unaffected, however long it takes. Both halves are tested end to end against a hanging in-process origin and break-tested separately.
- **A proxied WebSocket session counts against `max_connections` and `max_connections_per_ip` until it ends** (security). At the upgrade, hyper ends the client connection's own task and hands the socket to the relay; the global permit and the per-IP slot lived in that task, so they were released at the `101` while the session stayed open, by default for up to a day (`websocket_max_session_secs`). One address could keep any number of sessions open past both limits, until file descriptors ran out, and the shutdown drain did not count them. The relay now holds the connection's permit, per-IP slot and place in `zion_active_connections` until the session ends; a request without `Upgrade` carries nothing extra. Upgrade note: a client that opens many WebSocket sessions from one address is now limited by `max_connections_per_ip` like any other connections, and a graceful shutdown waits for open sessions up to its drain timeout. Tested against the real binary for both limits (two open sessions fill a limit of two, a third connection is refused, and closing a session frees its slot) and break-tested (a relay that drops the hold fails both).
- **An audit log that cannot be opened stops the boot instead of leaving zion serving with no trail.** With `[audit] enabled = true`, a missing path or key already refused to start, but the file itself was opened only inside the spawned writer: a path in a missing directory, on a read-only mount or with the wrong ownership logged "events will be dropped", the writer exited, and zion served with no audit trail (the only signals were that log line and `zion_audit_writer_up = 0`). The path is now opened before boot goes on, and a failure is a config error: exit `2`, with a message that names the path. A segment that cannot be opened later, at rotation, still stops only the writer. Tested in `spawn_writer` and against the real binary (exit `2`, before any port is bound), both break-tested (without the check the binary boots and keeps running).
- **With `[tls.acme]`, a certificate directory zion cannot write stops the boot instead of failing every renewal.** ACME writes the certificate it obtains to `[tls] cert_path` / `key_path` (staged beside them and renamed into place), not to `state_dir`, but the shipped systemd unit (`ProtectSystem=strict`, `ReadOnlyPaths=/etc/zion`) makes `/etc` read-only, and the examples put the certificate there: issuance and renewal failed on every attempt, which showed only when the bootstrap certificate expired. The unit's own comment and `docs/config/acme.md` said the certificate lived under `/var/lib/zion`, which is not what the code does. zion now creates and removes a probe file in both directories at boot (with `--features acme`) and refuses to start (exit `2`, naming the directory) when it cannot. The unit comment and the ACME page say where the certificate goes, and the unit gets `RestartPreventExitStatus=2 3`, so a config error or bad TLS material no longer restarts every 5 s forever (a listener failure still restarts). The unit printed in `docs/deploy/index.md` is the shipped file again (it had lost `LimitCORE=0`). Tested in unit tests and against the real binary (a read-only certificate directory exits `2` before any port is bound), and break-tested (without the boot check the binary boots and keeps running); `systemd-analyze verify` passes on the unit.
- **The Helm chart's LoadBalancer keeps client addresses, so the internal-only endpoints do not answer the internet** (security). The chart's default `LoadBalancer` Service had no `externalTrafficPolicy`, so kube-proxy presented every client from a node address in a private range: zion's built-in internal rule (any private / loopback / link-local peer, used while `internal_networks` is empty) then let any internet client read `/metrics` and `/_zion/snapshot.json`, and per-IP limits counted per node. The chart offered no value to change either. It now renders `externalTrafficPolicy: Local` on LoadBalancer and NodePort Services (`service.externalTrafficPolicy`, empty to leave it out), and `config.internalNetworks` / `config.trustedProxies` render as `[server] internal_networks` / `trusted_proxies` for a load balancer or proxy that does not keep client addresses. `service.annotations`, documented but read by no template, now reach the Service. Upgrade note: with `Local`, only nodes that run a zion pod take traffic. `scripts/check-helm-chart.sh` (the CI chart job) asserts the traffic policy for both Service types and the rendered lists, and fails when either template line is removed.
- **Generated trace ids no longer repeat between requests that arrive together.** A trace id zion generates (the request brought no valid `traceparent`) was the microsecond plus `REQUEST_COUNTER.load()`, a counter that only a generated `X-Request-ID` moves. Behind a load balancer that sets `X-Request-ID`, it never moved, so every request stamped in the same microsecond, on any worker, got the same trace id and span id, merging unrelated requests in the access log, the audit record and the exported OTel span (measured: about 40% of 40,000 trace ids repeated with 8 concurrent workers). The low 8 bytes now come from a sequence every generated id takes, from a random per-process start. Tested with concurrent workers with and without `X-Request-ID` (40,000 distinct ids each) and break-tested (the old counter read repeats 13,766 of 40,000).
- **Audit events shed under back-pressure are recorded in the signed chain, and `zion audit verify` reports them (exit `3`).** When the audit queue was full, events were dropped and only `zion_audit_events_dropped_total` knew: the chain had no record of the gap, so `zion audit verify` reported an intact chain (exit `0`) for an incomplete trail, which matters most when the drops come from a request flood. The writer now writes a signed `events_dropped` record (`detail` = `count=N`) ahead of the next event, or as the last record on shutdown. `zion audit verify` sums them, prints `N event(s) dropped under back-pressure`, and exits `3` (every segment verified, the trail is not complete) instead of `0`; a verification failure is still `1`. Older verifiers see the record as an ordinary signed event. Upgrade note: a check that treated any non-zero exit of `zion audit verify` as tampering should treat `3` as incomplete, not altered. Tested through the real handle (a full queue sheds 9 of 10, the chain carries `count=9` before the queued event, `verify` exits `3`, a clean segment exits `0`) and on shutdown, and break-tested in three places (no marker, no count on `emit`, `verify` ignoring the count).
- **The derived connection ceiling fits the file descriptor limit, and the accept loop pauses when descriptors run out.** Without `max_connections`, the ceiling came from memory only, up to 100,000, while the shipped systemd unit sets `LimitNOFILE=65535` and a proxied connection holds two descriptors: on a host with 64 GiB or more, accepts and upstream connects failed with EMFILE at about half the ceiling, before the clean refusal at the ceiling could act, and the accept loop retried every failed accept at once, spinning a core. At start zion now raises its soft `RLIMIT_NOFILE` to the hard limit (logged), lowers the derived ceiling to what the descriptors carry (two per connection after a reserve of a quarter, at most 1,024; 32,255 under the unit), says so in the boot log, and warns when a configured `max_connections` is above it. Both accept loops pause 50 ms after EMFILE, ENFILE, ENOBUFS or ENOMEM. Tested against the real binary (2,048 descriptors give a ceiling of 768; without the bound it was 16,384) and in unit tests, break-tested.
- **A real-binary test that cannot run fails CI instead of passing green.** About 30 tests that boot the real binary printed `SKIP:` and returned when `openssl` or `curl` was missing, and passed; the request-smuggling corpus did so when openssl could not make its certificate, so a runner without it showed the corpus green without running it. They now call `common::skip`, which panics when `ZION_TEST_STRICT=1`, and CI sets it on the Linux test jobs and the integration suite (where a daemon that does not answer now fails the suite instead of skipping every test). Skips that are about the platform, not a missing tool (a kernel without THP, running as root, an openssl that cannot write one key type), are unchanged. Verified by running the corpus and `exit_codes` binaries with no openssl on `PATH`: green without the variable, failed with it.
- **A failed certificate reload and the served certificate's expiry are on `/metrics`.** When the file watcher, the pre-warm or an ACME renewal could not load a new certificate, zion kept serving the old one and said so only in an `eprintln!`, with no counter; and the expiry of the served certificate was computed every minute and exported nowhere, so neither could be alerted on. New counter `zion_tls_reload_failures` and gauge `zion_tls_cert_expiry_timestamp_seconds` (the `notAfter`, set at boot and after every successful reload, also with `hot_reload = false`); the reload failures are logged through the structured logger. Tested against the real binary and its watcher (a 3-day certificate, then a file that does not parse, counted with the old expiry kept, then a 10-day pair that the gauge follows) and break-tested in three places.
- **An HTTP/3 request's header section is bounded at 16 KiB, as on HTTP/1.1 and HTTP/2** (`--features http3`). The listener used h3's defaults, whose `max_field_section_size` is `VarInt::MAX`: a client could make zion decode and hold a header block of any size, where HTTP/1.1 stops at a 16 KiB buffer and HTTP/2 at a 16 KiB header list. The bound is now 16 KiB, advertised in the SETTINGS frame: a conforming client refuses to send more, and a request over it gets h3's `431`. Tested against the real binary over HTTP/3 (a 1 KiB header is served, a 20 KiB one is not) and break-tested (with h3's defaults the 20 KiB request was served, `200`).
- **Three small findings from the 2026-11 audit.** (1) The JWKS refresher logged `jwks_url` as written, so a `user:password@` in it reached the log on every refresh and every failed fetch, though config validation already showed it redacted; it is now shown the same way (`--features auth`, tested against the real binary with an unreachable JWKS URL, break-tested). (2) A token revocation recorded right after a write that was cut short (a full disk, a crash) was appended onto the fragment: the merged line did not parse at the next boot and the revocation was lost, although `POST /admin/revoke` had answered `200`; the record now starts on a line of its own when the file does not end with one (unit-tested: the old code loaded 0 live revocations, the new one 1). (3) The Helm chart's `ingress.*` values were read by no template, so setting them did nothing; they are removed (zion is the edge, and the chart renders no Ingress).
- **The docs and the Caddy importer say what the code does again (2026-11 audit).** `zion import caddy` still reported `encode` as unsupported ("Zion does not compress responses"), which also failed an import under `--strict`, though zion compresses since 0.16.0: `encode` now becomes `compress = { enabled = true }` on the site's routes, reported as partial with the differences (no zstd, text only, the BREACH guard), and the migration guide says so. The architecture page said "~15,900 lines across 21 source files" under a "kept in sync" marker that nothing updated, and its module map lacked 18 modules: `scripts/update-readme-stats.sh` now rewrites that line too, and the map lists every module. Five settings the parser accepts were documented nowhere: `[server] max_concurrent_compressions`, and the `[tls.fingerprint]` keys `on_unfingerprintable`, `ban_ttl_secs`, `rate_limit_cps` and `allowed_routes` (with the rest of that block, now a section of the hardening guide; its example passes `zion doctor`). Exit code `5` was documented for ACME, auth and audit start-up failures but is never emitted (they are config errors, `2`); the table says so.
- **Five patch updates, two of which change behaviour (supersedes Dependabot #780).** `arc-swap` 1.9.3 → 1.9.5 fixes a use-after-free (strong and weak pointers to one allocation in different instances, upstream #214) and a type confusion where `load` returned a value of another instance after a freed address was reused (#210); zion keeps its live config, TLS acceptor and routing table in `ArcSwap`s. `webpki-roots` 1.0.11 → 1.0.12 follows the Mozilla bundle and **removes six roots** (DigiCert Trusted Root G4, QuoVadis Root CA 1 G3 and 3 G3, Buypass Class 2 and Class 3 Root CA, Certigna Root CA) and adds none. Upgrade note: an HTTPS upstream whose certificate chains only to one of them no longer verifies with the built-in roots; give that upstream its CA with `ca_path`. Also `flate2` 1.1.11 (zion uses its pure-Rust backend), `itoa` 1.0.19 and `io-uring` 0.7.16 (`--features io-uring-accept`).
- **The fuzz targets run in CI, and two new ones cover the WAF and path normalization.** The fuzz workflow only compiled its three harnesses (the audit chain, the query redactor, the `traceparent` parser) and never ran them, and none touched the WAF or URI normalization. It now runs every target, 60 s each on a pull request or push that touches a fuzzed module and 10 minutes each on a weekly schedule, and uploads a crash input as an artifact. `waf_stream_vs_whole` checks that the streaming WAF plus the prescanned pipeline (what serves a large body) denies exactly when the whole-body WAF does, for any body, chunk size and mode: a mismatch would be a bypass. `uri_normalize` checks that a path zion accepts is canonical, has no dot segment even after the upstream decodes it once, and keeps none of the refused bytes. `uri_norm` is exposed from the library (hidden from the docs) for it. Both found their planted bug within seconds (a 2-byte streaming overlap; a disabled refused-byte check), and all five targets ran 60 s locally without a crash.

## [0.16.0] - 2026-10-26

**Opt-in response compression arrives, with TLS and WAF hardening and a pinned HTTP contract.** Text responses can be gzip/brotli compressed at the edge (off by default, BREACH-guarded); a per-IP TLS-handshake rate limit and a configurable handshake timeout shed handshake floods; CVE virtual-patch rules load from an editable, hot-reloaded file; and what Zion does with every request shape is now asserted by a conformance suite and published as the HTTP-contract docs.

### Upgrade notes

- **Response compression is opt-in** (#474): no response is compressed unless a route sets `[[route]] compress`, and the backend is built with the `compress` feature (it is in `dist`). Nothing changes without that.
- **`If-Modified-Since` now returns `304` for any date at or after `Last-Modified`** (#744), not only an exact match. This is stricter-conformant caching (RFC 9110); it can only turn a `200` into a `304`, never serve stale.
- The new `[server] max_concurrent_compressions`, per-IP handshake-rate and `[tls] handshake_timeout_secs` settings all have safe defaults; no setting was removed or renamed.

### Added

- **Virtual-patch rules shield CVEs from an editable file, hot-reloaded without a restart** (#698). The WAF signatures are compiled into the binary, so answering a new CVE meant cutting a release. A new `[virtual_patch] rules_file` points at a TOML file of operator-editable rules: each names its CVE and a source link and matches on request shape (method, path glob, header presence/value, cookie name, query parameter, Content-Type), then denies (403) or only logs; a per-rule or global `shadow` counts and logs without blocking. The gate runs on every route (independent of any `waf_profile`), after the route's own restrictions and before auth and the WAF. Rules hot-reload in a couple of seconds on file change with no restart; a parse error keeps the previously loaded rules (never an empty set), while a malformed file at boot fails the boot. Per-rule counters are exported as `zion_virtual_patch_matches_total{cve="...",rule="..."}` and `zion_virtual_patch_would_block_total{...}`. A starter pack (`examples/virtual-patch.toml`) ships rules for CVE-2022-22947 (Spring Cloud Gateway actuator SpEL injection, CISA KEV) and CVE-2021-22986 (F5 BIG-IP iControl REST RCE) — CVEs that reach the proxy as a request shape and that zion does not already neutralize earlier (CVE-2025-29927, the Next.js `x-middleware-subrequest` bypass, needs no rule: zion strips that header as a built-in). The match engine is unit- and break-tested; an integration test against the real binary proves a rule added to the file blocks its shape after a reload with no restart, that a broken edit keeps the previous rules, and that the shipped pack blocks each CVE's shape while a benign request passes. This v1 covers the non-body request shape; a body/multipart-field match is a planned follow-up.
- **A per-IP new-TLS-handshake rate limit sheds handshake floods before the crypto** (#718). The connection caps bound how many connections a source holds open at once, not how fast it opens new ones; the expensive part of a TLS 1.3 handshake is the server signature, so a source that connects, handshakes and closes in a loop makes zion pay that signature every time while paying almost nothing itself (one loopback client drove about 4 cores with an RSA-2048 certificate: 7,419 full handshakes/s at 397% of a core). `[server] max_handshakes_per_ip_per_sec` now caps that rate per source IP, enforced at accept before the handshake, so a rejected attempt costs one map probe and an immediate close. It is a token bucket: the setting is the sustained rate (default 1,000/s), `handshake_burst_per_ip` the burst (default 2,000), chosen as a generous threshold between a thundering herd behind one CGNAT IP (low hundreds/s) and a flood. IPv4 is keyed per address, IPv6 per /64. `handshake_rate_allowlist` (CIDRs, deny-by-default) exempts named sources such as a front CDN; `0` disables it and restores the previous behaviour. Rejections are counted in `zion_connections_rejected_handshake_rate`. Unit tests cover the bucket (burst, refill, per-/64 keying, bounded-table sweep) and an integration test against the real binary floods one IP and proves the flood is shed while a disabled limit (the break-test) and an allowlisted source are not.
- **`[tls] handshake_timeout_secs` makes the TLS handshake timeout configurable** (#719). It was hardcoded to 10 seconds. A connection that completes TCP but does not finish its TLS handshake within the timeout is dropped; the default stays 10, and under a slow-handshake flood an operator can lower it (e.g. `2`) to free connection slots sooner. `0` is refused (it would drop every handshake instantly). An integration test against the real binary sets it to 1 and proves a stalled handshake is dropped in about a second, not ten; the value is break-tested.
- **Opt-in response compression (gzip and brotli)** (#474). A per-route `[[route]] compress` block turns on downstream compression of text responses, off by default. The negotiation picks brotli or gzip from `Accept-Encoding` (honouring `q=0`, `identity`, `no-transform`), skips `HEAD`, `206`, already-encoded and non-text bodies and anything below `min_bytes`, and a default-on BREACH guard refuses to compress a response carrying `Set-Cookie` or `Cache-Control: private` unless the route sets `allow_cookied`. The cache stores the identity body, so cache keys and Range-from-cache are unaffected and a `206` is never compressed. A `[server] max_concurrent_compressions` budget bounds concurrent compressions (over it a response is served as identity, not shed); metrics `zion_compress_in_flight` and `zion_compress_shed_total`. It is behind the `compress` Cargo feature (in `dist`); flate2 for gzip and the brotli crate for brotli, both pure-Rust. The decision is unit- and break-tested, the streaming encoder round-trips gzip and brotli, and an end-to-end run on the real HTTP/2 + TLS stack confirms a 20 KiB text body shrinks to tens of bytes with `Content-Encoding`, `Vary: Accept-Encoding` and no `Content-Length`, while a Range request stays an identity `206`. See ADR-0025.
- **The HTTP contract is pinned by a conformance suite and documented** (#741). A new integration test asserts, against a real origin on the real TLS listener, what Zion does with each request shape — methods, body framing, hop-by-hop header stripping, request-target forms, `Host` and `preserve_host`, `Expect: 100-continue`, conditional and range requests, compression negotiation, HTTP/2 parity, status and `Vary` passthrough, cache variants, and the WebSocket `101` upgrade — and publishes it as the HTTP-conformance page in the docs. It is the positive counterpart to the request-smuggling corpus (#697), which proves no desync form reaches the upstream. The suite surfaced and fixed one gap (#744).

### Fixed

- **`If-Modified-Since` is compared as a date, not by string equality** (#744). The static conditional handler matched `If-Modified-Since` against the stored `Last-Modified` by exact string, so a client whose date was later than `Last-Modified` received a full `200` where a `304` is allowed. It now parses both as IMF-fixdate and returns `304` when `Last-Modified` is at or before the date (RFC 9110 §13.1.3), falling back to the exact-string match only for a date that is not a parseable IMF-fixdate. `If-None-Match` (ETag) is unchanged and still takes precedence. A dependency-free date parser (the inverse of the existing formatter) keeps the lean build free of a date crate. Surfaced by the conformance suite (#741).

## [0.15.0] - 2026-10-25

**Multipart uploads are parsed and bounded at the edge.** A `multipart/form-data` body — and any content-type carrying a `boundary` — is now parsed to per-profile structure limits and refused if it does not parse cleanly, closing a family of multipart parser and smuggling CVEs. Two other behaviours change: `request_timeout_ms` now bounds idle time rather than the whole upload, and enabling TLS 1.2 now requires the Extended Master Secret extension.

### Upgrade notes

- **A WAF profile now applies multipart structure limits** (#694). On a route with a WAF, a multipart body is held to `max_parts` (1000), `max_file_parts` (256), `max_part_headers` (16), `max_part_header_bytes` (8192), `max_field_name_index` (100000), and the `deny_field_names` / `deny_part_header_names` denylists; a body that does not parse cleanly is answered `400`. The defaults pass real browser and `curl -F` uploads; an endpoint that takes larger or unusual multipart bodies may need higher limits.
- **`request_timeout_ms` now bounds idle time, not the whole upload** (#714). A steady slow upload is no longer cut; only a real no-progress stall is. A value raised only to let slow uploads through can be lowered back toward the response wait you actually want.
- **Enabling TLS 1.2 (`min_version = "1.2"`) now requires the Extended Master Secret extension (RFC 7627)** (#719). A 1.2 handshake without it is refused; a 1.3-only deployment (the default) is unchanged.
- No setting was removed or renamed.

### Added

- **A multipart body is parsed and held to per-WAF-profile structure limits** (#694). The WAF used to match a multipart body only as raw bytes; nothing bounded the number of parts, a part's headers, or empty file parts, which is what PHP2Shell and a series of multipart parser CVEs rely on. When a body is labelled `multipart/form-data`, zion now parses it the way the origin will and enforces, per profile, `max_parts` (default 1000), `max_file_parts` (256, with empty file parts counted), `max_part_headers` (16), `max_part_header_bytes` (8192), a denylist of form field names (`deny_field_names`, empty by default), a denylist of part header names (`deny_part_header_names`, default `__proto__`/`constructor`), and `max_field_name_index` (default 100000) which refuses a field name that encodes a huge array index such as `items[4294967295]` (multer CVE-2026-77078). The parser is strict: a body it cannot parse cleanly (a missing or doubled `boundary`, a preamble before the first boundary, no closing delimiter, a part with no field name, unterminated part headers) is refused with `400`, never forwarded, so zion cannot read a multipart body differently from the upstream. The gate also runs on any other content-type that carries a `boundary` parameter (for example `multipart/mixed` or a wildcard variant), which a lenient upstream would parse as multipart while a strict front proxy would not — the content-type-smuggling class, Spring CVE-2026-41853; such a body is parsed to the same structural limits (without the form-data field-name rules), so the two cannot disagree. These answer the request shapes of, among others, Tomcat CVE-2025-48988, Commons FileUpload CVE-2025-48976, python-multipart CVE-2026-42561 and CVE-2024-53981, Go CVE-2026-94440, aiohttp CVE-2026-111066, busboy CVE-2026-19481, and the PHP2Shell / `PHP_SESSION_UPLOAD_PROGRESS` technique; they mitigate the published multipart trigger of the PHP OOM chain (CVE-2026-109618/109619) without fixing the underlying memory bug. The gate runs between the content-type and injection-scan gates. Unit tests and a proptest drive well-formed, malformed and over-limit bodies through the parser; every limit is break-tested. The WAF regression corpus carries the request shape of each CVE above and fires it as a real multipart request against a running zion, proving each is refused while real browser, `curl -F`, large-file and `multipart/mixed` uploads pass the 0% false-positive gate (`benchmarks/waf-corpus`). A criterion bench (`multipart_parse`) measures the parse cost: on an M4 Pro the parser runs a well-formed body at about 44 GiB/s (memchr-bound, linear in length), so walking even a 10 MiB upload before refusing it costs about 0.2 ms. **Upgrading:** an existing WAF profile now applies these limits to multipart bodies with the generous defaults above, which pass real browser and `curl -F` uploads; an endpoint that takes larger or unusual multipart bodies may need higher limits.

### Changed

- **`request_timeout_ms` no longer counts the time a client spends sending its body** (#714). It was a single deadline over sending the request and waiting for the response, so a steady upload slower than it was cut off however healthy the upstream and however steady the client: 50 MB over a 10 Mbit/s link failed at the 30 s default. It is now a no-progress deadline. While the request body is still being handed to the upstream it resets on each body frame, so a steady upload is not cut; once the body is in, it bounds the wait for the response headers. A client that stalls with no body progress for a whole window is still answered `408`, and still does not open the upstream's circuit (#713); an upstream that received the whole body and then goes silent is still `504` and still opens it. Measured on the binary with `request_timeout_ms = 2000` and a healthy upstream: before, a steady 4 s upload was cut at 2.00 s with `408`; now it completes with `200`, a client that stalls past the window is `408` at 2.00 s, and a silent upstream is `504` 2.06 s after the body is in. Tests drive a paced body through the real pipeline: a steady slow upload completes with the circuit closed, a stalled client is `408` with the circuit closed, and the `504`-opens-the-circuit control is unchanged; a unit test pins that body progress resets the idle clock. **Upgrading:** `request_timeout_ms` now bounds idle time, not the whole upload. A value raised only to let slow uploads through can be lowered back toward the response wait you actually want; nothing needs changing to keep working. A total cap per upload and a separate per-write upstream deadline are not part of this change.
- **Opening the TLS 1.2 floor now requires the Extended Master Secret extension (RFC 7627)** (#719). `min_version = "1.2"` (off by default) used to accept a TLS 1.2 handshake whether or not the client offered EMS, leaving the triple-handshake (3SHAKE, CVE-2015-6112 family) surface open, where a man in the middle splices two sessions that share a master secret. zion now sets rustls' `require_ems` whenever 1.2 is enabled, so a 1.2 handshake that omits the extension is refused with a fatal handshake alert. rustls consults the flag only on the TLS 1.2 path, so a 1.3-only deployment (the default) is unchanged. A break-tested unit pins the mapping from `min_version` to `require_ems`.

## [0.14.0] - 2026-10-23

**Per-route request hardening, and three defaults that change what reaches your upstreams.** A route can now refuse methods, body types, sub-paths, oversized bodies, path shapes and named headers or cookies without a WAF profile. Read the upgrade notes before you upgrade: a body cap that used to be ignored now applies, a `;` in the path is refused, and some request headers are no longer forwarded.

### Upgrade notes

- **`max_body_mb` on a route without a WAF now caps the body** (#693). It used to be ignored there, with a boot warning. A route that sets it and receives larger bodies starts answering `413`: raise the value or remove it.
- **A `;` in the path is answered `400`** (#696). An application that puts `;jsessionid=` or other path parameters in its URLs needs `allow_path_params = true` on its route. A backslash (`\`, `%5C`) or `%00` in the path is always `400`.
- **`Upgrade` (outside a WebSocket handshake), `HTTP2-Settings` and `X-Middleware-Subrequest` are no longer forwarded, and a request header named `__proto__` or `constructor` is answered `400`** (#695). No setting turns these off.
- **`request_timeout_ms` still counts the time a client takes to send its body**, but a timeout while zion waits for that body is now answered `408` and no longer opens the upstream's circuit. Large uploads over slow links may still need a higher `request_timeout_ms`; #714 tracks separate timeouts.
- New keys, all optional: `methods`, `content_types`, `deny_paths`, `require_content_length`, `allow_path_params`, `refuse_encoded_slash` on a route; `strip_headers`, `deny_headers`, `deny_cookies` in `[server]` and on a route. No setting was removed or renamed.

### Added

- **A route can refuse methods, request body types and sub-paths without a WAF profile** (#693). `methods = ["GET", "POST"]` answers any other method with `405` and an `Allow` header (`GET` brings `HEAD`); `content_types = ["application/json"]` answers a request body of any other type with `415`; `deny_paths = ["/wp-json/batch/{*rest}"]` answers those paths inside the route with `403`. Until now the method allowlist was global and the only per-route content-type check sat inside a WAF profile. The checks run once the route is known, after CORS (a preflight is still answered) and `internal_only`, and before an upstream is chosen, so a refused request costs no upstream work. They answer request shapes of exploited CVEs at the edge: `text/x-component` to a React Server Function (CVE-2025-55182) and a `multipart/form-data` body on a route that takes JSON are `415`, the WordPress REST batch route is a `deny_paths` entry. Tests through the real request pipeline pin each status and the gate order, and fail when the gate is removed or moved before CORS or `internal_only`, or when any one of the three checks is disabled. Applied on reload, to the next request.
- **`require_content_length = true` sends every request body to the route's upstream with `Content-Length`, never chunked** (#693). A body without a declared length (chunked HTTP/1.1, HTTP/2 or HTTP/3 without `Content-Length`) is read whole first, within the route's `max_body_mb` (10 MB when it sets none) and 60 seconds, and forwarded with the length it turned out to have; `413` past the cap, `408` past the time. For an upstream that mishandles chunked bodies. Tests with an in-process upstream check the headers it receives, on a route with and without a WAF.
- **Request headers and cookies can be stripped or refused by name, for every route or for one** (#695). `strip_headers` removes a header before the request is forwarded, `deny_headers` refuses a request that carries one with `400`, and `deny_cookies` refuses a request that carries a cookie of that name with `400`; in `[server]` they apply to every route, and a route's own lists add to them. Header names are compared without case and with `_` and `-` as one character (a CGI or PHP upstream reads `X_Debug` as `X-Debug`); cookie names exactly and also percent-decoded (PHP reads `%43acheWarmer` as `CacheWarmer`). The `:80` ACME fallback applies them too.

### Changed

- **`zion import nginx` turns `client_max_body_size` into each route's `max_body_mb`, as nginx scopes it.** It used to put every cap into one shared `[waf_profile.imported]`, keeping the largest, attached in shadow mode, and to drop a cap set in `http{}`: with `http { client_max_body_size 2m; }`, `/api/` at `512k` and `/upload/` at `10m`, a 3 MB body to `/` and a 600 KB body to `/api/` were refused by nginx and went through zion, and the shadow WAF logged `would_block` on upload content types nginx accepted. Each route now gets the cap in scope (`location`, else `server`, else `http`), `0` is no cap, and a route with none in scope gets nginx's default, `max_body_mb = 1`: a re-run import adds caps where nginx had them implicitly. `max_body_mb` counts whole MB, so `512k` becomes 1 and the report marks it partial with the range that now goes through. Measured with real nginx and zion serving the imported config: 6 of 7 requests answered alike (from 5), the seventh being that `512k` range; without any `client_max_body_size`, 900 KB passes and 1.5 MB is refused by both.
- **`max_body_mb` on a route without a WAF caps the body** (#693). It used to be ignored there, with a boot warning, and the body was streamed to the upstream at any size. A body that declares a larger length is now answered `413` before it is read. One without a declared length is still streamed, and counted: at the byte past the cap zion aborts the request to the upstream, which sees a broken body and never a short one that looks complete, and answers `413`, on every forwarding path (single upstream, pool, `sse_stream`, `static_cache`). A route that set `max_body_mb` without a WAF now refuses larger bodies. Tests with an in-process upstream count the bytes it receives and check that the body breaks. They fail when the gate is removed, when the proxy ignores the cap, when an aborted body is reported as `502`, when a pool ignores the cap, or when the body ends cleanly at the cap. On a build of this branch, a 3 MiB upload without a declared length to a 1 MB route reached the upstream as an incomplete body of 1,048,384 bytes over HTTP/1.1 and 1,048,492 over HTTP/2, both under 1 MiB.
- **A path with a backslash, an encoded NUL or a `;` is refused with `400`** (#696). `\`, `%5C` and `%00` anywhere in the path are refused on every route: Windows servers read a backslash as a separator (`/..%5C..%5Cwin.ini`) and `%00` ends a C string (`/shell.php%00.jpg`). A `;` starts path parameters, which Tomcat and Jetty strip before they read the path, so `/admin;x` was matched by a broader route and its policy while such an upstream serves `/admin`, and `/app/..;/admin` was matched by `/app/{*rest}` while such an upstream serves `/admin`. Measured on the binary with a route `/app/{*rest}` and an origin that echoes what it receives: before, all of these were forwarded as written and answered `200`; now they are answered `400` and the origin sees nothing. A route whose application needs path parameters (`;jsessionid=`) sets `allow_path_params = true`; zion then matches the route again on the path with the parameters stripped and refuses the request unless both match this same route (`400`) or when the stripped path is one of its `deny_paths` (`403`). `refuse_encoded_slash = true` refuses `%2F` on a route. The query string and an encoded `;` (`%3B`) are not affected. **Upgrading:** an application that puts `;jsessionid=` or other path parameters in its URLs gets `400` until its route sets `allow_path_params = true`.
- **`Upgrade`, `HTTP2-Settings` and `X-Middleware-Subrequest` are no longer forwarded, and a header named `__proto__` or `constructor` is refused with `400`** (#695). On a request that is not a WebSocket handshake zion removed `Connection` but forwarded `Upgrade`, so an upstream that acts on `Upgrade: h2c` regardless could take the connection past zion's routing, and `HTTP2-Settings` went with it; `X-Middleware-Subrequest` let a client skip a Next.js middleware (CVE-2025-29927); `__proto__` and `constructor` headers reach the prototype of an upstream that copies headers into a JavaScript object. Measured on the binary with an origin that records what it receives, and no header configuration: before, all five reached the origin; now the first three are removed and the last two are answered `400` with nothing forwarded. A WebSocket handshake keeps `Upgrade`.

### Fixed

- **An HTTP/1.1 client still sending a body when zion answers gets the answer.** When zion answered before reading the whole body (a `413` past `max_body_mb`, with or without a WAF), hyper closed the connection on the bytes still arriving; the kernel answered them with a reset and the client saw a broken pipe instead of the `413` (`curl` exit 55, 0 of 20 tries on a 3 MiB chunked upload to a 1 MB route). nginx and Caddy delivered the `413` in the same test. zion now does what nginx calls a lingering close: after answering a request whose body it dropped unread, it reads and drops what the client still sends until the client closes, for at most 10 seconds (2 without a byte). A connection that did not drop a body closes at once, as before, so idle keep-alive closes and shutdown are not delayed. Measured on the same upload: 20 of 20 tries get the `413`, in milliseconds. A test against the real binary uploads 3 MiB to a 1 MB route five times and reads the `413` each time; it fails when the body no longer arms the lingering or when the connection does not linger.
- **An HTTP/3 request body that breaks on the way is no longer handed on as a complete one** (`--features http3`). When a client reset the stream in the middle of an upload, or its connection dropped, zion logged it and then ended the body where it stopped, as if it were whole: a route without a WAF sent the upstream what had arrived with a closing chunk, and a route with a WAF, or with `require_content_length`, sent it with a `Content-Length` of what had arrived. An interrupted upload was stored as a short, complete file. The body now ends with the stream's error: a streamed body is aborted at the upstream, and a body zion reads first is answered `400` without reaching the upstream. A test against the real binary resets an HTTP/3 upload after 1000 bytes on each of the three routes and checks that the upstream never gets a complete body, and that an upload that finishes still arrives whole; without the fix each of the three routes fails on its own. Request bodies now carry an error type zion can build (`ReqBody`), which is what the fix needs.
- **A client that breaks its own upload no longer opens the circuit of a healthy upstream.** When a client reset the connection or the stream in the middle of a body that zion was streaming to the upstream (a route with a single upstream, with or without `max_body_mb`, and `sse_stream`), the failed upstream request was answered `502` and logged as `upstream error`, and the circuit breaker counted it against the upstream: on a route with `circuit_breaker = { error_rate_pct = 50, min_requests = 5, window_secs = 10, open_secs = 30 }`, five such uploads made the route answer `503` to every client for 30 seconds while the upstream was healthy. A broken client body is now answered `400`, as when zion reads a body whole and it breaks, so neither the breaker nor the metrics count it as the upstream's failure. Measured on the real binary with that breaker and a healthy upstream: after six interrupted uploads a `GET` was answered `503` with the circuit open, and is now answered `200` with the circuit closed, the six uploads logged as `400`. Tests through the real request pipeline break a body mid-upload on each forwarding path and break six uploads on a guarded route; they fail when either forwarding path or the body wrapper stops telling a broken body apart, and a control test checks that a dead upstream still opens the circuit.
- **A client too slow to send its body no longer opens the circuit of a healthy upstream.** `request_timeout_ms` counts the time spent sending the request body, so on a route streaming a body to a single upstream, an upload slower than the deadline was answered `504` and counted by the circuit breaker against the upstream: a client sending slowly on purpose, or a large upload over a slow link, could open the circuit. When the deadline passes while zion is still waiting for the client's next bytes, the answer is now `408 Request Timeout`, which the breaker does not count; when the client has sent everything, or the upstream has stopped taking the body, it is still the upstream's `504`. Uploads slower than `request_timeout_ms` are still cut off at it, as documented: raise it for them. Measured on the real binary with `request_timeout_ms = 2000`, the breaker above and a healthy upstream: six steady 4-second uploads were each answered `504`, the circuit opened and a `GET` got `503`; now they are answered `408` at 2.0 s, the circuit stays closed and the `GET` gets `200`. Tests through the real request pipeline send six slow bodies to a guarded route, and as a control time out an upstream that reads a whole body and never answers, which is still a `504` and still opens the circuit; they fail when the `408` is removed, when the body never reports waiting for the client, or when it always does.

## [0.13.1] - 2026-10-22

**Security release: a trailing slash could carry a request out of a catch-all route, bypassing per-route policy.** If a route written as `/prefix/{*rest}` carries `internal_only`, `auth_profile` or a stricter WAF profile, and a broader route such as `/{*rest}` sits next to it, upgrade. Advisory: GHSA-x2gm-m42w-6px8.

### Upgrade notes

- **Upgrade if you use per-route policy on a catch-all route.** Nothing to configure.
- **`/prefix/` and `/prefix//` are now served by the `/prefix/{*rest}` route**, under its policy, where a broader route used to take them. A route written explicitly for `/prefix/` keeps precedence.
- **A proxied WebSocket is no longer closed after five minutes while it carries traffic** (see Fixed); `[server] websocket_idle_secs` and `websocket_max_session_secs` are new. No setting was removed or renamed.

### Security

- **A catch-all route also owns its prefix with a trailing slash.** zion applies per-route policy to the route a request matches. A route written as `/admin/{*rest}` did not match `/admin/` (nor `/admin//`, which normalization turns into `/admin/`): the router's catch-all needs a non-empty rest, and zion registered only the bare `/admin` as an alias. With a broader route such as `/{*rest}` in the same config, `/admin/` was matched by that route and forwarded under its policy, so a client outside `internal_networks` reached the upstream at `/admin/` past `internal_only`, an `auth_profile` or a stricter WAF profile, while `/admin` and `/admin/x` were refused. Without a broader route the request got `404`. Affected: every release up to 0.13.0. The prefix with a trailing slash is now an alias of the catch-all route, in the request router and in the path sets that use the same syntax (`[tls.fingerprint] allowed_routes`). A test through the real gate pipeline asserts `403` for `/admin`, `/admin/`, `/admin//` and `/admin/x` from an external address, and that a WAF route refuses a SQL injection body at `/api`, `/api/` and `/api/x`. Found by the maintainers while building per-route `deny_paths` (#693).
- **The crates that verify upstream TLS certificates distrust the emSign intermediates**: rustls-webpki 0.103.16, webpki-roots 1.0.10 and webpki-root-certs 1.0.10 (RUSTSEC-2026-0382, RUSTSEC-2026-0381, RUSTSEC-2026-0383). webpki-roots is the root store zion uses for an upstream with no `ca_path`. (#701)

### Fixed

- **A proxied WebSocket is no longer closed after five minutes while it carries traffic.** The five-minute idle limit was a deadline on the whole session: zion closed every WebSocket 300 s after the upgrade, busy or not, and the one-day session cap never applied. A chat, a live dashboard or a development server's hot reload behind zion was cut every five minutes and had to reconnect. The limit now counts silence: any byte read from either side restarts it. Tests with paused time hold the close instant: a session with a byte every 60 s, from the client or from the upstream alone, is open after 20 minutes and closes 300 s after its last byte; a silent one closes at 300 s; a busy one closes at the session cap. Put the old pipe back and those three fail (the session cap one with `lasted 300s, expected 600s`).
- **`[server] websocket_idle_secs` (default 300) and `websocket_max_session_secs` (default 86400)** set the two limits, which were fixed in the code; `0` turns either off. Applied on reload to sessions opened after it.

- **The "empty zig cache" of the release build was empty by luck, not by the step that said so.** 0.13.0 set `ZIG_GLOBAL_CACHE_DIR` to a new directory so that no C object of another build could be reused (the allocator's has its compile date in it). But the action that installs zig points `ZIG_LOCAL_CACHE_DIR` into the workspace too, which is where the objects go, and restores that directory from an earlier run of the same job. The 0.13.0 release found no earlier cache and its binaries are right (the date in each is the commit's; the musl and the PGO binary were rebuilt to the byte on another machine). A check run after the release was not so lucky: the job that builds one tree in two places restored the cache of its previous run, and both of its builds carried that run's date and differed from the published binary. The workflows now disable that cache, set both directories, and `scripts/check-build-date.sh` reads the date back from the binary: the release stages nothing whose date is not the commit's, and the two-places job fails on it.

## [0.13.0] - 2026-10-10

**The release binaries now run on any x86-64 and any 64-bit ARM processor. Up to 0.12 the x86_64 ones needed AVX2 and the aarch64 ones ARMv8.2, stopped with an illegal instruction without, and nothing said so; on aarch64 the change costs a few percent of CPU on a recent core (third and fourth upgrade notes).** Two changes of behaviour to read first: zion sends 2 TLS session tickets where it sent 4, and a connection that negotiated `h2` has to speak HTTP/2. The rest is how a release is built and checked: every binary is run on an emulated baseline processor before it is signed, the `-pgo` tarball is the plain build plus a profile again and is rebuilt from that profile to the byte, and a release can be rebuilt on any machine.

### Upgrade notes

- **zion now sends 2 TLS 1.3 session tickets after a full handshake, not 4** (`[tls] session_tickets`, default `2`; set `4` to get the previous behaviour). Each ticket costs about 25 µs of server CPU per full handshake and the client has to parse it: on one core a handshake went from 309 µs with 4 tickets to 257 µs with 2 (3.2k → 3.9k handshakes a second, −17 % CPU), and to 233 µs with 1. The extra two were there for clients that open several connections at once and resume each with its own ticket; if yours do and you see more full handshakes after upgrading (`zion_tls_handshake_duration` count against resumed sessions), raise the value. `0` sends none, and more than 16 is a config error. Read at start-up.
- **zion now turns transparent huge pages off for its own process** (`prctl(PR_SET_THP_DISABLE)` at start-up; nothing system-wide). It matters only where `/sys/kernel/mm/transparent_hugepage/enabled` is `always`: there the process held 1.3 to 2.4 times what the response cache counts, depending on the machine, and now holds 1.1. CPU per request did not change in the measurements (see Fixed). To keep huge pages, start zion with `MIMALLOC_ALLOW_THP=1` in its environment.
- **The Linux x86_64 binaries, the Windows binary, the Intel macOS binary and the amd64 image no longer need AVX2.** Up to v0.12.0 they were compiled for `x86-64-v3` (AVX2, BMI2, FMA: Haswell, 2013, or newer) and stopped with an illegal instruction on anything older, before printing a word. They are now compiled for the baseline of their target (SSE2 on Linux; the compiler's defaults on Windows and macOS). Nothing to do on upgrade. What the flag bought is in Fixed; to build for the machine you are on, `RUSTFLAGS="-C target-cpu=native" cargo build --release`. The Linux aarch64 ones are the next note.
- **The Linux aarch64 binaries and the arm64 image now run on any 64-bit ARM processor, and cost a few percent more CPU on a recent one.** Up to v0.12.0 they were compiled for `neoverse-n1` (ARMv8.2) and stopped with an illegal instruction on a Cortex-A53 or a Cortex-A72: Raspberry Pi 3 and 4, Graviton 1. They are now compiled for the compiler's default (ARMv8.0). On a Neoverse N2 that costs 1 to 7 % of CPU per request on cached responses with the gnu build, and up to 6 % on cached, proxied and WAF requests with the musl build; a TLS handshake costs the same (see Fixed). To get the previous build, `RUSTFLAGS="-C target-cpu=neoverse-n1" cargo build --release`.
- **The `-pgo` Linux tarball (`…-x86_64-unknown-linux-gnu-pgo.tar.gz`) now runs on glibc 2.28 and newer**, as the plain tarball does: up to v0.12.0 it needed glibc 2.38, so it did not start on Debian 12, Ubuntu 22.04 or RHEL 9. It is now built like the plain one, with the profile as the only difference. Its processor requirement does not change: like every Linux x86_64 binary from this release on (the x86_64 note above) it is built for baseline x86-64, which up to v0.12.0 it was by mistake.
- **A connection that negotiated `h2` in the TLS handshake has to open with the HTTP/2 preface.** One that sends anything else, a well-formed HTTP/1.1 request included, used to be answered in HTTP/1.1 and is now sent `GOAWAY(PROTOCOL_ERROR)` and closed (see Fixed). No client that offers `h2` and is given it speaks anything else; connections that negotiated `http/1.1` or nothing, and the plaintext listener, are as before.
- No setting was removed or renamed. `[tls] session_tickets` is new.

### Changed

- **`[tls] session_tickets`, default 2.** See the upgrade note. Measured on the dedicated host, one core, wrk with `Connection: close`: 4 tickets 309 µs and 3.2k handshakes a second, 2 tickets 257 µs and 3.9k, 1 ticket 233 µs and 4.3k (nginx: 412 µs). A real client counted the tickets on the wire in a test: 2 by default, 5 with `5`, none with `0`.
- **`zion bootstrap` says what the binary was built for**: `build_target` (the target triple) and `build_target_features` (the CPU features the compiler was allowed to assume everywhere in it), next to the fields that describe the machine. A test holds the list against what the compiler says of the code it compiled.
- **A release fails if a binary assumes more than its target's baseline** (`scripts/cpu-baseline-smoke.sh`, in `release.yml` before anything is staged or attested, and in the new `cpu-baseline.yml` on pull requests that touch what decides it). Every binary must declare the compiler's defaults for its target. The Linux ones (tarballs and the images') must also serve TLS, HTTP/1.1 and HTTP/2, files, proxied and cached responses and WAF verdicts under `qemu` with a processor model that has the architecture's baseline and nothing later: a first-generation Opteron, a Cortex-A53. Two controls: a one-instruction AVX2 program (LSE on ARM) must stop under that model and run under a newer one, and the script must refuse the published v0.12.0 binaries.
- **The Linux release binaries no longer carry the paths of the machine that built them, and can be rebuilt anywhere** (#669). A binary has the source paths of its dependencies in it (their panic locations): cargo's home, and with the `rust-src` component the toolchain's directory. `scripts/remap-rustflags.sh` gives the two `--remap-path-prefix` flags that turn them into `/cargo` and the compiler's `/rustc/<commit>`, and the release builds with them and with an empty zig cache (zig reuses a compiled C object whatever `SOURCE_DATE_EPOCH` is, and the allocator's has its compile time in it). Measured on the 0.12 source: two builds that differed in the checkout directory, in cargo's home and in the toolchain's components were identical; the same build on a zig cache left by another day's build was not. `reproducibility.yml` now rebuilds such a release somewhere else on purpose, and on pull requests builds the tree in two places and requires one binary, with a third build without the flags that must differ. `scripts/pgo-build.sh` carries the flags the caller set in `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` instead of refusing them.
- **The PGO build trains on what zion does, checks itself, and publishes its profile.** `scripts/pgo-train.sh` replaces the three-endpoint, thirty-second workload: fixed request counts instead of durations, HTTP/1.1 and HTTP/2, cache hits, proxied requests, files from disk (whole, `304`, `Range`), full handshakes, POST bodies through the WAF and past it, refused requests, error paths, with the access log on and off and with an ECDSA and an RSA certificate. It executes about 2,590 of zion's Rust functions where the old one executed 2,312 (none of the HTTP/2 stack), and over HTTP/2 the profile is worth −17 % of CPU per request instead of −3 %. `scripts/pgo-build.sh` is the whole pipeline, for the release and for a developer, and stops when a training phase does not complete, when the profile covers too little or is of another build, when the binary was not compiled with the profile, when it needs a newer glibc, or when the test suite compiled with the same profile fails. The profile ships as `…-pgo.profdata` with its own provenance: with it, the commit and `SOURCE_DATE_EPOCH`, the script rebuilds the same binary. `scripts/pgo-collect.sh` is gone; `benchmarks/bench-pgo.sh` runs the new script. The compiler reads the profile from a path made of the profile's sha256 (`/tmp/zion-pgo/<sha256>.profdata`): the path is on every rustc command line and the binary's layout follows it, so one profile read from two paths gave two binaries differing in 7,015 bytes, and a new profile at an old path would have left the dependencies compiled with the old one. With the hash in the path, two work directories gave the same binary, another profile recompiled every crate, and the first profile again gave the first binary.
- **Internal: a pull request that touches the PGO pipeline now runs it** (`.github/workflows/pgo.yml`: the scripts, the two workflows, the training backend, `.cargo/config.toml`, the toolchain pin). It builds as the release does, with the release's checks, runs the binary under the emulated baseline processor (`scripts/cpu-baseline-smoke.sh`, as the release does for every binary), then builds again from the profile alone and compares the two binaries. The artefact used to be built only on a tag.

### Fixed

- **A released binary did not start on an x86-64 processor without AVX2, and nothing said so** (#662). `.cargo/config.toml` compiled every x86_64 build outside macOS with `-C target-cpu=x86-64-v3`, the release pinned the Intel macOS build to the same, and the requirement was in no README or doc. Under emulation the v0.12.0 gnu and musl binaries end with an illegal instruction at `--version` on a first-generation Opteron, a Core 2 and a Nehalem, and serve on a Haswell. Measured on v0.12.0, a baseline build against the `x86-64-v3` one, CPU per request, two runs of five interleaved trials: between −1.3 % and +3.6 % over seven workloads, and only one of them (a cached document with the access log on, +1.7 % and +3.3 %) on the same side of zero in every trial; a full TLS handshake +0.2 % in both. The 41 criterion microbenchmarks of the request path's pieces, two passes per build: none faster with the flag beyond twice its pass-to-pass noise, 15 faster without it beyond twice theirs (the WAF scan of a clean body by 5 to 11 %, trace-header parsing by 13 to 22 %). The flag is gone; the baseline build under the same emulation serves on all of them.
- **A released aarch64 binary did not start on a Cortex-A53 or a Cortex-A72** (#666). `.cargo/config.toml` compiled every aarch64 build outside macOS with `-C target-cpu=neoverse-n1`, under a comment that said "RPi 4+": a Raspberry Pi 4 is a Cortex-A72, which is ARMv8.0. Under emulation the v0.12.0 gnu and musl binaries end with an illegal instruction at `--version` on both cores and serve on a Cortex-A76 and a Neoverse N1; builds without the flag serve on all of them. What the flag bought was measured on a Neoverse N2 with two workers, eight paired trials, two independent runs, against a control of two copies of one binary (medians within 1.3 % of each other): the gnu build without it costs +1.1 % and +3.8 % on a cached response over HTTP/1.1, +4.7 % and +6.9 % over HTTP/2, and nothing outside the control's range on proxied requests, WAF bodies and handshakes; the musl build +2.1 to +5.6 % on a cached response over HTTP/1.1, on proxied requests and on WAF bodies, and −0.5 % and +4.3 % on a cached response over HTTP/2 (rustc 1.88 compiles the atomics of that target as exclusive pairs; the gnu target's go through a helper that uses the LSE instructions where the processor has them, and with a newer compiler (1.98 does it) musl's do too, which on these workloads is worth 2 to 4 % on proxied and WAF requests). With four workers on four cores the costs are of the same size (musl +2.4 to +5.5 %); more cores were not measured. The flag is gone, and the release now runs every Linux binary under an emulated baseline processor of its architecture.
- **The `-pgo` tarball was not the plain build plus a profile: it was compiled with other flags and linked against another glibc.** The release passed the profile flags in `RUSTFLAGS`, and Cargo drops the rustflags of `.cargo/config.toml` when that variable is set, so the PGO binary was compiled for baseline x86-64 while every other Linux x86_64 build was `x86-64-v3` (counted in the v0.12.0 artefacts: 111,586 AVX instructions on `ymm` registers in the plain binary, 29,880 in the PGO one, all of them in the dependencies' assembly). That flag is gone from every build in this release (#662), so the two now agree whatever the mechanism; the mechanism is fixed all the same: the profile flags go in `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`, which Cargo joins with the config's, and the script refuses to run with `RUSTFLAGS` set. It was also linked natively on the build runner instead of with cargo-zigbuild, so it needed glibc 2.38 where the plain binary needs 2.28; the optimised build now uses the plain artefact's toolchain. What the profile is worth was measured on the v0.12.0 tree against the plain `x86-64-v3` build, with and without that flag on the PGO side; without it, which is what ships: −30 % CPU per request on a cache hit, −17 % over HTTP/2, −23 % on a proxied request, −11 % on the example-site mix, −9 % serving files from disk, −4 % on a full TLS handshake, twice, no scenario worse ([docs/perf/pgo.md](docs/perf/pgo.md)).
- **A client that negotiated `h2` and then did not speak HTTP/2 was answered in HTTP/1.1** (#663). hyper chooses the protocol from the first bytes of a connection, whatever ALPN selected, so anything but the HTTP/2 preface on an `h2` connection got `HTTP/1.1 400 Bad Request` in text; an HTTP/2 client reads those bytes as the header of a 4.7 MB frame that never arrives (h2spec `http2/3.5`: "unexpected EOF", the one test zion failed on a real resource). Such a connection is now sent the server's `SETTINGS` and `GOAWAY(PROTOCOL_ERROR)` and closed with a TLS `close_notify` (RFC 9113 §3.4), none of its bytes reach the request path, and a throttled `h2_preface` warning names the client. It also applies to a well-formed HTTP/1.1 request sent on a connection that negotiated `h2`, which used to be served: ALPN is an agreement, and no client that offers `h2` and is given it speaks anything else. Connections that negotiated `http/1.1` or nothing, and the plaintext listener, are unchanged.
- **A cached megabyte cost the process a megabyte and a half, or more, where transparent huge pages are always on.** `cache_max_memory_mb` is a budget on what the cache counts, and #590 made the process hold about 1.1 times that by stopping mimalloc from committing its arena eagerly. That held where the kernel's setting is `madvise`. Where it is `always` (the GitHub runners, for one), the kernel backs the arena with 2 MiB pages and a page touched brings in two megabytes: with 150 MiB of cached 1 MiB bodies a release build grew by 200 to 260 MiB on most runners (the same built as the release artefacts are) and by 330 to 360 on two, steadily, and by 161 to 171 MiB with huge pages off; with 200 MiB cached, 38 to 68 MiB of the process were huge pages. zion now turns them off for its own process. Eight alternated runs of one binary found no cost in CPU per request: 34.9 against 34.8 µs for a 5 KB cached document, 843 against 818 µs for a cached megabyte. The test that guards the ratio saw this only in release builds, which CI does not run, and once in a debug run (#657, 1.52); a new test reads the switch itself from `/proc/<pid>/status`, which says the same on every Linux machine, and another repeats the ratio with `MIMALLOC_ALLOW_THP` set. (#657)

### Documentation

- **The recipe for rebuilding a release named the versions and left out two things the bytes depend on** (#669). The binary carries the source paths of its dependencies, so cargo's home has to be where the release's runner has it (`/home/runner/.cargo`); and a toolchain with the `rust-src` component, which this repository's own `rust-toolchain.toml` installs, writes the standard library's paths as they are on the local disk where the release has the compiler's fixed `/rustc/<commit>/`. Rebuilt on a machine that is not a GitHub runner: with both conditions the published musl binary byte for byte, with either one missing other bytes, and the same binary from two different checkout directories. `docs/security/supply-chain.md` has the steps as they were run, and says that the weekly `reproducibility.yml` runs where both conditions hold by themselves.

## [0.12.0] - 2026-10-09

**zion now answers 400 to an HTTP/1.1 request without `Host`, with two `Host` headers or with an invalid one: read the first upgrade note if anything of yours sends such requests.** The rest is CPU and tail latency, measured on a dedicated host against v0.11.0: serving files from disk, the access log and a proxied request cost less per request, and past 256 busy connections on a worker the extra connections are no longer served several times slower than the first 256.

### Upgrade notes

- **An HTTP/1.1 request without `Host`, with more than one, or with an invalid value now gets a 400 and the connection is closed** (RFC 9112 §3.2). A hand-written health probe or an old script that sends HTTP/1.1 without `Host` must add one. HTTP/1.0 may still omit it, and HTTP/2 and HTTP/3 are not affected.
- **Headers named in a request's `Connection` header are no longer forwarded to the upstream** (RFC 9110 §7.6.1): `Connection: keep-alive, X-Remove-Me` now removes `X-Remove-Me`. If an upstream relied on receiving a header the client listed there, send it another way.
- **Log lines reach stderr in batches, up to about 2 ms after they are logged.** A process killed outright (SIGKILL, power loss) can lose the last few lines; a clean shutdown and a panic still flush the queue first. `log_queue_lines` now bounds the lines not yet written, the batch being written included.
- **The text log is no longer coloured when stderr is not a terminal** (or `NO_COLOR` is set). It was coloured whatever stderr was, so `docker logs`, journald and files carried escape sequences around every field; a parser that stripped them keeps working, one that matched on them needs updating. JSON logs were never coloured.
- No setting was removed or renamed.

### Changed

- **Serving files from disk (`mode = "static"`, no `precompressed`) is about a quarter cheaper per request, and steadier.** The route made seven calls to the blocking thread pool per request (canonicalize the root, canonicalize the file, stat, stat, open, read, close), and every hand-off costs more than the page-cache read it serves. It now resolves, opens and, for a plain GET of a small file, reads in one. On a single core a 28 KB page went from 114-155 µs to 88 µs of CPU per request and from 6.4-8.8k to 11.3k req/s (the old path varied 31% between two identical runs, the new one 0.3%); nginx with `open_file_cache` does the same file in 49 µs. No behaviour changes: the same checks run in the same order (inside the root, regular files only, no FIFO opened), and a request carrying `If-None-Match`, `If-Modified-Since` or `Range` still reads nothing before the validators are checked. Routes with `precompressed = true` keep their previous path.

- **Every request is a little cheaper: header names the hot path touches are now built at compile time.** `HeaderMap::remove("x-…")` lower-cases, validates and hashes its string key on each call, and a profile (callgrind, one core) put those lookups at 15 % of the instructions of a cache hit: the reserved-header scrub (sixteen names, three classes), the security-header injection, the forwarding hygiene and the response scrub. They are `HeaderName` constants now, the scrub looks at the names a request actually carries before removing anything, and the proxy no longer builds its upstream/trace log text (two `format!`s and `redact_userinfo`) for a request that succeeds. Measured on the dedicated host against master, beyond the 0.2-0.7 % noise of two identical runs: CPU per request −5.8 % on an uncached proxied request, −3.8 % on a cache hit, −2.0 % on the example-site mix (instructions per request −14.5 %, −12.4 %). No behaviour change.

- **The access log costs a third less CPU, and about half as much on a server pinned to few cores.** Two causes, both measured with `strace -c` and callgrind on the dedicated host. The text log was coloured whatever stderr was (`tracing-subscriber` colours by default), so `docker logs`, journald and files carried `\e[2m…\e[0m` around every field and level, and formatting those escapes was half of the formatting cost: it is now coloured only on a terminal with `NO_COLOR` unset (JSON never was). And the log writer thread was woken for every line (two `futex` calls, two context switches and a `write` per line, six extra syscalls per request): it now takes the first line, lets 2 ms of lines gather and writes them in one `write`. One core, cached 5 KB document, access log on: 53.3 → 35.0 µs of CPU per request (−34 %, 18.8k → 28.5k req/s); the example-site mix 87.9 → 68.9 µs (−21.5 %); p99 roughly halved; nginx with its access log on is 34.3 µs on the first. **Two behaviours to know:** a log line reaches stderr up to ~2 ms after it is logged, so a process killed outright (SIGKILL, power loss) can lose the last few lines (a clean shutdown and a panic still flush the queue first), and `log_queue_lines` now bounds the lines not yet written, the batch being written included, so a stalled sink holds exactly that many (it held that many plus the one in the writer's hand).

### Fixed

- **Past 256 busy connections on a worker, the extra connections were served several times slower than the first 256.** A tokio worker's local run queue holds 256 tasks; the overflow goes to the global queue, which the default scheduler tuning polls far less often. With the same total throughput, a cached document at 1024 connections on one core had a median of 9.5 ms and a 90th percentile of 157 ms (nginx on the same rig: 34 and 35 ms): about a fifth of the connections were fast and the rest waited. The runtime now polls the global queue on every tick. Measured four times on the dedicated host with clean canaries: p90 at 1024 connections 132-153 ms → 29 ms, p99 146-172 ms → 33-36 ms, throughput +3.9 % (noise 0.9 %); at 8, 64 and 256 connections nothing moves (≤ 0.9 %). It matters most on few cores and under overload, where a worker has more than 256 runnable connections.

- **An HTTP/1.1 request without `Host`, with two `Host` headers or with an invalid `Host` is now a 400 (and the connection is closed), and the headers named in `Connection` are no longer forwarded** (#648, #649). RFC 9112 §3.2 requires the first, RFC 9110 §7.6.1 the second; zion accepted the requests and forwarded `X-Remove-Me` in `Connection: keep-alive, X-Remove-Me`, and nginx answered 400 to all three Host cases. HTTP/1.0 may still omit `Host`, and HTTP/2 and HTTP/3 carry the authority in the request target, so only HTTP/1.1 is checked. `close`, `keep-alive` and `upgrade` are connection options, not fields: `Upgrade` is left alone for the WebSocket handshake. The removal runs where the request comes in, before zion adds its own headers (the client-certificate fingerprint, the identity and mesh headers), so a client cannot name one of those away. If a client of yours sends HTTP/1.1 without a `Host` (a hand-written health probe, an old script), it now gets a 400: give it one.

- **`[cache_profile.x] mode = "none"` now stores nothing.** The key was documented (`"memory"` or `"none"`) and parsed, but nothing read it: a route that pointed at a `none` profile cached exactly like a `memory` one. It is now an uncached, plain proxied route (every request goes to the upstream, no `X-Zion-Cache` header), even if its mode is `static_cache`. **A config that set `mode = "none"` and was being cached anyway stops caching on upgrade**, which is what it asked for. (#636)
- **Internal: `scripts/update-readme-boot-shot.sh` no longer reports success on a stale screenshot.** It deleted nothing before running `vhs` and only checked that the image file existed, so on 0.9.14 it printed success and left the 0.9.13 image in place. It now removes the old image first (and puts it back if `vhs` fails), and refuses an image byte-identical to the committed one when the version changed. (#602)


### Documentation

- **The mesh is documented as experimental, and its threat model as what the code does.** `--features sovereign-aimp` is an opt-in build that is not in the release artefacts; the mesh guide now opens with what exists, what is frozen (signed rotation and revocation claims #68, `RateSaturation` and the upstream-health quorum #66/#67, and what needs them) and how it would unfreeze, ADR-0008 carries a status update with the reasoning, and the module says so. §10 of the threat model described mitigations that are not implemented (an encrypted transport, a `[mesh].revocation_pubkeys` authority, quorum before a block, IP anonymisation, mesh audit events); it now states the implemented ones, says that the gossip payload is signed but not encrypted and that the per-source rate cap is off by default, notes that with `mesh_score_deny_above` set a trusted key is a deny authority over IPs, and lists the rest under "Not implemented". No code change.
- **`--features otel` is documented as what it is: not active yet.** The OTLP exporter is built and wired, but zion opens no `tracing` span and the exporter ships spans, so a collector receives nothing; the guide, the README, the architecture table, `Cargo.toml` and the module comments said it exported traces. A build with the feature now also logs a WARN at start saying so. `traceparent` propagation and the trace id in the access log, the audit record and the latency exemplar are unaffected and work without the feature. A root span per request is left to its own change (#640, which stays open).


## [0.11.0] - 2026-10-08

**zion now refuses to start with a `[tls] min_version` that is not `"1.2"` or `"1.3"`: read the first upgrade note before you upgrade.** The rest is memory and CPU: the cache costs what it counts on Linux, a cache hit costs the same on every core, and a large static file is about 15 % cheaper. Most of the diff is internal: the boot sequence and the request pipeline are lists of named stages, with the performance measured and unchanged.

### Upgrade notes

- **If your `zion.toml` sets `[tls] min_version` to anything but `"1.2"` or `"1.3"`, fix it before upgrading.** It used to run as TLS 1.3 only without a word, so `"1.1"`, `"TLS1.2"` (meant to allow 1.2) or `"1.3 "` gave 1.3 and nobody noticed. It is now refused when the file is read, with the key and the allowed values in the message, the same as `xff_mode`, `log_format`, `client_auth` and `admin.auth`, which already were. A file that spells it as the docs do is unaffected; `zion doctor` and a reload report it before it bites.
- **On Linux, resident memory is lower with no configuration.** mimalloc no longer commits its arena eagerly: a cached megabyte costs about a megabyte (it cost 1.7 to 2.1), and idle memory roughly halves. If you raised `cache_max_memory_mb` or the container's memory limit to make up for the old overhead, you can take it back. An operator's own `MIMALLOC_ARENA_EAGER_COMMIT` still wins.
- No setting was removed or renamed.

### Added

- **A weekly paired performance check.** `perf-regression` builds the latest release and master on the same runner, measures each twice in turn with the regression harness, and fails when both rounds say CPU per request got worse beyond the noise (10 % at least). It catches a regression of about 10 % or more in a scenario, on a shared runner; the dedicated box stays the place for smaller ones. A failing or silenced cron is reported by `cron-watchdog`. `compare.py` gained `--judge cpu`. The list of checks that block a merge is now written down in CONTRIBUTING.md. (#534)
- **`zion_upstream_connections_opened_total`** counts the TCP connections zion establishes to upstreams. A rate far above the request rate to the same upstreams means connections are not being reused, and each one closed leaves a local port in TIME_WAIT: this is how the churn is seen before the ports run out and requests fail with `502` (#571). An alert on its rate is the early warning. (The failure #571 reported did not reproduce on 0.10.0 or on 0.9.11: 300,000 requests walking 18,750 URLs through a 10,000-entry cache, three runs, no `5xx`, on macOS and on Linux.)

### Changed

- **Internal: `waf-corpus` and `equivalence` are required checks.** Both used to start only when a PR touched the code they guard, so neither could be required. They now start on every PR, a `scope` job asks `scripts/pr-touches.sh` whether the PR touches what they guard, and the real job is skipped otherwise (a skipped job counts as passed). A WAF recall regression or a broken importer now blocks the merge instead of reporting beside it. (#534)
- **A `[tls] min_version` other than `"1.2"` or `"1.3"` is now a config error.** It used to run as `"1.3"` without a word, so a `"1.1"` or a `"TLS1.2"` (meant to allow 1.2) gave TLS 1.3 only and nobody noticed. The key is checked when the file is read, with the other closed sets (`xff_mode`, `log_format`, `client_auth`, `admin.auth`), which keep their messages. A config that spells it as the docs do is unaffected. (#531)
- **Internal: the config's closed sets are types.** `xff_mode`, `log_format`, `tls.client_auth`, `admin.auth` and `tls.min_version` were strings compared at each use site; they are enums parsed when the file is read, and the use sites match exhaustively. The cross-field rules (a CA for `client_auth`, a loopback bind for `internal-ip`) stay in the validator, which is now a list of per-section checks instead of one 700-line function. `config.rs` no longer imports the pool and breaker runtime types: their conversions live next to them. Ten `allow(dead_code)` that were not needed are gone, the remaining ones carry a reason, and `scripts/check-dead-code-allows.sh` (run in CI) refuses a new one without. (#531)
- **Internal: `async_main` is a list of named boot steps.** The 800-line function that read the config, loaded TLS, built the state, started the admin API, the watchers and the listeners, and drained on shutdown is now `boot::load_config`, `load_tls`, `resolve_config`, `build_state`, `spawn_admin_api`, `bind_listeners`, `drain_and_exit` and the like, called in the same order from an `async_main` of about 90 lines. The code is the same, moved; the startup log has the same lines (checked against the previous build on a real run). (#530)
- **Internal: the request pipeline reads as a list of stages.** `process_request_inner` was a single function of about 1,060 lines. It is now 160: route lookup and upstream choice (`dispatch/route.rs`), the auth gate (`gates.rs`), the WAF stage with its body collection (`dispatch/waf_gate.rs`), the bulkhead and circuit-breaker admission, the WebSocket upgrade, the dispatch by route mode, and the trace context and access log (`dispatch/telemetry.rs`) are functions it calls in the order the code ran before. `handle_static_cache`, the cached routes' handler of about 710 lines, is `dispatch/cached.rs`: a 130-line `handle` and the stages it calls (key derivation, RAM lookup, singleflight, circuit breaker and fetch, stale-if-error and revalidation, storing). The code is moved, not changed; the gate-order tests and the end-to-end tests are untouched and pass. (#529)
- **Internal: `main.rs` no longer holds the request path.** The accept loops, the per-connection HTTPS service and the :80 handler moved to a new `accept` module (`listener` imported them from the crate root, a cycle). The :80 handler now asks the HTTPS pipeline's own function whether the target is too long, instead of a hand copy of the rule that had drifted once; the client-certificate header (strip, then set what TLS verified) is one function in `security`. The :80 length cap, which no test covered, has one now. No behaviour change. (#530)
- **Internal: `ZionBody` lives in `http_util`, and the metrics' global scope is written down.** The body type every handler returns was defined in `proxy` (the upstream client), so the security primitives, the static file server and the bulkhead depended on the client for a type; they no longer do. The architecture guide now says why the metrics stay a process-global static and what that means for tests. No behaviour change. (#532)

### Fixed

- **Internal: a test no longer fails when its three errors straddle a log window.** `an_upstream_that_closes_without_close_notify_is_counted_and_logged` asserted exactly one warning from a throttle whose 10-second windows are aligned to the clock; on a slow runner (macOS, 3 cores) the three errors landed on both sides of a boundary and gave two. It now accepts one or two, and still refuses three. (#612's macOS check failed on it.)
- **A cached megabyte now costs the process about a megabyte on Linux.** mimalloc, the global allocator, commits its arena eagerly by default; with that, the process held 1.7 to 2.1 times what `zion_cache_bytes` counts (bodies of 64 KiB, 300 KiB and 1 MiB alike), so a `cache_max_memory_mb` of N MiB held about 2N. zion now turns eager arena commit off at start-up (an operator's own `MIMALLOC_ARENA_EAGER_COMMIT` still wins). Measured: 1.03 to 1.07 times, the same as glibc's malloc. Idle and light-load resident memory also fell by about half (36 to 18 MiB serving one cached object), with no change in CPU per request or throughput on the regression harness. (#590)
- **A cache hit from a worker thread's own copy costs the same on eight threads as on one.** The per-thread copy shared its body and header values with the shared store and every other thread's copy, so each hit was ten atomic operations on cache lines the other cores were using: eight threads on one hot key paid 2,247 ns a lookup against 95 ns for one (macOS; Linux 1,042 against 178). Small bodies (16 KiB or less) are now copied into the thread's L1 at promotion, the response metadata is one `Arc` instead of four header values, and the clock is read once per hit. A lookup is now 43 ns on one to four threads (69 ns on eight, on ten cores) on macOS and 99 ns on one thread and 111 on four on Linux. The end-to-end cost of a request (about 47 us of CPU on the regression harness) does not move beyond the noise: the lookup was never a large part of it, and the change matters on a machine with many cores serving one hot object. The copies are at most 16 KiB each and outside `cache_max_memory_mb`, like the L1 entries they replace. (#577)
- **Serving a large static file costs about 15 % less CPU.** A static file above 576 KiB is streamed; the streamed path read it 64 KiB at a time through `tokio::fs::File` (two trips through the blocking pool and two extra copies per chunk). It now reads 128 KiB blocks on the blocking pool straight into the buffer the 64 KiB frames are cut from, with the same 576 KiB in-flight bound per request. On the regression harness (Linux): 1 MiB 1,780 to 1,530 us of CPU per request, 10 MiB 16.9 to 14.5 ms; the one-shot read it replaced costs 1,360 and 13.4, so the streamed path is now within 12 % of it (it was 31 %). (#564)
- **The container image no longer depends on the builder's `umask`.** Rebuilding v0.10.0's image (the first built with `rewrite-timestamp`) gave the same layers as the published one, the compiled binary included, except the one that holds `/etc/zion/zion.toml`: its file mode was `0664` under a `umask 002` and `0644` under `022`. The file is now put in place in the build stage with explicit modes (`0755` for the directory, `0644` for the file). (#538)

### Dependencies

- `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` and `opentelemetry-semantic-conventions` 0.32 → 0.33 with `tracing-opentelemetry` 0.34 (the `otel` feature; no code change), and `jsonwebtoken` 11.0 → 11.1 (its delta audited). See #640: the `otel` feature currently exports nothing for requests, because zion creates no spans; that is not new.

## [0.10.0] - 2026-10-07

**A token that expires more than 24 hours from now is refused by default: read the first upgrade note before you upgrade.** The rest is a latency fix for requests with a body to an HTTP/2 upstream on Linux, release-build reproducibility, and the last archived dependency gone.

### Upgrade notes

- **If you issue tokens that live longer than 24 hours, set `max_token_lifetime_secs` before upgrading.** `[auth_profile.x] max_token_lifetime_secs` now defaults to `86400` (it was unset, meaning no cap): a profile without it answers `403` to a token whose `exp` is further out. Set it to the longest lifetime you issue, or to `0` for no cap. If `zion_auth_long_lived_tokens_total` stayed at zero since 0.9.9, nothing changes for you. (#553)
- **Requests with a body to an HTTP/2 upstream are faster on Linux (no configuration).** They no longer wait ~40 ms on the way (see Fixed). If you sized timeouts or capacity around that latency, they now have headroom.
- No setting was removed. `h2_control_frames_per_sec` stays off by default (see Documentation).

### Changed

- **A token that expires more than 24 hours from now is refused by default.** `[auth_profile.x] max_token_lifetime_secs` now defaults to `86400` (it was unset, meaning no cap): a profile without the setting answers `403` to a token whose `exp` is further out than that (plus `leeway_secs`). This was announced in 0.9.9 (#553, step 1: a boot warning and `zion_auth_long_lived_tokens_total`). **Before upgrading**, if you issue tokens that live longer than 24 hours, set `max_token_lifetime_secs` to the longest lifetime you issue, or to `0` for no cap; if the counter stayed at zero, nothing changes for you. The first refusal each minute is logged with the token's remaining lifetime and the cap (never the token); the boot message for a profile without the setting is now informational. `zion_auth_long_lived_tokens_total` now counts the tokens accepted past 24 h under `0` or a larger cap. (#553)
- **Release builds are pinned further, and the container image can be rebuilt to the same digest.** `cargo-zigbuild` (0.23.4) and `cargo-cyclonedx` (0.5.9) are installed at the versions that built v0.9.15 instead of "latest" (zig was already 0.13.0). The image's `created` label and annotation are the commit's time, not the clock's, and the per-arch images are exported with `rewrite-timestamp=true`, so layer file times no longer carry the checkout's. Measured on two no-cache builds of one commit: the compiled binary is identical (same sha256); the image digests differ without `rewrite-timestamp` and are equal with it. The first release built this way is the next one. A weekly job (`reproducibility.yml`) now rebuilds the latest release's Linux musl binary from its tag and compares it with the published one. The Dockerfile comment that promised a bit-stable plain `docker build` is corrected. (#538)
- **`rustls-pemfile` is gone.** It is archived (RUSTSEC-2025-0134) and read every certificate and key zion loads; the advisory ignore was due to expire on 2026-12-01. PEM files are now read through `rustls::pki_types`, the parser `rustls-pemfile` itself wrapped, so what zion accepts does not change: a test records how the old crate read 41 inputs (every key kind, chains, CRLF, junk between blocks, damaged blocks) and the new reader must read them the same. Boot with every key kind (RSA PKCS#8 and PKCS#1, EC SEC1 and PKCS#8, Ed25519) is tested against the real binary. One difference an operator may see: a certificate or key path that is a directory now fails with the system's error instead of a PEM parse error. No setting changes. (#537)

### Fixed

- **A request with a body no longer waits ~40 ms on its way to an upstream (Linux).** The pooled upstream sockets did not set `TCP_NODELAY`, unlike the accepted client sockets and the WebSocket dials. zion writes a request as several small frames (HTTP/2: HEADERS, then DATA), so with Nagle on the second frame waited for the ACK of the first, which the peer's delayed ACK holds back for about 40 ms. Measured with the real binary on Linux: 40 sequential POSTs with a small body to an HTTP/2 upstream took 1,719 ms (43 ms each); with the fix, 65 ms. Eight concurrent gRPC unary calls through zion made 190 calls a second against 14,000 direct to the backend, and 7,900 with the fix. Requests without a body (a plain `GET`) were not affected, which is why the throughput benchmarks never showed it. (#618)

### Documentation

- **`h2_control_frames_per_sec` stays opt-in, with measured numbers.** Measured through zion (#561): grpc-go sends thousands of control frames a second on a fast link (one `PING` per batch of data, so the rate follows the round-trip time: 1,411 with unary calls and 1,700 on a bidirectional stream at 0.2 ms, 17,200 on loopback), so a default of `1000` would close busy gRPC connections; the C-core gRPC clients send 6 to 13, curl, nghttp, h2load and Chrome 2 to 3. The guide now says to read `zion_h2_control_frames_peak` first when gRPC is in front. The rig (`benchmarks/h2-control/`) reproduces the numbers and measures a browser. Firefox and Safari are not measured yet. (#561)

## [0.9.15] - 2026-10-07

**Reliability and visibility: things that went wrong quietly now say so, and a few that could hurt after a crash or a lost packet no longer do.** Two behaviours change; read the first two notes.

### Upgrade notes

- **A health probe that fails once no longer marks the upstream down.** An upstream now needs `unhealthy_threshold` (default `2`) failed probes in a row; one that is failing is probed again within 100 to 300 ms, so a backend that is really down is marked down a fraction of a second later than before. `unhealthy_threshold = 1` in `[upstream.x]` is the old behaviour. `healthy_threshold` (default `1`) is the number of successes in a row that brings it back.
- **A request body that breaks on the way is answered `400` (or `408` if it stalls), not `413`.** `413` now means only that the body was over the size cap. If you alert on `413`, expect it to drop to the real oversize uploads.
- No setting was removed. New, all optional: `unhealthy_threshold`, `healthy_threshold`, `client_crl_enforce_next_update` (in `[tls]` and `[admin]`, default `false`: an expired CRL keeps being applied, as before).
- New metrics: `zion_audit_prune_failures_total`, `zion_upstream_body_errors_total{kind}`, `zion_mesh_recv_errors_total`, `zion_tls_client_crl_next_update_timestamp_seconds{listener}`. Alert on the last one: `time() - zion_tls_client_crl_next_update_timestamp_seconds > 0`.

### Fixed

- **Audit retention (`[audit] max_files`) only counts and deletes the writer's own segments.** The prune took every file named `<log>.<anything>` next to the log, so an operator's `audit.log.verified` or a logrotate `audit.log.1.gz` counted toward the limit and could be deleted as the oldest. It now matches `<log>.<nanoseconds>[.<n>]` only. (#536)
- **A failed prune is logged and counted** (`zion_audit_prune_failures_total`) instead of ignored; before, a retention bound that stopped holding was visible only when the disk filled. (#535)
- **A certificate renewal killed half way no longer stops the next boot.** A renewal renames the new key into place and then the new certificate; killed between the two (a `kill -9`, a power loss), it left the new key beside the old certificate, which zion refused at boot until someone renamed the backup of the old key by hand. At boot zion now puts that key back when it matches the certificate, logs it at `WARN`, and keeps the key it replaced as `<key>.zion-unpaired`. A pair with no matching backup still refuses to boot; a running zion never restores anything. (#536)
- **One lost health probe no longer marks an upstream down.** A single failed active probe flipped a healthy upstream to DOWN and sent its traffic to `503` (or to the next pool member) until the next probe. An upstream now needs `unhealthy_threshold` failed probes in a row (default `2`; `1` is the old behaviour) and `healthy_threshold` successes in a row to come back (default `1`). An upstream with a failure not yet confirmed is probed again within 100 to 300 ms, so a backend that is really down is detected a fraction of a second later than before, not 30 s. (#540)
- **A hung renewal no longer stops renewals for good.** The `renew.sh` fallback was waited for without a limit, inside the one loop that renews the certificate. Both it and the native ACME flow now have 10 minutes; the script is killed together with what it started, and the attempt is counted as failed and retried on the backoff. (#540)
- **A client CRL that is out of date is visible, and can be made to refuse.** An expired `nextUpdate` was not enforced and not reported: the stale list kept being applied and nothing said so. That default stays (failing closed would lock out every client, the admin API included, the day whoever publishes the list stops), but zion now reports `zion_tls_client_crl_next_update_timestamp_seconds{listener="tls"|"admin"}` (the earliest `nextUpdate` in the file, refreshed at every load and reload) and logs a `WARN` naming the file when the list is expired or expires within 7 days. New opt-in `client_crl_enforce_next_update = true` (in `[tls]` and in `[admin]`) refuses every client certificate once the list has expired, until a fresh one is published. (#601)
- **A request body that breaks on the way is `400`, not `413`, and the cause is logged.** On a route with a WAF profile (buffered path) every failed body read was answered `413 request body too large`: a client reset or a malformed chunked body looked like an oversize upload in the client's error and in the status counters. Only an overflow of the size cap is `413` now; a body that did not arrive in time is `408`, and both log the cause (a few lines every ten seconds at most). (#535)
- **An HTTP/3 request that fails inside zion is logged** with the remote address, method and path, as is an HTTP/3 request body stream that breaks; before, the only trace of the `500` was the metrics. (#535)
- **The mesh gossip receiver backs off when its socket keeps failing** (10 ms doubling to 1 s) instead of retrying at full speed, logs the first failure of a run, and counts the errors in `zion_mesh_recv_errors_total`. (#535)
- **An upstream that closes its TLS session without `close_notify` is no longer silent.** When the response is delimited by the close, zion cannot tell its end from a truncation and ends the client's stream with an error (a reset over HTTP/2); nothing said why. The cut-off responses are counted in `zion_upstream_body_errors_total{kind="tls_truncated"}` (`kind="other"` for any other body failure) and the first of each in ten seconds is logged with the upstream's address. Behaviour toward the client is unchanged. (#598)

### Changed

- **Dependabot proposes Rust crate updates again, and auto-merge is narrower.** Cargo version updates were paused "for the v0.7.4 validation window" and stayed paused; they are now weekly, grouped (patch / minor), at most 3 open at once, and every pin in the `ignore` list still stands. Auto-merge, which covered patch and minor updates of everything, now covers **patch updates of cargo and npm only**; GitHub Actions, Docker and any minor or major update wait for a person. CI configuration only; nothing in the binary changes. (#537)

## [0.9.14] - 2026-10-07

**Security release: path normalization could leave a path non-canonical, bypassing per-route policy.** If you rely on Zion's per-path policy (`internal_only`, `auth_profile`, WAF profile selection) to protect content on an upstream that decodes the request path, upgrade. Advisory: GHSA-fgvc-6568-8g3c.

### Upgrade notes

- **Upgrade if you use per-route policy** (`internal_only`, `auth_profile`, per-route WAF profiles). Nothing to configure.
- **A path that one normalization pass does not bring to a canonical form is now refused with `400`.** Paths written correctly are unaffected.
- No setting was removed. The rest of this release is tests and CI (a performance regression harness in `benchmarks/regress/`, a test fix, a wider WAF-corpus path filter).

### Security

- **Path normalization is checked for canonical form, and a path that needs a second pass is refused with `400`.** zion normalizes the request path before routing, policy checks and forwarding, and the upstream decodes it once more. A path that decoding left in a non-canonical state could be routed by zion under one reading and served by the upstream under another, which bypasses route-level policy such as `internal_only`. Such paths are now refused instead of routed; a path written correctly is never affected. Found by reading the code while planning #533; the fix is tested through the real gate pipeline. If you run an upstream that serves content you protect with `internal_only`, auth or WAF profiles on specific paths, upgrade.

## [0.9.13] - 2026-10-06

**The Italian and EU address tables (`geo-ita`, `geo-eu`): what a class means changed, and so did how the tables are kept.** The official binaries and the container are built without them, so if you run those this release brings you one fix (a full `Vary` index, below). If you build with a `geo-*` feature, read the upgrade notes: two classes answer differently.

### Upgrade notes

- **If you do not build with `geo-ita` or `geo-eu`: nothing to do.**
- **A role class now needs a registration in the region, not only a curated ASN.** `datacenter_ita` holds 1.3 million IPv4 addresses where it held 9.2 million: what a curated hoster announces from space registered outside Italy is no longer Italian. `datacenter_eu` loses 17 % of its IPv4 and 81 % of its IPv6 (space registered outside the EU-27, most of it in the Seychelles); `residential_eu` loses 0.25 %, `gov_eu` 0.05 %. What leaves is `datacenter_eu` when it is registered in a member state and `unknown` otherwise. **If you deny, allow or count a datacenter class, check your rules and dashboards against this.** `gov_ita`, `residential_ita` and `eu` do not change.
- **The tables follow the weekly snapshots with a delay.** A range enters a class after 2 weekly snapshots that agree and leaves or changes after 3. New address space is classified a week later than before, and a range that really left keeps its class for two more weeks. Ranges that were announced on and off no longer flip.
- **`[sovereign.overrides]` is new**: your own class for a CIDR, read before the tables, at boot and on reload. If a row is wrong for you, this corrects it without a rebuild.
- **A build now says how old its tables are**: in the boot line, with a warning past 45 days, and as `zion_sovereign_data_snapshot_timestamp_seconds{region}`. A long-running binary will start warning; rebuild from a newer release to refresh the tables.
- **The embedded tables are the 2026-10-06 snapshot.** Wind Tre's second ASN (AS24608) is curated from this release, and its 533,504 addresses not yet in the table enter with a later refresh, as any new observation does.
- No setting was removed.

### Changed

- **The address tables are held to one pinned address per curated ASN** (#568). The tests of a table used to check three or four addresses, two of them "the first row of the class". They now hold 82: one per curated ASN, IPv4 and IPv6, each with the class it must have, plus twelve that must stay `unknown` (among them the United Kingdom, Switzerland and Norway: in Europe, not in the EU-27), a floor on every class, and no row in reserved address space. These run on every pull request, also in the default test job.
- **The weekly refresh of the Italian and EU address tables checks its sources and measures what it changes** (#568, first part). The tables behind `[sovereign]` are rebuilt every week from RIPE's delegation file and a BGP snapshot from IPtoASN, and until now whatever was downloaded was turned into a table: a truncated file, an error page or a stale copy all produced a green pull request. The generator now refuses a source that fails its own arithmetic (RIPE's record counts, date and published MD5; IPtoASN covering the address space with no hole; nothing older than a week), and both tables are cut from one download instead of two taken minutes apart. The new table is then compared with the one it replaces, address by address: a class that moves by more than a fifth stops the refresh, and one that moves by more than 2 %, or a /18 (IPv6: a /32) entering or leaving a role class, opens the pull request as a draft with the reason at the top. The pull request body is now written from that comparison: the sources and their dates, the addresses each class holds before and after, and the largest blocks that change class, each with the ASN that announces it and the country it is registered in. Nothing changes in the binary.
- **The Italian and EU address tables no longer copy one BGP snapshot** (#568). A prefix announced on and off, or moved between two ASNs of one operator, used to enter and leave the table with each weekly refresh: over nine weeks 49 runs of addresses changed class and changed back, among them a research network's /13 that was not `gov_eu` for a week and a /17 that was `datacenter_eu` for two. A run of addresses now enters a class after 2 weekly snapshots that agree, and leaves or changes class after 3; one that is observed back in its class before that is never touched. What is waiting is kept in `src/sovereign/data_<region>.pending.json`, next to the table, and each refresh pull request lists it. That memory advances only when a refresh is merged: a refresh left open is named at the top of the next one and closed in its favour. The cost is a delay: new address space is classified a week late, and a range that really left keeps its class for two more weeks. Removing an ASN from the curated list, or changing its role, is not delayed. The tables in this release are unchanged; the rule applies from the next refresh.
- **A role class is for space registered in the region: `datacenter_ita` in Italy, `gov_eu` / `residential_eu` / `datacenter_eu` in the EU-27** (#568). A role came from the ASN alone: every range a curated ASN announced had it, wherever the range was registered. OVH is on the Italian list as a hoster that operates in Italy, and 85 % of the IPv4 addresses called `datacenter_ita` were registered in France, Germany, the United States and elsewhere; 81 % of the IPv6 called `datacenter_eu` was registered outside the EU-27, most of it in the Seychelles. A range now needs both: a curated ASN and a registration in the region. `datacenter_ita` goes from 9.2 million IPv4 addresses to 1.3 million; `datacenter_eu` from 10.4 million to 8.6 million, and loses 81 % of its IPv6; `residential_eu` loses 0.25 %, `gov_eu` 0.05 %. `gov_ita`, `residential_ita` and the `eu` baseline do not change. On a `geo-eu` build 82 % of the addresses that left `datacenter_ita` are `datacenter_eu` (registered in a member state); the rest, and everything on a `geo-ita` build, is `unknown`. **If you deny, allow or count a datacenter class, check what you expect from it**: a range a European hoster announces from American or Asian registrations is no longer a European datacenter.
- **A curated ASN must also be registered where the list expects it, and a failed lookup is no longer called a drift** (#568). The weekly refresh checked each curated ASN's holder by name, which lets "Orange" in Mali pass for Orange in France: the ASN must now also be registered in Italy (Italian list, with OVH as the one named exception) or in an EU-27 country (EU list). And one RIPEstat timeout among the 48 lookups of a refresh used to stop it as "holder drift": each lookup is now tried four times, and one that still fails stops the refresh under its own name. Each refresh pull request also ends with what the curated list leaves out: the share of the region's announced IPv4 space it accounts for (84 % for Italy) and the largest origins that are not on it.
- **The curated lists, reviewed.** AS24608, Wind Tre's second ASN (549,888 IPv4 addresses), joins the Italian residential list: its ranges had no role, and a /18 that Wind Tre moved to it kept leaving the table. As an added ASN it waits two weekly snapshots like any observation, so its ranges enter with a later refresh. Hetzner (AS24940) leaves the Italian list (it stays on the EU one): it announces nothing registered in Italy. AS16265 leaves the EU datacenter list: it has announced no prefix since 2020.

### Fixed

- **With the `Vary` index full, every new varying URL cost a scan of the whole index** (#526). The index of "this URL's responses vary on these headers" is bounded like the cache. Once it was full, each cache miss on a new URL of a route that sends `Vary` swept every rule looking for expired ones (locking every part of the index), found them still alive, and was refused a place anyway: work in proportion to the index, for a request whose URL the client chooses. With 10,000 rules that was 20 µs per such miss, with a million 10 ms. A full index is now swept only when a rule can have expired and not more than once a second; in between, the refusal costs 0.2 µs whatever the size.

### Added

- **`[sovereign.overrides]`: your own class for an address or a range** (#568). The address tables are compiled in, so a row that was wrong for you needed a rebuild. A CIDR and a class in the config are now consulted before the tables, the most specific prefix first, in IPv4 and IPv6; `unknown` takes a range out of the tables. The list is read at boot and on reload. One with a mistake (a CIDR with bits set beyond its prefix, a class this build does not have, the same network twice) is refused whole with every problem named, and on reload the previous list stays in force.
- **A build with the address tables says how old they are** (#568). The tables behind `[sovereign]` are compiled in, and nothing on a running machine said which week they were from. The boot line now names the day of each table's last snapshot (`address tables: ita 2026-10-06, eu 2026-10-06`), a table more than 45 days old is a warning at boot, and `/metrics` carries `zion_sovereign_data_snapshot_timestamp_seconds{region}`, so `(time() - …) / 86400 > 45` can alert on it. The Grafana dashboard has a panel for it. Only on builds with `geo-ita` or `geo-eu`.

## [0.9.12] - 2026-10-05

**Security release: with rate limiting on, a full rate map froze the proxy.** If `rate_limit_rps` is set, upgrade: when the per-IP rate map reached `rate_limit_max_tracked_ips` a request thread could block for ever on the map, and every request behind it. Also in this release: the response cache has a memory budget, a full cache keeps far more hits, and the rate limiter no longer refuses new clients while its map is full of addresses it no longer needs.

### Upgrade notes

- **Upgrade if you use `rate_limit_rps`.** Nothing to configure.
- **The response cache now has a memory budget, on by default**: an eighth of the memory the process may use (the cgroup limit in a container), never less than 32 MiB. A cache that used to hold more than that evicts earlier. Watch `zion_cache_bytes` against the budget and `zion_cache_budget_skipped_total`; raise `[server] cache_max_memory_mb` if the hit rate drops, or set it to `0` for no budget.
- **A full cache evicts the entries stored first**, where it used to pick among the first few of its map. Hit rates under a full cache go up (57 % to 82 % in the test that found it); nothing to configure.
- **`rate_limit_max_tracked_ips` now means what its documentation said**: a new address is refused only when the map holds that many addresses seen in the current window. Before, a map at the cap could refuse new clients for up to a minute.
- **The embedded Italian and EU-27 address tables are the 2026-10-05 snapshot.** It corrects three blocks that were wrong since 0.9.2 (a research network counted as plain EU space, a residential block counted as a datacenter, an Italian residential block missing); how those tables are refreshed is under review (#568).
- No setting was removed.

### Security

- **With rate limiting on, a full rate map froze the proxy.** When the per-IP rate limiter's map reached `rate_limit_max_tracked_ips` and one of the first entries it looked at was stale, it removed that entry while still iterating over the map: the thread waited for a lock it was holding itself and never came back, and every request that needed the same part of the map waited behind it. In a test with a cap of 4, the fifth client hung and after it every request did, `/metrics` included, until restart. Reaching the cap takes 100,000 distinct client addresses within a minute by default, which one host with an IPv6 prefix can produce, so this is a way for an unauthenticated client to stop the proxy. It affects every release since 0.1.8, and only configurations with `rate_limit_rps` set (it is off by default). **Upgrade if you use `rate_limit_rps`.**

### Changed

- **The response cache has a memory budget: `[server] cache_max_memory_mb`** (#524). The cache was bounded by entries (10,000 per profile by default) and by object size (50 MiB), not by bytes: requests for distinct URLs of a cached route could make it hold entries times object size, far more than the machine has. It now keeps a count of what it holds (keys, bodies and 256 bytes per entry) and stays within a budget: a response that would exceed it evicts the entries closest to expiring, as many as it takes, and is served without being stored if room cannot be made. In a test, 200 distinct 1 MiB responses through a 16 MiB budget left 16 MiB in the cache and the process 60 MiB larger; without the budget the cache held all 200. **Upgrade note:** the budget is on by default, at an eighth of the memory the process may use (the cgroup limit in a container) and never less than 32 MiB. A cache that used to hold more than that now evicts earlier: watch `zion_cache_bytes` against the budget and `zion_cache_budget_skipped_total`, and raise `cache_max_memory_mb` if the hit rate drops. `0` turns the budget off.
- **A worker thread's own hot cache keeps small bodies only** (64 KiB or less). Those per-thread copies are outside the budget and could keep a large body alive after the shared cache had dropped it. Larger responses are served from the shared cache on every hit.

### Fixed

- **A full cache evicted the wrong entries** (#525). To make room the cache looked at the first 64 entries of its map, in the map's own order: always the same corner of it. The entries that hashed there were evicted as soon as they were stored, the popular ones among them over and over, while the rest of the cache never moved until it expired. Under a skewed load (Zipf popularity, a cache a third the size of the key set) 57 % of requests were hits. The cache now evicts the entries stored first, and the same load gives 82 %. A key stored again counts as new.
- **Storing one response made every worker throw away its own copies of all the others** (#525). Each worker thread keeps copies of small hot responses so that a hit does not touch the shared store; every store bumped one counter that invalidated all of them, on all threads. Copies are now invalidated by key (in 1,024 groups): with a second client storing new URLs continuously, 99.8 % of hits on a hot object are answered from the worker's own copy. On the test machine this did not change CPU measurably end to end (a lookup is 0.36 µs of a 28 µs request); under 8 threads on one hot key a lookup that finds its copy takes 0.96 µs against 3.3 µs when it does not.
- **An entry evicted from the shared cache could still be served from a worker's own copy** until its TTL. An eviction now invalidates the copies of that key.

- **The rate limiter turned new clients away while its map was full of addresses it no longer needed** (#528). At `rate_limit_max_tracked_ips` the limiter made room by looking for a stale entry among the first 16 of the map, always the same ones. When those belonged to clients still active, every new address was refused with `429` although the rest of the map held addresses not seen for up to a minute (the background clean-up runs every 60 s). A site with more distinct clients per minute than the cap, 100,000 by default, refused new visitors under ordinary traffic. The map is now swept in full when that look finds nothing, once per window at most (about 5 ms per 100,000 entries), so a new address is refused only when the map really holds that many addresses seen in the current window. The setting's documentation said to size it for the clients of one window; that is now what it means.

### Added

- **`zion_cache_bytes`** (gauge) and **`zion_cache_budget_skipped_total`** (counter), for the budget above.
- **`zion_cache_shared_hits_total`**: cache hits answered from the shared store; `zion_cache_hits` minus this were answered from a worker thread's own copy.

## [0.9.11] - 2026-10-05

**Security release for cached routes: one client could make a URL unanswerable for everyone, and requests could wait for ever.** If a route uses `mode = "static_cache"` or a `cache_profile`, upgrade. A client that closed its connection while its request was being fetched from the origin left that URL without an answer for every later request, until restart; and when the origin's response was not stored (a `404`, a `500`, `no-store`), only the first of the requests that had arrived together was answered. Nothing else changes in this release, and there is nothing to configure.

### Security

- **Requests to a cached route could wait for ever, and one client could make a URL unanswerable for everyone.** Concurrent cache misses for the same URL share one origin fetch: the first request fetches, the others wait for it. Three defects in that hand-over, on routes with `mode = "static_cache"` or a `cache_profile`:
  - **A client that went away while its request was being fetched left the URL dead.** The fetch was abandoned with its registration still in place, so every later request for that URL waited on a fetch that no longer existed, until the process was restarted. One request, closed before the origin answered, was enough; no authentication is involved. Present in 0.7.5, and probably in every release that coalesces requests.
  - **When the response was not stored, only the first request got it** (0.8.0 to 0.9.10). A `404`, a `500`, a response with `no-store` or one too large to cache: the request that fetched it was answered and every request that had been waiting for it hung. Six simultaneous requests for a missing asset left five clients waiting until they gave up.
  - **Under load a waiting request could miss the completion** even of a stored response (1 to 4 requests in 300,000 in a benchmark), and hang the same way.

  A waiting request now holds nothing that keeps its own wait alive, the fetch's registration is removed however the fetch ends (the request being dropped included), and completion is published so that a request arriving at that very moment sees it. Requests that waited for a response that was not stored now go to the origin themselves, together, as they would on a route without a cache. **Upgrade if you use `static_cache` or a `cache_profile`.**

## [0.9.10] - 2026-10-05

**Security release: a static route could be made to hold gigabytes by one connection.** `mode = "static"` read every file of up to 64 MiB whole into memory for each request; one HTTP/2 connection asking 100 times for a 32 MiB file held 3.2 GB for as long as it chose not to read (#562). Also in this release: the connection ceiling follows the container's memory limit, HTTP/2 control-frame floods can be bounded, the WAF can scan header values, and zion can present a client certificate to an upstream.

### Upgrade notes

- **Upgrade if a static route serves files larger than a megabyte.** Nothing to configure: files above 576 KiB are streamed. They cost more CPU per request than before (about 1.7 times at 1 MiB, measured on loopback); files of 512 KiB and less are served as they were.
- **In a container, the connection ceiling is now derived from the container's memory limit**, not from the node's RAM, so it is lower than before wherever the limit is below the node's memory (512 MiB: 1,000 connections, where a 32 GiB node used to give 31,980). The per-IP default, an eighth of the ceiling, follows. If the container really serves more connections than that, set `[server] max_connections`.
- **`max_token_lifetime_secs = 0` now means "no cap".** It used to mean a cap of zero seconds, which refused every token.
- **Heads-up: the default of `max_token_lifetime_secs` becomes 86400 (24 h) in the next minor release** (#553). Nothing is refused yet: tokens the future default would refuse are counted in `zion_auth_long_lived_tokens_total` and warned about, see below.
- The new settings (`h2_control_frames_per_sec`, `scan_headers`, the upstream mTLS settings, `max_connections`) are off or unset by default. No setting was removed.

### Added

- **The WAF can scan request header values: `[waf_profile.x] scan_headers`** (#519). The signature WAF looked at the URI and the body, never at a header, so Log4Shell in a `User-Agent` or an injection in a custom header reached the upstream. A profile can now list the headers to scan (`["user-agent", "referer", "x-*"]`; a trailing `*` is a prefix, `"*"` is every header): their values go through the same scanner as the URI, raw and decoded, and a match answers `400`. **Off by default**: measured on a corpus of 124 benign header values, `balanced` blocks none, `aggressive` blocks two (`Origin: http://localhost:3000` and a `Referer` containing `eval(`), and that corpus is not your traffic. Turn it on with `waf_shadow = true` first. The WAF guide has the numbers and suggested lists.

- **`[server] max_connections`** (#527): the connection ceiling can be set, where it was a formula clamped to 100,000 in the code. Higher for a large machine, lower for a small container; `1`..`10000000`; read at start, and a reload that changes it is refused with a message that says so. The boot log states the ceiling in force and warns when it is above what the memory would give. The hardening guide now carries what a connection costs, measured (14 KB after the handshake, 46 to 49 KB idle after a request, about 0.9 MB with a large response in flight), in place of a formula that did not match the code.

- **`[server] h2_control_frames_per_sec`: a bound on HTTP/2 control-frame floods** (#475). One HTTP/2 connection could send `PING`, `SETTINGS`, `WINDOW_UPDATE` or frames of an unknown type as fast as the network took them: each was read, the first two answered, and the connection was never closed (two million `PING`s: two million answers, 34 MB sent back). The HTTP/2 library bounds Rapid Reset and nothing else. With this setting a connection that sends more than that many control frames in a second is closed with `GOAWAY(ENHANCE_YOUR_CALM)`, counted in `zion_h2_control_flood_closed_total{reason}` and logged with the client address. Cancelling requests is not a flood (`RST_STREAM` counts only beyond the streams the connection opened: Chrome leaving a page sends a hundred at once), and neither is a download (`WINDOW_UPDATE`s are allowed in proportion to the bytes written to the client). It holds on every way into HTTP/2: ALPN `h2`, the preface on a TLS connection that negotiated nothing, and the preface on the plaintext listener. **Off by default** (`0`): the frames are counted, and the new gauge `zion_h2_control_frames_peak` shows the highest rate a connection reached, to read before choosing a limit (curl, nghttp, h2load and Chrome send 2 to 3 a second; `1000` is a safe start for them). Firefox, Safari and gRPC clients were not measured. See [Hardening](docs/security/hardening.md#http-2-control-frame-floods).

- **mTLS from zion to an upstream, and a private CA for it** (#503). `[upstream.x] client_cert_path` / `client_key_path` make zion present a client certificate to that upstream; `ca_path` names the CA that signs the upstream's own certificate (it replaces the public roots for that upstream). Until now the first two were refused (they had been accepted and ignored before 0.9.8: zion never presented a certificate), and an `https://` upstream could only have a publicly trusted certificate. The identity is used by proxied requests, pool attempts, WebSocket upgrades, cache fetches and the health probe. It is read and checked when the config is built (a key that is not the certificate's is a config error) and read again on reload: a renewed certificate takes effect with a reload, because the client is keyed by the files' contents.

### Changed

- **Auth: tokens that the future default would refuse are counted and warned about.** A profile without `max_token_lifetime_secs` accepts a token however far its `exp` is, which is what lets a mis-issued or forged token live for years. From the next minor release the default cap is 24 h. Until then: zion warns at boot for every profile without the setting, and a token with more than 24 h left on such a profile is accepted, counted in `zion_auth_long_lived_tokens_total` and reported in the log (once a minute at most; the remaining lifetime only, never the token). If the counter stays at zero the change will not affect you; otherwise set the value you need.
- **`max_token_lifetime_secs = 0` now means "no cap"**, the explicit way to keep today's behaviour after the default changes. It used to mean a cap of zero seconds, which refused every token.

### Fixed

- **The connection ceiling ignored the container's memory limit** (#527). The most connections Zion holds open is derived from memory, and the memory was read from `/proc/meminfo`, which reports the machine. In a container limited to 512 MiB on a 32 GiB node Zion derived 31,980 connections, about 8 GB at its own budget of 256 KB each: under a connection flood the kernel would kill the process long before Zion refused a connection. The cgroup limit is now read (`memory.max` and `memory.high` on cgroup v2, `memory.limit_in_bytes` on v1, on the cgroup and its ancestors, so a systemd `MemoryMax=` counts too) and the smaller of the two is used: the same container derives 1,000. The buffer sizes and the per-IP default that follow from memory follow it too, and the boot report says when a cgroup limit decided. **Upgrade note:** a container whose limit is below the node's RAM gets a lower connection ceiling than before, by design; if it really serves more connections than a quarter of its memory at 256 KB each, set `max_connections`.

- **The cron watchdog raised a false alarm when GitHub answered with old data.** On 2026-10-05 it reported three scheduled workflows as stale for a month that had succeeded within the day: the run listing filtered by `event` and `status` sometimes answers from a state weeks old (4 % of the answers in a sample). `scripts/check-cron-freshness.sh` now asks for the last scheduled success three ways, believes the most recent answer, and asks twice more before reporting a workflow as stale.

### Security

- **A static route read a file of up to 64 MiB whole into memory for every request** (#562). `mode = "static"` streamed only files above 64 MiB; anything smaller was read whole before the first byte was sent, once per request, with nothing shared between requests. One HTTP/2 connection carries 128 requests, so one client asking 100 times for a 32 MiB file made the server hold 3.2 GB, for as long as the client chose not to read; with a 60 MiB file a single connection took the process from 12 MiB to 4.6 GB. No authentication is involved, only a static route that serves a file of some megabytes. A file (or a single range) is now read whole only up to 576 KiB, which is what a streamed response holds in flight anyway, and streamed above that: the same 100 requests hold 91 MiB. Files of 512 KiB and less are served as before; files between 576 KiB and 64 MiB now take the streamed path, which costs more CPU per request (about 1.7 times at 1 MiB, measured on loopback). **Upgrade if a static route serves files larger than a megabyte.**

## [0.9.9] - 2026-10-04

**The memory growth is found and fixed, and it was a security bug.** The response cache could exceed `max_entries` without bound under concurrent requests: that is what made the nightly soak climb to 365 MiB, and it let anyone grow the memory of a `static_cache` route until the process was killed. Also in this release: the cache purge no longer trusts every private address, a client can no longer forge `X-Zion-Mesh-Score`, client certificates can be revoked, upstream credentials and config secrets stay out of the snapshot, logs and error messages, and the CLI stops running with defaults when an argument is wrong. **Upgrade if you use `static_cache` or `cache_profile`.**

### Upgrade notes

- **Cache purge from another host.** `POST /_zion/cache/purge` now answers loopback only while `[server] internal_networks` is empty. A deploy hook that purges from another host, or from the Docker host into a container, gets `403` with a body that says why: list that host in `internal_networks` (the list also applies to the read endpoints, and replaces the default for them).
- **CLI arguments are checked.** A script that passes a flag Zion never knew, or a value it never parsed, now fails (exit 2; exit 1 for `zion import`) where it used to run with defaults. The error names the argument.
- **Config error text changed.** A TOML error is now `line L, column C: message`, without the excerpt of the source line. Tooling that parsed the old multi-line form needs updating.
- **`zion import nginx`: `proxy_read_timeout` is `partial` now, not `unsupported`,** and it emits `request_timeout_ms`. A report compared against an older one will differ.
- **HTTP→HTTPS redirect on non-standard ports** now points at the HTTPS listener's port. If something relied on the old `Location` (which named the HTTP port), it was relying on a broken redirect.
- No setting was removed and no default changed apart from the purge rule above.

### Security

- **The response cache could grow past `max_entries` without bound** (#481). Once full, the cache evicted exactly one entry per insert. Threads evicting at the same moment sample the same entries and pick the same victim: all but one removal found it already gone, each thread inserted anyway, and the map grew by one entry per collision and never came back under the cap. Requests for distinct cacheable URLs sent concurrently to a `static_cache` route therefore grew memory until the process was killed; no authentication is needed, only a cached route whose key the client can vary (path or query). In a test, 8 threads and 32,000 inserts left 18,345 entries under a cap of 64; on the 2 h soak RSS climbed linearly to 365 MiB with a 2,000-entry cap. The cache now evicts until there is room (bounded work per insert), and a cache that is over its cap because a reload lowered it shrinks back, which it never did. **Upgrade if you use `static_cache` or `cache_profile`.**
- **The cache purge is loopback-only unless `internal_networks` is set** (#516). `POST /_zion/cache/purge` shared the rule of the read endpoints: with `[server] internal_networks` empty (the default) any private-range peer was let in. Behind a private-range load balancer, Kubernetes SNAT or a Docker bridge every internet client has a private address, so anyone could flush the cache; Zion only warned about it at boot. The read endpoints (`/metrics`, `/_zion/snapshot.json`, `internal_only` routes) keep their rule and the warning.
- **A client could set `X-Zion-Mesh-Score`** (#523). The header carries the mesh's reputation for the client IP to the upstream, which may use it to add friction or to trust. Zion set it when the mesh had a score, and never removed an inbound copy: a client with no score (or any client, on a build without the mesh) could hand the upstream a reputation of its own choosing. It is now dropped from every request before the pipeline sets the real value, like `X-Auth-Subject` and `X-Auth-Email`.
- **One list of reserved request headers.** The headers an upstream reads as a statement about the request were named in three places (the TLS attestations, the authenticated identity, the routing/host overrides), which is how the mesh score was missed. They are now one table (`src/reserved_headers.rs`) that says who may set each one, used by every listener, and one test walks the whole table through the real HTTPS listener.
- **Client certificates can be revoked** (#520). Neither the data plane nor the admin API had a way to refuse a client certificate that was still within its validity: a leaked one, an operator's included, worked until it expired or the CA was replaced. `[tls] client_crl_path` and `[admin] client_crl_path` take a certificate revocation list (PEM with one or more CRLs, or one DER CRL); a certificate on it is refused at the handshake, and so is one whose issuer has no CRL in the file. The file is re-read when it changes, on both listeners, so publishing a new CRL needs no restart. A CRL file that holds no CRL, or a CRL configured where no client certificate is verified, is a config error.
- **Upstream credentials no longer appear in the snapshot, the logs or config errors** (#521). An upstream URL may carry `user:pass@`. The Prometheus labels already dropped it; `/_zion/snapshot.json` and `GET /admin/config` (the same snapshot) served it verbatim to anything that passes the internal-network gate, the health and failover log lines printed it, and so did the validation messages that name a URL.
- **A rejected config no longer quotes the offending line.** A TOML error printed the source line it failed on, and serde quotes a string value of the wrong type: a typo next to `secret = "..."` or `ip_hmac_key = "..."` copied the secret to the log, to the answer of a rejected `POST /admin/config` and to the audit trail. The message is now `line L, column C: what is wrong`, with the value masked; an unknown field still names the field and the valid ones.

### Added

- **`[upstream.x] request_timeout_ms`** (#517): how long one attempt may take from sending the request to receiving the upstream's response headers. It was a fixed 30 s; that stays the default. Raise it for long-polling, slow report endpoints or uploads slower than 30 s (sending the body counts), lower it for an API that should fail fast. It applies to the single-upstream path, to every attempt of a pool, to cache fetches and to background refreshes. `1`..`3600000` ms: there is no "0 = none", because a request with no deadline holds its connection slot until the 1 h connection cap.
- **`zion import nginx` converts `proxy_read_timeout`** to `request_timeout_ms` (it was `unsupported`), as `partial`: the finding states that Zion bounds the exchange up to the response headers while nginx bounds each gap between two reads. `proxy_send_timeout` stays `unsupported` and now points at `request_timeout_ms`. Two locations that share an upstream but ask for different connect or read timeouts used to keep the first value in silence; the one that is not applied is now a `partial` finding.
- **`[admin] revocations_path`**: revoked token ids survive a restart (#522). The list of `POST /admin/revoke` was in memory only, so a restart made every revoked token valid again until it expired. With this path set, each revocation is written and synced before the API answers, and read back at boot (expired entries are dropped, the file is compacted). A list that exists and cannot be read stops the boot. Still per instance: in a fleet, revoke on every node.
- **`[auth_profile.x] previous_secret_env`**: rotate an HMAC signing key without invalidating every outstanding token. A token whose signature the current key rejects is checked against the previous one; everything else (expiry, issuer, audience) is checked the same. Remove the setting when the old tokens have expired. See "Rotating the signing key" in the auth guide.
- **`[redact] ip_hmac_key_env`**: the key of `ip = "hmac"` can come from an environment variable, like `[audit] key_env` and an auth profile's `secret_env`. With the key every logged token can be reversed by enumerating IPv4, so it should not live in `zion.toml`. The literal `ip_hmac_key` still works, is deprecated and warned about at boot; setting both is a config error.
- **`zion_cache_entries`** gauge: responses held in the shared response cache. The nightly soak asserts it stays within the cap under concurrent load, so the cause above is checked directly and not only through RSS.

### Fixed

- **A cached entry kept the upstream's read buffer alive.** hyper parses response headers without copying, so the `Content-Type`, `Content-Encoding`, `ETag` and `Last-Modified` the cache stored were slices of the connection's read buffer: every entry pinned 8 KiB or more on top of its body. With 4 KB objects the cache used about three times the memory of what it stored. The stored values are now copies.
- **The HTTP→HTTPS redirect went back to the HTTP port on non-standard ports.** The `:80` listener built `Location` from the request's `Host` as it came, port included: with `listen_http = :8080` and `listen_https = :8443` (the defaults of `zion auto`), `http://localhost:8080/` redirected to `https://localhost:8080/`, TLS on the plaintext port. A `Host` that names zion's own HTTP port is now sent to the HTTPS listener's port (omitted when it is 443). A `Host` without a port, or with a port that is not zion's (a port mapping in front), is left as it is.
- **The admin listener now follows certificate rotation.** Its TLS acceptor was built once at boot: after the server certificate was renewed, the admin API kept presenting the old one until a restart. It is rebuilt when the certificate, the admin CA or the admin CRL changes (with `[tls] hot_reload`).
- **CLI: a wrong argument is an error, not a silent default** (#518). `init`, `auto`, `suggest`, `import` and `top` used to skip any argument they did not recognise and drop any value that did not parse: `zion init -y --ouput /etc/zion/zion.toml` wrote `./zion.toml`, `zion init --https-port 70000` kept 443, `zion import traefik c.yml --var FOO` dropped the variable, all with exit 0. An unknown flag (with the nearest valid one suggested), a missing value, a value that does not parse, a value given to a flag that takes none and a stray argument now stop with exit 2 and write nothing (exit 1 for `zion import`, whose 2 stays "converted, `--strict` found findings"). `doctor` and `bootstrap` refuse arguments.
- **CLI: `--flag=value` works.** The form the docs use (`zion auto --upstream=:3000`) was an unrecognised argument, skipped; it only appeared to work because the default upstream is also `:3000`.
- **CLI: `--help` after a subcommand prints the help** (`zion init --help` used to start the wizard), and the help lists the Traefik and Caddy forms of `import` with `--var` and `--acme-email`.
- **Docs: the purge examples used plain HTTP.** `curl -X POST http://127.0.0.1/_zion/cache/purge` gets the `:80` redirect (301), not a purge; the endpoint is on the HTTPS listener. The examples now use `https://`.
- **Docs: the quick start did not start on macOS.** Its certificate command wrote an X.509 v1 certificate with LibreSSL, which zion refuses (`UnsupportedCertVersion`); it also bound `:80`/`:443` and wrote under `/etc/ssl` without saying that needs root. It now uses unprivileged ports and a local directory, and was run to the letter. Five other statements the code contradicted are corrected (TLS 1.3 "mandatory", the clippy command in CONTRIBUTING, `zion auto` on a default build, the schema-version handshake, a module doc naming a function that does not exist).
- **Two unit tests waited for a fixed number of requests, not for the condition** and failed about one full run in 25.
- **The equivalence harness compares the `Host` each proxy forwards** (nginx, Caddy, Traefik), not only which backend answered; its Traefik scenario runs on Docker Engine 29 again.

## [0.9.8] - 2026-10-03

**Security release: fixes from the 2026-10-02 code audit.** Routes with `auth_profile` are enforced by the official binaries, the gossip mesh only trusts named nodes, the admin API needs its own CA and a write token, the WAF scans GET bodies, HTTP/3 forwards client headers, and the health checker follows reloads. Several settings that used to be accepted and silently ignored or weakened are now **config errors**: read the upgrade notes before upgrading.

### Upgrade notes

Zion now refuses to start (exit code 2) or to reload when the config contains any of the following; each was accepted before and either did nothing or weakened security:

- **`auth_profile` on a build without `auth`.** The official binaries and container now include `auth` (`--features dist`), so this only affects custom builds: build with `--features auth`.
- **`[sovereign_aimp] enabled = true` without `trusted_keys`.** List every node's `node_id` (printed in full at boot) in the other nodes' `trusted_keys` *before* upgrading a mesh.
- **`[admin] auth = "mtls"` without `[admin] client_ca_path`.** The admin CA no longer comes from `tls.client_ca_path`. Admin **writes** also need `write_token_env` now (without it they get 403; reads keep working).
- **An HMAC JWT secret shorter than its hash** (32 bytes for HS256, 48 for HS384, 64 for HS512), or a **`jwks_url` over plain `http://`** to a non-loopback host.
- **An unknown `server.xff_mode` or `server.log_format`** (they used to fall back to `append` / `text`).
- **`[upstream.x] client_cert_path` / `client_key_path`** (upstream mTLS was never applied; see #503), or **`tls = true` with an `http://` URL**.
- **A route on `/healthz`, `/readyz`, `/metrics`, `/_zion/snapshot.json` or `/_zion/cache/purge`** (zion answers these itself; such a route never received a request).
- **Helm:** chart 0.3.0 requires `tls.existingSecret` (the chart used to render a config that crash-looped).

Also changed: the access log is now written by default, as documented (`[access_log] enabled = false` turns it off; it costs throughput); `[upstream.x] keepalive` now takes effect (default 128, unchanged behaviour).

### Changed

- **A route on one of zion's own endpoints is refused** (`/healthz`, `/readyz`, `/metrics`, `/_zion/snapshot.json`, `/_zion/cache/purge`). Zion answers these itself, before routing, on every host, so such a route never received a request, but it loaded without a word (the shipped `zion.example.toml`, `configs/full-stack.toml`, `examples/multi-site.toml` and the routing guide all had a `/metrics` route that looked like it forwarded to a backend). It is now a config error; the examples use `/internal/{*rest}`, and `zion import` drops (and reports) a location that would land exactly on a built-in path. Found by the 2026-10-02 code audit. **Upgrade note:** move such a route to another path.

### Added

- **Health-checker heartbeat metrics.** `zion_health_probe_rounds_total` (counter) and `zion_health_probe_last_round_timestamp_seconds` (gauge) advance on every round of the active upstream health checker, at least once a second. Nothing showed that the checker was alive (a dead or stuck one leaves failed upstreams marked up and recovered ones down); alert when `time() - zion_health_probe_last_round_timestamp_seconds` exceeds a few seconds. Found by the 2026-10-02 code audit.

### Fixed

- **HTTP/3 connections are drained on shutdown** (`--features http3`). The QUIC listener ignored the drain: it kept accepting after SIGTERM, and an idle HTTP/3 connection was never told to close, so shutdown waited for the QUIC idle timeout, close to the 30 s drain limit, on every deploy (measured: 28.1 s with one idle connection). The listener now stops accepting, each connection sends GOAWAY, finishes the requests in flight and closes (measured: exit within about 2 s, the grace a client gets to read the last responses; a request in flight at SIGTERM still gets its 200). A connection also keeps its slot until its requests are done, instead of releasing it while they still run. Found by the 2026-10-02 code audit.

- **A mesh identity seed that cannot be used is no longer overwritten** (`--features sovereign-aimp`). A seed file of the wrong length, or one that could not be read, was replaced on disk with a freshly generated identity while the log said "generating ephemeral": the node's identity changed permanently, and with `trusted_keys` the other nodes would then reject it. The mesh now refuses to start and says why; a missing file is still generated as before. Found by the 2026-10-02 code audit.

- **A failed ACME renewal is retried soon** (`--features acme`, in the release builds). After a failed renewal (or a renewed certificate that failed to load) the loop slept the same 12 hours as after a routine check, so a short-lived certificate (the 1-day bootstrap certificate `zion init` writes) got about one more attempt before expiring. It now retries after 5 minutes, doubling each time (5, 10, 20 … minutes) up to 12 hours, and logs when; a success returns to the 12-hour check. Found by the 2026-10-02 code audit.

- **Upstream error log lines say which upstream and which request.** `upstream error` / `upstream timeout` carried only the transport error text; they now end with `upstream=<scheme://host:port> trace_id=<32 hex>`, the join key to the access log, the audit record and the trace. Found by the 2026-10-02 code audit.

- **The access log is written by default, as documented.** The per-request access log is emitted under the `access` target, but the default log filter was `zion=info,warn`, so without `RUST_LOG` it was dropped: no access log at all (the opt-in `sovereign` classification log had the same problem). The default filter is now `zion=info,access=info,sovereign=info,warn`. The access log costs throughput (measured on a laptop writing to a file: about 73k → 62k req/s, noisy); `[access_log] enabled = false` (new, default `true`) turns it off. Found by the 2026-10-02 code audit.

- **The Helm chart installs** (chart 0.3.0). Its ConfigMap rendered no `[tls]` table, which `zion.toml` requires, and had no way to mount a certificate: every install crash-looped on `missing field tls` (reproduced on a kind cluster). `tls.existingSecret` (a `kubernetes.io/tls` Secret, e.g. from cert-manager) is now required and mounted; the chart refuses to render without it. Also: an HPA template (`autoscaling.enabled` defaulted to true but no HPA existed, so the Deployment ran one pod), the PodDisruptionBudget is only rendered with more than one replica (with one, `minAvailable: 1` blocked every node drain), probes go to `/healthz` / `/readyz` over HTTPS (the HTTP port answers a redirect, which always counted as healthy), and `terminationGracePeriodSeconds: 45` covers the drain. A new CI job renders the chart with every `deploy/helm/zion/ci/` values file and runs `zion doctor` on each config. On kind: the 0.9.7 chart CrashLoopBackOff, this one 2/2 Ready and serving. Found by the 2026-10-02 code audit. **Upgrade note:** set `tls.existingSecret`.

- **HTTP/3 requests reach the pipeline with their headers** (`--features http3`). The QUIC bridge rebuilt each request from its method and URI only, plus an `X-Forwarded-For` it added itself: every client header was dropped (`Authorization`, `Cookie`, `Content-Type`, `Accept-Encoding`, custom headers), so authenticated routes failed, request bodies lost their type, and the upstream got the client address twice in `X-Forwarded-For`. Measured with an HTTP/3 client against an upstream that echoes what it receives: before, `Authorization` and a custom header were missing and `X-Forwarded-For` was `127.0.0.1, 127.0.0.1`; after, both arrive and `X-Forwarded-For` has one entry, as over HTTP/2. Forged `X-Client-Cert-*` / `X-Client-TLS-*` attestations are stripped on HTTP/3 too, through one shared list now used by every listener. Found by the 2026-10-02 code audit.

- **The health checker follows config reloads.** It iterated the upstream map captured at boot: an upstream added by a hot reload or an admin push was never probed (a dead one kept receiving every request, each answered 502 after a failed connect, instead of a fast 503), an upstream removed by the reload kept being probed, and a boot config without any upstream started no checker at all. It now reads the live config's map every round, and wakes at least once a second, so a new upstream is probed within a second of the reload. Measured on the release binary: after a reload to a dead upstream, 0.9.7 never marked it down (502 per request); now it is DOWN within seconds and requests get 503 at once. Found by the 2026-10-02 code audit.

- **A pool member that never answers no longer holds requests.** The 30 s upstream request timeout applied only to single-endpoint upstreams: in a pool (`urls = [...]`), a member that accepted the connection and never answered held the request until the 1-hour connection cap, with no failover. Each pool attempt is now bounded by the same timeout; an idempotent request then moves on to the next member (one that timed out is not picked again for that request), a non-idempotent one gets 504 (it may have been processed), and a pool where every member timed out answers 504 instead of 502. Measured on the release binary with one hanging and one healthy member: 0.9.7 left 4 of 4 requests hanging past 45 s; now they are answered by the healthy member after the 30 s timeout. Found by the 2026-10-02 code audit.

### Docs

- **The build-reproduction recipe matches how releases are built** (`docs/security/supply-chain.md`). It left out `--features dist`, the Rust 1.88.0 release toolchain and the version-string variables, and compared a bare binary against `SHA256SUMS`, which lists archives, so its hash could never match. It now gives the release parameters, shows how to compare against the binary inside the archive, and says which inputs are still unpinned (zig, cargo-zigbuild) and that no CI job verifies reproducibility yet. Found by the 2026-10-02 code audit.

### Security

- **Config values that silently weakened security are refused** (found by the 2026-10-02 code audit). An HMAC JWT secret shorter than its hash (32 bytes for HS256, 48 for HS384, 64 for HS512, RFC 7518 §3.2) was accepted, which makes tokens forgeable by offline brute force; it is now refused at boot and on reload. A `jwks_url` over plain `http://` (signing keys an on-path attacker can replace) is refused unless it points at a loopback address. An unknown `server.xff_mode` ran as `append`, the most permissive mode, with only a warning, and an unknown `log_format` ran as `text`: both are config errors now. **Upgrade note:** a profile with a short secret, or a remote `http://` JWKS, will not load: generate a longer secret (`openssl rand -base64 48`), or serve the JWKS over https.

- **A request body on GET, HEAD or OPTIONS is scanned by the WAF.** On WAF routes only POST/PUT/PATCH/DELETE bodies were read and inspected; a GET with a body was validated as if empty and the body forwarded to the upstream untouched, so moving an injection from a POST body into a GET body bypassed the WAF (reproduced on the 0.9.7 release binary: 200 for the GET, 400 for the same body via POST). Any request that has a body (Content-Length or chunked on HTTP/1, an open stream on HTTP/2) now goes through the same body pipeline (size cap, content type, signatures). A GET without a body is unaffected. Found by the 2026-10-02 code audit.

- **`[upstream.x]` fields that did nothing are wired or refused** (found by the 2026-10-02 code audit). `client_cert_path` / `client_key_path` were documented as mTLS from Zion to the upstream but never read: no client certificate was presented, while the operator believed the upstream connection was authenticated. Setting them is now a config error pointing to [#503](https://github.com/fabriziosalmi/zion/issues/503) (the feature itself). `tls = true` with an `http://` URL connected in plaintext; it is a config error now (the URL scheme decides). `keepalive` was ignored (every upstream kept up to 128 idle connections): it now sizes the upstream's idle pool, default 128 (unchanged behaviour), `0` for a fresh connection per request. **Upgrade note:** remove `client_cert_path` / `client_key_path` (they never had an effect), and use an `https://` URL where `tls = true` was set.

- **The admin API needs its own CA for mTLS, and a token for every write** (found by the 2026-10-02 code audit). `auth = "mtls"` verified admin client certificates against `tls.client_ca_path`, the data-plane client CA: any certificate issued to call the gateway also opened the admin API, including config pushes. It now requires `[admin] client_ca_path`, a CA of its own (config error without it). And without `write_token_env`, any peer that passed `auth` could push a config, reload or revoke (on the loopback default, any local process); writes are now refused (403, naming the setting) unless a write token is configured, while reads keep working. Verified end to end: a data-plane client certificate is refused by the admin listener, an admin-CA one is accepted; with no token every POST gets 403. **Upgrade notes:** with `auth = "mtls"`, move the admin CA to `[admin] client_ca_path`; to keep using admin writes, set `write_token_env` (a 32+ byte secret in an environment variable) and send `Authorization: Bearer <token>`.

- **The gossip mesh accepts claims only from trusted node keys** (`--features sovereign-aimp`, experimental). The receiver verified each envelope against the public key the envelope itself carried, with no list of trusted nodes: anyone who could reach the UDP port could generate a key and inject reputation scores, which can get clients refused when `mesh_score_deny_above` is set. `[sovereign_aimp] trusted_keys` (the node ids, 64 hex characters, which each node now prints in full at boot) is now **required** when the mesh is enabled (config error otherwise; `ZION_AIMP_TRUSTED_KEYS` for the env path), and a claim from any other key is dropped before signature verification. Found by the 2026-10-02 code audit. Upgrade note: add every node's `node_id` to the others' `trusted_keys` before upgrading a mesh.

- **A route with `auth_profile` is never served unauthenticated.** The official release binaries and container were built with `--features dist` (acme + init), without `auth`: a config whose routes set `auth_profile` loaded with only a warning, and those routes answered without any token (reproduced on the 0.9.7 release binary: a "protected" route answered 200 to a request with no `Authorization`). Two changes: the release bundle now includes `auth` (`dist = acme + init + auth`), so official artifacts enforce JWT/OIDC (the same route answers 401); and a build without `auth` now **refuses** such a config (exit code 2 at boot, rejected on reload) instead of warning. Found by the 2026-10-02 code audit. If you run an official binary with `auth_profile` routes, upgrade.

## [0.9.7] - 2026-10-02

**Host release: WebSocket upgrades work against strict backends, and an upstream can receive the client's `Host`.** No breaking changes. Read the notes below.

### Upgrade notes

- **WebSocket fix, upgrade if you proxy WebSockets.** The upgrade request reached the upstream with no `Host` header; strict HTTP/1.1 servers (Go `net/http`, among others) answered it 400. Nothing to configure.
- **`preserve_host` is opt-in.** Without it, upstreams receive their own address as `Host`, as before. If you turn it on for a backend that refuses unknown hosts (Django `ALLOWED_HOSTS`), also set `health_host`, or its health probes fail and every request gets 503; zion warns at startup.
- **Re-run `zion import`** for nginx configs with `proxy_set_header Host $host`, and for Traefik and Caddy configs: the generated upstreams now forward the client's `Host` as the source did (`preserve_host = true`, with a `health_host`).

### Added

- **`[upstream.x] preserve_host`** (opt-in, #485, [ADR-0024](docs/adr/0024-preserve-host.md)): the upstream receives the client's `Host` as sent (the `:authority` for HTTP/2 clients) instead of its own address, like nginx `proxy_set_header Host $http_host` and the Traefik / Caddy defaults. For applications that check or build URLs from `Host` (Django `ALLOWED_HOSTS`, Rails host authorization, CSRF origin checks, absolute redirects, multi-tenant backends). It applies to every request sent to that upstream: `standard` routes and pool failover attempts, `sse_stream`, `static_cache` fetches and background refreshes, WebSocket upgrades and the `:80` ACME fallback. Such an upstream is spoken to over HTTP/1.1 only, because over HTTP/2 a `Host` that differs from `:authority` makes the backend reset the stream (measured: `PROTOCOL_ERROR`); TLS still verifies the upstream's own certificate name, and `X-Forwarded-Host` is still set.
- **`[upstream.x] health_host`**: the `Host` the health probe sends. A backend that refuses unknown hosts answered the probe 400, was marked down, and every request got 503; zion warns at startup when `preserve_host` is set without `health_host`. Re-applied on reload. Measured with a backend that checks `Host` like Django: without the settings every request gets 503; with `preserve_host` + `health_host`, HTTP/1.1 200, HTTP/2 client 200, cached route 200, WebSocket 101.

### Changed

- **`zion import` keeps the source's Host behaviour** (#485, PR 2). nginx `proxy_set_header Host $host` / `$http_host` (the most common directive the importer could not convert) now becomes `preserve_host = true` on the route's upstream, `$proxy_host` is Zion's default, a fixed Host stays unsupported; nginx's replace-not-merge inheritance applies, and an upstream whose locations disagree is split into `<name>` and `<name>_host`. Traefik (`passHostHeader`, default true) and Caddy (`reverse_proxy`, default; `header_up Host {upstream_hostport}` turns it off) imports now forward the client's Host as the source did, instead of silently dropping it. Each such upstream gets `health_host` from the first concrete host its routes serve. Caddy `reverse_proxy { … }` sub-directives other than `header_up Host` are now reported as unsupported instead of being dropped silently. On the real configs imported on 2026-10-02: certmate-ng nginx 22 → 12 unsupported findings, nginx-prod 33 → 25, pegaprox 16 → 14; the Traefik and Caddy imports now preserve the Host. Re-run imports of configs that rely on `Host`.

### Fixed

- **WebSocket upgrades work against strict HTTP/1.1 backends.** The upgrade request reached the upstream with **no `Host` header** and the target in absolute form (`GET http://upstream:port/path HTTP/1.1`): the handshake goes over a bare HTTP/1.1 connection, which adds nothing, after `Host` had been removed. RFC 9112 §3.2 requires a 400 for that, and Go `net/http` does: through 0.9.6 a WebSocket to a Go backend got **400**, directly it got 101 (now 101 through Zion too). The upgrade now carries the upstream's `Host` (without a default port, as ordinary proxied requests) and an origin-form target; the client's host is still sent in `X-Forwarded-Host`, also when the client wrote the target in absolute form. Found while designing `preserve_host` (ADR-0024).

## [0.9.6] - 2026-10-02

**Security release: the response cache no longer serves one host's response to another host ([GHSA-xwm8-fqm7-8m5r](https://github.com/fabriziosalmi/zion/security/advisories/GHSA-xwm8-fqm7-8m5r)).** No breaking changes. Read the notes below.

### Upgrade notes

- **Upgrade if one Zion instance runs cached routes (`static_cache`) for more than one host.** Since 0.5.0 two hosts with the same path shared one cache entry, so one host could be served another host's cached page. The cache is now keyed by host; nothing to configure.
- **Fewer origin fetches for unencoded objects.** An origin that does not compress is fetched once per object instead of once per `Accept-Encoding` value.
- **`zion import nginx`** turns `allow` / `deny` into `internal_only` (or reports it), instead of silently dropping the restriction.

### Added

- **`[server] tcp_user_timeout_secs`** (opt-in, Linux; default `0` = the kernel's own limit of about 15 minutes of retransmissions). Sets `TCP_USER_TIMEOUT` on client connections: data that stays unacknowledged, or unsent because the client's receive window is zero, for that long drops the connection. Keepalive only probes idle connections, so a client that vanishes while a response is in flight (power loss, a dropped NAT mapping) used to keep its descriptor, connection slot, per-IP slot and buffers for that long. Measured on Linux with the client's ACKs dropped: `tcp_user_timeout_secs = 10` closes the connection after 10.2 s; without it the connection was still established after 70 s. It also drops a client that stops reading for longer than the timeout (a slow reader was cut at ~26 s with a 5 s timeout), so choose a value above the longest pause you accept, for example `300`.

### Fixed

- **The response cache stores an unencoded object once, not once per `Accept-Encoding`** (#484). The key always included the client's `Accept-Encoding` set, so an origin that does not compress was fetched, and its body kept in RAM, once per distinct value (Chrome, Safari, curl, bots: typically 3–5 copies per object). A response with no `Content-Encoding` and no `Vary: Accept-Encoding` is now stored under one shared key and served to every client that accepts an unencoded body; concurrent cold requests with different encodings coalesce into one origin fetch. Encoded responses, and responses the origin marks `Vary: Accept-Encoding`, keep one entry per encoding set as before, so no client is served a coding it did not accept and a client without gzip does not make browsers get the uncompressed body. A background refresh never turns the shared entry into an encoded one, and a 304 renews the entry it revalidated. Measured on the release binary, 4 client profiles × 1,000 objects requested twice: origin fetches 4,002 → 1,002, hit ratio 50 % → 87.5 %; an nginx-style gzip origin is unchanged (4,002 fetches, 0 wrong encodings).

### CI

- **A flaky admin-API integration test is fixed at its cause** (`a_push_is_live_only_by_default` failed once in CI). The tests picked ports with "bind 0 and drop", and the kernel hands a just-released port to the next caller: two parallel tests could give two daemons the same port, the second daemon logged `Address already in use` and ran without its admin API, and the test talked to the *other* test's daemon (answers like `301`, `0`, `400`). Reproduced on Linux with `--all-features` under load (3 failures in 120 runs); a shared `free_port` now never returns a port twice per process, the daemon-booting helper waits for "listening" and retries with fresh ports when the daemon reports a taken port, and a failed push prints the server's own error. 0 failures in 180 runs afterwards. The drain tests use the same helper.

- **The cron watchdog no longer raises a false alarm for a newly added cron workflow.** `scripts/check-cron-freshness.sh` reported "never succeeded on schedule" for a weekly workflow added on a Wednesday, so every new cron opened (or kept open) the "Scheduled workflows are not running green" issue until its first Monday (#464: `concurrency` and `coverage`, added on 2026-09-30, first scheduled run 2026-10-05; both pass on PR/push). A workflow with no scheduled success is now reported `NEW` for one staleness window after GitHub first saw it, then `STALE` as before (fail-closed if its age cannot be determined). The script has a `--selftest`, run by `cargo test`.

### Docs

- **README and docs catch up with 0.9.4 / 0.9.5.** New [resilience guide](docs/guide/resilience.md) (what protects against what, where each protection sits on the request path, a combined example, what to alert on); the README Features now cover pools, outlier ejection, breaker, bulkhead, DNS last-good, drain, the log queue, `Range` / `Surrogate-Key` purge and client-IP privacy; the architecture page lists the modules added since 0.6 and the real pre-routing gate order; hardening, compliance mapping (`[redact] ip`) and the alert examples cover the new settings. The docs home page showed `Version 0.6.2`: it is now 0.9.5 and `scripts/check-version-sync.sh` / `bump-version.sh` keep it in step.

### Security

- **The response cache no longer serves one host's response to another host** ([GHSA-xwm8-fqm7-8m5r](https://github.com/fabriziosalmi/zion/security/advisories/GHSA-xwm8-fqm7-8m5r)). The cache key was path + query + `Accept-Encoding`, with no host, and the cache is shared by every route. Since host-based routing (0.5.0), two hosts with the same path on cached routes shared one entry: with `a.test` and `b.test` routed to two different origins, `b.test/page.html` was answered from the cache with **`a.test`'s body** (reproduced on the 0.9.5 release binary). A route without `hosts` serving several tenants from one origin (which answers per `X-Forwarded-Host`) had the same problem. The key now carries the request's host, normalised exactly as host routing sees it (case, port, trailing dot, HTTP/2 `:authority` or HTTP/1 `Host`); path invalidation and prefix purges still reach every host. Deployments that serve one host per Zion instance, or that do not use `static_cache`, were not affected. Upgrade if you run cached routes for more than one host.

- **`zion import nginx` no longer turns an IP-restricted location into a public route** (#483). `allow` / `deny` used to be reported as unsupported while the route was emitted without any restriction and the import exited 0: a `location /metrics { allow 10.0.0.0/8; … deny all; }` became reachable from anywhere (reproduced on a real config: `/metrics/foo` from a public IP got the backend's 200 instead of nginx's 403). The rules are now mapped to `internal_only = true`, fail-closed: a private-only allow-list converts, a narrower or public-containing list, or a bare `deny all`, becomes internal-only with a *partial* finding that says how to widen or narrow it with `[server] internal_networks`; only a block-list (`deny X; allow all;`) stays open, reported unsupported. Rules on a `server` are inherited by its locations (replace-not-merge, like nginx). A route on one of Zion's own endpoints (`/metrics`, `/healthz`, `/readyz`, `/_zion/…`) is now reported, since the backend's endpoint is not reachable there. Re-run the import of configs that used `allow`/`deny`.

- **Every open dependency advisory is closed.** `protobuf 2.28` (RUSTSEC-2024-0437, recursion DoS; experimental `sovereign-aimp` build) leaves the graph: aimp#22 builds `prometheus` without its unused `protobuf` feature and zion pins that aimp revision. `memmap2` 0.9.10 → 0.9.11 fixes RUSTSEC-2026-0186 (`ml-waf` build). `lru` (RUSTSEC-2026-0002) was already past the fix, so its stale ignore is removed. `anymap2` (RUSTSEC-2026-0319, *unmaintained*, published 2026-10-02, no fixed version; only a build dependency of `tract` under `ml-waf`) is accepted with a written reason in both `deny.toml` and `.cargo/audit.toml`. Docs toolchain: `vite` 5.4.21 → 6.4.3 via an npm override (fixes the four `vite` / `esbuild` / `launch-editor` dev-server advisories; vitepress 1.6.4 still pins vite 5) and `nanoid` 3.3.19; the generated site is text-identical on all 62 pages.

## [0.9.5] - 2026-10-01

**Operations and correctness release: deploys stop waiting on idle connections, a recovered pool member gets traffic again, client IPs can be kept out of the logs, and the cache can serve byte ranges.** No breaking changes; one fix to the 0.9.4 load balancer. Read the notes below.

### Upgrade notes

- **Pools (`p2c`): fixes a 0.9.4 starvation bug.** The load estimate only changed when a sample arrived, so a member that had been slow once, or that came back from an ejection, could stay unpicked for good at low load. If you run pools of two or more endpoints, upgrade.
- **Cached routes now answer `Range`.** A fresh cached `200` answers one byte range with `206` (or `416`) instead of the whole object, and cache hits carry the origin's `ETag` / `Last-Modified` and `Accept-Ranges: bytes`. Clients that sent `Range` to a cached route used to get the whole `200`; they now get what they asked for.
- **Shutdown is faster.** Idle keep-alive connections are closed at once on SIGTERM (HTTP/2 gets `GOAWAY`); requests in flight are still finished.
- **Client IP privacy is opt-in** (`[redact] ip`); the default writes the address as before.

### Added

- **Client IP privacy in logs** (`[redact] ip = "full" | "truncate" | "hmac"`). The client address is written to the access log, the audit trail, TLS-handshake failure lines and the sovereign classification log as it is (default), as its network (`203.0.113.0/24`, `2001:db8:1::/48`), or as a keyed irreversible token (`ip:` + 16 hex of HMAC-SHA256 under `ip_hmac_key`, stable per client). For GDPR/NIS2 retention policies. `hmac` needs a key of at least 16 bytes (validated); a missing key never degrades to the raw address; the key never appears in a debug print.

- **Range requests are answered from the cache** (RFC 9110 §14). A fresh cached `200` now answers a single `Range` (`a-b`, `a-`, `-n`) with a `206` and a zero-copy slice of the stored body, an unsatisfiable one with `416` + `Content-Range: bytes */size`, so seeking in a cached video or resuming a download no longer pulls the whole object from RAM nor reaches the origin. `If-Range` uses strong comparison, preconditions (`304`) are evaluated first, and anything else (multi-range, other units, stale/revalidated copies, non-GET) still gets the whole object. Cache hits also carry the origin's `ETag` / `Last-Modified` now and `Accept-Ranges: bytes` when they can serve ranges.

### Fixed

- **A pool member that was once slow is no longer avoided for good.** The load estimate that `p2c` uses (peak-EWMA latency) only changed when a sample arrived, so a member that had one slow period, or that came back from an ejection, kept its old estimate; with two members and low load it was never picked again, so it never got the sample that would correct it. The estimate now fades with time (half every 5 s without a sample), a new sample is folded into the faded estimate, an ejected member's estimate is dropped so it is measured afresh when it returns, and a member with no estimate is assumed to be as fast as the member it is compared with (it used to be scored with a fixed 1 ms guess, so it lost to any faster backend and stayed unmeasured: the cool-down test failed 4 runs in 5 on a release build). In a probe with one member 400 ms slow for 4 s and then healthy, the old build kept it at 0% for 40 s; the new one brings it back after about 25 s (a 200× slower period; less for a milder one).

- **Shutdown no longer waits for idle keep-alive connections.** On SIGTERM zion stopped accepting and then waited for open connections to finish, but an idle keep-alive connection never finishes by itself, so every deploy waited out its idle timeout (14 s in a probe with a single idle HTTP/1.1 connection, up to the 30 s drain limit). Connections are now told to wind down when the drain starts: idle ones close at once, HTTP/1 closes after the response in flight (`Connection: close`), HTTP/2 sends `GOAWAY` and closes once its streams are done. A request being served is finished, never cut.

## [0.9.4] - 2026-10-01

**Resilience release: pools balance on real traffic, and logging, DNS and a slow backend can no longer take the proxy down with them.** One security fix (client-supplied routing/host override headers are no longer passed upstream) and a set of opt-in or on-by-default protections. Read the upgrade notes first.

### ⚠️ Upgrade notes

- **Pools now pick a member with power of two choices (`load_balancing = "p2c"`)** instead of "lowest 30 s probe latency". Traffic spreads in proportion to speed instead of herding onto one member. To keep the old rule: `load_balancing = "lowest_latency"` on the upstream. Single-endpoint upstreams are unaffected.
- **Log lines now go through a bounded queue.** If stderr is slower than the log rate, the newest lines are dropped (counted in `zion_log_lines_dropped_total`, announced on stderr) instead of stalling requests. `[server] log_queue_lines = 0` restores synchronous writes.
- **Upstream DNS answers are kept for an hour and used if a fresh lookup fails or takes over 2 s** (`dns_stale_secs`, `dns_timeout_ms`; `0` disables / waits as long as the resolver does). A fresh lookup is always tried first.
- **Clients can no longer send `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`, `X-Forwarded-Server/-Scheme/-Prefix`, `X-Host`, `X-HTTP-Host-Override` or `X-Original-Host` through zion** (a peer in `trusted_proxies` still can). If a legitimate client of yours set one of these, route it through a trusted proxy.
- Everything else is opt-in: `outlier_detection`, `max_in_flight`, and tag purge (`Surrogate-Key`) do nothing until configured or until an origin sends the header.

### Changed

- **Logging no longer blocks requests.** Log lines used to be written to stderr by the thread that logged, so a stalled pipe (journald, a container log driver) stalled the request workers. They now go through a bounded queue (`[server] log_queue_lines`, default 8192) to one writer thread; when it is full the newest lines are dropped, counted in `zion_log_lines_dropped_total` and announced on stderr. `log_queue_lines = 0` keeps the synchronous behaviour. The queue is flushed at shutdown and before a panic record.

- **Pools choose a member by what real traffic shows (power of two choices).** The latency used to pick among several endpoints came from the active prober, refreshed every 30 s, and the rule was "lowest probe latency": everything went to whichever member was fastest half a minute ago, then flipped all at once. The default is now `load_balancing = "p2c"`: two members are drawn at random and the request goes to the one with the lower `(in-flight + 1) × peak-EWMA latency`, measured on real requests (a spike counts at once, recovery is averaged in). `load_balancing = "lowest_latency"` keeps the old behaviour. Single-endpoint upstreams are unaffected.

### Added

- **Per-upstream concurrency cap** (`[upstream.x] max_in_flight`, opt-in). At most that many requests are inside the upstream at once; the next gets `503` + `Retry-After: 1` immediately instead of piling on a struggling backend. Held until the response body has been sent, read from the live config on every request (a reload applies at once and keeps the count), taken after auth/WAF and before the circuit breaker (a shed request is not an upstream failure). Applies to `standard` and `sse_stream` routes. New metrics `zion_bulkhead_in_flight`, `zion_bulkhead_limit`, `zion_bulkhead_shed_total`.

- **Purge the cache by tag (`Surrogate-Key`).** An origin can label a response with `Surrogate-Key: post-42 section:news` (space- or comma-separated); `POST /_zion/cache/purge?tag=post-42` then drops every cached entry carrying the tag, across URLs and variants. The header is not sent to clients. Tags are bounded (32 per response, 128 bytes each, 10,000 distinct) and a response whose tags cannot be tracked is not stored (`zion_cache_tag_uncached`), since a purge could not reach it. A response whose fetch began before a purge is not stored after it.

- **Upstream DNS survives a resolver outage.** Names were resolved with the system resolver on every new upstream connection and nothing else, so a failing or slow resolver (glibc waits 5 s per attempt) failed or stalled requests to upstreams whose addresses had not changed. The last good answer per host is now kept and used when a fresh lookup fails, times out (`[server] dns_timeout_ms`, default 2000) or returns nothing, for up to `dns_stale_secs` (default 3600; `0` = off). A fresh lookup is always tried first, so DNS changes still apply on the next connection. Covers the pooled client and WebSocket dials. New metrics `zion_dns_lookup_failures_total`, `zion_dns_stale_served_total`.

- **Outlier detection for pools** (opt-in: `[upstream.<name>] outlier_detection = { error_rate_pct, min_requests, window_secs, eject_secs, max_ejected_pct }`). A member whose own failure rate (502/503/504 or a transport error) is high while another member is clearly healthier is ejected for `eject_secs` (longer for repeat offenders, up to 10x). Never applied to a pool-wide outage, capped at `max_ejected_pct` of the pool, and an ejection alone never turns into a 503. New metrics `zion_upstream_inflight`, `zion_upstream_peak_ewma_seconds`, `zion_upstream_ejected`, `zion_upstream_ejections_total`.

### Security

- **Routing and host override headers from clients are no longer passed upstream.** `X-Original-URL` and `X-Rewrite-URL` (which IIS, Symfony and others honour over the real request line), `Forwarded`, `X-Forwarded-Server`, `X-Forwarded-Scheme`, `X-Forwarded-Prefix`, `X-Host`, `X-HTTP-Host-Override` and `X-Original-Host` reached the upstream untouched, so a client could steer a framework behind zion's routing, `internal_only`, WAF and auth, or poison a cache. On `:443` they are dropped by a gate before routing; the plaintext `:80` ACME fallback, which picks its route first and forwards on its own, drops them just before forwarding. Either way a peer in `trusted_proxies` keeps its values. `X-Forwarded-Host` is now always replaced with the request's own host (the `Host` header, or the URI authority for HTTP/2) and dropped when there is none. If a legitimate client of yours sets one of these, route it through a trusted proxy or add it there.

### CI

- **acme-soak: the `nonce-collision` leg** (#134). Pebble now rejects 20% of the anti-replay nonces zion presents (`PEBBLE_WFE_NONCEREJECT`); issue → renew ×5 → revoke must still complete, with up to 3 whole-operation attempts each for the rare request that exhausts instant-acme's own 3 per-request `badNonce` retries. A deterministic probe makes sure the leg cannot pass vacuously: at 100% rejection issuance must fail with `badNonce` after exactly 3 attempts. With `key-rollover` and `ttl-edge`, all three legs of #134 are in.

## [0.9.3] - 2026-10-01

**Hardening release: two security fixes, three RFC 9111 correctness fixes, and the remaining
items of the post-0.9.2 request-pipeline review.** Upgrade soon if you use route-level policy
(`internal_only`, WAF or auth profiles) or hot reload: the two security fixes below affect every
earlier release. Read the upgrade notes first.

### ⚠️ Upgrade notes

- **Paths are normalized before routing** (security fix below). Upstreams now receive
  `/a/b` where a client sent `/a//./b/../b`, and `%2e`-style escapes of unreserved characters are
  decoded. `%2F` is left alone. If an application depends on a literal `//` or a dot segment
  reaching it, it will no longer.
- **A response with `Set-Cookie` is no longer cached**, whatever its `Cache-Control`. Responses that
  used to be `HIT` after setting a cookie are now `BYPASS`.
- **A successful `POST`/`PUT`/`PATCH`/`DELETE` evicts the cache entries for its URI** (per instance).
- **Upstreams see a new `Via: <protocol> zion-XXXXXXXX` request header**, and a request that already
  names this process in `Via` is refused with `508`.
- **TCP keepalive is on by default** (60 s idle) for client connections, pooled upstream sockets and
  WebSocket dials; `[server] tcp_keepalive_secs = 0` turns it off for client connections.
- `stale-while-revalidate` and `stale-if-error` no longer serve a response whose origin sent
  `must-revalidate`, `proxy-revalidate` or `s-maxage`; `stale-if-error` now actually fires on a
  `500`/`502`/`503`/`504`.
- Everything new that is configurable (`circuit_breaker`, `normalize_query`, `max_object_mb`) is off
  or at its previous value by default.

### Security

- **A hot reload did not apply to routes a worker thread had already cached.** Each worker thread keeps a small cache of resolved routes, and nothing dropped it when the configuration was swapped. A reload that made a route `internal_only`, attached an auth or WAF profile, or changed its upstream took effect only for paths not yet in a thread's cache, i.e. not for the hot paths it was most likely meant to protect, until the entry happened to be evicted. The cache is now dropped on a thread's first request under a new configuration (one pointer comparison per request).
- **Route policy could be bypassed by how a path was written.** A request was matched to a route from its raw path, and the same raw path was sent upstream. `/open/../internal/x` matched `/open/{*rest}` (not `internal_only`) while an upstream that resolves `..` served `/internal/x`; `//internal/x`, `/./internal/x` and `/%69nternal/x` likewise slipped past a `/internal/{*rest}` route, and with it its `internal_only`, WAF and auth settings. The path is now normalized (RFC 3986 §6.2.2: decode unreserved escapes, remove dot segments, collapse `//`, keep `%2F` as data) before routing, and the normalized path is what is matched, cached and forwarded; the query string is untouched. The plaintext :80 listener, which matches its ACME-challenge paths and forwards them on its own, normalizes first too. This also merges cache entries that differed only in spelling. Upstreams will see normalized paths.

### Added

- **Circuit breaker per upstream** (opt-in: `[upstream.<name>] circuit_breaker = { error_rate_pct, min_requests, window_secs, open_secs }`). The prober notices a dead upstream every 30 s at best; until then every request waits for the origin and fails. The breaker watches real requests over a sliding window and, past the failure rate (a `502`/`503`/`504`; not `500` or 4xx), answers `503` + `Retry-After` at once for `open_secs`, then lets one probe through. On a cached route an open circuit serves the stale copy instead and holds back background refreshes. Single-endpoint upstreams only (a pool already fails over); consulted after auth and the WAF. New metrics `zion_upstream_circuit_open`, `..._trips_total`, `..._rejected_total`. Off unless configured.
- **`[cache_profile] normalize_query`** (default `false`): sort the query parameters in the cache key so `?b=2&a=1` and `?a=1&b=2` share an entry. Parameters with the same name keep their relative order, names are compared exactly, and the upstream is always sent the query as the client wrote it. Opt-in because it is only safe when the origin ignores parameter order.
- **`[cache_profile] max_object_mb`** (default `50`, unchanged; must be >= 1): the largest body a profile will store, where it used to be a fixed 50 MiB. A bigger response is streamed to the client whole and never cached; a declared `Content-Length` over the limit skips buffering altogether, and the background refresh honours it too. New counter `zion_cache_too_large`.
- **`[server] tcp_keepalive_secs`** (default `60`, `0` = off): kernel TCP keepalive on accepted client sockets (probe after the idle time, every 10 s, dead after 3), and always on for pooled upstream sockets and WebSocket dials. A peer that vanished without a FIN (power loss, a NAT that dropped its mapping) now frees its file descriptor and connection slot in about `idle + 30` s instead of waiting for an application timeout.
- **`Via` and loop detection** (RFC 9110 §7.6.3). Forwarded requests now carry `Via: <protocol> zion-XXXXXXXX` (random per process) after any earlier hop's entry, and a request whose `Via` already names this process is refused with `508 Loop Detected` ahead of the rate limiter, routing and the built-in endpoints, instead of bouncing between hops (for example an upstream that points back at zion) until a connection limit stops it. New counter `zion_loops_detected`. Upstreams will see a new `Via` request header.
- **Cache: a successful `POST`/`PUT`/`PATCH`/`DELETE` invalidates the cache entries for its URI** (RFC 9111 §4.4): the path, its query variants and every encoding/`Vary` variant, but not longer paths that start the same, plus the same-origin URIs named in the response's `Location` / `Content-Location`. Errors (status 400 and above) invalidate nothing. New counter `zion_cache_invalidations`. Per instance: replicas do not tell each other.

### Fixed

- **Cache: a response that sets a cookie is no longer stored.** Cached hits never replayed `Set-Cookie`, but they did replay the body, so a personalised page that started a session could be served to other visitors. Any response with a `Set-Cookie` header is now streamed through uncached (`X-Zion-Cache: BYPASS`), whatever its `Cache-Control`. If you relied on caching such responses, have the origin stop sending `Set-Cookie` on them.
- **Cache: stale responses are no longer served against the origin's instructions.** An entry stored from a response with `must-revalidate`, `proxy-revalidate` or `s-maxage` was still served stale by `stale-while-revalidate` (0.9.2) and `stale-if-error` (RFC 9111 §4.2.4 / §5.2.2 forbid that). They now apply only to responses that did not carry those directives.
- **Cache: `stale-if-error` actually triggers.** The transport error reached the cache as a `502` response, not an error value, so the stale copy was never used and the client got the `502`. A `500`/`502`/`503`/`504` while revalidating a stale entry now serves the stale copy (`X-Zion-Cache: STALE`), counted in the new `zion_cache_stale_if_error`.

## [0.9.2] - 2026-10-01

Cache release: `stale-while-revalidate` and per-variant caching of responses with a
`Vary`. Both are visible in `X-Zion-Cache`; read the note below before upgrading.

### ⚠️ Upgrade notes

- **Responses with a `Vary` are now cached.** A response that varies on `Accept-Language`, `Accept`, `Origin`, … used to be `BYPASS` and is now stored per variant (at most 16 per key). If an upstream sends a `Vary` but its responses must not be shared across clients that send identical values of the varied headers, mark them `Cache-Control: private` or `no-store`. `Vary: *` and varied credential headers (`Cookie`, `Authorization`) are still never stored.
- **`stale-while-revalidate`** is honoured when the origin sends it (window capped at 24 h): an entry inside the window is answered at once and refreshed in the background. Origins that do not send the directive see no change.

### Changed

- **Cache: responses with a `Vary` are now cached per variant** (RFC 9111 §4.1, #445). Before, any `Vary` other than `Accept-Encoding` made a response uncacheable. Now `Vary: Accept-Language` / `Accept` / `Origin` / … are stored under a secondary key built from the exact values of the varied request headers, at most 16 variants per key. `Vary: *` and varied credential headers (`Cookie`, `Authorization`, …) are still never stored. Responses that used to be `BYPASS` because of a `Vary` can now be `HIT`; new counter `zion_cache_vary_uncached` for storable responses refused by the Vary policy or its cap.

### Added

- **Cache: `stale-while-revalidate`** (RFC 5861, #446). An entry within the origin's `stale-while-revalidate` window is served at once (`X-Zion-Cache: STALE-WHILE-REVALIDATE`) and refreshed in the background: one refresh per key through the existing singleflight, at most 64 at a time, 30 s each, without the caller's credentials. New counters `zion_cache_swr_served`, `zion_cache_swr_refreshes`, `zion_cache_swr_refresh_failures`, `zion_cache_swr_refresh_skipped`. Without the directive nothing changes.

## [0.9.1] - 2026-09-30

Follow-up to 0.9.0: the remaining findings of the same audit. Everything new is
opt-in and defaults to the old behaviour, except one Helm check (below).

### ⚠️ Upgrade notes

- **Helm:** `persistence.enabled = true` with a `ReadWriteOnce` volume and `replicaCount > 1` (the chart default is `2`) now fails at `helm template` / `helm install` time with an explanatory message, instead of rendering a second pod that sits `Pending` on Multi-Attach. Set `replicaCount: 1`, use `ReadWriteMany`, or disable persistence.

### Changed

- **Internal: the request pipeline's pre-routing gates are now an ordered list** (`dispatch/gates.rs`, `PRE_ROUTING`) of small functions instead of ~250 lines of inline control flow in `process_request_inner` (#422). No behaviour change: the order (URI length, method, 0-RTT, rate limit, then the feature-gated sovereign / JA4 / mesh gates, then the built-in endpoints, route lookup, CORS, `internal_only`) is pinned by golden tests written against the old code first.

### Added

- **`zion audit verify <segment>...`** checks the HMAC chain of audit segments offline (#419). Exit `0` verified, `1` a segment failed, `2` usage/key error.
- **`[server] rate_limit_max_tracked_ips`** (default `100000`, unchanged) sets how many distinct client IPs the per-IP rate limiter tracks (#424). At the cap stale entries are evicted; if all are live a new IP is denied.
- **`[server] require_route_auth`** and **`[[route]] public`** (#417): with the flag on, every route must state its auth (`auth_profile`, `public = true` or `internal_only = true`) or the config is refused. Default off.
- **`[admin] write_token_env`** (#417): mutating admin calls need a bearer token; reads do not. If the variable cannot be loaded the admin listener does not start.
- **`[admin] persist_push`** (#419): a validated `POST /admin/config` is written back to `zion.toml`. Default off.
- **`POST /admin/revoke`** (#418): deny a JWT by `jti` until its expiry. In-memory and per instance; only tokens with a `jti` can be revoked.
- **`ml/requirements.lock`** (#420): a hashed, universal (all platforms) lock made with `uv pip compile`. The `pip-audit` job now audits it with `--require-hashes` instead of `--no-deps`, so transitive advisories are covered.

### CI

- The stability-soak gate no longer fails healthy builds: its fd-drift limit now follows the run's own noise, and the verdict has a self-test against real runs with injected leaks (#443).
- New informational `coverage.yml`; `concurrency.yml` (Miri + ThreadSanitizer) now runs on the nightly toolchain; the `version-sync`, `readme-stats-sync` and `gitleaks` jobs have unambiguous names.

### Fixed

- A failed cert rename in `write_cert_key_atomic` now puts the previous key back, so a partial write never leaves a new key beside the old cert (#423).
- **Helm:** `persistence.enabled` with a `ReadWriteOnce` volume now renders a fixed `replicas`, and refuses `replicaCount > 1` at template time instead of leaving the second pod `Pending` on Multi-Attach (#424).

## [0.9.0] - 2026-09-30

**Audit remediation.** Closes the findings of the 2026-09-30 code audit: the
request pipeline and config schema are restructured so illegal states cannot be
built, the audit log survives power loss and shutdown, and the reload and upstream
paths are observable. This is a **MINOR** release because several checks that used
to warn (or pass silently) now refuse to start or to parse. Read the upgrade notes
before deploying.

### ⚠️ Upgrade notes

Things that used to boot and now do not, or that behave differently:

- **`[audit] enabled = true` needs a valid key.** An unset or empty key variable, a
  key under 32 bytes, or a missing `path` is now a boot error (was a warning and a
  silently disabled audit log). The library's `audit::spawn_writer` returns a
  `Result` and an `AuditWriter` to shut down.
- **`admin.auth = "internal-ip"` requires a loopback `admin.listen`.** A routable or
  wildcard bind now needs `admin.auth = "mtls"`.
- **A reload that changes `tls.cert_path` / `tls.key_path` is rejected**, and so is
  one that moves `listen_https` in the `io-uring-accept` build. Both need a restart.
- **`connect_timeout_ms` is now enforced.** It was parsed and ignored; a value below
  your upstream's real connect latency will now cause failovers.
- **Contradictory settings are refused when the config is parsed:** `waf = true` with
  a `waf_profile`, a route-level `max_body_mb` with a `waf_profile`, a static route
  without `serve_dir` (or with `upstream`), static-only keys on a proxy route, an
  `[upstream.*]` with neither `url` nor `urls`, and `schema_version = 0`. Errors now
  read `Invalid TOML in <file>` and report the first problem, not all of them.
- **The plaintext `:80` ACME-challenge fallback** only serves routes with no
  `auth_profile`, no `internal_only` and a real upstream (not `mode = "static"`).
  Serve challenges for an external ACME client from a public route.
- **Text logs on a non-TTY** now start with a UTC timestamp, level and event
  (`2026-09-30T06:26:36Z INFO  config: ...`). JSON logs and TTY output are unchanged.
- A literal JWT `secret` in `zion.toml` now logs a deprecation warning; use
  `secret_env`.

New, opt-in: `[audit] sync_interval_ms`, `key_id`, `previous_key_env`; `[server]
internal_networks`; `[auth_profile.*] leeway_secs`, `max_token_lifetime_secs`.

### Security

⚠️ **Behaviour change (stricter startup).** With `[audit] enabled = true`, Zion now
**refuses to start** when the HMAC key variable is unset/empty, when the key is
under 32 bytes, or when `path` is missing. Previously it logged a warning and ran
with the audit log silently disabled (a typo in `key_env`, or a missing secret
mount, removed the tamper-evident trail with no signal). `spawn_writer` in the
library now returns a `Result`. Fix the key (or set `enabled = false`) before
upgrading.

- **Audit log shutdown drain.** The writer is now stopped explicitly after the
  connection drain: it writes everything still queued, flushes and fsyncs, and
  Zion waits up to 5s. Before, a SIGTERM with a backlog (up to `queue_depth`
  events) dropped the runtime and lost the newest events.
- **Audit writer liveness.** New `zion_audit_enabled`, `zion_audit_writer_up`,
  `zion_audit_write_failures_total` and `zion_audit_last_write_timestamp_seconds`.
  A writer that died on a disk-full error is now distinguishable from a full
  queue (the drop counter alone could not tell them apart), and is logged once.
- **Audit key identity and rotation.** New `[audit] key_id` (default: a derived
  fingerprint) is written into every chain marker, and `previous_key_env` lets the
  writer verify the tail of a segment signed with the outgoing key across a
  rotation. Documented rotation procedure in the observability guide.
- **JWT:** `aud` may be an array (such tokens were rejected because the claim only
  deserialized as a string). New `leeway_secs` (default 30, max 300) and
  `max_token_lifetime_secs` (reject tokens whose `exp` is too far out; there is
  still no revocation list). A literal `secret` is deprecated (boot warning) and
  is now redacted from `Debug` output.
- **Secrets are wiped on drop** (audit HMAC key, JWT secrets, mesh identity seed)
  via the `zeroize` crate, already in the dependency graph. The mesh identity seed
  is now checked on load: a seed readable by group/other is tightened to `0600`
  (or, if that fails, replaced), with a warning. The systemd unit sets
  `LimitCORE=0`. Not covered: copies inside `hmac::Key` / `jsonwebtoken`, and the
  process environment itself.

### CI

- **Miri and ThreadSanitizer over the concurrent code** (`.github/workflows/concurrency.yml`,
  weekly, on demand, and on PRs touching those modules). Miri interprets the pure
  atomics/data-structure tests (connlimit, health/backoff, tarpit, rate limiter,
  metrics, the NUMA map); TSAN runs the real threaded tests, including the async audit
  writer, the L1/L2 cache, hot reload and the chaos suite, with std rebuilt under the
  sanitizer. Both are clean today. Nothing was suppressed: the only reports we saw
  came from mimalloc (which neither tool understands), so both tools build with the
  system allocator (`cfg(miri)` / `--cfg zion_tsan` in `src/main.rs`). Not covered:
  loom models of the health state machine, and the async audit tests under Miri (its
  IO driver support is limited). Verified locally on macOS and on Linux x86_64 (Miri
  and TSAN both clean); the first run on a GitHub runner is still pending.

### Config schema

⚠️ **Behaviour change (stricter parsing).** Contradictory route and upstream
settings are now refused when the config is *parsed*, instead of being accepted and
silently ignored (or rejected only by a later validation step):

- `waf = true` together with a `waf_profile` on one route (the profile won and
  `waf = true` did nothing), and a route-level `max_body_mb` next to a
  `waf_profile` (the profile's own cap applied). A `max_body_mb` on a WAF-off route
  is still only a boot warning.
- A static route with no `serve_dir`, a static route that sets `upstream`, and a
  proxy route that sets `serve_dir` / `spa_fallback` / `precompressed`. The
  messages are unchanged; they now surface as `Invalid TOML in <file>` and, being
  parse errors, report the first problem rather than all of them.
- An `[upstream.*]` table with neither `url` nor `urls`. If both are written they
  are still merged (`urls` first, then `url`).
- `schema_version = 0`. An unversioned file is now defined as **schema 1** (before:
  "compatible with whatever"), and every supported version has a reader in
  `upgrade_schema`, enforced by a test, so bumping the current version without one
  fails the build.

Internally `RouteConfig` is now a validated type (`RouteTarget` = upstream *or*
static directory, `WafPolicy`), and `UpstreamConfig` holds a single non-empty
endpoint list. The TOML surface is unchanged. All 15 example configs shipped in
the repo and every route/upstream block in the docs were checked against the new
parser.

### Access control

- **`:80` ACME fallback no longer bypasses auth.** An unmatched
  `/.well-known/acme-challenge/*` request on plaintext port 80 was proxied straight
  to the matching route, skipping the JWT gate, `internal_only`, the WAF and the
  `X-Auth-*` scrub, so a client could reach an authenticated upstream with a forged
  `X-Auth-Subject`. It is now used only for a route with no `auth_profile`, no
  `internal_only` and a real upstream (a static route's placeholder upstream is
  `127.0.0.1`, which the old code would have proxied to), and inbound `X-Auth-*` is
  stripped. Serve external-client challenges from a public route.
- **⚠️ `admin.auth = "internal-ip"` requires a loopback `admin.listen`.** The peer
  it trusts can replace the whole running config, and behind a container bridge
  every client looks private. A routable/wildcard bind with `internal-ip` is now a
  startup error; use `mtls` for those. The default (`127.0.0.1:9180`) is unchanged.
- **New `[server] internal_networks`** (CIDR allowlist) for `/metrics`, the snapshot,
  `/_zion/cache/purge` and `internal_only` routes, whose built-in rule is "any
  private-range peer" (network position, not identity). Unset keeps the old
  behaviour, so nothing changes until you opt in. Zion now warns at boot when a
  non-loopback listener has neither `internal_networks` nor `trusted_proxies`, the
  shape where a private-range load balancer makes every client look internal.
  Invalid CIDRs are rejected at load.

### Observability

- **Config reload failures are visible.** `zion_config_reload_failures_total` and
  `zion_config_last_reload_success_timestamp_seconds`: a rejected or panicked
  reload (file watcher and admin API) left the old config serving with nothing on
  `/metrics`, and `zion_config_generation` cannot tell "rejected" from "nobody
  reloaded".
- **Per-upstream health on `/metrics`.** `zion_upstream_up{upstream}` (one series
  per configured upstream, read live, sorted; userinfo stripped from the label)
  and `zion_upstream_failovers_total`. Previously an ejected backend or a silent
  failover was visible only in the JSON snapshot and the TUI.
- **Text logs are orderable off a terminal.** When stderr is not a TTY, text-mode
  lines are `<UTC timestamp> <LEVEL> <event>: <message>`; on a TTY they are
  unchanged. JSON mode is unchanged.

### Changed (behaviour)

- **`connect_timeout_ms` is now enforced.** It was parsed and defaulted to 3000 but
  never applied, so a black-holed upstream (packets dropped, no RST) cost the full
  30s request timeout on every HA failover attempt. It is now set on the HTTP
  connector (one client per distinct value, created on first use so pools survive
  reloads); `0` disables it. It covers the TCP connect only. Measured on a
  black-holed address: 0.31s with a 300ms deadline, versus running to the
  10s test cap without one. Configs that set an aggressive value now fail over
  that fast, which is the point, but a value below your upstream's real connect
  latency will now cause failovers.
- **`--features io-uring-accept`: a reload that moves `listen_https` is now
  rejected** (was: accepted, and only warned by the supervisor, leaving the running
  socket contradicting the published config).
- **A reload that changes `tls.cert_path` / `tls.key_path` is now rejected** (was:
  accepted with a WARN while the TLS watcher kept watching the boot-time paths, so
  renewals at the new path were never picked up). The running config is untouched;
  change the paths with a restart.

### Fixed

- **Audit log: bounded power-loss window.** Records were only flushed to the OS
  page cache, so a power loss or kernel crash could drop an unbounded tail with no
  marker that anything was lost. The writer now `fsync`s the active segment every
  `[audit] sync_interval_ms` (default 1000; `0` restores the old page-cache-only
  behaviour), always `fsync`s a segment before sealing it at rotation, and
  `fsync`s the directory after the rename.
- **Audit log: restarts leave a checkable trail.** The `chain_init` marker written
  at start now records the verified head of the chain already on disk
  (`prev_head=<hmac>; prev_seq=<n>`, or `none` / `unverified`), so removing the end
  of an earlier chain after a restart is detectable. The chain itself still
  restarts at genesis (ADR-0017). A segment that ended mid-record no longer gets
  the marker glued onto the fragment; the fragment is closed with a newline.
- **`zion init` and `zion import -o` replace `zion.toml` atomically** (temp file,
  fsync, rename) instead of truncating it in place, so a kill or `ENOSPC`
  mid-write no longer leaves an empty or partial config where the daemon and its
  hot-reload watcher read it. An existing file keeps its permissions and a
  symlinked path is written through; a new file is `0644`.

### Changed

- **Internal module boundaries (no behaviour change).** The crate root
  (`main.rs`) no longer doubles as the shared kernel: `AppState`,
  `ResolvedAppConfig` and the per-source limiters moved to `state.rs`, and the
  request-ID/response helpers to `http_util.rs`, so `dispatch`, `listener`,
  `admin`, `quic`, `tls_fp` and `reload` depend on those modules instead of the
  file that wires them. Route resolution (`ResolvedRoute`, `HostRouter`,
  `build_router`) moved from `config.rs` to `routing.rs`, leaving `config.rs` as
  the serde schema plus validation. The 18 unit tests that exercise routing
  internals moved with the code; the test count is unchanged (913).
- Fix the `ResolvedAppConfig` doc comment, which still described the config
  snapshot as a plain `Arc` with no swap; it is `Arc<ArcSwap<..>>` and is
  reloaded by the `reload.rs` watcher.

## [0.8.4] - 2026-09-08

**ACME renewal-loop liveness + owner-only cert-key writes.** A confirming
re-audit of v0.8.3 (raw quality "Strong", all prior fail-opens verified fixed)
flagged one HIGH — a silent-failure observability gap — and one at-rest MEDIUM.
Both are closed here. No behaviour change for a correct config.

### Fixed

- **ACME renewal loop now exposes a liveness heartbeat**: the renewal counters
  (`zion_acme_renewals_total` / `_failures_total`) only advance on an actual
  attempt, so a *dead* renewal loop was indistinguishable from the normal
  months-long idle steady state — the certificate could silently expire with no
  signal. The loop now advances `zion_acme_loop_checks_total` (a monotonic
  iteration counter) and sets `zion_acme_loop_last_check_timestamp_seconds` (a
  heartbeat gauge) on **every** ~12h wake-up, including the no-op case. Alert on
  `time() - zion_acme_loop_last_check_timestamp_seconds` exceeding the check
  interval, or on `rate(zion_acme_loop_checks_total[1d]) == 0`.
- **`zion init` / `zion auto` write the serving TLS private key owner-only**:
  the generated key was written via a bare `std::fs::write` (default umask,
  typically world-readable `0644`), unlike the hardened `0600` atomic path
  already used for the ACME account and mesh identity keys. Both now use
  `write_cert_key_atomic` (created `0600`, never wider even in transit).

## [0.8.3] - 2026-09-08

**Fail-closed security fixes.** A deeper re-audit of v0.8.2 surfaced two HIGH
fail-opens (one a residual gap in the v0.8.0 AIMP-listen fix); this closes both.
No behaviour change for a correct config.

### Fixed

- **AIMP mesh empty listen no longer binds `0.0.0.0`** (closes the v0.8.0
  `sovereign_aimp.listen` gap): an enabled mesh with no `listen` (and no
  `ZION_AIMP_LISTEN`) fell back to `0.0.0.0:9443` — the gossip control plane on
  every interface. v0.8.0 rejected only a *malformed* listen, not an empty one.
  The unconfigured case now defaults to **loopback** (`127.0.0.1:9443`); set
  `listen`/`ZION_AIMP_LISTEN` explicitly to expose it on a real interface.
- **mTLS `client_auth` without a CA is rejected at boot**: `client_auth =
  "required" | "optional"` with no `tls.client_ca_path` silently built the
  listener with **no client auth** — the enforcement the operator asked for was
  off with no signal. Config validation now rejects it (mirrors the existing
  `admin.auth = "mtls"` check), and also rejects an unknown `client_auth` value
  (a typo previously coerced to `"none"`).
- **docs**: correct the connection-limit formula in the architecture guide
  (`/50` → `/256`, ~256 KB/conn) and tag the AIMP mesh **experimental** in the
  README (it already was in the guide).

## [0.8.2] - 2026-09-08

**Audit quick-wins.** Low-risk residual findings from the re-audit (which scored
75.8/100, 0 critical/high); the larger items are tracked as issues (#417–#424).
No breaking changes.

### Fixed

- **docs**: the inline systemd unit in the deployment guide now includes
  `StateDirectory=zion` (it had drifted from the shipped `deploy/zion.service`,
  reintroducing the read-only `/var/lib/zion` write-path trap for anyone
  transcribing it); the ACME `state_dir` doc comment now says
  `/var/lib/zion/acme` (was `/etc/zion/acme`, contradicting the code default);
  the Docker recipe is flagged as illustrative/root vs the shipped distroless
  non-root image; the AIMP mesh is marked experimental in the guide.
- **observability**: a local WAF-block that can't be gossiped (publish queue
  full / control plane not bootstrapped) now increments a new
  `zion_mesh_claims_dropped_publish_total` counter instead of dropping silently;
  the `publish_block` docstring corrected to match.

### Changed

- **perf**: CORS requests validate the `Origin` once (reuse the pre-computed
  allow-origin) instead of calling `check_origin` — and re-lowercasing the
  origin — a second time per request.
- **build**: the container image carries an `org.opencontainers.image.revision`
  (commit sha) label.

## [0.8.1] - 2026-09-08

**Container-build hotfix.** v0.8.0 published all binary artifacts, SBOM and
checksums, but both container-image builds failed — so the multi-arch manifest
and cosign signing were skipped and no signed `ghcr.io/fabriziosalmi/zion:0.8.0`
was published. The v0.8.0 binaries are unaffected; this release re-runs the full
pipeline and ships the signed container. No code changes beyond the build fix.

### Fixed

- **Container build compiles again** (regression from the 0.8.0 `build.rs` git
  stamp): the stamp used the compile-time `env!("ZION_GIT_SHA")`, but the
  Dockerfile's selective `COPY` never included `build.rs`, so inside the
  container there was no build script and the macro failed with "environment
  variable not defined at compile time". Now `option_env!` (compiles to
  `"unknown"` if the script did not run), `build.rs` is copied into the image,
  and `release.yml` passes the commit sha/date as build-args so the container
  keeps real `--version` / `zion_build_info` provenance.

## [0.8.0] - 2026-09-08

**Security & robustness hardening.** A full code-metrics audit of v0.7.6 scored
39/100 ("Poor"), capped by a CRITICAL non-atomic ACME key/cert write and a weak
state-integrity posture. This release remediates the CRITICAL, every
high-severity finding, and ~all medium/low ones (0 critical / 0 high remain);
the re-audit of this commit scores **75.8/100 ("Strong")**. Most changes are
internal hardening, but several tighten config validation to **fail closed** —
configs that were silently accepted before may now be rejected at boot. Read the
Breaking section before upgrading.

### ⚠️ Breaking (config validation — fail closed)

- **JA4 enforcing allowlist**: `[tls.fingerprint] mode = "allowlist"` with
  `on_unknown = "drop"` now **refuses to boot** unless `on_unfingerprintable`
  is also `"drop"` — the old default (`"allow"`) let a client bypass the
  allowlist with an unfingerprintable ClientHello. Set `on_unfingerprintable =
  "drop"`, or use `on_unknown = "log_only"` / `mode = "shadow"` to observe.
- **`sovereign_aimp.listen`**: a malformed value is now a validation error
  instead of silently binding the gossip control plane to `0.0.0.0:9443`.
- **Route/upstream integrity**: a name defined in both `[upstream.X]` and
  `[upstreams]`, a `mode = "static"` route with an `upstream`, or a non-static
  route with `serve_dir`/`spa_fallback`/`precompressed` are now rejected rather
  than silently ignored.
- **Helm**: the container now binds unprivileged `8080/8443` by default (the
  Service still presents `80/443`); override `containerPorts` + add
  `NET_BIND_SERVICE` if you need privileged in-container ports.
- **Release toolchain** pinned to Rust 1.88.0 (was "latest stable").

### Security

- **Atomic, owner-only secret/state writes** (`src/atomic_file.rs`): the ACME
  account key, the renewed cert/key pair, and the mesh identity seed are written
  to a `0o600` temp sibling, fsync'd, then atomically renamed — no torn write,
  no world-readable window. The TLS loader now verifies cert/key correspondence
  (`keys_match`) and keeps the last-good pair on mismatch.
- **Reserved identity headers stripped inbound**: `X-Auth-Subject` /
  `X-Auth-Email` are removed from every request at the trust boundary before the
  auth gate re-injects the verified values, so an upstream can trust them.
- **Bounded HA-replay body**: the failover path caps the buffered request body
  (16 MiB → 413, 30s → 408) instead of an unbounded `collect()`.
- **WAF JSON depth guard runs before the parser**: the zero-alloc depth/length
  scan now precedes `simd_json`, so a deeply-nested body can't exhaust the
  recursive parser.
- **JWT HMAC secret via `secret_env`** (keep the key out of `zion.toml`); the
  JWKS refresh client now has a connect + request timeout; a startup warning
  fires when a JWT profile omits issuer/audience scoping.
- Race-free request-coalescing singleflight (atomic `get_or_insert_with`).

### Added

- **`schema_version`** config handshake: a file targeting a newer schema gets
  targeted upgrade guidance instead of a bare unknown-field rejection.
- **Build provenance**: `zion --version` and the `zion_build_info` metric now
  carry the git commit + date (via `build.rs`).
- Metrics: `zion_connections_rejected_global` (global-ceiling shedding);
  `zion_build_info`.
- CI: a `pip-audit` job + a Dependabot `pip` ecosystem for the Python ML
  pipeline.

### Fixed / Changed

- **Observability**: every response status is now counted once, centrally — the
  pre-routing security rejects (414/405/425/429/403/401) were previously
  invisible in `/metrics` and undercounted `requests_total`; the W3C trace id is
  threaded into the access log and the signed audit record.
- **Audit log**: pre-rotation flush errors are surfaced; a broken rotation now
  sheds (drop + count) instead of growing the segment unbounded; the durability
  guarantee is documented accurately (process-crash, not power-loss).
- **Reliability**: the rate-map scavenge loop exits cleanly on shutdown; the
  per-upstream `connect_timeout_ms` is documented as advisory-only.
- **Ops**: systemd unit gets `StateDirectory=zion` (ACME writes work under
  `ProtectSystem=strict`); Helm gains an optional PVC for ACME state; rollback
  runbook, exit-code table, and per-replica scaling docs added.
- **Perf**: single-upstream routes skip the per-request upstream-URI parse; the
  streaming-WAF path no longer double-scans the body.
- **Docs**: corrected the daemon exit-code contract (config error is `2`, not
  `1`), the WAF entropy scope, the FIPS provenance scope, the ADR sidebar
  (0012–0023), and the `caddy` import reference; documented token lifetime /
  revocation, `secret_env`, and the forwarded-header contract.
- Reject a fail-open enforcing JA4 allowlist; new unit tests for `net.rs` bind
  logic, the io_uring accept classifier, and the WAF depth guard.

## [0.7.6] - 2026-09-01

**Sovereign correctness.** The `geo-ita` / `geo-eu` origin classifier baked its
CIDR→role tables from a curated ASN list, but the pipeline chased the ASN
*number*, not the holder — and RIPE reassigns ASNs. A curated ASN that moved to
a different (even foreign) holder had its new ranges silently re-labelled with
the old Italian/EU role. This patch closes that hole; the data plane is untouched.

### Fixed

- **ASN holder validation, fail-closed** (#408): the data generator now carries
  each ASN's expected holder as data and verifies it against the live RIPEstat
  holder before emitting — an accent- and case-insensitive match that requires
  every significant expected token, so a reassignment cannot validate on a
  coincidental shared token. On any drift it refuses to generate, and the weekly
  refresh job blocks its PR instead of opening it silently. Curated sets were
  corrected against the live holders: ASNs reassigned out of national/EU
  sovereignty were removed (e.g. AS21479 → Rostelecom/RU, AS5535 → FAO),
  legitimate Italian reassignments renamed. The live check runs only in the
  scheduled job — the Rust test matrix reads the baked data. Adds a pinned
  golden classification test, offline matcher fixtures (run in CI), and
  `docs/config/sovereign.md`.

## [0.7.5] - 2026-08-29

**The JA4 release.** The zero-trust TLS fingerprint gate (#27) ships complete,
end to end: a hand-rolled ClientHello parser, a pre-handshake enforcement gate,
per-fingerprint policy, and the fingerprint identity forwarded to upstreams.
Everything sits behind `--features tls-fingerprint` and costs nothing when off.
The release also repairs a CI supply-chain gate that had been silently dead for
three days — the kind of failure that looks green from every angle that
matters, which is exactly why it is documented loudly below.

### Added

- **JA4 client-fingerprint library** (#388): `src/tls_fp.rs` computes the
  canonical FoxIO JA4 from raw `ClientHello` bytes. The parser is hand-rolled
  and every read is bounds-checked — adversarial input yields a typed error,
  never a panic. Only new dependency surface: `sha2`, already in-tree.
- **Shadow mode** (#390): `[tls.fingerprint] mode = "shadow"` peeks the
  ClientHello pre-handshake (`MSG_PEEK`, multi-segment post-quantum hellos
  handled, 3 s budget), counts known vs unknown against the allowlist
  (`zion_tls_fp_known` / `zion_tls_fp_unknown`) and never blocks.
- **Allowlist enforcement** (#391): `mode = "allowlist"` with `on_unknown`
  (`log_only` default | `drop`) and `on_unfingerprintable` (`allow` default |
  `drop`); a deny-all misconfiguration refuses to boot. `zion_tls_fp_rejected`.
- **Ban fast path + per-fingerprint connection rate limit** (#396): a rejected
  unknown fingerprint goes on a process-local ban set (`ban_ttl_secs`, default
  600) so repeats are dropped with one map lookup and a debug-level log — a
  single-fingerprint flood no longer floods the log. Allowlist entries accept
  `rate_limit_cps`, a cap on new TLS connections per second, enforced
  pre-handshake with exactly one log line per second when crossed. Metrics:
  `zion_tls_fp_banned_hits`, `zion_tls_fp_rate_limited`.
- **Fingerprint identity to upstreams** (#397): the computed JA4 (and the
  matching allowlist entry name) is stashed on the connection and forwarded as
  `X-Client-TLS-JA4` / `X-Client-TLS-Allowlisted` — with the mTLS discipline:
  inbound copies are stripped unconditionally before the verified values are
  injected, on every path including plaintext :80 and feature-off builds.
  Hot-reloads now announce enforcement-posture changes (mode, `on_unknown`,
  `on_unfingerprintable`) so "the moment enforcement begins" is a log line.
- **Per-fingerprint route restriction** (#398): `allowed_routes` on an
  allowlist entry — same pattern syntax and alias semantics as `[[route]]
  path` — returns **403** for requests outside the list in `allowlist` mode
  and observes (`zion_tls_fp_route_denied`) in `shadow`. The deny is
  HTTP-level by design: at request time the handshake already happened, and on
  HTTP/2 a connection drop would kill unrelated in-flight requests.
  `/healthz` and `/readyz` are exempt structurally — a restriction list must
  never be able to 403 the load balancer's health check.

### Fixed

- **The supply-chain workflow was silently dead 2026-08-25 → 08-28** and is
  repaired in two acts. #394: a `runner` context expression in job-level
  `env:` made GitHub reject the whole workflow file at run creation — every
  run "failed" with zero jobs, so the six REQUIRED status checks never
  reported and every PR sat blocked while `gh pr checks` looked all green.
  #395: the per-job rustup isolation assumed `$RUNNER_TEMP` is wiped between
  jobs on the self-hosted runners — it is not; a job killed mid-install left a
  manifest-less toolchain that poisoned every later job on that runner. The
  store is now wiped (amortized) in the isolate step. Process rule that came
  out of it: `actionlint` gates every workflow edit.
- **h2 advisory posture** (#387): h2 0.4.16 (RUSTSEC-2026-0258), cargo-vet
  exemption refreshed, weekly advisory-freshness window widened to 2× cadence,
  protobuf advisory aliases mapped in deny.toml.

### Data

- Weekly sovereign CIDR refreshes 2026-08-24: EU-27 (#385) and Italy (#386).

### CI / Chore

- GitHub Actions group bump (#389); `.pytest_cache/` and `.ruff_cache/`
  ignored (#393); the dependabot freeze for the v0.7.4 validation window
  (#381) stays in place.

## [0.7.4] - 2026-08-13

**A stability release, cut to be held still.** Nothing here changes runtime
behaviour for an operator: no new features on the request path, no bug fixes
there, no config surface. It is dependency hygiene, supply-chain corrections,
CI that now checks what it claims to, and one experimental scaffold that ships
inert.

The reason to tag it anyway is that the next step is field validation against
real sites — and that is only meaningful against a fixed point. Everything
below is what the frozen baseline contains.

### Data

- **Sovereign ASN/CIDR datasets refreshed** (#375, #376) after the weekly job
  had been silently failing for six weeks (see *Fixed*). EU-27 coverage is
  essentially unchanged (+0.01%); the Italian set loses 0.86%, which was
  verified against the sources rather than assumed: three Telecom Italia /15
  blocks currently return `AS0 — Not routed` in IPtoASN, and one /24 has moved
  to `AS32787` (Prolexic, US DDoS scrubbing). Excluding both is correct —
  classifying unrouted space, or a US scrubbing centre, as Italian residential
  would be wrong. Note this tracks BGP, so the classification will oscillate if
  those prefixes are announced again.

### Added
- **ML-WAF training pipeline** (#345, ADR-0023) — a reproducible in-repo `ml/`
  pipeline to train, validate and parity-check an ONNX scorer, plus a latency
  gate marked `#[ignore]`. **No model is committed** and `ml-waf` is neither
  in `default` nor in `dist`, so the shipped binary is unchanged. The scorer
  remains inert until a model is reviewed and shipped deliberately; the blocker
  is data realism, not code.

### Changed
- **`--features sovereign-aimp` costs 56 crates instead of 123** (#371). The
  upstream `aimp_node` moved its node application (dashboard, CLI, metrics
  endpoint, config loader) behind its own `cli` feature, so Zion now depends on
  it with `default-features = false`: it embeds the protocol, not the
  application.
  `Cargo.lock` lost 52 packages; `paste`, `yaml-rust`, `config`,
  `ratatui 0.26` and `crossterm 0.27` left the graph entirely.
- **ratatui 0.29 → 0.30** for the `tui` feature (#371), pinned to the crossterm
  backend only — the default feature set pulls every backend, which measures at
  +52 crates. Net cost of the bump as actually compiled: +2.
- **tract-onnx 0.21.17 → 0.22.3** (#363). Verified as not a latency regression
  by measuring both versions on the same machine in the same session rather
  than comparing against a previously published figure: p99 unchanged, means
  within run-to-run noise of each other.
- Routine dependency and toolchain bumps: `jsonwebtoken` 10.4 → 11.0,
  `base64` 0.22 → 0.23.1, the Rust container base image, and grouped GitHub
  Actions updates.

### Fixed
- **The weekly sovereign-data refresh runs again** (#374), after failing every
  scheduled run from 2026-07-06 to 2026-08-12. Four layers, each hidden by the
  one before it: the runner had no git identity, so `git commit` aborted; the
  commit carried no `Signed-off-by`, so its PR could never have passed
  `dco.yml`; the `sovereign-data` and `automated` labels did not exist, so
  `gh pr create` died after pushing the branch; and repo policy forbids Actions
  from opening pull requests, so it now uses a fine-grained PAT scoped to this
  repository rather than lifting that policy for every workflow.
- **`aws-lc-rs` held below 1.18.0** (#378). That release switches
  `aws-lc-fips-sys` from the AWS-LC-FIPS **3.x** module — FIPS 140-3 validated,
  NIST certificates #5314 and #5298 — to **4.x**, which has completed lab
  testing but is still on the CMVP Modules In Process list. `--features fips`
  exists to give operators a validated module, and the repo says "validated" in
  five places; taking the bump would have made all five false behind a
  `rust-minor` label. The existing pin only covered semver-major.
- **Three advisory ignores retired**, not silenced (#371) — each because the
  advisory stopped applying, verified crate-by-crate:
  `RUSTSEC-2024-0436` (`paste`, both sources gone), `RUSTSEC-2024-0320`
  (`yaml-rust`, left the graph with aimp's `cli` gate), and `RUSTSEC-2026-0009`
  (`time` 0.3.41 → 0.3.55, past the fix, after ratatui 0.30 lifted the
  transitive `time <0.3.42` bound). `cargo-vet` exemptions: 422 → 395.
  `RUSTSEC-2024-0437` stays and now records why it survives the same gate.
- **Dependabot MSRV floors corrected to where the walls actually start**
  (#359, #365, #368). The `toml` floor was tuned to the version that first
  failed (1.0.0) rather than the version that introduces the break: the
  `toml_parser`/edition2024 wall begins at **0.9.0**, so 0.9.x slipped through
  and failed identically. Also holds `simd-json` and `tract-onnx` at their
  respective walls.

### Testing
- **A watchdog over the scheduled workflows** (#372). Every cron in this repo
  reported into the void — a failing one blocks no merge and notifies nobody,
  which is how the sovereign-data breakage above survived six weeks. A daily job
  now asserts that each scheduled workflow has had a *successful scheduled* run
  inside its window, and opens an issue when one has not. It derives the
  workflow list from the cron lines rather than hardcoding it, so a new
  scheduled workflow is covered automatically; it also catches a cron that
  stopped existing, since GitHub disables schedules after 60 days of repository
  inactivity and a disabled cron never fails.
- **Equivalence harness generalized to Caddy and Traefik** (#347), previously
  nginx-only.
- **ML-WAF review findings fixed** — header lookups made case-insensitive on
  both sides (the extractor's entire job is byte-exact parity with Rust
  `HeaderMap`), `allow_pickle` dropped from corpus loading, `validate.py` now
  asserts the full I/O contract instead of the input half it advertised, and
  the latency gate fails loudly on a `None` result instead of dividing by an
  assumed sample count. That last one also retroactively proved the tract
  0.22.3 figures above were measured over a full population.

## [0.7.3] - 2026-08-03

### Added
- **`mode = "static"` runtime maturity — full nginx/Caddy asset parity.** The
  disk file server (ADR-0015) gained the four HTTP behaviors real static hosting
  needs, each proven live over a real socket:
  - **Conditional GET** (ADR-0019, #340): a weak `ETag` (`W/"len-secs.nanos"`) +
    `Last-Modified` derived from file metadata; `If-None-Match` /
    `If-Modified-Since` are answered with a bodiless **304 Not Modified** (GET and
    HEAD). The 304 decision is shared with the cache path via a new
    `http_conditional` module; the required HTTP-date formatter is dependency-free
    (no date crate in the core MSRV graph).
  - **Range requests** (ADR-0020, #341): single-range `Range: bytes=…` →
    **206 Partial Content** with `Content-Range` (served via seek), `416` when
    unsatisfiable, `Accept-Ranges: bytes` advertised; `If-Range` honored.
  - **Streaming** (ADR-0021, #342): files above 64 MiB now stream frame-by-frame
    with bounded (~576 KiB) memory instead of returning `413` — **no file-size
    limit** on a static route (video / install images serve fine). Applies to
    ranged reads too.
  - **Precompressed sidecars** (ADR-0022, #343): opt-in `precompressed = true`
    serves a `.br`/`.gz` sidecar (Brotli preferred) when `Accept-Encoding` allows,
    with the original `Content-Type` + `Content-Encoding` + `Vary: Accept-Encoding`
    (like nginx `gzip_static`). Sidecars go through the same path-safety guard;
    Zion never compresses on the fly.

### Testing
- **End-to-end rule-matrix** (#339): the integration suite gained live auth
  (JWT/HS256), CORS, and **rule-composition** coverage — one route stacking
  `waf + auth + cors` proves the middlewares compose (a valid token does not let a
  malformed body bypass the WAF). The integration workflow now builds
  `--features auth` so the gate is enforced.

### Docs
- Slowed the README "Migrating from nginx" terminal animation to a readable pace
  (#344).

## [0.7.2] - 2026-07-31

### Added
- **Cache origin-side revalidation** (RFC 9111 §4.3, ADR-0018). A stale cache
  entry is now revalidated with the origin via a conditional GET instead of
  evicted and fully re-downloaded. On a `304 Not Modified` the stored body is
  reused and served as `X-Zion-Cache: REVALIDATED` (counted by
  `zion_cache_revalidations`); an origin error during revalidation serves the
  stale body (`X-Zion-Cache: STALE`, stale-if-error §4.2.4). `StaticCache::get()`
  now returns a three-valued `CacheLookup { Fresh | Stale | Miss }`.
- **Audit-log rotation** (ADR-0017). The HMAC-chained audit log gained
  size-based rotation with retention — `[audit].max_size_mb` (default 100) +
  `max_files` (default 10) — so an enabled log is bounded on disk (~1.1 GB by
  default). Each rotated segment re-anchors the chain at genesis with a
  `chain_rotate` marker, so segments verify independently.
- **ACME soak fault-injection legs.** `zion acme-soak` gained `key-rollover`
  (discard the account, re-issue, assert a fresh account) and `ttl-edge` (assert
  the renewal trigger fires at the `renew_before_days` edge) modes, run as a
  matrix against Pebble in CI (issue #134). `nonce-collision` remains deferred
  (needs per-request `badNonce` retry, not exposed by instant-acme 0.8.x).

### Changed
- **The AIMP mesh reputation table is now bounded** (issue #287): a 24-hour TTL
  plus a 100k-entry cap with amortized eviction, so a long-lived mesh cannot grow
  it without limit. Behind the `sovereign-aimp` feature (off by default).

### Fixed
- **`cargo-audit` CI (and master) went red** after v0.7.1 removed
  `RUSTSEC-2026-0002`/`-0186` from the ignore lists on the strength of
  cargo-deny's report — but cargo-audit scans the flat lockfile and still flags
  them under `--deny unsound`. Re-ignored for cargo-audit only (not `deny.toml`,
  where a not-detected id trips cargo-deny).

## [0.7.1] - 2026-07-31

### Changed
- **Dependency refresh.** The rust-patch and rust-minor dependabot groups, plus
  `tract-onnx`/`tract-nnef` 0.21.14 → 0.21.17 (rust-security group; ml-waf
  feature only, off by default). CI tooling: `actions/checkout` v7,
  `actions/upload-artifact` v7, `dependabot/fetch-metadata` v3, Docker base image
  `rust` 1.97. MSRV-safe (the 1.82 core floor and 1.88 full floor are unchanged);
  `cargo-vet` exemptions regenerated.

### Security
- **Advisory hygiene.** The dependency bumps **resolved** three ignored
  advisories (`RUSTSEC-2026-0002` lru/ratatui, `-0186` memmap2, `-0217`
  tract-nnef), now removed from `deny.toml`/`.cargo/audit.toml`. The
  newly-published `RUSTSEC-2026-0009` (`time` 0.3.41 stack-exhaustion when
  parsing untrusted RFC 2822 input) is feature-gated behind acme/init/ml-waf
  (absent from the no-default-features core) and unreachable on Zion's request
  path — documented and ignored until the transitive `time <0.3.42` constraint
  lifts (the fix, `time >=0.3.47`, also needs Rust 1.85).

### Documentation
- **"Migrating to Zion" guide** — a dedicated page covering all three importer
  front-ends (nginx / Traefik / Caddy), the honesty contract, `${}` resolution,
  native `[tls.acme]`, `mode = "static"` site conversion, and the
  verify-before-cutover workflow. The `cli.md` import section no longer claims
  static serving is unsupported (it converts now).

## [0.7.0] - 2026-07-31

### Added
- **`zion import` is now a three-front-end migration tool.** Alongside nginx
  (v0.6.0) it converts **Traefik** (Docker-compose labels + static flags,
  ADR-0012) and **Caddy** (its own zero-dependency Caddyfile parser, ADR-0013)
  to a validated `zion.toml`, all on one neutral `ZionDoc` seam:
  `zion import <nginx|traefik|caddy>`. A declared-subset Docker Compose reader
  feeds the Traefik label source.
- **Native `[tls.acme]` emission** (ADR-0014). HTTPS sources with a cert
  resolver / ACME email import to Zion's real auto-HTTPS; the email comes from
  the source config or `--acme-email`.
- **`mode = "static"` — opt-in disk file serving** (ADR-0015). A new
  `RouteMode::Static` + `serve_dir` + `spa_fallback` serves files from disk
  behind a hardened path-safety core (`src/static_files.rs`: per-segment
  percent-decode, dotfile / reserved-name refusal, `canonicalize` + containment,
  GET/HEAD only, 64 MiB cap). This reverses the former "no disk serving" product
  edge and unblocks the static-plus-proxy stacks.
- **The importers map static serving to it**: Caddy `root` + `file_server`, and
  nginx `root`/`try_files`/`index`/`alias` (ADR-0016), convert to
  `mode = "static"` — a single-page-app build dir next to a proxied `/api`
  imports in one pass. `serve_dir` is derived exactly: nginx `root` appends the
  request URI while Zion strips the route prefix, so they cancel; `alias` maps
  to `serve_dir` directly.

### Fixed
- **`mode = "static"` returned 503 for every request** — caught by a five-agent
  adversarial review. The dispatch upstream-health gate ran before the
  route-mode match and short-circuited on the (empty) static upstream, so the
  file server was unreachable. Fixed to skip the gate for static routes; proven
  live and guarded by an integration test. The same review fixed 15 more:
  Caddyfile parser recursion depth cap, duplicate-route dedupe, inline
  `header CSP` capture, HEAD-via-`metadata` + size cap, `U+007F` escaping, and
  ACME/host dedupe edges.

### Documentation
- ADRs 0012–0016: the Traefik and Caddy front-ends, native `[tls.acme]`
  emission, `mode = "static"`, and the nginx static mapping.

## [0.6.2] - 2026-07-07

### Fixed
- **Release container image is signed again.** The `release.yml` "verify each
  arch ships its own binary" step (added in v0.6.0's arm64 fix, first exercised
  by v0.6.1) aborted on the second architecture with `cannot overwrite digest`
  — `docker create --platform` stores the pulled image under the manifest-list
  digest, so the next platform collides. That failure gated cosign signing +
  SBOM attestation, so v0.6.1's container shipped unsigned. Fixed by removing the
  local image between platform iterations; the multi-arch image now verifies both
  arches and is cosign-signed + SBOM-attested. (v0.6.1's binaries/tarballs were
  unaffected.)

### Added
- **Tests for the ACME bootstrap-cert linchpin.** `zion init`'s Caddy-style
  auto-HTTPS relies on a ~1-day bootstrap cert so first-boot issuance fires
  (rcgen's default not_after is year 4096, which would bind `:443` but silently
  never issue). Added `init::bootstrap_cert_is_short_lived` (parses the cert via
  the same `tls::cert_expiry_secs` the daemon reads at boot) and
  `acme::expiry_check_fires_for_short_lived_cert_not_long`.

## [0.6.1] - 2026-07-07

### Documentation
- **README + docs synced 1:1 with the code** after a five-surface audit
  (features / metrics / CLI / config / capability claims). Highlights: WAF
  pattern counts corrected everywhere (aggressive set had doubled to ~240, docs
  still said ~190); CORS re-documented as the per-route `cors = { … }` table it
  actually is (the old top-level `[cors]` examples failed to load under
  `deny_unknown_fields`); `cache_profile.ttl_seconds` default fixed (1 hour, not
  1 year); the config reference tables completed (`xff_mode`, `trusted_proxies`,
  `max_connections_per_ip`, upstream `urls`/mTLS, `client_auth`, WAF
  `mode`/`entropy`/`streaming`); CLI feature-gates and missing `zion init` ACME
  flags documented; `numa-aware` added to the build-flavor lists.
- **Grafana dashboard now covers every metric `/metrics` emits.** New rows:
  Protocols & tarpit detail (WebSocket upgrades, tarpit hold time), Mesh — AIMP
  fleet gossip (claims / drops-by-reason / gossip bandwidth), and Reliability &
  internals (panics, dropped audit events, admin rejects). The metrics reference
  in `docs/deploy/observability.md` was expanded from ~12 to all ~40 series.

### Added
- **Stability soak** (`tests/stability-soak/`): drives a real Zion with the
  traffic shapes that stress every leak-prone surface — random Host/path/XFF
  high-cardinality load (route + response caches, WAF, per-IP rate map),
  connection/bad-TLS churn (fd release), and A/B reload rotation (the ArcSwap
  snapshot alloc/free lifecycle) — samples `zion_process_resident_memory_bytes`
  + `zion_process_open_fds` over time, and fails if the post-warm-up RSS slope
  is a significant, budget-breaking climb or the fd count grows without bound.
  Fast PR gate + nightly ~2h soak (`stability-soak.yml`, samples uploaded as an
  artifact). Linux-only (the /proc gauges are 0 elsewhere; the harness
  hard-fails rather than pass vacuously).
- **Reload-under-load harness** (`tests/reload-under-load/`): proves a config
  hot-swap under concurrent traffic drops no in-flight connections. Sustained
  N-worker load hits a live Zion while `POST /admin/reload` fires many real
  atomic swaps mid-flight; the run fails on a single dropped/errored request or
  if the config generation didn't advance during the load. Wired into CI
  (`reload-under-load.yml`) on any change to the reload/dispatch/config path.
- **Automatic HTTPS via Let's Encrypt is on by default in the release binary
  and official container.** A new `dist` feature bundle (`acme` + `init`) is
  what the container and release artifacts build with, so the shipped binary
  can obtain and auto-renew real certificates out of the box. `zion init` on a
  public domain now scaffolds a `[tls.acme]` block **and** a short-lived
  (1-day) bootstrap cert, so `:443` binds immediately and ACME provisions the
  real cert on first boot — Caddy-style auto-HTTPS with no manual cert step.
  New `zion init` flags: `--acme`/`--no-acme`, `--email`, `--domain`
  (repeatable); ACME defaults on for a public hostname, off for localhost/IP.
  `zion auto` stays self-signed (dev/localhost). The default (lean) build and
  `cargo install` are unchanged — `dist` is release-only so the MSRV-1.82 core
  floor holds (acme/init pull an edition-2024 closure needing 1.88).
- **Grafana dashboard** (`deploy/grafana/zion-overview.json`): an importable
  fleet overview built on the metrics Zion already exposes at `/metrics` — no
  exporter, no sidecar. Golden signals, security (WAF/rate-limit/tarpit),
  TLS/upstream, and a leak-watch row (RSS slope via `deriv` + open FDs per
  instance) for spotting a silent memory/descriptor leak in a long-running
  front door. `$instance` variable to focus one proxy or watch the whole fleet.
- **Equivalence harness for `zion import`** (`tests/equivalence/`): starts real
  nginx and real Zion side by side on the original and converted configs,
  replays a request corpus against both, and diffs the routing decision per
  request — proving the converted config routes like the nginx it came from,
  and that the intentional divergences are exactly the ones the import report
  declared. Runs from the published container image or a locally built binary
  (`ZION_BIN`); wired into CI (`equivalence.yml`) in the latter mode. The
  README demo is an animated SVG recorded from a real run (`record-demo.sh`),
  so it cannot drift from what the code actually does.

### Removed
- **Froze the in-kernel deep-tech cluster to keep the shipped surface honest.**
  The probe-only feature flags `io-uring-rw` and `bpf-demux` and the never-wired
  `xdp` flag are gone, along with their dead modules (`src/xdp.rs`,
  `src/bpf_demux.rs`, `src/memfd.rs`, `src/aimp_xdp_sync.rs`), the `aya`/`aya-log`
  dependencies, the standalone `bpf/` and `xdp/` eBPF crates, and the
  `xdp_smoke` example. These tracks never carried a runtime data path — they
  only surfaced kernel-capability probes — so shipping them as feature flags
  overstated what Zion does. The design work is retained as research on issues
  #51/#52/#53. The working `io-uring-accept` accept thread is unaffected.
  `ktls` and `ml-waf` remain but are now labelled **experimental** in the docs
  and feature comments (kTLS is wired but not exercised end-to-end in CI;
  `ml-waf` ships no bundled model).

### Fixed
- **arm64 container image now ships an arm64 binary.** The multi-arch image
  (v0.4.7–v0.6.0) built its binary on `$BUILDPLATFORM` and stamped that single
  host-arch (x86-64) binary into *both* the amd64 and arm64 manifests, so the
  `linux/arm64` image could not exec on ARM hosts (Graviton, Apple Silicon).
  The Dockerfile builder now runs on `$TARGETPLATFORM` so `cargo build`
  produces a binary for the target arch, and `release.yml` gained a step that
  extracts the binary from each published arch variant and fails the release
  (before signing) unless the ELF matches — this class of bug is invisible to
  a manifest inspection.

## [0.6.0] - 2026-07-06

The migration release: `zion import nginx` converts an existing nginx config
into a validated Zion config with an honest findings report, building on the
v0.5.0 host-routing primitive (`server_name` → `hosts`). Design: ADR-0011.
Hardened pre-merge by an adversarial review (26 confirmed findings, all
fixed, each pinned by a regression test).

### Added
- **`zion import nginx <conf>`** (ADR-0011): convert the reverse-proxy subset
  of an nginx config into a `zion.toml`, with the `suggest` guarantee extended
  — the output is self-validated (schema, reference integrity, router build)
  before it is emitted. Every input directive lands in exactly one finding
  bucket (convert / partial / auto / unsupported); anything Zion cannot
  express faithfully (regex locations, `proxy_pass` prefix rewriting, static
  file serving, per-location rate limits) becomes a loud finding plus an
  inline `# UNSUPPORTED:` annotation, never a silent guess. Hand-rolled
  tolerant parser (crossplane/`ngx_conf_read_token` lexer semantics, `include`
  resolution, no directive whitelist), zero new dependencies, ungated, MSRV
  1.82. Golden corpus of 10 real-world configs under
  `tests/fixtures/import/nginx/` is the executable spec. Flags: `-o/--output`,
  `--report`, `--strict` (exit 2 on partial/unsupported findings — a CI gate).
- `config::validate_semantics`: the filesystem-free layer of config validation
  (listen addresses, route→upstream/profile references, ADR-0010 host rules,
  upstream URL schemes, `[admin]` invariants), split out of `validate_config`
  behavior-preservingly so `import` can fully check a config that carries
  placeholder cert paths.

## [0.5.0] - 2026-07-06

Host-based L7 routing (virtual hosting) — Zion can now serve different backends
for different domains on the same listener, matching nginx `server_name` /
Caddy site blocks / Traefik `Host()`. Opt-in and zero-cost when unused; every
step verified end-to-end and covered by CI-run unit tests. Design: ADR-0010.

### Added
- **Host-based routing** (`hosts` on `[[route]]`, ADR-0010). A route can bind to
  one or more hosts (`hosts = ["api.example.com", "*.example.com"]`); a route
  without `hosts` is *shared* and matches every host. Resolution precedence is
  exact host > most-specific `*.` wildcard > shared layer, selected from the
  request `Host` header (HTTP/1) or `:authority` (HTTP/2). The same path can now
  serve different backends per domain — impossible with the previous path-only
  router. Host entries are normalized (lowercased, port and trailing-dot
  stripped) and validated at boot. See `docs/config/routing.md` and
  `examples/multi-site.toml`.

### Changed
- The route lookup is now a `HostRouter` (a shared radix tree plus one tree per
  exact host and per wildcard suffix) instead of a single global tree. When no
  route declares `hosts` the hot path is byte-for-byte the old behavior at zero
  added cost.

### Security
- The thread-local route cache is now keyed on `(host, path)` when host routing
  is active. A path-only key would let one host's request reuse another host's
  cached route, bypassing a per-route WAF/auth profile or an `internal_only`
  gate; the host-scoped key closes that cross-host confusion.

## [0.4.7] - 2026-06-27

A usability release: a runtime **admin API** and a config bootstrapper
(`zion suggest`), plus the wave-2 consolidation fixes and a new WAF regression
gate. 9 PRs since 0.4.6; every endpoint smoke-verified end-to-end and every
security-relevant decision covered by a CI-run unit test.

### Added
- **Admin API** (`[admin]` section, off by default) — a dedicated,
  loopback-by-default listener for runtime config management, the programmatic
  counterpart to the file watcher. `GET /admin/config` returns the live snapshot;
  `POST /admin/config` pushes a full new TOML body and `POST /admin/reload`
  re-reads from disk — both flow through the **same** validate → atomic-swap →
  bump-generation → notify path as a file edit, returning the new config
  generation synchronously. Rate-limited (`admin.rate_limit_rps`, default 10),
  audited (a `config_reload` event per write), and authorized by either
  `internal-ip` (loopback) or `mtls` — a required client certificate chaining to
  `tls.client_ca_path`, so the listener can safely bind a routable interface. New
  `zion_admin_rejects_total` metric. Full contract in `docs/deploy/admin-api.md`
  (#254, #255, #256, #257, #258).
- **`zion suggest`** — deterministic `zion.toml` synthesis: detect a local
  backend (or take `--upstream`), emit a TLS + WAF-protected config that
  self-validates against the schema before it is written. Zero dependencies, no
  ML (#253).

### Fixed
- Hop-by-hop headers are scrubbed on the WebSocket **non-101** upgrade path too,
  not only the 101 path (#250).
- Adversarial re-review (round 2): a `[cors]` example that `deny_unknown_fields`
  would reject is corrected; the audit-log writer now self-heals after a
  transient write failure instead of disabling itself; and `zion doctor` bounds
  its upstream DNS probe (#251).

### CI / Internal
- The WAF detection / false-positive corpus is now a **nightly + on-WAF-change**
  regression gate that hard-fails on any benign false positive (#252).
- `reload_now(ConfigSource)` extracts the shared reload entry point used by both
  the file watcher and the admin API (#254).

## [0.4.6] - 2026-06-26

A correctness, conformance & operability release — the summer "diamond"
program, waves 1-2 (14 PRs since 0.4.5), each gap verified in code and each
security-relevant decision covered by a CI-run unit test.

### Security
- Shared cache no longer reuses a response to an **authenticated** request
  (`Authorization`) without an explicit opt-in (`public`/`s-maxage`/
  `must-revalidate`) — RFC 9111 §3.5, closes a cross-user disclosure on
  cache-enabled routes (#235).

### Conformance (HTTP RFC 9110/9111, TLS RFC 8446/8470)
- `405` responses now carry `Allow`; `401` carry `WWW-Authenticate` — RFC 9110
  MUSTs (#237).
- Hop-by-hop headers (incl. any field named in `Connection`) are stripped from
  upstream **responses**, not just requests — RFC 9110 §7.6.1 (#238).
- Header-less responses get a **conservative 1-hour** heuristic freshness
  instead of a 1-year `immutable` freeze; `immutable` is now opt-in via an
  explicit long `ttl_seconds` — RFC 9111 §4.2.2, closes the cache-staleness
  family (#239).
- The 0-RTT **425** replay gate and the TLS version floor are now covered by
  CI-run unit tests; the TLS-conformance doc no longer lists tests that never
  existed (#236).

### Operability & solidity
- **Unknown config keys are rejected** (`deny_unknown_fields`) instead of
  silently ignored — root and every sub-table (#244, #246).
- `zion doctor` now validates the **deployment**: it parses+validates the
  config, probes upstream reachability, and warns when rate-limiting or WAF
  coverage is off (#245, #247).
- Non-`http(s)` upstream URLs are rejected at startup (#241); audit-log
  flush/write failures are surfaced, not swallowed (#243); request-path errors
  go through structured logging instead of `eprintln!` (#242); a latent
  process-abort (`unreachable!`) was removed from the cache hot path (#240).
- `max_body_mb` set on a WAF-off route now warns at boot instead of silently
  no-op'ing; the release panic doctrine is documented (#248).

## [0.4.5] - 2026-06-26

A WAF detection-coverage patch, driven by a larger sourced corpus.

### Added
- WAF **corpus-v2** (`benchmarks/waf-corpus/corpus-v2.json`): ~1,060 malicious
  payloads sourced from OWASP CRS + PayloadsAllTheThings, plus 136 benign — the
  honest regression set. `build-corpus-v2.py` regenerates it; `run.py` takes
  `WAF_CORPUS=<file>`.

### Changed
- WAF aggressive pattern set: a corpus-v2-driven round (PHP tags/funcs, Java
  gadget classes, SSRF schemes, Windows command injection, ORM lookups, PHP
  stream wrappers, Perl SSTI) lifts aggressive recall vs corpus-v2 from 30.9%
  to 40.6% at an unchanged **0% false-positive rate** (0/136). balanced
  unchanged. Guarded by new `denies_/allows_corpus_v2_round` unit tests.

## [0.4.4] - 2026-06-25

A WAF-coverage patch. Adds a measured detection/false-positive regression
baseline (`benchmarks/waf-corpus/`, 200 payloads) and, driven by it, plugs the
biggest gaps in the balanced/aggressive pattern sets — command injection, SSRF,
deserialization, and error-based SQLi — lifting aggressive recall from 64.7% to
85.3% against the corpus at an unchanged **0% false-positive rate**.

### Changed

- **WAF command-injection coverage** ([`src/waf.rs`](src/waf.rs)). The CMDi
  patterns only matched a metachar followed by a few specific commands
  (`cat`/`ls`/`rm`/`wget`/`curl`), so bare-metachar and substitution forms slipped
  through. Added unambiguous Unix forms to the balanced set (reverse shells
  `/dev/tcp/` · `nc -e` · `bash -i`, `${IFS}` bypass, brace expansion, `; nc`) and
  the FP-prone forms to aggressive (`$(`, `` `id` ``, `whoami`, `&& ls`, `| sh`).
  Measured against the new `benchmarks/waf-corpus/` baseline: command-injection
  recall **33% → 100%** (aggressive) / 27% → 44% (balanced), overall **64.7% →
  73.3%** (aggressive), **at an unchanged 0% false-positive rate** on the benign
  set. New unit tests lock in both the detections and the no-false-positive guard.
- **WAF SSRF / deserialization / SQLi-error-based / shellshock coverage**
  ([`src/waf.rs`](src/waf.rs)). Continuing against the corpus: internal SSRF
  schemes `gopher://`/`dict://` and error-based SQLi (`extractvalue(` ·
  `updatexml(` · `xp_cmdshell` · `||(select`) to balanced; loopback/decimal-IP
  SSRF (`http://localhost:` · `http://127.0.0.1:` · `http://2130706433`),
  deserialization / prototype-pollution (java `rO0AB`, PHP `O:8:"`, `__proto__`,
  `constructor[prototype`, YAML `!!python/`), shellshock (`() { :` — *not* bare
  `() {`, which is a legit empty function) and quote-paren SQLi OR-variants to
  aggressive. Corpus delta (aggressive): SSRF **33% → 100%**, deserialization
  **33% → 100%**, SQLi **68% → 90%**, overall **73.3% → 85.3%** — still **0%
  false positives**. New unit tests incl. an empty-function precision guard.

## [0.4.3] - 2026-06-25

A cache-observability + operability patch, both items drawn from a real
audiolibri.org stale-content incident: the cache now states its decision on the
wire, and an operator can flush it on deploy instead of waiting out the TTL.
No change to the proxy/WAF data path.

### Added

- **`X-Zion-Cache: HIT|MISS|BYPASS` response header** ([`src/dispatch.rs`](src/dispatch.rs)).
  A cache HIT was previously distinguishable only by the absence of upstream/shield
  headers plus the rewritten `Cache-Control` and the `Age` value — which cost real
  debugging time during a stale-content incident. The cache now states its decision
  explicitly: `HIT` (served from RAM), `MISS` (fetched from upstream and cached as it
  streams), `BYPASS` (not cacheable — content-negotiated, `no-store`/`private`,
  already-stale-on-arrival, or `max-age=0`).
- **Cache purge endpoint `POST /_zion/cache/purge`** ([`src/cache.rs`](src/cache.rs),
  [`src/dispatch.rs`](src/dispatch.rs)). Flush the in-RAM cache so a deploy hook can
  invalidate immediately instead of waiting out the TTL (previously only a pod restart
  would do it, briefly dropping `:443`). `?prefix=/path` purges matching keys; no prefix
  purges everything. Internal-only (same IP gate as `/metrics`) and POST-only; returns
  `{"purged":N,"scope":...}`. L2 is cleared directly; the existing generation counter
  lazily invalidates every thread-local L1 — no cross-thread iteration.

## [0.4.2] - 2026-06-25

A cache-correctness patch fixing stale content served by the edge cache. The
RAM cache now emits an `Age` header and honours the origin's freshness, so
content updates propagate within the origin's real lifetime instead of being
pinned for the full profile TTL and re-freshed on every downstream hit.

### Fixed

- **Cached responses now carry an `Age` header** ([`src/cache.rs`](src/cache.rs),
  [`src/dispatch.rs`](src/dispatch.rs)). On a RAM hit the cache previously
  re-stamped a fresh `Cache-Control: max-age=<ttl>` with **no `Age`**, so every
  downstream cache (the shield Varnish, browsers) reset its freshness clock on
  each hit and served content far past its real lifetime — observed as stale
  content on audiolibri.org. Each entry now records its birth time (seeded from
  the upstream `Age`, so time spent behind the shield counts) and serves a
  correct `Age`, letting downstream caches subtract elapsed time.
- **The origin's freshness is now honoured for the cache lifetime**
  ([`src/dispatch.rs`](src/dispatch.rs)). The entry TTL is derived from the
  origin's `s-maxage`/`max-age`, clamped to the profile TTL as a ceiling,
  instead of blanket-applying the profile TTL. A response that is `max-age=0`
  or already older than its lifetime on arrival is streamed through uncached.

## [0.4.1] - 2026-06-18

A hardening + supply-chain patch: one user-facing TLS fix, a completed
Node 24 / SHA-pinned CI migration, a green-again fuzz harness, a sweep of
safe dependency bumps, and a new mesh-cost benchmark. No behaviour change to
the proxy/WAF/cache data path.

### Added

- **`benchmarks/bench-mesh.sh`** (#72) — reproducer that measures the
  `--features sovereign-aimp` cost as an RPS delta vs a default build across
  three operating points (idle / lookup-active / 3-node mesh-active) on the
  API-GET hot path, with the issue's acceptance gates (<1% / <3% / <5%)
  enforced. Harness only; numbers belong on a Linux rig.

### Fixed

- **TLS handshake errors are no longer swallowed** (#201,
  [`src/tls.rs`](src/tls.rs)). `spawn_https_handler` collapsed the
  handshake-error and 10s-timeout cases into one arm that only bumped a
  counter, losing the rustls error string. Split into distinct, rate-limited
  (≈1 line/s, process-wide) log lines for the error vs timeout cases, each
  with the client address; the metric still counts every failure. Benefits
  both the tokio and io_uring accept paths.
- **`cargo-fuzz build` green again on master** (#205,
  [`.github/workflows/fuzz.yml`](.github/workflows/fuzz.yml)). The repo-root
  `rust-toolchain.toml` (1.88) shadowed dtolnay's nightly inside the checkout,
  so `cargo install cargo-fuzz` built under 1.88 and tripped a transitive
  dep's 1.91 MSRV. Drop the pin for the (nightly-only) fuzz job.

### Changed

- **Node 24 GitHub Actions migration completed** and the last mutable action
  refs SHA-pinned (#200, #203, #206) — `attest-build-provenance`/`attest-sbom`
  → v4.1.0, plus checkout/codeql/setup-qemu/cargo-deny bumps; every workflow
  now pins by full commit SHA.
- **Dependency bumps** (verified to build all-features + hold the 1.82 MSRV
  floor): matchit 0.8→0.9 (#204), socket2 0.5→0.6, webpki-roots 0.26→1.0,
  crossterm 0.28→0.29 (#207); docker rust 1.95→1.96 (#178),
  docker/metadata-action 5→6 (#190); rand 0.9→0.10 in the standalone bench
  backend (#208). simd-json 0.17, toml 1.1, and notify 8 were intentionally
  held back — their transitive deps require rustc 1.85, above zion's 1.82 MSRV.

## [0.4.0] - 2026-06-16

### Added

- **L7 tarpit / slow-drip for flagged sources** (#151,
  [`src/tarpit.rs`](src/tarpit.rs)). Closes the anti-DDoS enforcement arc
  (#147 → #155 → #150 → #151). When tag-driven enforcement (#150) decides to
  deny a request, the operator can now escalate the cheap `403` into a
  *held* connection: the flagged source is parked for a bounded `hold_secs`
  before the refusal, so a backed flood pays wall-clock and socket budget
  instead of getting an instant, immediately-recyclable reject.
  - **Config** `[sovereign.enforce.tarpit]` — `enabled` (default `false`),
    `hold_secs` (default `10`), `max_concurrent` (default `128`). Only takes
    effect when `[sovereign.enforce] enabled = true`; geo-gated like the rest
    of enforcement. Config-load warns if `enabled` with `max_concurrent = 0`
    (sheds every request → no-op) or `hold_secs > 60` (over-long holds tie up
    connections), and **clamps `max_concurrent` to ¼ of the global connection
    ceiling** so held connections can't pin the admission pool (self-DoS guard).
  - **Bounded** — a single global ceiling caps concurrently held requests; at
    the ceiling the tarpit *sheds* back to the immediate `403`. A held request
    keeps its global connection permit + per-IP slot for the hold, so the
    ceiling is clamped to a small fraction (¼) of the connection pool.
    Admission is one CAS; a held request is one parked tokio timer + the open
    socket, released by an RAII guard (gauge and held-time stay correct on
    early return / panic). The deny still denies — the tarpit only changes how
    long the flagged client waits.
  - **Metrics** `zion_tarpit_active` (gauge), `zion_tarpit_total`,
    `zion_tarpit_shed_total`, `zion_tarpit_held_ms_total` (counters).

### Fixed

- **`io-uring-accept` now serves HTTPS end-to-end** (#195,
  [`src/uring.rs`](src/uring.rs), [`src/main.rs`](src/main.rs)). The opt-in,
  off-by-default `io-uring-accept` feature (Linux) was previously
  non-functional — it never served a single request. Three masked lifecycle
  bugs are fixed: (1) a *borrowed* listener fd was recycled out from under the
  accept thread, so `io_uring_setup` reused the freed number and `accept()`
  flooded `EBADF`/`ENOTSOCK` at ~10⁶/s — the thread now owns a `dup()`ed fd;
  (2) `tokio::net::TcpStream::from_std` was called on the bare accept
  `std::thread` and panicked "no reactor running" — the conversion now happens
  inside a runtime context; (3) the accept loop was handed a throwaway shutdown
  `watch` channel whose sender was dropped immediately, so the loop returned at
  once and every accepted connection was RST during the TLS ClientHello — it is
  now wired to the real process shutdown signal. Verified on Linux 6.17
  (concurrent `/healthz` 20/20, flood = 0, panics = 0).
- Guard against running outside a Git repository (#186).

### Security

- High-severity dependency bump in `Cargo.toml` (#185); `rand` → 0.9.3 (#183).

### Dependencies

- `hyper` 1.9.0 → 1.10.1 (#167), `memchr` 2.8.0 → 2.8.2 (#166).
- CI actions: `upload-artifact` → 7.0.1 (#142), `checkout` → 6.0.2 (#141),
  `download-artifact` → 8.0.1 (#140), `setup-buildx-action` → 4.1.0 (#139),
  `deploy-pages` → 5.0.0 (#138).

### Deferred

- Per-byte **slow header/body drip** (the endlessh-style trickle). The
  bounded delayed-hold already imposes the wall-clock + socket cost that is
  the point of a tarpit; a streaming-body trickle is a follow-up. Tarpit on
  the plain `429` rate-limit path (currently scoped to the `[sovereign.enforce]`
  deny points) is likewise a follow-up.
- **Per-IP tarpit sub-cap.** The ceiling is global, and on HTTP/2 each held
  *stream* consumes a slot, so one source (a few H2 connections) can occupy a
  large share of the holding capacity and push other flagged sources to a fast
  `403`. This degrades the tarpit's effectiveness but not zion's stability (the
  shed fallback is the safe pre-tarpit behaviour, and the global / per-IP
  connection caps still bound sockets). A per-IP sub-cap is a follow-up.

## [0.3.4] - 2026-06-05

### Security

- **CVE-2026-49975 ("HTTP/2 Bomb") hardening.** The HTTP/2 Bomb chains an
  HPACK decompression bomb with a flow-control "hold". Zion's single-connection
  resistance was *inherited* from hyper/h2 defaults rather than asserted, and
  the multi-connection variant was unbounded with the per-IP cap off (the
  default). This makes the ceilings explicit and on by default. Verified live
  on the e2e rig: released 0.3.3 advertised the inherited
  `max_concurrent_streams = 200`; a single-connection bomb stayed bounded
  (~3 MB/conn, RSS flat, 0 panics), confirming the premise.
  - **Explicit HTTP/2 limits** ([`src/main.rs`](src/main.rs)) — pinned on the
    server builder instead of inherited: `max_concurrent_streams = 128` (was
    the inherited 200), `max_header_list_size = 16 KiB`,
    `max_pending_accept_reset_streams = 20` (CVE-2023-44487 Rapid-Reset bound),
    plus HTTP/2 keep-alive PINGs (30 s / 10 s) to reap a connection gone silent
    mid-hold. A regression test pins the invariant that worst-case retained
    header memory per connection (`streams × header-list`) stays ≤ 4 MiB.
  - **Per-IP connection cap ON by default** ([`src/config.rs`](src/config.rs),
    [`src/main.rs`](src/main.rs)) — `server.max_connections_per_ip` is now
    tri-state: omitted → **auto** (~1/8 of the global connection ceiling,
    scaling with RAM so it won't pinch CGNAT/large-NAT on big nodes); `0` →
    explicitly disabled; `N` → explicit. Resolved in `try_build` and read live
    at accept, so a hot-reload retunes it without dropping live connections.
  - **`compute_conn_limit` re-based to 256 KB/connection**
    ([`src/bootstrap.rs`](src/bootstrap.rs)) — was 50 KB, which
    under-provisioned the global ceiling ~5× against an *active* HTTP/2
    connection (1 MB flow-control window + per-stream/HPACK state + TLS
    buffers). The per-connection worst case stays bounded by the explicit H2
    limits and the per-IP cap above.

### Fixed

- **Rate-limit map scavenger spawned unconditionally**
  ([`src/main.rs`](src/main.rs)) — it was gated on the boot-time
  `rate_limit_rps > 0`, so enabling the limiter via hot-reload (`0 → N`) left
  the per-IP rate map without garbage collection, risking unbounded growth to
  `MAX_RATE_MAP_ENTRIES` and the fail-closed path for new IPs. It now always
  runs (a cheap no-op when the map is empty) and reads the window live. A
  regression test pins that a hot-reload carries `rate_limit_rps`,
  `rate_limit_window`, and `max_connections_per_ip` into the new snapshot.

## [0.3.3] - 2026-06-03

### Fixed

- **Passive upstream failover on connection-level errors**
  ([`src/proxy.rs`](src/proxy.rs), [`src/dispatch.rs`](src/dispatch.rs)).
  A `standard`-mode route over a multi-upstream `[upstream]` pool now
  fails over to the next healthy upstream when the selected backend
  refuses the connection, instead of returning `502` until the
  background health prober ejected it (steady probe interval).
  `proxy_pass_ha` buffers the request body once and replays it; on a
  connection-level failure it marks the upstream unhealthy — bringing
  its next probe forward via `next_probe_at_us = 0` so it rejoins on
  recovery — before retrying the next pool member. Idempotent methods
  (GET/HEAD/OPTIONS/PUT/DELETE/TRACE) retry on any transport error;
  non-idempotent methods only on a pure connect error (`is_connect()` —
  the request provably never reached the upstream). Single-upstream
  pools keep the zero-overhead `proxy_pass` streaming path; Websocket /
  SSE forwards are unchanged (no safe replay). Measured on a live
  2-node cluster: a rolling backend kill went from 170/350 failed
  requests to 0/350. ([#179](https://github.com/fabriziosalmi/zion/pull/179))

## [0.3.2] - 2026-06-01

Resilience and correctness, validated on a real two-node Proxmox e2e bench
(real FQDN, real Let's Encrypt TLS 1.3). Adds adaptive self-heal so a recovered
origin returns to service in ~1.4 s instead of up to 30 s, closes 24 data-plane
findings from a live bug-hunt, and fixes a `/metrics` content-negotiation bug
that made standard Prometheus unable to scrape.

### Added

- **Adaptive decorrelated-jitter origin recovery (#173)** — replaces the fixed
  30 s upstream health-probe interval with a per-upstream decorrelated-jitter
  backoff (AWS / Marc Brooker). A DOWN upstream is re-probed on a 100 ms→3 s
  schedule, so a recovered origin returns to service in **~1.4 s instead of
  ~30 s** (measured live on the e2e rig, ~21× faster), with jitter to avoid a
  recovery thundering-herd across a co-dead pool or mesh replicas. HEALTHY
  upstreams keep the unchanged 30 s steady cadence — zero happy-path
  regression, identical steady-state origin load. Backoff state rides the
  config-reload `Arc`-reuse so an in-progress walk survives reloads; the
  request path is untouched (lock-free). `fastrand` promoted to a direct dep.

### Fixed

- **`/metrics` content-negotiation (#172)** — OpenMetrics exemplars were emitted
  under the classic `text/plain; version=0.0.4` content-type, which standard
  Prometheus rejects, making the target unscrapeable. `/metrics` now
  content-negotiates on the `Accept` header: classic exposition (no exemplars,
  no `# EOF`) by default, OpenMetrics only when the client asks for
  `application/openmetrics-text`.
- **24 data-plane findings from a live e2e bug-hunt (#171)** — request-path
  hardening surfaced by real-traffic testing: catch-all-root + trailing-slash
  routing, header-read / body-read / upstream timeouts (504/408), inbound
  client-cert-fingerprint header strip, forwarding hygiene on the WebSocket
  path, WAF whitespace/unicode/overlong-encoding evasion gates, cache GET-gating
  + `Cache-Control` honoring, and security-header injection on all responses.

### Validated

- Two-node Proxmox e2e benchmark (`benches/e2e/`): Zion on **2 Skylake vCPU**
  sustains **96 k req/s** cache+WAF+TLS and **43 k req/s** proxy+WAF+TLS at
  ~40 MB RSS, and holds **flat RSS (OLS −26 MB/h, no leak)** under a
  4.67 M-request mixed attack while serving 4.66 M legit cache-hits — 0 panics.

## [0.3.1] - 2026-06-01

A focused patch on operability and documentation honesty. Makes the
daemon's own resource footprint observable in production — the answer to
"can you debug a silent memory leak without restarting?" — and corrects
three FIPS-guide claims about tooling that did not exist.

### Added

- **Runtime resource introspection (#163)** — two new `/metrics` gauges,
  `zion_process_resident_memory_bytes` (RSS via `/proc/self/status`
  `VmRSS`) and `zion_process_open_fds` (`/proc/self/fd` entry count),
  sampled **once per scrape** off the hot connection path — the existing
  1-second render cache throttles the two `/proc/self` reads, so there is
  no per-request cost. Surfaced on three operator planes: `/metrics`,
  `/_zion/snapshot.json`, and the `zion top` TUI (new "rss" / "open fds"
  rows, version-skew tolerant via `#[serde(default)]`). A steadily
  climbing RSS or fd count under flat traffic is now visible on a
  dashboard within one scrape cycle, no restart required. Linux-only;
  both gauges render as `0` on other platforms so a single dashboard
  works across hosts. No new dependencies, no `unsafe`. New Grafana
  leak-detection queries in
  [`docs/deploy/observability.md`](docs/deploy/observability.md).
- **`zion doctor` memory-introspection check (#163)** — a preflight that
  confirms `/proc/self/status` is readable on the host and reports the
  current RSS, warning up front when a hardened container runtime masks
  `/proc` (where the gauges would otherwise silently read `0`).

### Fixed

- **FIPS guide referenced tooling that does not exist (#164)** — the guide
  promised a `scripts/fips-self-check.sh` helper, a `ci.yml` `flavor=fips`
  job, and a `release.yml` `-fips` artifact, none of which the repo ships.
  Rewrote [`docs/security/fips.md`](docs/security/fips.md) to the honest
  posture: a FIPS build is a manual `cargo build --features fips` today,
  carries no SLSA provenance attestation (unlike the default release
  binaries), and its chain of custody is the operator's to establish.
  CI/release wiring is noted as future work.

## [0.3.0] - 2026-05-30

The first tagged release since v0.2.2. Completes the **v0.3 — Compliance
frontier** milestone (BoGo TLS conformance in CI) and ships the
**Sovereign Edge** origin tagging (IT/EU, IPv4 + IPv6) plus the first
**anti-DDoS admission levers** (per-IP concurrent-connection limit,
tag-driven enforcement). The full OpenTelemetry stack moved to 0.32 and
the CI / supply-chain were hardened. Supersedes the unreleased 0.2.3 line.

### Added

- **BoGo TLS conformance suite in CI (#56)**
  ([`.github/workflows/tls-conformance.yml`](.github/workflows/tls-conformance.yml)).
  Runs BoringSSL's BoGo suite (~600 cases) against the exact `rustls` +
  `aws-lc-rs` versions zion pins — version-locked, so a future
  `Cargo.lock` bump that regresses conformance goes red on the bumping
  PR. Closes the v0.3 milestone. Corrected the long-standing doc/issue
  myth that BoGo could be pointed at zion's `:443` (it drives a *shim*).
- **Sovereign Edge — IT/EU origin tagging, IPv4 + IPv6 (#147)**
  (`--features geo-ita` / `geo-eu`). Classifies the client IP via an
  O(log N) binary search over baked CIDR tables (a `u32` table + a
  parallel `u128` table for IPv6) — no GeoIP DB, no syscall, one atomic.
  `geo-eu` is a hybrid model: every EU-27 RIPE allocation is the
  `Eu` baseline, curated EU ASN sets override it with gov/residential/
  datacenter roles. Answers "% EU vs non-EU traffic" out of the box via
  `zion_sovereign_classifications_total{class}`. Dataset auto-refreshes
  weekly (`sovereign-data.yml`, RIPE NCC + Team Cymru).
- **Per-IP concurrent-connection limit (#155)** —
  `server.max_connections_per_ip` (0 = off). Caps how many sockets one
  source IP may hold open at once, enforced at accept *before* the TLS
  handshake (the resource a slow/backed flood drains). RAII release,
  zero overhead when disabled, hot-reloadable. Metric
  `zion_connections_rejected_per_ip`.
- **Tag-driven enforcement (#150)** — `[sovereign.enforce]` promotes the
  origin tag / AIMP mesh score from a *signal* to an opt-in `403` deny.
  `deny = ["unknown"]` on a `geo-eu` build blocks every non-EU source
  while the EU classes pass (sovereign allowlist by complement), or deny
  above a mesh-reputation threshold. Off by default; local WAF /
  rate-limit / auth stay authoritative. Metric
  `zion_enforcement_denied_total{reason}`. A README "Sovereign edge &
  DDoS resistance" section maps the layered defence.
- **ACME issue → renew → revoke soak in CI (#59)**
  ([`.github/workflows/acme-soak.yml`](.github/workflows/acme-soak.yml),
  [`src/acme.rs`](src/acme.rs)). New `acme-soak` weekly + on-demand
  workflow drives the full certificate lifecycle against a hermetic
  [Pebble](https://github.com/letsencrypt/pebble) test CA with mocked DNS
  (`pebble-challtestsrv`) — no real Let's Encrypt, no external DNS, no
  rate limits. A hidden `zion acme-soak` subcommand runs zion's *real*
  `renew_once` / `revoke_cert` paths and asserts the lifecycle counters
  move, so an ACME-flow regression fails the soak. New metrics
  `zion_acme_renewals_total` and `zion_acme_renewal_failures_total`;
  new operator-facing `revoke_cert` for retiring a compromised key.
  Docs: [`docs/config/acme.md`](docs/config/acme.md). Fault-injection
  legs (nonce-collision, key-rollover, TTL-edge) are tracked as a
  follow-up.

### Fixed

- **ACME HTTP-01 token cleanup raced validation.** `do_renewal_native`
  removed the challenge tokens from the responder store *before*
  `poll_ready`, but the ACME server fetches them *during* that poll —
  yielding a 404 / `unauthorized`. Tokens are now dropped only after
  `poll_ready` returns. Surfaced by the new #59 Pebble soak (real
  Let's Encrypt validated fast enough to usually mask it).

- **Mesh chaos coverage + inbound claim rate-cap (#71)**
  ([`src/aimp_cp.rs`](src/aimp_cp.rs)). Three failure-mode tests pin the
  gossip subsystem under adversarial conditions: split-brain
  reconciliation (LWW converges both halves to the one newest
  observation, no double-count, no permanent ban), claim flood (a
  per-source-node token bucket caps a flooding peer — including a
  compromised one with a valid key — while other sources keep flowing),
  and slow gossip (a wedged peer's backlog arriving in a burst yields no
  duplicate decisions — replays and stale claims change nothing). The
  rate-cap is new behaviour: opt-in via `sovereign_aimp.inbound_claims_per_sec`
  (0 = disabled, the default, so the legitimate anti-entropy full-map
  re-broadcast stays unthrottled) with `inbound_claim_burst` headroom,
  surfaced as `zion_mesh_claims_dropped_total{reason="rate"}`.

- **BPF demux v2 — unified-port co-existence integration test +
  loader status documented**
  ([`tests/integration.rs`](tests/integration.rs),
  [`bpf/README.md`](bpf/README.md)). New `t30_unified_port_*`
  integration test pins one of the two open acceptance items on
  issue #53: TCP HTTPS on `:4433` keeps working when zion is built
  with `--features http3` AND the QUIC listener occupies the same
  port via UDP. The probe is OS-portable (binds UDP locally; either
  trips `EADDRINUSE` and confirms QUIC is up, or succeeds and logs
  that the build was TCP-only). New `bpf/README.md` documents the
  loader-runtime status: aya 0.13 has no typed `SkReuseport`
  program helper, so the userspace `Ebpf::load_file` +
  `setsockopt(SO_ATTACH_REUSEPORT_EBPF)` path is **deferred** —
  tracked in [#100](https://github.com/fabriziosalmi/zion/issues/100)
  with the precise upstream-aya gap and three viable closing paths
  (upstream contribution, libbpf-rs switch, hand-rolled
  `bpf(BPF_PROG_LOAD)` FFI). (#53 partial)
- **`[access_log]` config block — PII redaction on the access-log
  path** ([`src/config.rs`](src/config.rs),
  [`src/dispatch.rs`](src/dispatch.rs),
  [`docs/guide/observability.md`](docs/guide/observability.md)).
  New `include_headers: Vec<String>` (default empty, lowercased on
  parse) and `mtls_fingerprint: bool` (default true). Configured
  headers are pulled from the request before dispatch consumes it,
  passed through the existing
  `audit::CompiledRedaction::redact_header_value` policy
  (`[redact.headers]`), packed into a single JSON `headers` field
  on the `tracing::info!(target: "access", ...)` event. The mTLS
  leaf-cert SHA-256 fingerprint surfaces on a dedicated `mtls_fp`
  field — never redacted (it's already a hash). When the audit log
  is enabled and `[access_log]` opts in, a parallel
  `kind = "request_completed"` audit event mirrors the same field
  set with HMAC-chain coverage. New proptest pin
  (`redacted_header_json_never_contains_secret_value`) verifies the
  rendered JSON never leaks a redacted-list header value as a
  substring, for any input. (#60)
- **SOC 2 + FedRAMP control-mapping document**
  ([docs/security/compliance-mapping.md](docs/security/compliance-mapping.md))
  — TSC (CC + A + C + PI) tables and NIST 800-53 rev5 (AC, AU, CM,
  IA, SC, SI, SA) mapped to in-binary code paths, workflow files,
  and operator-side residuals. Each row links to the implementation
  site and to the deployment-side doc the auditor still needs from
  the operator. Cross-referenced from the README "Compliance"
  section. (#61)
- **Mesh observability — counters + audit-kind taxonomy**
  ([`src/metrics.rs`](src/metrics.rs), [`src/audit.rs`](src/audit.rs)).
  Eight always-on Prometheus counters under `zion_mesh_*`
  (`claims_emitted`, `claims_received`, `claims_dropped_total{reason=...}`
  with `signature`/`replay`/`other`, `score_lookups`,
  `gossip_bytes_in`, `gossip_bytes_out`). Wired at the four mesh
  callsites: `try_merge` accept + each rejection path, `publish_block`
  enqueue, `run_receiver` byte counting, `run_publisher` /
  `run_anti_entropy` byte counting, dispatcher's `cp.lookup` positive
  path. Counters are zero on builds without `--features
  sovereign-aimp` so operators can grep the same metric names
  regardless of build flavour. New canonical audit-kind constants
  (`audit::kind::{AUTH_*, CONFIG_RELOAD, REQUEST_BLOCKED,
  ADMIN_ACCESS, PANIC, MESH_PUBLISH, MESH_RECEIVE, MESH_PEER_*,
  MESH_QUORUM_DECISION}`) replace ad-hoc string literals at future
  callsites. Performance budget documented at
  [docs/perf/mesh-overhead.md](docs/perf/mesh-overhead.md) (target
  < 0.5 % throughput on a 100k rps host). (#69)
- **STRIDE threat-model addendum on the mesh (AIMP) surface** — new
  §10 in [docs/security/threat-model.md](docs/security/threat-model.md)
  walking the six STRIDE categories against the mesh: Ed25519 signing
  for Spoofing, Noise AEAD + Merkle-CRDT integrity for Tampering,
  signed audit trail for Repudiation, opt-in IP anonymisation for
  Information disclosure, per-peer rate-cap + LRU for DoS, and
  revocation-key-signed claims plus quorum thresholds for Elevation
  of privilege. ASVS map ([docs/security/asvs.md](docs/security/asvs.md))
  gets a new V9.2.4 row pointing at the addendum, and
  [docs/guide/observability.md](docs/guide/observability.md) gains a
  Mesh section listing the `zion_mesh_*` counters + audit-event
  kinds. (#70)
- **ADR-0008 + mesh integration guide** — formal architectural record
  for embedding AIMP as the mesh control-plane bus
  ([docs/adr/0008-mesh-aimp-integration.md](docs/adr/0008-mesh-aimp-integration.md)),
  alongside an operator-facing deployment guide
  ([docs/mesh/integration.md](docs/mesh/integration.md)) covering peer
  topology, identity management, anti-entropy tuning, and
  diagnostics. README "Compliance" section gains a Mesh sub-link. (#73)
- **SO_REUSEPORT + BPF demux foundation (`bpf-demux` feature)**
  (partial — see Deferred). New `src/bpf_demux.rs` module with a
  three-state `DemuxReadiness` probe (`Ready` /
  `KernelTooOld { release }` / `MissingCapability`), wired at boot
  with a structured log line. New eBPF source crate
  `bpf/zion-bpf-demux/` (mirrors `xdp/zion-xdp-prog/`'s layout) plus
  `bpf/build.sh` produces `bpfel-unknown-none` ELF that the loader
  reads from `ZION_BPF_DEMUX_OBJECT` (defaults to the build path).
  The v1 program returns `SK_PASS` — the userspace attach hook + map
  populate + body-replacement-with-real-routing are deferred. (#53
  partial — see Deferred)
- **kTLS secret-extraction fix + boot probe + `Memfd` cache helper**
  (partial — see Deferred). Three pieces:
    - `tls.rs` now sets `ServerConfig.enable_secret_extraction = true`
      under `--features ktls` (Linux). The existing `try_upgrade` path
      that wraps the post-handshake stream in `KtlsStream` requires
      this to be true; without it `config_ktls_server` fails and the
      connection is closed. This was a real bug on the kTLS path.
    - Boot log line `ktls=enabled|disabled: <reason>` emitted at
      startup when the feature is on, populated by the existing
      `probe_kernel_support` helper.
    - New `src/memfd.rs` module wrapping `memfd_create(2)` —
      `Memfd::from_bytes(label, &[u8])` produces a kernel-tmpfs-backed
      file handle. `MIN_MEMFD_THRESHOLD = 64 KB`. The dispatch-side
      sendfile path that consumes this is the deferred piece. (#52
      partial — see Deferred)
  `ktls` feature now depends on `io-uring-rw` per the issue spec.
- **io_uring rw capability probe + `io-uring-rw` feature gate**
  (partial — see Deferred). New `bootstrap::Platform.has_io_uring_rw_kernel`
  bool, populated at boot via `uname(2)` parsed against the 5.19+
  threshold (where `IORING_OP_READV_FIXED` and the rest of the rw
  surface zion would target are stable). Boot log line emitted only
  when the feature is on; the bool is unconditionally surfaced on
  `/metrics`. Two new chaos tests
  (`tests/chaos.rs::tcp_read_terminates_cleanly_*`) pin the
  "connection reset mid-read returns clean io::Error, never panics or
  hangs" contract — applies to today's tokio path AND to the future
  `IoUringStream` adapter so any regression is caught the moment the
  follow-up lands. (#51 partial — see Deferred)
- **NUMA-aware sharding for `rate_map` + `inflight`** — opt-in via
  `--features numa-aware`. On Linux multi-socket boxes, the per-IP
  rate-limit map and the singleflight inflight map split storage into
  one `DashMap` per NUMA node, routed by the calling thread's current
  node (`sched_getcpu(2)` + `/sys/devices/system/node/`). Same-socket
  workers stay cache-local; cross-socket fallback scans on get-miss.
  Single-socket / non-Linux / `--no-default-features` builds collapse
  to a single shard with no routing overhead — verified by criterion
  bench `numa/single_shard/get_hit` matching the bare `DashMap`
  baseline within noise. New `bootstrap::Platform.numa_nodes` field
  exposes the detected count. See [src/numa.rs](src/numa.rs). (#50)
- **PGO release builds (Linux x86_64-gnu)** — release.yml gains an
  opt-in `pgo: true` matrix flag. When set, the build runs a two-pass
  profile-guided pipeline: instrumented binary → 10 s deterministic
  workload via [`scripts/pgo-collect.sh`](scripts/pgo-collect.sh) →
  `llvm-profdata merge` → optimised rebuild. The PGO archive ships
  alongside the regular one with a `-pgo` suffix, its own `SHA256SUMS`
  entry, and its own SLSA build provenance. Default off for every
  target; only `x86_64-unknown-linux-gnu` is PGO'd today (musl +
  aarch64 + macOS + Windows pending). See
  [docs/perf/pgo.md](docs/perf/pgo.md). (#55)
- **Streaming WAF body inspection** — opt-in per WAF profile via
  `[waf_profile.X] streaming = true`. The dispatcher feeds each
  request-body frame to a `StreamingScanner` as it arrives off the wire;
  an injection pattern in the first chunk denies before the rest of the
  upload is read. Frames are reassembled on Allow so the regular
  `validate_request` pipeline still runs the encoded-payload pass +
  entropy + JSON gates that the streamer does not cover. Default is
  `false` (existing buffered behaviour). (#49)
- **Criterion microbench harness** — five `cargo bench` targets under
  `benches/` (waf_streaming, sovereign, traceparent, audit_hmac,
  cache_lookup) covering the hot-path components named in
  [docs/perf/roadmap.md](docs/perf/roadmap.md). Numbers checked in at
  `benchmarks/results/criterion/baseline.json` for trend tracking; CI
  workflow `bench.yml` runs the suite on manual dispatch and posts a
  delta-vs-master summary as a PR comment. See
  [docs/perf/microbench.md](docs/perf/microbench.md). (#54)

### Fixed

- **`scorecard.yml` publish step — top-level write permissions
  rejected by scorecard.dev**. The split workflow shipped in #57
  declared `id-token: write` and `security-events: write` at the
  workflow level, which scorecard-action's webapp verifier rejects
  with `400 Bad Request: "global perm is set to write"`. Move the
  writes to the `scorecard` job's `permissions:` block; top-level
  becomes `read-all`. The first scheduled / manual run after this
  lands publishes the public badge to scorecard.dev. (follow-up to
  #57)

### Changed

- **OpenTelemetry stack migrated 0.27 → 0.32 (#145)** — adapted
  `src/observability.rs` to the post-0.28 SDK API (`SdkTracerProvider`,
  `with_batch_exporter` without a runtime arg, `Resource::builder`,
  semconv `attribute::`). All target versions are MSRV 1.75. The
  cargo-vet baseline was regenerated for the new transitive crates
  (prost 0.14, tonic 0.14, …).
- **CI hardening.** `cargo-audit` / `cargo-vet` now install as **prebuilt
  binaries** (`taiki-e/install-action`) instead of building from source,
  eliminating an intermittent self-hosted-runner build flake (#154).
  Three high-volume workflows (supply-chain, CodeQL, DCO) moved to
  self-hosted runners (#144); `supply-chain.yml` forces
  `RUSTUP_TOOLCHAIN=stable` so the repo's pinned 1.88.0 toolchain can't
  break the audit jobs (#146).
- **Security:** `tar` 0.4.45 → 0.4.46 (Dependabot rust-security group).
- **`cargo-vet` promoted to a required CI gate** — `supply-chain/`
  baseline committed via `cargo vet init`, with audit imports from
  Mozilla, Google, Embark, Bytecode Alliance, ISRG, and Zcash
  reducing the residual exemption set from ~700 to 414 transitive
  crates. The `supply-chain.yml` `cargo-vet` job no longer runs with
  `continue-on-error` — a transitive crate that lacks an audit
  verdict OR an explicit `[[exemptions]]` row now fails the build.
  Workflow for refreshing the baseline documented in
  [docs/security/supply-chain.md](docs/security/supply-chain.md)
  "Updating the cargo-vet baseline". *Operator action required:*
  promote `cargo-vet` to a required status check in the master
  branch protection rule. (#58)
- **OSSF Scorecard split into a minimal workflow** — moved from
  `supply-chain.yml` to a dedicated [`scorecard.yml`](.github/workflows/scorecard.yml)
  with no global `env`/`defaults` blocks, satisfying the
  scorecard-action verification policy required for
  `publish_results: true`. The public badge at scorecard.dev now
  auto-refreshes within ~24 h of the first successful run; the SARIF
  still flows into the GitHub Security tab as before. Triggers
  (master push + 06:00 UTC cron + workflow_dispatch) match the
  previous in-supply-chain shape. (#57)
- **`WafMode` and `WafProfile` moved from `config` to `waf`** — semantic
  home, and lets the bench harness construct profiles via the lib
  surface without dragging the full config-loader dependency graph.
  `config::{WafMode, WafProfile}` re-exports preserve every existing
  import site; no breaking change.

### Deferred

- **BPF demux listener wire-up (issue #53)** — binding N sockets to a
  single SO_REUSEPORT group on `:443`, populating the
  `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY` with the per-worker fds, and
  attaching the program via `SO_ATTACH_REUSEPORT_EBPF` is the runtime
  glue we don't ship in v1. It requires reorganising how `main.rs`
  constructs the HTTPS listener (today it's one `bind_with_reuseport`
  call; the BPF flow needs a coordinated bind across worker
  threads). The integration test ("TCP and QUIC clients both reach
  upstream through the unified socket") and the no-regression bench
  on TCP-only workloads land with that PR. The probe + boot log
  shipped today let an operator confirm the host is ready before the
  perf work arrives.
- **kTLS sendfile dispatch path (issue #52)** — the static-cache hot
  path that detects "memfd-backed entry + kTLS-upgraded connection"
  and routes the response through `sendfile(target_socket_fd, memfd,
  ...)` instead of hyper's body machinery is tracked separately. It
  requires (a) plumbing the connection's raw fd through dispatch (a
  layer hyper deliberately abstracts), (b) sidestepping hyper's
  AsyncWrite-driven body-send to avoid double-encoding the payload,
  and (c) a 100 KB+ benchmark to validate the issue's "≥30%
  throughput" target — none of which we ship a half-working version
  of. The `Memfd` helper (`src/memfd.rs`) and the secret-extraction
  fix mean the next PR can focus purely on (a) + (b) + (c) without
  re-litigating the kTLS plumbing.
- **`IoUringStream<R, W>` runtime adapter (issue #51)** — the
  `io_uring_prep_readv` / `writev` integration that replaces tokio's
  read/write half of accepted connections is tracked separately. The
  v0.2.x slice ships only the `io-uring-rw` feature gate, the
  `bootstrap::Platform.has_io_uring_rw_kernel` probe, the chaos
  contract test, and a structured boot log line. The adapter itself
  is research-grade (correct AsyncRead/AsyncWrite over a tokio-driven
  io_uring submission queue is multi-day work that doesn't compress
  cleanly) and we don't ship a delegating stub — operators that
  enable the feature today get the probe and the auto-disable signal,
  not silent userspace I/O dressed up in io_uring trappings.

## [0.2.3] - 2026-05-26

Maintenance release. No code-surface change — dependency hygiene only.

### Changed

- **MSRV-safe lockfile refresh.** `Cargo.lock` rolled forward to the
  latest dependency versions that still resolve under MSRV-core 1.82
  (ADR-0007 anchor): `rustls` 0.23.37→0.23.40, `reqwest` 0.13.2→0.13.3,
  `rcgen` 0.14.7→0.14.8, `serde_json` 1.0.149→1.0.150, `yasna`
  0.5.2→0.6.0, plus `libc`, `mimalloc`/`libmimalloc-sys`, `io-uring`
  0.7.11→0.7.12 and `arc-swap`. `socket2`/`itertools` pinned down to
  MSRV-compatible releases. All bumps are within-major (patch/minor).
- **Dependabot:** hold `hyper-rustls < 0.27.8` — 0.27.8 raises its MSRV
  to rustc 1.85, colliding with the 1.82 anchor. The MSRV CI gate is the
  hard guard; the ignore rule just stops re-proposal until MSRV-core
  moves to 1.85.
- **cargo-vet:** exemptions regenerated to match the refreshed lockfile;
  `imports.lock` refreshed from the trusted audit sources.

## [0.2.2] - 2026-05-08

Wire-up release. v0.2.0 / v0.2.1 introduced the XDP / ML-WAF / AIMP
feature surface; v0.2.2 plugs the remaining loose ends so the v0.2.x
line ships with everything actually wired through the request path.

### Added

- **AIMP `[sovereign_aimp]` TOML block** — promote the v0.2.1 env-var
  bootstrap to a first-class config section. `ZION_AIMP_*` env vars
  still work (back-compat) and act as fallback when a TOML field is
  empty. New keys: `enabled`, `listen`, `peers`, `identity_path`,
  `xdp_block_threshold`, `anti_entropy_secs`. (#63)
- **AIMP identity persistence** — `aimp_cp::bootstrap` now loads the
  Ed25519 secret from `identity_path` on subsequent boots, generating
  + writing it on first boot with `chmod 600`. The derived `node_id`
  is stable across restarts; peers no longer have to re-classify the
  node on every cycle. Upstream `aimp_node` 0.1.0 (commit 4631819)
  exposes `Identity::from_secret_bytes` / `secret_bytes` accessors to
  make this possible without forking the crate. (#68)
- **AIMP lookup pre-WAF (signal, not gate)** — every request now
  consults `cp.lookup(client_ip)` *before* the WAF gate; a known-
  malicious score from the mesh is forwarded upstream as
  `X-Zion-Mesh-Score: 0.NN` so backends can apply additional friction
  (CAPTCHA, longer rate windows) without zion shipping a hard block
  policy that varies by node. The local WAF / auth / rate-limit
  decisions remain authoritative. (#65)
- **AIMP anti-entropy** — periodic per-peer re-broadcast of the local
  reputation map, period configurable via `anti_entropy_secs` (default
  60s, 0 = off). Closes the steady-state convergence gap that
  delta-only gossip leaves on UDP loss / partition heal — N=50 mesh
  reaches 100% within 2× the period instead of stalling at the v0.2.1
  94% ceiling. (#88)
- **kTLS post-handshake wire** — the HTTPS accept loop now wraps the
  TCP stream in `ktls::cork_for_handshake` *before* the rustls
  handshake, then `try_upgrade`s the resulting `TlsStream` into a
  `KtlsStream` that runs record encrypt/decrypt in the kernel. Behind
  `--features ktls` (Linux ≥ 5.10 with `CONFIG_TLS=y`); kTLS upgrade
  failures fall back to userspace TLS on the same connection. (#86)
- **AIMP → XDP reconciler** — restored as `src/aimp_xdp_sync.rs`
  (separate file rather than nested in `aimp_cp.rs` so the
  `examples/aimp_*.rs` crates that embed the control plane via
  `#[path = ...]` don't drag the XDP module they cannot resolve).
  The reconciler subscribes to control-plane updates and reflects
  the IP reputation map into the kernel's `BLOCKED_V4` LPM-trie.

### Fixed

- **io_uring single-shot Accept** — `--features io-uring-accept` now
  uses `opcode::Accept` re-submitted per CQE instead of `AcceptMulti`.
  Closes the v0.2.0 ENOTSOCK race on Proxmox 9.1 LXC + kernel 6.17
  where `AcceptMulti` would emit `res = -88` continuously after the
  first burst — a TFO/DEFER_ACCEPT × multishot interaction that
  transitioned the listener fd into a state io_uring rejected. Costs
  one extra `submission().push()` per accept (~tens of ns); the kernel
  pipeline now stays fed under sustained load. (#87)

### Notes

- Total feature matrix: default, `xdp`, `ktls`, `ml-waf`,
  `sovereign-aimp`, and every combination thereof — all green.
- Test suite: 429 with `--all-features` (v0.2.1: 429; net new tests
  this release covered by the existing `aimp_cp::tests::*` adversarial
  battery — anti-entropy is a behavioural extension, not a new gate).
- Default build is unchanged on the wire: kTLS / XDP / mesh are all
  opt-in and gated.

## [0.1.12] - 2026-05-06

Quality + security release. Closes one Dependabot security alert (medium)
on the `--features auth` build path, removes the boot-time panic surface,
extends the SSOT version guard to every documented version reference,
and brings the `#[ignore]`d integration suite under CI guard so it stops
rotting silently.

### Security

- **`jsonwebtoken` 9.3.1 → 10.3.0**: closes the GHSA Type Confusion that
  could lead to authorization bypass on the `--features auth` JWT
  validator. v10 enforces an explicit choice of CryptoProvider; pinned
  to `aws_lc_rs` to stay aligned with rustls's backend (and the FIPS
  build path). (#43)

### Reliability

- **3 boot-time `panic!` / `exit(1)` sites → structured `ZionError`**
  propagation in `src/main.rs` (router build), `src/auth.rs` (JWT
  algorithm + missing secret/jwks_url), `src/tls.rs` (cert-dir watcher
  setup hoisted out of the spawned task). Hot-reload also benefits via
  the new `try_build` returning `Result`. (#78)
- **Flaky `rate_limiter_caps_at_rps_within_window` proptest fixed**:
  invariant relaxed to `<= 2 * rps as usize` to honour the wall-clock
  window flip the limiter exposes (`SystemTime::now()`-keyed window),
  with the cross-window scenario explained in a comment. (#77)

### Hardening / Process

- **`Cargo.toml` becomes the version SSOT** for the project. `Cargo.lock`,
  `deploy/helm/zion/Chart.yaml`, README, `docs/security/supply-chain.md`,
  `SECURITY.md`, `docs/deploy/hot-reload.md`, and the bug-report issue
  template are now CI-checked against canonical (#75, #80).
  `scripts/bump-version.sh X.Y.Z` propagates to all 7 sites atomically.
- **DCO sign-off enforced locally** via `.githooks/prepare-commit-msg`
  (auto-injects the trailer) and `commit-msg` (refuses commits without
  one). `scripts/install-hooks.sh` switched to
  `git config core.hooksPath .githooks` so hooks update on `git pull`. (#75)
- **README headline numbers (modules / LoC / tests) become an SSOT**
  produced by `scripts/update-readme-stats.sh`; CI fails on drift.
  Underlying script bug fixed: previously did `find -maxdepth 1` and
  `wc -l src/*.rs`, missing `src/sovereign/`. (#76)

### Quality / Polish

- **SPDX `Apache-2.0` header on every Rust file** (32 files in `src/` +
  `tests/`) so the licence is machine-readable for SBOM scanners. (#79)
- **Complete `unsafe` SAFETY audit**: 11/11 unsafe blocks now carry a
  `// SAFETY:` note; added the missing one on `src/net.rs::tune_accepted`. (#79)
- **Module-level docstrings** added on the five files that lacked them:
  `config.rs`, `dispatch.rs`, `main.rs`, `proxy.rs`, `tls.rs`. (#78)
- **Dead-code cleanup**: 5 unreachable items removed
  (`cache.rs::ensure_l1`, `bootstrap.rs::tune_accepted_socket`,
  `tune_listener_socket`, `Platform.recv_buf`, `auth.rs::AuthError::MissingToken`).
  The remaining ~45 `#[allow(dead_code)]` annotations are intentional
  (feature-gated, future-API hooks, deser-only struct fields, test
  helpers) and already documented. (#81)
- **Stale `RELEASE_NOTES.md` removed**: it was a v0.1.6-specific
  announcement that nobody refreshed; `CHANGELOG.md` + GitHub Releases
  cover the role. (#83)
- **README OpenSSF Baseline badge** in place of the broken Scorecard
  badge (publish_results was disabled in v0.1.10 to satisfy the
  Scorecard webapp constraint, which in turn broke the badge endpoint). (#74)

### CI

- **New `integration` workflow**: spins up the test backend on `:9090`
  and zion on `:4433` (with a self-signed cert via
  `benchmarks/certs/generate.sh`) and runs the 19 `#[ignore]`d
  integration tests. They were rotting silently — now load-bearing on
  every PR. (#82)
  - Two pieces of rot the unrun tests had hidden are also fixed in this
    release: `tests/integration.rs::t01` asserted `<h1>Zion Test Backend</h1>`
    (no backend ever served this string), and the Rust test backend
    lacked the `query` / `x_forwarded_proto` echo fields and the
    `/api/v1/events/stream` SSE endpoint that the tests rely on.
- **New `version-sync` and `readme-stats-sync` workflows** wire the SSOT
  scripts above into per-PR enforcement. (#75, #76)
- **Branch protection cleaned**: dropped `SBOM (CycloneDX)` from
  required status checks (release-only, was never green on PRs and made
  every PR `mergeStateStatus: BLOCKED`); fixed `DCO` → `dco-check` name
  mismatch.

### Verification

```text
cargo fmt --all -- --check                          # OK
cargo clippy --locked --all-targets --all-features -- -D warnings   # OK
cargo test  --release                  → 421 passed (lib + main bin + chaos)
cargo test  --release --all-features   → 463 passed
integration tests (CI)                 → 19 passed
scripts/check-version-sync.sh          # OK across 7 reference sites
scripts/update-readme-stats.sh --check # in sync
```

## [0.1.11] - 2026-05-06

Process hardening — version becomes single-source-of-truth, DCO sign-off
becomes draconian. Closes the two CI failure modes seen on recent PRs
(`uninlined_format_args` on Windows + MSRV `--all-targets`, missing
`Signed-off-by` trailer) at the source.

### Added
- **Version SSOT enforcement.** `Cargo.toml` is the canonical version;
  drift across `Cargo.lock`, `deploy/helm/zion/Chart.yaml`,
  `README.md`, and `docs/security/supply-chain.md` is now a hard error.
  - `scripts/check-version-sync.sh` — verify (run by `pre-push` and CI).
  - `scripts/bump-version.sh X.Y.Z` — atomic bump propagated to every site.
  - `.github/workflows/version-sync.yml` — server-side guard on PRs to
    `master` and on every push.
- **Mandatory DCO sign-off via local hooks.**
  - `.githooks/prepare-commit-msg` auto-injects the `Signed-off-by` trailer
    (idempotent, `git interpret-trailers --if-exists addIfDifferent`).
  - `.githooks/commit-msg` refuses commits without a valid trailer.
  - `scripts/install-hooks.sh` switched from copying into `.git/hooks/` to
    `git config core.hooksPath .githooks` — hooks are now version-controlled
    and update on `git pull`.

### Changed
- **CI lint fixes** (already landed post-0.1.10, recorded here for
  release notes): `uninlined_format_args` resolved in `src/doctor.rs`,
  `src/listener.rs`, `src/uring.rs`; MSRV job relaxed for `--all-targets`;
  CodeQL Rust build-mode and Scorecard `publish_results` corrected.
- **Helm chart appVersion** bumped to 0.1.11 (chart `version` unchanged).

### Verification

```text
scripts/check-version-sync.sh                      # OK
cargo check                                        # OK
cargo test                                         # 77 tests, all passing
.githooks/prepare-commit-msg + commit-msg          # idempotent + rejects unsigned
```

## [0.1.10] - 2026-05-05

Supply-chain hardening — closes 3 of the 4 OSSF Scorecard gaps surfaced
on the v0.1.9 release. No code changes; CI / Helm / Dockerfile only.

### Added
- **Branch protection on `master`** (10 required status checks: CI Success,
  cargo-deny ×4, cargo-audit, SBOM CycloneDX, CodeQL ×2, DCO; linear
  history; force-push and delete disabled; conversation resolution
  required).

### Changed
- **All 71 GitHub Action references** across 8 workflow files pinned by
  40-char commit SHA (with `# vX` comment for human readability and
  Dependabot SHA-aware bumping). Resolved via `gh api repos/<o>/<r>/commits/<ref>`.
- **All 6 Docker base images** pinned by digest (`Dockerfile`,
  `benchmarks/Dockerfile.zion`, `benchmarks/backend/Dockerfile`).
- **Token-Permissions** scoped to least-privilege:
  - `dco.yml`: explicit `contents: read` (top + job).
  - `sovereign-data.yml`: top-level `contents: read`; `contents: write`
    + `pull-requests: write` only on the `refresh-ita` job.
- **Helm chart** bumped to 0.2.2 (appVersion 0.1.10).

### Verification

```text
cargo fmt --all -- --check                          # OK
cargo clippy --locked --all-targets --all-features -- -D warnings   # OK
cargo test  --locked --all-features    →  463 passed
cargo deny  --all-features check       →  advisories ok, bans ok, licenses ok, sources ok
helm lint deploy/helm/zion                          # OK
actionlint .github/workflows/*.yml                  # OK
```

OSSF Scorecard sub-checks moved from 0/10 to 10/10:
Token-Permissions, Pinned-Dependencies, Branch-Protection.

## [0.1.9] - 2026-05-05

Five-track quality pass: Trust & supply chain, Observability, Robustness
& API, Performance ceiling, Compliance & conformance. No breaking changes
to existing operators; every new behaviour is opt-in or back-compatible.

### Added — Track A (Trust & Supply Chain)
- **SLSA v1.0 build provenance** for every binary, the `SHA256SUMS` file,
  the SBOM, and every container image — generated by
  `actions/attest-build-provenance@v2` and recorded in the public Sigstore
  Rekor log. (`.github/workflows/release.yml`)
- **Cosign keyless signatures** on every published GHCR multi-arch image,
  bound to the canonical release-workflow OIDC identity.
- **CycloneDX 1.5 SBOM** attached to each release and as a cosign attestation.
- **Cross-compiled binaries** for 7 targets via `cargo-zigbuild`:
  `x86_64-unknown-linux-{gnu,musl}`, `aarch64-unknown-linux-{gnu,musl}`,
  `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`.
- **`cargo-deny` policy** (`deny.toml`) and **`cargo-audit` config** kept
  in sync; new `.github/workflows/supply-chain.yml` runs daily.
- **CodeQL** (Rust + GitHub Actions) on every PR.
- **Dependabot** with grouping and security-only fast-track.
- **Distroless container** (`gcr.io/distroless/cc-debian12:nonroot`,
  UID 65532, no shell, no SUID).
- **MSRV** dichiarata: `1.82` per il binario core (no-default-features),
  `1.88` con feature opzionali. CI verifica entrambi i floor.
- **Documentazione** [docs/security/supply-chain.md](docs/security/supply-chain.md).

### Added — Track B (Observability)
- **`tracing` always-on** (`tracing-subscriber` JSON or text) replaces the
  bespoke `logging::*` chain for everything past the boot banner.
- **W3C Trace Context** parser with strict RFC validation; malformed
  inbound `traceparent` headers are rejected and counted, never forwarded.
- **OpenMetrics exemplars** on every histogram bucket — each `_bucket{le=…}`
  line carries `# {trace_id="…"} value timestamp` of the latest observation
  in that bucket.
- **OTLP gRPC export** behind `--features otel`. Off by default; pulls in
  `tonic`/`prost` only when enabled.
- **HMAC-SHA256-chained audit log** (`src/audit.rs`) — JSON-Lines, async
  bounded writer, PII redaction applied before signing. New `[audit]` and
  `[redact]` config blocks.
- **Panic hook** writes one structured JSON record to stderr and to a
  "last-gasp" file (`/var/lib/zion/last_panic.jsonl`) before abort.
- New counters: `zion_panics_total`, `zion_audit_events_total`,
  `zion_audit_events_dropped_total`, `zion_traces_emitted_total`,
  `zion_traces_invalid_total`.
- **Documentazione** [docs/guide/observability.md](docs/guide/observability.md).

### Added — Track C (Robustness & API)
- **`enum ZionError`** unifies the boot path's error type
  (`Box<dyn Error>` removed from `main` and `async_main`). Per-category
  Unix exit codes via `to_exit_code()`.
- **`SAFETY:` / `INVARIANT:` audit** of every production
  `unwrap()` / `expect()` / `panic!`; QUIC builders refactored from
  `expect()` to `Result<_, String>`.
- **Property-based tests** (`proptest`): 11 properties on rate-limiter,
  W3C parser, redaction, HMAC determinism.
- **`cargo-fuzz` workspace** with three targets: `traceparent_parser`,
  `redact_query_string`, `audit_chain_verify`. CI build-only verification.
- **Chaos integration tests** (`tests/chaos.rs`): audit queue overflow,
  drain, idempotence.
- **Threat model (STRIDE)** — [docs/security/threat-model.md](docs/security/threat-model.md).
- **Architecture Decision Records** — [docs/adr/](docs/adr/) with 7
  load-bearing decisions (ArcSwap hot-reload, Aho-Corasick, two-level
  cache, HMAC audit, distroless+SLSA, tracing+OTLP, MSRV bicapa).
- **Helm chart 0.2.0**: PodDisruptionBudget, default-deny NetworkPolicy,
  dedicated ServiceAccount with `automountServiceAccountToken: false`,
  pod-level seccomp `RuntimeDefault`, `readOnlyRootFilesystem` with
  emptyDir for ACME state, startupProbe + tunable timeouts,
  topologySpreadConstraints.

### Added — Track D (Performance)
- **Sovereign log: zero-alloc hot path.** The per-request
  `format!("ip=… class=…")` in `dispatch.rs` is replaced by per-class atomic
  counters (`zion_sovereign_classifications_total{class="…"}`) plus a
  `tracing::info!` event with `&'static str` labels.
- **Streaming WAF body scan** (`waf::StreamingScanner`) — chunked
  Aho-Corasick with a 63-byte overlap buffer, early-exit on first match,
  incremental `max_body_mb` enforcement. Public API + tests; dispatch
  wiring tracked in [docs/perf/roadmap.md](docs/perf/roadmap.md).
- **Performance roadmap** for the deferred items: NUMA-aware sharding,
  io_uring r/w vectored, kTLS sendfile, BPF demux for unified TCP/QUIC.

### Added — Track E (Compliance)
- **FIPS 140-3 build** behind `--features fips` — switches to
  `aws-lc-fips-sys` (NIST CMVP Cert. #4759). TLS 1.3 ciphers, audit-log
  HMAC, ticketer all run through the validated module. Documentazione
  in [docs/security/fips.md](docs/security/fips.md).
- **OWASP ASVS L2 mapping** — [docs/security/asvs.md](docs/security/asvs.md):
  V1/V3/V4/V5/V7/V8/V9/V10/V12/V13/V14, control → impl file → test/evidence.
- **TLS conformance plan** — [docs/security/tls-conformance.md](docs/security/tls-conformance.md):
  BoGo / RFC 8446 / SSL Labs recipes.
- **GDPR access log**: structured `tracing::info!(target: "access")` event
  per request with query-string redaction via `[redact.query_params]`.

### Fixed
- **`rustls-webpki` 0.103.10 → 0.103.13** — addresses RUSTSEC-2026-0104
  (reachable panic in CRL parsing). Caught at first run of the new
  supply-chain pipeline.
- **`Ticketer::new().expect()`** — replaced with `?`-propagation; CSPRNG
  starvation now surfaces as `ZionError::Tls` with a clean exit code.
- **Clippy 1.88 lints**: `uninlined_format_args` (170+ sites),
  `clippy::precedence` in `src/security.rs:142,158`, `should_implement_trait`
  on `LogFormat::from_str` → renamed to `parse_or_text`.

### Verification

Local validation against this release:

```text
cargo fmt --all -- --check                          # OK
cargo clippy --locked --all-targets --all-features -- -D warnings   # OK
cargo clippy --locked --all-targets --no-default-features -- -D warnings   # OK
cargo test  --locked --all-features    →  49 lib + 410 bins + 4 chaos = 463 passed
cargo test  --features fips --bins     →  368 passed (FIPS module compiled)
cargo doc   -D warnings --all-features                              # OK
cargo deny  --all-features check       →  advisories ok, bans ok, licenses ok, sources ok
cargo audit                                                          # OK
rustup run 1.82.0 cargo check --no-default-features                  # OK (MSRV floor)
helm lint deploy/helm/zion                                           # OK
```

Verifying a release artifact:

```bash
# Binary
gh release download v0.1.9 -R fabriziosalmi/zion -p '*x86_64-unknown-linux-musl*' -p 'SHA256SUMS'
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify zion-v0.1.9-x86_64-unknown-linux-musl.tar.gz --owner fabriziosalmi

# Container
cosign verify ghcr.io/fabriziosalmi/zion:v0.1.9 \
    --certificate-identity-regexp "^https://github.com/fabriziosalmi/zion/\\.github/workflows/release\\.yml@refs/tags/v" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

## [0.1.7] - 2026-04-29

Hardening pass: closes one concurrency bug, removes one foot-gun, replaces
two stale defaults, and aligns README + docs 1:1 with the code.

### Fixed (correctness)
- **Singleflight cache miss could hang waiters until client timeout.** The
  previous `tokio::sync::Notify`-based coalesce had a race: if the fetcher
  completed between the waiter's `inflight.get()` and its `.notified().await`,
  the wake was missed because `notify_waiters()` does not store a permit.
  Replaced with `tokio::sync::watch::Sender<bool>`; `Receiver::wait_for`
  inspects the current value at first poll, so a late subscriber still
  observes completion. Verified with a deterministic test that pins the
  post-completion subscribe path. (`src/dispatch.rs`, `src/main.rs`)
- **`X-Client-Cert-DN` was a 64-bit XOR-fold of the leaf DER.** The header
  name implied a Distinguished Name but the value had massive collision
  classes (any two certs whose first 64 bytes XOR-equal collide) and no
  cryptographic property. Replaced with `X-Client-Cert-Fingerprint:
  sha256:HEX` (SHA-256 of the leaf DER, openssl/nginx convention). Tests
  pin the format and the NIST SHA-256 vector.
  **Breaking:** consumers reading `X-Client-Cert-DN` must migrate.
  (`src/main.rs`, `src/tls.rs`)
- **Thread-local route cache stopped accepting inserts at 256 entries.**
  Was `if c.len() < 256 { insert }` — a flood of distinct paths could
  permanently lock out subsequent hot-route promotion. Replaced with a real
  O(1) LRU (intrusive doubly-linked list backed by a Vec, free-list for
  index recycling). Adversarial-flood test pins the fix. (`src/dispatch.rs`)
- **WAF Gate 6 was advertised but not implemented.** The module header and
  several doc pages described a sixth "fixed-length profiling" gate that
  did not exist in `validate_request`. Removed the advertisement; the WAF
  is now described as 5 gates (its real shape) everywhere.

### Changed (defaults)
- **WAF detection modes.** New `WafProfile.mode = "balanced" | "aggressive"`.
  `balanced` is the default (high precision: ~120 anchored / CVE-class
  patterns). `aggressive` is opt-in (~190 patterns total: balanced plus
  ~70 broad-substring patterns including `alert(`, `eval(`, `confirm(`,
  `document.cookie`, `innerhtml`, `$gt`, `$ne`, `$regex`, `os.system(`,
  `pickle.loads`, `Runtime.getRuntime`, generic event handlers like
  `onclick=`/`onmouseover=`/…). The previous monolithic 192-pattern set
  flagged a long list of legitimate developer-tool / educational / log-
  shipping payloads — those patterns are now opt-in via aggressive mode.
  - **Breaking for users who relied on those patterns:** add
    `mode = "aggressive"` to the relevant `[waf_profile.X]`.
- **Entropy gate threshold raised from 5.5 to 6.5 bits/byte** (now
  per-profile via `entropy_threshold`). The old default flagged any
  base64 / JWT / signed URL of meaningful length — pure base64 has a
  theoretical max entropy of 6.0, so 5.5 was below it. The new default
  sits clearly above 6.0 and still flags random/encrypted blobs (~7.5–8.0).
  Per-profile kill-switch via `entropy_check = false`.
- **JSON-aware entropy.** For `application/json` content-types, the gate
  now computes Shannon entropy only on bytes inside string literals,
  skipping structural punctuation and numeric tokens that would otherwise
  dilute the signal. Skipped entirely if string-content < 128 bytes.
- **`bootstrap.calibration_us` is now `Option<u64>`.** Previously the
  field reported the few microseconds spent in the `ZION_BOOT_FAST=1`
  env-var check as if it were a real measurement; CI/Ansible consumers
  could not distinguish "calibrated in 80 ms" from "skipped, here's
  21 µs of overhead." JSON snapshot serialises `null` when skipped.

### Added
- **`server.xff_mode = "append" | "rewrite" | "drop"`** outbound XFF
  policy. `append` (default) preserves the previous behaviour (safe
  behind a sanitising edge). `rewrite` strips inbound XFF and emits a
  single trusted entry — recommended when Zion is the front edge,
  closes the spoofing foot-gun where attacker-controlled `XFF[0]`
  reached upstream apps. `drop` strips inbound and emits nothing.
  `X-Real-IP` is now always sourced from the resolved client IP and
  never trusted from an inbound header. (`src/proxy.rs`, `src/config.rs`,
  `src/dispatch.rs`, `src/main.rs`)
- `scripts/update-readme-stats.sh`: rewrites README badges (modules /
  lines / unit-test count) from authoritative sources, with a `--check`
  mode for CI.

### Operations
- **`bench-native.sh` now tracks `Non-2xx or 3xx responses`** and aborts
  the run if any non-success response was returned. The previous script
  honoured the "Zero-error tolerance" claim only for socket errors —
  503-flood scenarios produced clean-looking output.
- **Removed crate-level `#![allow(dead_code)]`, `#![allow(unused_imports)]`,
  `#![allow(unused_variables)]`** from `src/main.rs`. The 17 warnings that
  surfaced are all addressed: unused imports removed, true dead code
  deleted, feature-gated symbols annotated puntually with comments.
  `cargo build --release` now emits 0 warnings; CI can pin this with
  `RUSTFLAGS='-D warnings'`.

### Tests
- 261 → **300** unit tests passing. New tests cover: 4× singleflight
  primitive (incl. the post-completion subscribe path), 4× SHA-256 mTLS
  fingerprint (format / NIST vector / determinism / diffusion), 8× route
  LRU (incl. adversarial flood), ~30× WAF balanced-vs-aggressive contract
  (`balanced_allows_*` + `aggressive_denies_*`) + 5× entropy gate
  (base64 passes, random blocks, kill-switch, configurable threshold,
  JSON-string-only function), 11× XFF policy (append preserves spoofed,
  rewrite strips multi-hop, drop emits nothing, X-Real-IP never trusted).
- `tests/integration.rs`: 19 integration tests unchanged.

### Documentation
- Full audit of `README.md` and `docs/`. Removed: `192 patterns / 14
  categories` claim (replaced with mode-aware description), `6-gate
  pipeline` (5 gates was always the truth), `SIMD pre-filter (memchr3)`
  (never existed), `Zero false positives` (was AI-slop marketing,
  contradicts the WAF reality), `~8,600 lines / 17 modules` (now
  ~15,900 / 21, kept in sync by the script), stale version strings,
  the false claim that Zion "rejects requests on detection of double
  encoding" (it actually re-scans after each decode pass, up to 3).
  Added: `Detection Modes` section (`docs/config/waf.md`),
  `X-Forwarded-For Policy` and `mTLS Client Certificate Forwarding`
  sections (`docs/security/hardening.md`), updated `zion.example.toml`
  with all new fields.

## [0.1.4] - 2026-04-15

### WAF Pattern Expansion (88 -> 192, +104 patterns)

14 attack categories, zero false positives, single O(N) Aho-Corasick pass.

**New categories:**
- XSS Event Handlers (+21): oninput=, onchange=, ondragstart=, ontouchstart=, onpointerover=, etc.
- XSS Tags (+7): img src, body onload, video onerror, details ontoggle, math xlink
- XSS JS Sinks (+7): confirm(, prompt(, window.location, innerHTML, outerHTML, srcdoc=
- NoSQL Injection (+12): $gt, $ne, $regex, $where, .find({, .aggregate([
- Deserialization/RCE (+16): Java (Runtime.getRuntime), Python (pickle.loads, os.system), PHP (unserialize, php://filter, phar://)
- GraphQL Injection (+6): __schema, __type, introspection probes
- LDAP Injection (+6): )(cn=*, ldap://, )(objectclass=*
- XML/XXE (+8): <!ENTITY, SYSTEM "file://, <xsl:, data:text/html
- SSTI (+6): #{7*7}, ${7*7}, {{7*7}}, <%=, {%import
- CRLF/Header Injection (+4): %0d%0a, %0aSet-Cookie:, %0aLocation:
- SSRF Cloud (+5): Azure IMDS, DigitalOcean, Oracle Cloud, Kubernetes, OpenStack
- Windows Path Traversal (+3): C:\windows\, C:\inetpub\
- Open Redirect (+2): /\evil, /%09/

**Tests:** 177 passed (+23 vs v0.1.3), including false-positive safety checks.

## [0.1.3] - 2026-04-15

### Fixed (Copilot code review)
- Fix `.cargo/config.toml`: `cfg(any())` is always false, replaced with `[build]`
- Fix singleflight: inflight entry cleaned up on proxy error, client disconnect, and upstream frame error (prevents waiter deadlock)
- Fix WAF SIMD pre-filter: removed unsound fast-reject that skipped raw Aho-Corasick scan (patterns like `union select` have no trigger bytes)
- Fix metrics ArcSwap: combined timestamp + buffer into single atomic `ArcSwap<(u64, Bytes)>` (prevents readers seeing stale buffer)
- Fix JWKS backoff: failure after success resets to 5s (was stuck at 3600s), cap reduced to 300s
- Fix bench-pgo.sh: PID capture was in subshell, now uses Rust backend
- Fix PDF report: version strings updated to match release

### Added
- Rust benchmark backend (pure hyper, 194K raw req/s, replaces Go)
- Apple-native docs homepage (custom CSS, dark mode, frosted glass nav)
- docs/config/auth.md (JWT/OIDC configuration)
- docs/config/http3.md (HTTP/3 QUIC support)

### Changed
- Architecture docs: 17 modules documented (was 11)
- Benchmark numbers: Rust backend eliminates Go bottleneck (+14-61% on proxy paths)

### Benchmark Results (Apple M4, Rust backend, v0.1.3)

| Endpoint | req/s | CV% |
|----------|------:|----:|
| HTML SSR 5KB | 233,170 | 1.1% |
| CSS 3KB (cached) | 209,573 | 3.4% |
| TLS Proxy API 1KB | 106,505 | 2.1% |
| WAF POST JSON | 103,206 | 0.5% |
| JS 4KB (uncached) | 102,892 | 1.3% |
| PNG 8KB (uncached) | 99,496 | 1.7% |
| WOFF2 16KB (uncached) | 83,870 | 2.5% |

## [0.1.2] - 2026-04-14

### Security (28 bugs fixed)

**Critical (7)**
- Fix request smuggling via forwarded `Transfer-Encoding` header (proxy.rs)
- Fix cache poisoning: cache key now includes query string (dispatch.rs)
- Fix WebSocket 101 response: forward `Sec-WebSocket-Accept` from upstream (proxy.rs)
- Fix WAF bypass via multi-layer URL encoding: normalization iterates until convergence (waf.rs)
- Fix WAF POST/PUT/PATCH path: no longer skips CORS headers, metrics, or request-ID (dispatch.rs)
- Fix `Vary` header check: exact token matching prevents disabling cache for gzip upstreams (dispatch.rs)
- Fix HTTP/80 handler: add rate limiting and URI length check (main.rs)

**High (8)**
- Fix L1/L2 cache coherence: generation counter invalidates stale L1 entries (cache.rs)
- Fix WAF: validate DELETE request bodies (dispatch.rs, waf.rs)
- Fix CORS: block OPTIONS preflight from disallowed origins (dispatch.rs)
- Fix cache: preserve `Content-Encoding` header on cache hits (dispatch.rs, cache.rs)
- Fix SSRF detection: add HTTPS, hex IP, decimal IP, DNS rebinding patterns (waf.rs)
- Fix EWMA latency: use CAS loop for atomic updates (health.rs)
- Fix TLS cert generation: `Acquire` ordering on ARM for data plane reads (tls.rs)
- Fix client cert fingerprint: correct misleading SHA256 comment (main.rs)

**Medium (13)**
- Fix URI length check to include query string (dispatch.rs)
- Add spaceless command injection patterns (waf.rs)
- Lower path traversal detection to 2-level (waf.rs)
- Fix Content-Type matching to require delimiter after type (waf.rs)
- Fix Bearer token extraction: case-insensitive per RFC 6750 (auth.rs)
- Fix JWKS refresh: retry with exponential backoff (auth.rs)
- Validate `auth_profile` references in config at load time (config.rs)
- Increase connection timeout to 1h for HTTP/2 mux and WebSocket (main.rs)
- Fix TLS prewarm/watcher race via generation check (tls.rs)
- Log setsockopt failures instead of ignoring (net.rs)
- Watch all SNI cert directories for hot-reload (tls.rs)
- Fix CORS origin: case-insensitive per RFC 6454 (security.rs)

### Performance (20 optimizations)

**Compiler/Build**
- Enable `target-cpu=native` via `.cargo/config.toml` (NEON/AES-CE on Apple Silicon)
- Add PGO build script (`benchmarks/bench-pgo.sh`) for 10-20% additional gain

**Allocation Elimination**
- Traceparent: stack `[u8;55]` buffer replaces 3x `format!` (-500ns/req)
- CORS origin: `HeaderValue` clone instead of `String` allocation
- WAF content-type: borrow from `parts.headers` instead of pre-clone
- Cache key: `Arc::from()` direct instead of `String` intermediate

**Lock/Contention Reduction**
- WebSocket TLS config: `OnceLock` (built once, not per-upgrade)
- Metrics render: `ArcSwap` replaces `RwLock` (lock-free `/metrics`)
- Histogram observe: 3 atomics instead of 17 (non-cumulative differential buckets)
- HTTP builder: `Arc` wrap (ref-count bump instead of deep clone)

**Data Structures**
- L1 cache: O(1) LRU via index-based doubly-linked list (was O(N) VecDeque)
- Host validation: single-pass byte scan (was 8 separate `contains()` calls)
- CORS origin: FNV hash set O(1) lookup (was `Vec` linear scan)

**WAF Pipeline**
- SIMD pre-filter: `memchr3` fast-reject before Aho-Corasick (-200-500ns for clean bodies)
- Normalization iterations capped at 2 (was 7)
- Thread-local buffer shrink-to-fit above 64KB (prevents OOM)

**Innovative**
- Request coalescing (singleflight): N concurrent cache misses = 1 upstream fetch
- Health probe inline fast-path: `/healthz` responds in ~1us, bypasses full pipeline
- `SO_BUSY_POLL` on Linux: spin-poll NIC queue for -5-15us p99 latency

### Benchmark Results (Apple M4, TLS 1.3)

| Endpoint | req/s |
|----------|------:|
| HTML SSR 5KB | 233,341 |
| Cache Hit JS 4KB | 209,381 |
| CSS 3KB (cached) | 191,574 |
| TLS Proxy API 1KB | 93,253 |
| WAF POST JSON | 91,893 |
| SQLi/XSS blocked | Yes |

## [0.1.1] - 2026-04-12

- Initial public release
- TLS 1.3 reverse proxy with WAF, cache, rate limiting
- 141K req/s cached throughput
- Docker comparison vs nginx (+108% HTML, +42% PNG)
