# TLS & SNI

Zion terminates TLS using [rustls](https://github.com/rustls/rustls) with the aws-lc-rs cryptography backend. No OpenSSL dependency.

## Basic configuration

```toml
[tls]
cert_path = "/etc/ssl/zion/tls.crt"
key_path = "/etc/ssl/zion/tls.key"
```

Both files must be PEM-encoded. The certificate file should contain the full chain (leaf + intermediates).

## TLS version control

```toml
[tls]
min_version = "1.3"   # Default: TLS 1.3 only (fastest handshake)
# min_version = "1.2" # Allow TLS 1.2 + 1.3
```

TLS 1.3 is the default because it has a shorter handshake (1-RTT vs 2-RTT) and mandatory forward secrecy. Set `"1.2"` only if you need to support older clients.

When `"1.2"` is set, Zion requires the Extended Master Secret extension (RFC 7627) on every TLS 1.2 handshake: a client that omits it is refused with a fatal handshake alert. This closes the triple-handshake (3SHAKE, CVE-2015-6112 family) surface that affects EMS-less TLS 1.2. A 1.3-only deployment is unaffected.

## Handshake timeout

```toml
[tls]
handshake_timeout_secs = 10   # Default: a TLS handshake may take this long before the connection is dropped
```

A connection that completes TCP but does not finish its TLS handshake within `handshake_timeout_secs` is dropped. The default is 10 seconds; a legitimate handshake completes in well under a second. Under a slow-handshake flood an operator can lower it (e.g. `2`) to free connection slots sooner. It must be at least `1`.

## ALPN negotiation

```toml
[tls]
alpn = ["h2", "http/1.1"]   # Default: HTTP/2 preferred
# alpn = ["http/1.1"]       # HTTP/1.1 only
```

## Multi-domain SNI

For multiple domains on the same IP, add `[[tls.sni]]` entries:

```toml
[tls]
cert_path = "/etc/ssl/zion/default.crt"
key_path = "/etc/ssl/zion/default.key"

[[tls.sni]]
server_name = "api.example.com"
cert_path = "/etc/ssl/zion/api.crt"
key_path = "/etc/ssl/zion/api.key"

[[tls.sni]]
server_name = "app.example.com"
cert_path = "/etc/ssl/zion/app.crt"
key_path = "/etc/ssl/zion/app.key"
```

Zion selects the resolver mode at boot:

| Mode | Condition | Certificate selection |
|---|---|---|
| SingleCertResolver | No `[[tls.sni]]` entries | no lookup: an `Arc` clone |
| SniResolver | 1+ `[[tls.sni]]` entries | an FNV hash-map lookup of the SNI in a thread-local snapshot of the map |

If the client's SNI does not match any entry, the default certificate is used as fallback.

## Hot-reload

```toml
[tls]
hot_reload = true   # Default: enabled
```

When enabled, Zion watches the certificate directory using `notify` (inotify on Linux, FSEvents on macOS). On file change:

1. 2-second debounce (avoids partial writes)
2. Load and validate new certificates
3. Build new `ServerConfig` with all certs (default + SNI)
4. Atomic swap via `ArcSwap` -- new connections get new certs
5. In-flight connections continue with old certs until they close

If the reload fails (bad cert, missing file), the previous configuration is retained and an error is logged. No downtime in any case.

Two metrics on `/metrics` make this watchable without reading the log:

| Metric | Meaning |
|---|---|
| `zion_tls_reload_failures` (counter) | Certificate reloads that failed: the file watcher, the pre-warm before expiry, or the reload after an ACME renewal. Each time the previous certificate kept serving. Alert on any increase. |
| `zion_tls_cert_expiry_timestamp_seconds` (gauge) | Unix time the served default certificate expires (its `notAfter`), set at boot and after every successful reload, also with `hot_reload = false`. `0` until known. Alert on `zion_tls_cert_expiry_timestamp_seconds - time() < 14 * 86400`. |

## Chrome's ECDSA P-256 CA rule

The Chrome Root Program announced on 2026-12-03 (its mail to the CCADB public list, and the Google post [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)) that from 2027-03-15 00:00:00 UTC Chrome blocks a TLS server certificate whose chain to a Chrome Root Store root contains a CA certificate (root, intermediate or cross-certificate) with an ECDSA P-256 (secp256r1) key. The mail names Chrome 164 and later; the post gives no version. The leaf's own key does not matter, and private roots are outside the program.

zion checks the certificates it serves against this rule and warns; it never refuses to serve one. At boot and after every reload that is served (the file watcher, the pre-warm before expiry, the reload after an ACME renewal), for each served file (`cert_path` and each `[[tls.sni]]` `cert_path`, once per file):

1. the path is built from the leaf, through the intermediates in the file, to a root of the Mozilla list compiled into zion (the `webpki-roots` crate), at the current time, for server authentication, without revocation checks;
2. the key of every intermediate on that path and of the root is read: an EC key on the `prime256v1` curve is P-256.

Mozilla's list stands in for the Chrome Root Store. The two lists are not the same: a root can be in one and not in the other. In the `webpki-roots` 1.0.12 that zion builds with, 3 of the 112 roots have a P-256 key: Amazon Root CA 3, GlobalSign ECC Root CA - R4 and e-Szigno Root CA 2017.

| Outcome | Log | `zion_tls_chain_verifiable` | `zion_tls_chain_p256_ca` | `zion doctor` |
|---|---|---|---|---|
| Affected: a CA certificate on the path has a P-256 key | `WARN` naming the file and each such certificate (`intermediate "O=..., CN=..."`, `root "..."`); `ERROR` from 2027-03-15 | `1` | `1` | warning |
| Not affected | nothing | `1` | `0` | ok |
| Not verifiable: the chain does not verify to a root of the list (a private CA, a self-signed certificate, a missing intermediate, an expired certificate) | `INFO` with the reason | `0` | absent | ok, with the reason |

A chain that does not verify says nothing about the rule, so it gets no warning. `zion doctor` runs the same check on the files of the configuration it reads; it reports an affected chain as a warning before and after 2027-03-15, since zion still starts and serves it (the browser is what refuses it).

What the check does not see: a browser builds its own path and can pick another one than zion's, for example through a different cross-certificate; CA certificates in the file that are not on the path zion built are not read; and a root that the Chrome Root Store has and Mozilla's list does not makes the chain "not verifiable" here.

## Post-quantum key exchange

zion's TLS, on both sides, uses rustls with the aws-lc-rs provider, which zion installs as the process default at start. Its groups, in its order of preference since rustls 0.23.48, are `X25519MLKEM768` (hybrid: ML-KEM-768 with X25519), `secp384r1`, `X25519` and `secp256r1`. As a client zion lists them in that order; as a server it agrees on the first group of the client's own list that it supports.

- **Client to zion**: a client that offers `X25519MLKEM768` gets it; one that offers `X25519` and not the hybrid group gets `X25519`. Measured with OpenSSL 4.1 `s_client` (default groups, and `-groups X25519`) against the HTTPS listener. HTTP/3 uses the same server configuration and was not measured.
- **zion to upstream**: every upstream TLS client is built with rustls `ClientConfig::builder()` (zion's own for an upstream with `ca_path` or a client certificate, hyper-rustls' `with_webpki_roots()` otherwise), which takes that process default, so zion offers `X25519MLKEM768` first. Measured: proxied requests to an upstream with `ca_path` and to an mTLS upstream offered and agreed `X25519MLKEM768` (`openssl s_server -trace` as the upstream). The `ring` feature of `hyper-rustls` in `Cargo.toml` does not change the provider in use (`ring` is in the build through other crates anyway). The path to a public upstream verified with the Mozilla roots was not measured.

Signatures and certificates stay classical (ECDSA, RSA): only the key exchange is post-quantum.

How many client handshakes agreed each group is on `/metrics`: see [Key-exchange group per handshake](#key-exchange-group-per-handshake).

## Session resumption & 0-RTT

Zion configures aggressive session resumption by default:

- **Session cache**: 16,384 entries (vs rustls default of 256)
- **Session tickets**: Enabled via `Ticketer` — stateless resumption, no server-side storage. `[tls] session_tickets` (default `2`) sets how many are sent after a full handshake; each costs about 25 µs of server CPU per handshake, so raise it only for clients that open many connections at once
- **0-RTT early data**: Enabled (`max_early_data_size = 16384`) with **method gating** — see below
- **Server cipher order**: Enforced — server selects the strongest cipher
- **Half-RTT data**: Enabled — server sends data before client `Finished` message on resumed sessions

Each cached/ticketed session avoids a full ECDHE key exchange (~1ms saved per resumed handshake).

### 0-RTT replay protection

TLS 1.3 0-RTT allows clients to send data in the first flight on resumed connections, saving ~35% handshake latency. However, early data can be **replayed** by network attackers.

Zion mitigates this with **method gating** (RFC 8470):

| Method | 0-RTT Allowed | Rationale |
|---|---|---|
| `GET`, `HEAD` | Yes | Idempotent — safe to replay |
| `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` | No (425) | Non-idempotent — replay could duplicate side effects |

When a non-idempotent request arrives on early data, Zion responds with `425 Too Early`. Well-behaved clients (all modern browsers) retry the request after the handshake completes.

The early data flag is consumed via an `AtomicBool` on first request per connection — only the first request can be 0-RTT, all subsequent requests on the same connection proceed normally.

## TLS handshake timeout

TLS handshakes are limited to 10 seconds. Connections that do not complete the handshake within this window are dropped. Failed handshakes are counted in `zion_tls_handshake_errors`.

## Key-exchange group per handshake

Every TLS handshake completed on the HTTPS (TCP) listener is counted by the key-exchange group it agreed on, in `zion_tls_handshake_key_exchange_total{group}`. The server supports the four groups of rustls' aws-lc-rs provider, `X25519MLKEM768` (hybrid post-quantum: ML-KEM-768 with X25519), `secp384r1`, `X25519` and `secp256r1`, and agrees on the first of them in the client's own list. `group="none"` counts a resumed TLS 1.2 session, which has no key exchange; `group="other"` a group outside these four.

HTTP/3 handshakes are not counted: quinn does not expose the group it agreed on (quinn-proto 0.11 has it only behind a private test feature). Neither are the admin listener's.

## ACME auto-renewal

> The full guide — first-boot issuance, the bootstrap cert, HTTP-01, renewal and
> revocation — lives on the dedicated [Automatic HTTPS (ACME)](./acme) page. This
> section is a quick reference for the `[tls.acme]` block.
>
> Requires build with `cargo build --release --features acme`.

Zion can automatically obtain and renew TLS certificates from Let's Encrypt (or any ACME-compatible CA).

```toml
[tls.acme]
email = "ops@example.com"
domains = ["example.com", "www.example.com"]
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
state_dir = "/var/lib/zion/acme"
renew_before_days = 30
```

| Field | Default | Description |
|---|---|---|
| `email` | *(required)* | Contact email for Let's Encrypt notifications |
| `domains` | *(required)* | List of domains to request certificates for |
| `directory_url` | LE production | ACME directory URL |
| `state_dir` | `/var/lib/zion/acme` | Directory for account credentials and cert/state persistence |
| `renew_before_days` | `30` | Start renewal this many days before expiry |

### How it works

1. Background task checks certificate expiry every 12 hours
2. If cert expires within `renew_before_days`, initiates ACME order
3. Serves HTTP-01 challenge token on port 80 (in-memory, no disk files)
4. Receives signed certificate from CA
5. Writes cert + key to `cert_path` / `key_path`
6. Hot-reloads TLS via `ArcSwap` — zero downtime

### Account persistence

ACME account credentials are saved to `state_dir/account.json` on first run. Subsequent runs reuse the existing account.

### Staging / testing

For testing, use the Let's Encrypt staging environment:

```toml
[tls.acme]
email = "ops@example.com"
domains = ["app.example.com"]
directory_url = "https://acme-staging-v02.api.letsencrypt.org/directory"
```

### A renewal that was killed half way

A renewal writes the new key and then the new certificate, each with an atomic rename, and keeps a link to the old key (`<key_path>.zion-bak-<pid>`) until both are in place. A `kill -9` or a power loss between the two renames leaves the new key beside the old certificate, a pair that cannot serve TLS.

At **boot**, when the configured key does not match the configured certificate and a `<key_path>.zion-bak-*` file beside it does, zion puts that key back, logs a `WARN` that says so, and keeps the key it replaced as `<key_path>.zion-unpaired`. The renewal runs again at its next check. A pair that does not match and has no matching backup still refuses to boot (exit code 3), as before. A running zion never does this: a renewal in progress may be between its two renames.

### Fallback: renew.sh

If compiled without `--features acme`, Zion falls back to executing `state_dir/renew.sh` (if it exists). This allows external certificate management tools (e.g., certbot) to handle renewal. The script must:

- Be a regular file (not a symlink)
- Not be world-writable
- Exit 0 on success

The script is given 10 minutes. Past that it is killed together with everything it started, the attempt counts as a failed renewal (`zion_acme_renewal_failures_total`) and is retried on the usual backoff. The native ACME flow has the same 10-minute limit.
