// SPDX-License-Identifier: Apache-2.0
//! TLS termination — config loading, hot-reload, SNI cert resolver.
//!
//! Loads PEM cert/key pairs from disk, builds a `rustls::ServerConfig`
//! with the project's tuning (TLS 1.3 only, server cipher order, 0-RTT
//! eligibility, 16k-entry session cache) and wraps it in a
//! `tokio_rustls::TlsAcceptor`. SNI per-domain certificates resolve via
//! an `FnvHashMap` lookup with a default fallback.
//!
//! Hot-reload runs as two tasks: a `notify` filesystem watcher debounced
//! over 2 s, and a reload loop that rebuilds the entire `TlsAcceptor`
//! and atomically swaps it via `ArcSwap`. The watcher is set up
//! synchronously before the spawn so a bad cert path fails at boot
//! with `ZionError::Tls(...)` instead of dying silently in a task.

use arc_swap::ArcSwap;
use fnv::FnvHashMap;
use notify::{EventKind, RecursiveMode, Watcher};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use std::cell::RefCell;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

use crate::config::TlsConfig;
use crate::error::ZionError;

// ═══════════════════════════════════════════════════════════════════
// GENERATION COUNTER
// Monotonically increasing counter that ticks on every cert reload.
// Data Plane compares local generation vs global to decide if its
// thread-local cache is stale. Cost: 1 atomic Relaxed load per resolve.
// ═══════════════════════════════════════════════════════════════════
static CERT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Certificate reloads that failed (the file watcher, the pre-warm, an ACME renewal's reload):
/// each time zion kept serving the previous certificate. `zion_tls_reload_failures`.
pub static RELOAD_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Unix time the served default certificate expires (its `notAfter`), 0 until it is known.
/// `zion_tls_cert_expiry_timestamp_seconds`: alert on it minus `time()`.
pub static CERT_NOT_AFTER: AtomicU64 = AtomicU64::new(0);

/// The key-exchange groups `zion_tls_handshake_key_exchange_total` counts, by label: the four
/// the server offers (aws-lc-rs' default list, the hybrid post-quantum one first), `other` for a
/// group outside them, `none` for a handshake without a key exchange (a resumed TLS 1.2 session).
const KX_GROUP_LABELS: [&str; 6] = [
    "X25519MLKEM768",
    "X25519",
    "secp256r1",
    "secp384r1",
    "other",
    "none",
];

/// Completed handshakes on the TCP listener, per entry of [`KX_GROUP_LABELS`].
static KX_GROUP_HANDSHAKES: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// Where `group` counts in [`KX_GROUP_LABELS`].
fn kx_group_index(group: Option<rustls::NamedGroup>) -> usize {
    use rustls::NamedGroup;
    match group {
        Some(NamedGroup::X25519MLKEM768) => 0,
        Some(NamedGroup::X25519) => 1,
        Some(NamedGroup::secp256r1) => 2,
        Some(NamedGroup::secp384r1) => 3,
        Some(_) => 4,
        None => 5,
    }
}

/// Count one completed TLS handshake by the key-exchange group it agreed on
/// (`ServerConnection::negotiated_key_exchange_group`).
pub(crate) fn note_handshake_kx_group(group: Option<rustls::NamedGroup>) {
    KX_GROUP_HANDSHAKES[kx_group_index(group)].fetch_add(1, Ordering::Relaxed);
}

/// `zion_tls_handshake_key_exchange_total{group}` in Prometheus text format, every label
/// always present.
pub(crate) fn render_kx_groups(out: &mut bytes::BytesMut) {
    out.extend_from_slice(
        b"# HELP zion_tls_handshake_key_exchange_total Completed TLS handshakes on the HTTPS (TCP) listener, by the key-exchange group agreed. X25519MLKEM768 is the hybrid post-quantum group; none is a resumed TLS 1.2 session (no key exchange); HTTP/3 handshakes are not counted.\n\
          # TYPE zion_tls_handshake_key_exchange_total counter\n",
    );
    for (label, count) in KX_GROUP_LABELS.iter().zip(KX_GROUP_HANDSHAKES.iter()) {
        out.extend_from_slice(
            format!(
                "zion_tls_handshake_key_exchange_total{{group=\"{label}\"}} {}\n",
                count.load(Ordering::Relaxed)
            )
            .as_bytes(),
        );
    }
}

/// Record the `notAfter` of the certificate at `cert_path`, which zion now serves. Reads the
/// file: call it off the async workers.
pub fn note_served_cert(cert_path: &str) {
    if let Some(t) = cert_not_after(cert_path).and_then(|t| u64::try_from(t).ok()) {
        CERT_NOT_AFTER.store(t, Ordering::Relaxed);
    }
}

/// Note the certificates zion now serves under `tls`: the default one's `notAfter`
/// ([`note_served_cert`]) and, for every served file, whether its chain hits Chrome's P-256 CA
/// rule ([`crate::tls_p256::report`]). Reads the files: call it off the async workers, after
/// each load that is served (boot, file-watcher reload, pre-warm, ACME renewal).
pub fn note_served_certs(tls: &TlsConfig) {
    note_served_cert(&tls.cert_path);
    crate::tls_p256::report(tls);
}

/// A certificate reload failed and the previous certificate keeps serving: count and log it.
fn note_reload_failure(what: &str, why: &str) {
    RELOAD_FAILURES.fetch_add(1, Ordering::Relaxed);
    crate::logging::error(
        "tls",
        &format!("{what} FAILED ({why}), keeping the previous certificate"),
    );
}

// ═══════════════════════════════════════════════════════════════════
// CERT RESOLVERS
// Three modes, selected at boot based on config:
//   1. SingleCertResolver: 1 FQDN, zero lookup, ~2ns (Arc clone)
//   2. SniResolver: N FQDNs, FNV HashMap + generation-tracked
//      thread-local cache + fallback, ~5-10ns hot path
// ═══════════════════════════════════════════════════════════════════

/// Single-cert resolver: always returns the same cert regardless of SNI.
/// Zero overhead — no lookup, no branch, just an Arc clone.
#[derive(Debug)]
struct SingleCertResolver {
    key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for SingleCertResolver {
    #[inline]
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.key.clone())
    }
}

// Thread-local SNI cache. Keyed by (instance_gen, global_gen) to prevent
// cross-contamination: if a stale SniResolver from the old acceptor runs
// on the same thread as the new one, their instance_gen values differ,
// forcing a cache refresh from the correct ArcSwap.
thread_local! {
    static LOCAL_SNI_CACHE: RefCell<LocalSniSnapshot> = RefCell::new(LocalSniSnapshot {
        instance_gen: 0,
        global_gen: 0,
        map: Arc::new(FnvHashMap::default()),
    });
}

struct LocalSniSnapshot {
    /// Generation of the SniResolver instance that last populated this cache.
    instance_gen: u64,
    /// Global cert generation at last refresh.
    global_gen: u64,
    map: Arc<FnvHashMap<String, Arc<CertifiedKey>>>,
}

/// Multi-SNI resolver: maps server names to certificates via FNV HashMap.
///
/// Architecture (Control Plane / Data Plane separation):
/// - Control Plane: builds new FnvHashMap, stores via ArcSwap, bumps generation.
/// - Data Plane: reads generation (Relaxed), if stale refreshes thread-local cache.
///   Hot path is pure thread-local FNV lookup — zero atomics, zero contention.
/// - Hazard protection: ArcSwap's epoch-based reclamation ensures old maps are
///   freed only after all in-flight resolves complete (Technique 3).
/// - Cross-contamination fix: each SniResolver has a unique instance_gen so
///   old resolvers from pre-reload acceptors can't poison the thread-local cache.
#[derive(Debug)]
struct SniResolver {
    /// SNI → CertifiedKey mapping. ArcSwap for O(1) atomic hot-swap.
    /// Uses FnvHashMap for faster hashing on short SNI strings (~2x vs SipHash).
    certs: ArcSwap<FnvHashMap<String, Arc<CertifiedKey>>>,
    /// Default cert for unknown SNI or missing SNI extension.
    default: Arc<CertifiedKey>,
    /// Unique per-instance generation, set at construction time.
    /// Ensures thread-local caches are invalidated when a new SniResolver is created.
    instance_gen: u64,
}

impl ResolvesServerCert for SniResolver {
    #[inline]
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = match client_hello.server_name() {
            Some(name) => name,
            None => return Some(self.default.clone()),
        };

        // ── Thread-local cache with dual-generation check ──
        // Must match BOTH instance_gen (same resolver) AND global_gen (same cert version).
        // Acquire ordering ensures the ArcSwap load below sees the map
        // written by the Release store in the control plane (cert reload).
        // Relaxed is insufficient on ARM — compiler can reorder this load
        // past the ArcSwap read, serving stale certs after a reload.
        let global_gen = CERT_GENERATION.load(Ordering::Acquire);

        let result = LOCAL_SNI_CACHE.with(|cache| {
            let mut snapshot = cache.borrow_mut();

            if snapshot.instance_gen != self.instance_gen || snapshot.global_gen != global_gen {
                snapshot.map = self.certs.load_full();
                snapshot.instance_gen = self.instance_gen;
                snapshot.global_gen = global_gen;
            }

            snapshot.map.get(sni).cloned()
        });

        result.or_else(|| Some(self.default.clone()))
    }
}

// ═══════════════════════════════════════════════════════════════════
// CERT LOADING
// ═══════════════════════════════════════════════════════════════════

/// How the error of [`load_certified_key`] says that the key is not the certificate's.
const PAIR_MISMATCH: &str = "does not match key";

/// At boot, put back the key of a certificate renewal that was killed half way.
///
/// A renewal renames the new key into place and then the new certificate. Killed between the
/// two (a `kill -9`, a power loss), it leaves the new key beside the old certificate, which
/// `load_certified_key` refuses, while the old key is still on disk as `<key>.zion-bak-<pid>`
/// (see `atomic_file::write_cert_key_atomic`). For every configured pair that does not match,
/// a backup that does match its certificate becomes the key again, and the log says so. The
/// renewal runs again at its next check. Not for reloads: a renewal that is running may be
/// between its two renames, and restoring then would break the pair it is about to complete.
pub(crate) fn recover_interrupted_renewals(tls: &TlsConfig) {
    let pairs = std::iter::once((&tls.cert_path, &tls.key_path))
        .chain(tls.sni.iter().map(|e| (&e.cert_path, &e.key_path)));
    for (cert, key) in pairs {
        let Err(e) = load_certified_key(cert, key) else {
            continue;
        };
        if !e.contains(PAIR_MISMATCH) {
            continue;
        }
        match crate::atomic_file::restore_key_from_backup(std::path::Path::new(key), |bak| {
            bak.to_str().is_some_and(|b| load_certified_key(cert, b).is_ok())
        }) {
            Ok(Some(bak)) => crate::logging::warn(
                "tls",
                &format!(
                    "TLS key '{key}' did not match certificate '{cert}': a certificate renewal was interrupted. Restored the previous key from '{}'; the key it replaces is kept as '{key}.zion-unpaired'. The certificate will be renewed again at the next check.",
                    bak.display()
                ),
            ),
            Ok(None) => {}
            Err(err) => crate::logging::error("tls", &format!("TLS key '{key}': {err}")),
        }
    }
}

/// Load a certificate chain + private key from PEM files.
/// Returns an error instead of panicking so callers (hot-reload, pre-warm)
/// can handle failures gracefully by keeping the previous config.
pub(crate) fn load_certified_key(
    cert_path: &str,
    key_path: &str,
) -> Result<Arc<CertifiedKey>, String> {
    let cert_pem = std::fs::read(cert_path).map_err(|e| format!("TLS cert {cert_path}: {e}"))?;
    let key_pem = std::fs::read(key_path).map_err(|e| format!("TLS key {key_path}: {e}"))?;

    let certs = crate::pem::certs(&cert_pem)
        .map_err(|e| format!("Failed to parse TLS certificate PEM: {e}"))?;

    let key = crate::pem::private_key(&key_pem)
        .map_err(|e| format!("Failed to parse TLS key PEM: {e}"))?
        .ok_or_else(|| "No private key found in PEM file".to_string())?;

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| format!("Failed to create signing key from PEM: {e}"))?;

    let ck = CertifiedKey::new(certs, signing_key);
    // Reject a mismatched cert/key pair up front instead of loading it and
    // failing every TLS handshake. This is the load-side guard that backs the
    // atomic renewal write (atomic_file::write_cert_key_atomic): even if a crash
    // caught the renewal in the sub-microsecond window between renaming the key
    // and the cert, the resulting mismatched pair is refused here, so a hot
    // reload keeps the last-good acceptor and boot fails loudly rather than
    // serving a cert whose key it does not hold.
    ck.keys_match()
        .map_err(|e| format!("TLS cert '{cert_path}' {PAIR_MISMATCH} '{key_path}': {e}"))?;

    Ok(Arc::new(ck))
}

/// The CA certificates in `ca_path` as a root store. `what` names the file's role in errors.
fn client_roots(ca_path: &str, what: &str) -> Result<rustls::RootCertStore, String> {
    let ca_pem = std::fs::read(ca_path).map_err(|e| format!("{what} {ca_path}: {e}"))?;
    let mut root_store = rustls::RootCertStore::empty();
    for cert in crate::pem::certs(&ca_pem).map_err(|e| format!("{what} PEM: {e}"))? {
        root_store
            .add(cert)
            .map_err(|e| format!("{what} add: {e}"))?;
    }
    Ok(root_store)
}

/// The CRLs in `path`: every `X509 CRL` PEM block, or the whole file as one DER CRL when it
/// holds no PEM block. An empty or unreadable file is an error: a configured revocation list
/// that cannot be applied must not turn into "nothing is revoked".
pub(crate) fn load_crls(
    path: &str,
) -> Result<Vec<rustls::pki_types::CertificateRevocationListDer<'static>>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("client CRL {path}: {e}"))?;
    let pem = crate::pem::crls(&bytes).map_err(|e| format!("client CRL {path}: {e}"))?;
    if !pem.is_empty() {
        return Ok(pem);
    }
    if bytes.is_empty() || bytes.starts_with(b"-----BEGIN") {
        return Err(format!(
            "client CRL {path}: no certificate revocation list in the file"
        ));
    }
    Ok(vec![rustls::pki_types::CertificateRevocationListDer::from(
        bytes,
    )])
}

/// The crypto provider of every rustls configuration and verifier zion builds: the
/// process default `main` installs (aws-lc-rs, its FIPS build under `--features fips`), or
/// aws-lc-rs when none was installed, as in unit tests. rustls 0.23.49 deprecates the
/// builders that read the process default themselves; with both aws-lc-rs and ring in the
/// build they panicked when none was installed.
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// A server configuration builder on [`crypto_provider`] with `versions` enabled.
fn server_builder(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>, String> {
    ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(versions)
        .map_err(|e| format!("TLS protocol versions: {e}"))
}

/// The client-certificate verifier both listeners use: certificates must chain to `roots`,
/// and, with `crl_path`, the client's own certificate must not be revoked. A certificate
/// whose issuer has no CRL in the file is refused (rustls' default: an unknown status is not
/// "good"). `optional` lets a client connect without a certificate at all.
/// `enforce_next_update` makes a CRL past its `nextUpdate` refuse every client.
fn client_cert_verifier(
    roots: rustls::RootCertStore,
    crl_path: Option<&str>,
    optional: bool,
    listener: crate::crl::Listener,
    enforce_next_update: bool,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, String> {
    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        crypto_provider(),
    );
    if let Some(path) = crl_path {
        let crls = load_crls(path)?;
        // The gauge and the warning follow every load, so a replaced file is seen at once.
        crate::crl::report(listener, path, &crls, enforce_next_update);
        builder = builder.with_crls(crls).only_check_end_entity_revocation();
        // By default an out-of-date list keeps being applied; opting in refuses every client
        // once its nextUpdate has passed.
        if enforce_next_update {
            builder = builder.enforce_revocation_expiration();
        }
    }
    if optional {
        builder = builder.allow_unauthenticated();
    }
    builder
        .build()
        .map_err(|e| format!("client certificate verifier: {e}"))
}

/// Build a TLS acceptor for the admin listener's `auth = "mtls"` mode (#26): the
/// daemon's own server cert/key on the server side, and a **required** client-cert
/// verifier rooted at `ca_path`. Deliberately minimal — TLS 1.3 only, no SNI, no
/// 0-RTT, no session tickets: the admin listener is single-purpose. A client that
/// can't present a cert chaining to `ca_path` never completes the handshake, so
/// the HTTP layer above only ever sees authorized peers.
pub(crate) fn admin_mtls_acceptor(
    cert_path: &str,
    key_path: &str,
    ca_path: &str,
    crl_path: Option<&str>,
    enforce_crl_next_update: bool,
) -> Result<TlsAcceptor, String> {
    // Server identity (reuses the daemon's cert/key).
    let cert_pem =
        std::fs::read(cert_path).map_err(|e| format!("admin TLS cert {cert_path}: {e}"))?;
    let certs = crate::pem::certs(&cert_pem).map_err(|e| format!("admin TLS cert PEM: {e}"))?;
    let key_pem = std::fs::read(key_path).map_err(|e| format!("admin TLS key {key_path}: {e}"))?;
    let key = crate::pem::private_key(&key_pem)
        .map_err(|e| format!("admin TLS key PEM: {e}"))?
        .ok_or_else(|| "admin TLS key: no private key in PEM".to_string())?;

    // Client CA → REQUIRED verifier (not optional: a client cert chaining to this CA is
    // mandatory), minus whatever the CRL revokes.
    let verifier = client_cert_verifier(
        client_roots(ca_path, "admin client CA")?,
        crl_path,
        false,
        crate::crl::Listener::Admin,
        enforce_crl_next_update,
    )
    .map_err(|e| format!("admin {e}"))?;

    let config = server_builder(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("admin TLS config: {e}"))?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Keep the admin acceptor in step with its files: when the server certificate, the admin CA
/// or the admin CRL changes on disk, rebuild it and swap it in. A rebuild that fails keeps
/// the previous acceptor (a half-written file must not close the admin API).
pub(crate) fn spawn_admin_tls_watcher(
    store: Arc<ArcSwap<TlsAcceptor>>,
    cert_path: String,
    key_path: String,
    ca_path: String,
    crl_path: Option<String>,
    enforce_crl_next_update: bool,
) {
    let signal = Arc::new(Notify::new());
    let on_event = signal.clone();
    let mut watcher =
        match notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(event) = res {
                if matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                    on_event.notify_one();
                }
            }
        }) {
            Ok(w) => w,
            Err(e) => {
                crate::logging::warn("admin", &format!("cannot watch the admin TLS files: {e}"));
                return;
            }
        };
    let mut dirs = std::collections::HashSet::new();
    for file in [
        Some(cert_path.as_str()),
        Some(ca_path.as_str()),
        crl_path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(dir) = Path::new(file).parent() {
            if dirs.insert(dir.to_path_buf()) {
                if let Err(e) = watcher.watch(dir, RecursiveMode::NonRecursive) {
                    crate::logging::warn("admin", &format!("cannot watch {}: {e}", dir.display()));
                }
            }
        }
    }
    tokio::spawn(async move {
        let _watcher = watcher; // dropped with the task: keeps the watches alive
        loop {
            signal.notified().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            let (cert, key, ca, crl) = (
                cert_path.clone(),
                key_path.clone(),
                ca_path.clone(),
                crl_path.clone(),
            );
            let rebuilt = tokio::task::spawn_blocking(move || {
                admin_mtls_acceptor(&cert, &key, &ca, crl.as_deref(), enforce_crl_next_update)
            })
            .await;
            match rebuilt {
                Ok(Ok(acceptor)) => {
                    store.store(Arc::new(acceptor));
                    crate::logging::info("admin", "admin TLS reloaded (certificate, CA, CRL)");
                }
                Ok(Err(e)) => crate::logging::warn(
                    "admin",
                    &format!("admin TLS reload failed ({e}), keeping the previous one"),
                ),
                Err(e) => crate::logging::warn(
                    "admin",
                    &format!("admin TLS reload task failed ({e}), keeping the previous one"),
                ),
            }
        }
    });
}

/// Map the configured `min_version` to the rustls protocol-version list: only `"1.2"` opens the
/// TLS 1.2 floor, the default is TLS-1.3-only. The setting is a closed set, parsed when the file
/// is read, so a typo is refused there instead of being run as something else. Pure +
/// unit-tested.
fn protocol_versions(
    min_version: crate::config::TlsMinVersion,
) -> Vec<&'static rustls::SupportedProtocolVersion> {
    match min_version {
        crate::config::TlsMinVersion::V1_2 => {
            vec![&rustls::version::TLS12, &rustls::version::TLS13]
        }
        crate::config::TlsMinVersion::V1_3 => vec![&rustls::version::TLS13],
    }
}

/// Whether to require the Extended Master Secret extension (RFC 7627) on the TLS 1.2 floor.
/// True exactly when TLS 1.2 is enabled (`min_version = "1.2"`); rustls consults the flag only
/// on the 1.2 handshake path, so a 1.3-only deployment is unaffected either way. Pure +
/// unit-tested. See the EMS block in `load_tls_config` for the 3SHAKE (CVE-2015-6112) rationale.
fn require_ems_for(min_version: crate::config::TlsMinVersion) -> bool {
    matches!(min_version, crate::config::TlsMinVersion::V1_2)
}

/// Build a ServerConfig from TlsConfig.
/// Automatically selects single-cert or multi-SNI resolver based on config.
/// Returns Err on cert/key load failure so callers can handle gracefully.
pub fn load_tls_config(tls: &TlsConfig) -> Result<ServerConfig, String> {
    let default_key = load_certified_key(&tls.cert_path, &tls.key_path)?;

    // Select resolver based on config
    let resolver: Arc<dyn ResolvesServerCert> = if tls.sni.is_empty() {
        // Fast path: single cert, zero lookup overhead
        Arc::new(SingleCertResolver { key: default_key })
    } else {
        // Multi-SNI: build FNV HashMap of server_name → cert
        let mut map = FnvHashMap::with_capacity_and_hasher(tls.sni.len(), Default::default());
        for entry in &tls.sni {
            let key = load_certified_key(&entry.cert_path, &entry.key_path)?;
            // Lower-case the key: rustls hands us the client SNI already
            // lower-cased, so an upper-case server_name in config (e.g.
            // "Demo.Example.net") would otherwise never match and silently
            // serve the default cert.
            map.insert(entry.server_name.to_ascii_lowercase(), key);
            eprintln!("  sni: {} → {}", entry.server_name, entry.cert_path);
        }
        eprintln!("  sni: {} domains + default fallback", map.len());

        // Each SniResolver gets a unique instance_gen to prevent cross-contamination
        // between old (pre-reload) and new resolvers on the same worker thread.
        static INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);
        let instance_gen = INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);

        Arc::new(SniResolver {
            certs: ArcSwap::from_pointee(map),
            default: default_key,
            instance_gen,
        })
    };

    // TLS version selection (fail-safe: only "1.2" opens the 1.2 floor).
    let versions = protocol_versions(tls.min_version);

    // mTLS: client certificate verification (downstream)
    let client_auth_mode = tls.client_auth;
    let mut config = if let Some(ref ca_path) = tls.client_ca_path {
        if client_auth_mode != crate::config::ClientAuth::None {
            let verifier = client_cert_verifier(
                client_roots(ca_path, "Client CA")?,
                tls.client_crl_path.as_deref(),
                client_auth_mode == crate::config::ClientAuth::Optional,
                crate::crl::Listener::Tls,
                tls.client_crl_enforce_next_update,
            )?;

            eprintln!(
                "  mtls: client auth={client_auth_mode}, ca={ca_path}{}",
                tls.client_crl_path
                    .as_deref()
                    .map(|p| format!(", crl={p}"))
                    .unwrap_or_default()
            );

            server_builder(&versions)?
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(resolver)
        } else {
            server_builder(&versions)?
                .with_no_client_auth()
                .with_cert_resolver(resolver)
        }
    } else {
        server_builder(&versions)?
            .with_no_client_auth()
            .with_cert_resolver(resolver)
    };

    config.alpn_protocols = tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();

    // ═══════════════════════════════════════════════════════════════
    // EXTENDED MASTER SECRET (RFC 7627) on the TLS 1.2 floor (#719)
    // ═══════════════════════════════════════════════════════════════
    //
    // rustls' `ServerConfig.require_ems` defaults to false (true only
    // under FIPS). When the operator opens the TLS 1.2 floor (`min_version
    // = "1.2"`, off by default), require EMS so a 1.2 handshake that omits
    // the extension is refused with a fatal `HandshakeFailure`. This
    // closes the triple-handshake / 3SHAKE surface (CVE-2015-6112 family),
    // where a man in the middle splices two sessions that share a master
    // secret. rustls consults `require_ems` only on the TLS 1.2 path
    // (`server/tls12.rs`), so a 1.3-only deployment (the default) is
    // unchanged.
    config.require_ems = require_ems_for(tls.min_version);

    // ═══════════════════════════════════════════════════════════════
    // kTLS SECRET EXTRACTION (issue #52 acceptance #1)
    // ═══════════════════════════════════════════════════════════════
    //
    // rustls 0.23's `ServerConfig.enable_secret_extraction` defaults
    // to `false`. The `ktls` crate's `config_ktls_server` (called from
    // `crate::ktls::try_upgrade`) requires the post-handshake
    // ServerConnection to expose its TLS 1.3 traffic secrets so the
    // kernel can be configured via `setsockopt(SOL_TLS, TLS_TX, ...)`.
    // Without this flag the upgrade fails, the connection is closed,
    // and the operator never sees the kTLS speedup they opted into.
    //
    // Gated on `--features ktls` so the secret-extraction surface
    // isn't enabled on builds that don't need it. The fields exists
    // unconditionally on `ServerConfig` (rustls doesn't feature-gate
    // the field), so the assignment line itself compiles on any
    // target — the cfg gate is purely a "don't enable surface we're
    // not consuming" hygiene measure.
    #[cfg(all(target_os = "linux", feature = "ktls"))]
    {
        config.enable_secret_extraction = true;
    }

    // ═══════════════════════════════════════════════════════════════
    // SESSION RESUMPTION & 0-RTT (Techniques 12, 14, 15)
    // Layered strategy to minimize handshake crypto cost:
    //   1. Ticket-based resumption (stateless, scales horizontally)
    //   2. Session cache fallback (stateful, for ticket-less clients)
    //   3. 0-RTT early data (TLS 1.3 only, cuts 1 full RTT)
    //   4. Half-RTT data (server pushes before client Finished)
    // ═══════════════════════════════════════════════════════════════

    // Technique 12: Session Ticket Routing — stateless resumption.
    // The ticketer encrypts session state into an opaque token sent to
    // the client. On reconnect, the client sends the ticket back and
    // the server decrypts it — no server-side storage lookup needed.
    // This also enables horizontal scaling: any server with the same
    // ticket key can resume any session.
    //
    // **Key rotation**: `Ticketer::new()` returns rustls' `TicketRotator`,
    // which rotates the ticket encryption key on its own. The current key
    // encrypts new tickets for 6 hours; it is then demoted to the previous
    // key, which no longer encrypts but still decrypts, so a ticket is
    // accepted for up to twice that interval (12 hours) before it is
    // refused. Rotation is driven by wall-clock time on each encrypt/decrypt
    // within the lifetime of a single `ServerConfig`; it does not depend on
    // a cert reload. Cert hot-reload does seed a fresh `TicketRotator` (each
    // `load_tls_config` call), which starts a new key family, so tickets
    // issued before the reload no longer resume and fall back to a full
    // handshake; that is a side effect of the reload, not the rotation
    // mechanism.
    //
    // The `Ticketer::new()` call only fails if the platform's CSPRNG
    // refuses to deliver entropy at boot — catastrophic for any TLS
    // server, so we surface the error to `ZionError::Tls` rather than
    // panicking.
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
        .map_err(|e| format!("create TLS session ticketer (CSPRNG): {e}"))?;

    // TLS 1.3 session tickets per full handshake: `[tls] session_tickets`, default 2 (rustls'
    // and OpenSSL's default). It was 4, for a better resumption rate with clients that open
    // several connections at once; measured on one core each ticket is about 25 µs of server CPU
    // a handshake (4: 309 µs, 2: 257 µs, 1: 233 µs) and the client pays to parse them too, so
    // the extra two are now an opt-in.
    config.send_tls13_tickets = usize::from(tls.session_tickets);

    // TLS 1.3 0-RTT Early Data — client sends application data in the first
    // flight (with ClientHello), saving 1 full RTT on resumed connections.
    // Safety: handle_https() gates non-idempotent methods (POST/PUT/PATCH/DELETE)
    // behind a 425 Too Early response when the request arrived as early data,
    // preventing replay attacks on state-changing operations.
    config.max_early_data_size = 16384;

    // send_half_rtt_data: server sends data before client Finished message.
    // Cuts 1 RTT from resumed handshakes. Safe for a reverse proxy.
    config.send_half_rtt_data = true;

    // Session storage: increase from default 256 to 16384 sessions.
    // Each cached session avoids a full ECDHE key exchange (~1ms).
    // This is the fallback for clients that don't support tickets.
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(16384);

    // Technique 15: Prefer server cipher order — ensures we pick the
    // fastest cipher suite (X25519 + AES-256-GCM with hw acceleration)
    // rather than letting the client dictate a slower choice.
    config.ignore_client_order = true;

    Ok(config)
}

// ═══════════════════════════════════════════════════════════════════
// HOT-RELOAD
// ═══════════════════════════════════════════════════════════════════

/// Spawn a background task that watches the TLS directory for changes
/// and hot-swaps the entire TlsAcceptor (with new certs) via ArcSwap.
/// Atomic swap: new connections get new certs, in-flight connections
/// continue with old certs until they close. Zero downtime.
///
/// Watcher creation and the initial cert-dir watch happen synchronously
/// before the async task is spawned, so a misconfigured cert path fails
/// at boot with a structured `ZionError::Tls(...)` instead of dying
/// silently inside a tokio task.
pub fn spawn_tls_watcher(
    acceptor_store: Arc<ArcSwap<TlsAcceptor>>,
    tls: TlsConfig,
    quic_reload_tx: Option<tokio::sync::watch::Sender<Option<Arc<rustls::ServerConfig>>>>,
) -> Result<(), ZionError> {
    let debounce_signal = Arc::new(Notify::new());
    let signal_clone = debounce_signal.clone();

    let watcher_cert_path = tls.cert_path.clone();
    let sni_cert_paths: Vec<String> = tls.sni.iter().map(|s| s.cert_path.clone()).collect();

    // Set up the watcher up front so the daemon refuses to boot on a bad
    // cert path. Inside a spawned task this would have crashed only the
    // watcher (silently), leaving the daemon with no hot-reload.
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(event) = res {
            if matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_)) {
                signal_clone.notify_one();
            }
        }
    })
    .map_err(|e| ZionError::Tls(format!("cannot create filesystem watcher: {e}")))?;

    let cert_dir = Path::new(&watcher_cert_path)
        .parent()
        .unwrap_or_else(|| Path::new("/etc/ssl/zion/"))
        .to_path_buf();
    watcher
        .watch(&cert_dir, RecursiveMode::NonRecursive)
        .map_err(|e| ZionError::Tls(format!("cannot watch {}: {e}", cert_dir.display())))?;

    // SNI dirs are best-effort — log on failure but don't fail boot.
    let mut watched_dirs = std::collections::HashSet::new();
    watched_dirs.insert(cert_dir.clone());
    for sni_path in &sni_cert_paths {
        if let Some(sni_dir) = Path::new(sni_path).parent() {
            if watched_dirs.insert(sni_dir.to_path_buf()) {
                if let Err(e) = watcher.watch(sni_dir, RecursiveMode::NonRecursive) {
                    eprintln!(
                        "  warning: cannot watch SNI dir {}: {}",
                        sni_dir.display(),
                        e
                    );
                }
            }
        }
    }

    // The client CA and the CRL are re-read by the same reload: watch where they live, so
    // revoking a certificate (a new CRL) takes effect without a restart.
    for extra in [
        tls.client_ca_path.as_deref(),
        tls.client_crl_path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(dir) = Path::new(extra).parent() {
            if watched_dirs.insert(dir.to_path_buf()) {
                if let Err(e) = watcher.watch(dir, RecursiveMode::NonRecursive) {
                    eprintln!("  warning: cannot watch {}: {}", dir.display(), e);
                }
            }
        }
    }

    eprintln!(
        "  tls watcher active on {} (+{} more dirs)",
        cert_dir.display(),
        watched_dirs.len() - 1
    );

    // Move the watcher into the spawn so `Drop` on the watcher (which
    // unregisters all paths) only happens when the daemon exits.
    let _watcher_handle = tokio::spawn(async move {
        let _watcher = watcher;
        std::future::pending::<()>().await;
    });

    // Debounced reload — rebuilds entire TlsAcceptor (all certs)
    tokio::spawn(async move {
        loop {
            debounce_signal.notified().await;
            tokio::time::sleep(Duration::from_secs(2)).await;

            eprintln!("  tls: reloading certificates...");
            // Offload synchronous file I/O to the blocking thread pool.
            // load_tls_config reads cert/key PEM files from disk using std::fs,
            // which would stall the tokio worker thread and spike p99 latency
            // for all in-flight requests on that thread.
            let tls_clone = tls.clone();
            let reload_result =
                tokio::task::spawn_blocking(move || load_tls_config(&tls_clone)).await;
            match reload_result {
                Ok(Ok(new_config)) => {
                    let arc_config = Arc::new(new_config);
                    let new_acceptor = TlsAcceptor::from(arc_config.clone());
                    if let Some(ref tx) = quic_reload_tx {
                        let _ = tx.send(Some(arc_config));
                    }
                    acceptor_store.store(Arc::new(new_acceptor));
                    CERT_GENERATION.fetch_add(1, Ordering::Release);
                    issue_membarrier();
                    eprintln!(
                        "  tls: hot-reload complete (gen {}). zero downtime.",
                        CERT_GENERATION.load(Ordering::Relaxed)
                    );
                    let served = tls.clone();
                    let _ = tokio::task::spawn_blocking(move || note_served_certs(&served)).await;
                }
                Ok(Err(e)) => note_reload_failure("certificate reload", &e),
                Err(e) => {
                    note_reload_failure("certificate reload", &format!("the task panicked: {e}"))
                }
            }
        }
    });

    Ok(())
}

// ═══════════════════════════════════════════════════════════════════
// PREDICTIVE TTL PRE-WARMING (Technique 21)
// Monitors cert expiry and pre-builds the next TLS config in background
// before the hot-reload trigger fires. When reload happens, the new
// config is already warm in CPU cache (L1/L2), eliminating the ~5-20ms
// cold-build latency from the critical path.
// ═══════════════════════════════════════════════════════════════════

/// Spawn a background task that monitors the default certificate's expiry
/// and pre-warms the TLS config N seconds before expected renewal.
pub fn spawn_cert_prewarm_task(acceptor_store: Arc<ArcSwap<TlsAcceptor>>, tls: TlsConfig) {
    tokio::spawn(async move {
        loop {
            // Check cert expiry every 60 seconds
            tokio::time::sleep(Duration::from_secs(60)).await;

            // Offload cert expiry check to blocking pool (reads PEM from disk)
            let cert_path = tls.cert_path.clone();
            let expiry =
                match tokio::task::spawn_blocking(move || cert_expiry_secs(&cert_path)).await {
                    Ok(Some(secs)) => secs,
                    _ => continue,
                };

            // Pre-warm when cert expires in <120 seconds
            if expiry > 0 && expiry <= 120 {
                // Snapshot generation before building — if watcher reloads
                // concurrently, we detect the race and skip our stale store.
                let gen_before = CERT_GENERATION.load(Ordering::Acquire);
                eprintln!("  tls: cert expires in {expiry}s, pre-warming config...");
                let tls_clone = tls.clone();
                let prewarm_result =
                    tokio::task::spawn_blocking(move || load_tls_config(&tls_clone)).await;
                match prewarm_result {
                    Ok(Ok(new_config)) => {
                        // Only store if no concurrent reload happened
                        let gen_after = CERT_GENERATION.load(Ordering::Acquire);
                        if gen_before == gen_after {
                            let new_acceptor = TlsAcceptor::from(Arc::new(new_config));
                            acceptor_store.store(Arc::new(new_acceptor));
                            CERT_GENERATION.fetch_add(1, Ordering::Release);
                            issue_membarrier();
                            eprintln!(
                                "  tls: pre-warm complete (gen {})",
                                CERT_GENERATION.load(Ordering::Relaxed)
                            );
                            let served = tls.clone();
                            let _ = tokio::task::spawn_blocking(move || note_served_certs(&served))
                                .await;
                        } else {
                            eprintln!(
                                "  tls: pre-warm skipped — watcher already reloaded (gen {gen_before} → {gen_after})"
                            );
                        }
                    }
                    Ok(Err(e)) => note_reload_failure("certificate pre-warm", &e),
                    Err(e) => note_reload_failure(
                        "certificate pre-warm",
                        &format!("the task panicked: {e}"),
                    ),
                }
            }
        }
    });
}

/// Extract seconds until expiry from a PEM certificate file.
/// Returns None if the cert can't be parsed.
pub fn cert_expiry_secs(cert_path: &str) -> Option<i64> {
    use std::time::SystemTime;
    cert_not_after(cert_path).map(|expiry_epoch| {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        expiry_epoch - now
    })
}

/// The `notAfter` of the first certificate in a PEM file, as Unix epoch seconds.
pub fn cert_not_after(cert_path: &str) -> Option<i64> {
    let certs = crate::pem::certs(&std::fs::read(cert_path).ok()?).ok()?;
    let cert_der = certs.first()?;
    // A minimal ASN.1 walk to the validity of the TBSCertificate.
    parse_x509_not_after(cert_der.as_ref())
}

/// Minimal ASN.1 DER parser to extract notAfter from an X.509 certificate.
/// Returns the expiry time as Unix epoch seconds, or None on parse failure.
fn parse_x509_not_after(der: &[u8]) -> Option<i64> {
    // X.509 structure: SEQUENCE { tbsCertificate SEQUENCE { ... validity SEQUENCE { notBefore, notAfter } } }
    // We skip: outer SEQUENCE, tbsCertificate SEQUENCE, version, serialNumber, signature,
    //          issuer, then read validity.
    let (_, inner) = asn1_seq(der)?;
    let (_, tbs) = asn1_seq(inner)?; // tbsCertificate

    let mut pos = tbs;
    // version [0] EXPLICIT (optional)
    if pos.first()? & 0xE0 == 0xA0 {
        let (rest, _) = asn1_skip(pos)?;
        pos = rest;
    }
    // serialNumber
    let (rest, _) = asn1_skip(pos)?;
    pos = rest;
    // signature AlgorithmIdentifier
    let (rest, _) = asn1_skip(pos)?;
    pos = rest;
    // issuer
    let (rest, _) = asn1_skip(pos)?;
    pos = rest;
    // validity SEQUENCE { notBefore, notAfter }
    let (_, validity) = asn1_seq(pos)?;
    let (rest, _not_before) = asn1_skip(validity)?;
    let (_rest2, not_after_bytes) = asn1_time(rest)?;

    parse_asn1_time(not_after_bytes)
}

fn asn1_seq(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if *data.first()? != 0x30 {
        return None;
    }
    asn1_read_tl(data)
}

fn asn1_skip(data: &[u8]) -> Option<(&[u8], &[u8])> {
    asn1_read_tl(data)
}

fn asn1_time(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let tag = *data.first()?;
    if tag != 0x17 && tag != 0x18 {
        return None;
    } // UTCTime or GeneralizedTime
    asn1_read_tl(data)
}

fn asn1_read_tl(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let mut offset = 1;
    let len_byte = data[offset];
    offset += 1;
    let length = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes > 4 || offset + num_bytes > data.len() {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num_bytes {
            len = (len << 8) | data[offset + i] as usize;
        }
        offset += num_bytes;
        len
    };
    if offset + length > data.len() {
        return None;
    }
    Some((&data[offset + length..], &data[offset..offset + length]))
}

fn parse_asn1_time(time_bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(time_bytes).ok()?;
    // UTCTime: YYMMDDHHMMSSZ  GeneralizedTime: YYYYMMDDHHMMSSZ
    let (year, rest) = if s.len() >= 15 {
        // GeneralizedTime
        (s[0..4].parse::<i64>().ok()?, &s[4..])
    } else if s.len() >= 13 {
        // UTCTime
        let y: i64 = s[0..2].parse().ok()?;
        let year = if y >= 50 { 1900 + y } else { 2000 + y };
        (year, &s[2..])
    } else {
        return None;
    };
    let month: i64 = rest[0..2].parse().ok()?;
    let day: i64 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let min: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;

    // Simplified days-since-epoch (no leap second precision needed for TTL check)
    let days = days_from_civil(year, month, day);
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

/// Civil date to days since Unix epoch (algorithm from Howard Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

// ═══════════════════════════════════════════════════════════════════
// ASYMMETRIC MEMORY BARRIER (Technique 4)
// On Linux, sys_membarrier sends an IPI to all cores, forcing them
// to observe the store. The Data Plane never executes mfence — only
// the Control Plane (cert reload) pays the cost.
// On non-Linux, falls back to a compiler fence (the Relaxed load in
// the Data Plane is sufficient with ArcSwap's epoch guard).
// ═══════════════════════════════════════════════════════════════════

#[cfg(target_os = "linux")]
fn issue_membarrier() {
    // MEMBARRIER_CMD_PRIVATE_EXPEDITED = 8
    // First call registers, second issues the barrier.
    // Registration is idempotent and cheap after the first call.
    // SAFETY: FFI syscalls to the Linux membarrier API are inherently safe here because:
    // 1. `SYS_membarrier` does not mutate memory; it merely halts other CPU cores momentarily
    //    to guarantee lockless visible memory ordering across thread scopes.
    // 2. The constants 16 (`REGISTER_PRIVATE_EXPEDITED`) and 8 (`PRIVATE_EXPEDITED`) are defined
    //    by the standard Linux ABI and accept a zeroed flags argument safely.
    unsafe {
        libc::syscall(
            libc::SYS_membarrier,
            16, /* REGISTER_PRIVATE_EXPEDITED */
            0,
        );
        libc::syscall(libc::SYS_membarrier, 8 /* PRIVATE_EXPEDITED */, 0);
    }
}

#[cfg(not(target_os = "linux"))]
#[inline]
fn issue_membarrier() {
    // On macOS/others: the Release ordering on fetch_add + ArcSwap's
    // internal barriers are sufficient. No extra action needed.
    std::sync::atomic::fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    #[test]
    fn each_key_exchange_group_has_its_own_label() {
        use rustls::NamedGroup;
        for (group, label) in [
            (Some(NamedGroup::X25519MLKEM768), "X25519MLKEM768"),
            (Some(NamedGroup::X25519), "X25519"),
            (Some(NamedGroup::secp256r1), "secp256r1"),
            (Some(NamedGroup::secp384r1), "secp384r1"),
            (Some(NamedGroup::secp256r1MLKEM768), "other"),
            (Some(NamedGroup::secp521r1), "other"),
            (None, "none"),
        ] {
            assert_eq!(
                super::KX_GROUP_LABELS[super::kx_group_index(group)],
                label,
                "{group:?}"
            );
        }
        let mut out = bytes::BytesMut::new();
        super::render_kx_groups(&mut out);
        let text = String::from_utf8(out.to_vec()).unwrap();
        assert!(
            text.contains("# TYPE zion_tls_handshake_key_exchange_total counter\n"),
            "{text}"
        );
        for label in super::KX_GROUP_LABELS {
            assert!(
                text.contains(&format!(
                    "zion_tls_handshake_key_exchange_total{{group=\"{label}\"}} "
                )),
                "{label} missing: {text}"
            );
        }
    }

    #[test]
    fn default_client_auth_is_none() {
        assert_eq!(
            crate::config::ClientAuth::default(),
            crate::config::ClientAuth::None
        );
    }

    /// A configured CRL that cannot be applied is an error, never "nothing is revoked".
    #[test]
    #[cfg_attr(miri, ignore)] // the verifier needs the crypto provider (aws-lc, FFI)
    fn a_crl_file_that_holds_no_crl_is_refused() {
        let dir = std::env::temp_dir().join(format!("zion-crl-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = |name: &str, content: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, content).unwrap();
            p.to_string_lossy().into_owned()
        };
        let missing = dir.join("missing.pem").to_string_lossy().into_owned();
        assert!(super::load_crls(&missing)
            .unwrap_err()
            .contains("client CRL"));
        let e = super::load_crls(&path("empty.pem", b"")).unwrap_err();
        assert!(e.contains("no certificate revocation list"), "{e}");
        // A PEM file with something else in it (a certificate, a key) is not a CRL.
        let e = super::load_crls(&path(
            "cert.pem",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ))
        .unwrap_err();
        assert!(e.contains("no certificate revocation list"), "{e}");
        // Bytes that are not PEM are taken as one DER list; garbage is then refused when the
        // verifier parses it, with the role of the file in the message.
        let garbage = path("garbage.der", &[0x30, 0x03, 0x01, 0x02, 0x03]);
        assert_eq!(super::load_crls(&garbage).unwrap().len(), 1);
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let e = super::client_cert_verifier(
            rustls::RootCertStore::empty(),
            Some(&garbage),
            false,
            crate::crl::Listener::Tls,
            false,
        )
        .expect_err("garbage is not a CRL");
        assert!(e.contains("client certificate verifier"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn admin_mtls_acceptor_errors_on_missing_files() {
        // No real cert fixtures in unit tests (certs are generated, not
        // committed); the mTLS happy path is covered by the reproducible smoke
        // in the PR. Here we assert the builder fails cleanly (Err, not panic)
        // when the cert/key/CA paths don't exist.
        let r =
            super::admin_mtls_acceptor("/no/cert.pem", "/no/key.pem", "/no/ca.pem", None, false);
        assert!(r.is_err(), "missing cert/key/ca must yield Err");
    }

    // ── TLS version floor (protocol_versions) ──
    #[test]
    fn protocol_versions_floor_opens_only_on_1_2() {
        let v = super::protocol_versions(crate::config::TlsMinVersion::V1_2);
        assert_eq!(v.len(), 2, "the 1.2 floor enables TLS 1.2 + 1.3");
        assert!(v
            .iter()
            .any(|p| p.version == rustls::ProtocolVersion::TLSv1_2));
        assert!(v
            .iter()
            .any(|p| p.version == rustls::ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn protocol_versions_default_is_tls13_only() {
        let v = super::protocol_versions(crate::config::TlsMinVersion::default());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].version, rustls::ProtocolVersion::TLSv1_3);
    }

    // ── Extended Master Secret on the TLS 1.2 floor (#719) ──
    #[test]
    fn require_ems_tracks_the_tls12_floor() {
        // EMS is required exactly when the 1.2 floor is open: it closes the
        // 3SHAKE surface on 1.2 and is a no-op on 1.3-only (the default).
        assert!(
            super::require_ems_for(crate::config::TlsMinVersion::V1_2),
            "opening TLS 1.2 must require EMS (RFC 7627) to close 3SHAKE"
        );
        assert!(
            !super::require_ems_for(crate::config::TlsMinVersion::V1_3),
            "a 1.3-only floor must not flip require_ems"
        );
        assert!(
            !super::require_ems_for(crate::config::TlsMinVersion::default()),
            "the default floor is 1.3-only"
        );
    }

    // ── Client cert fingerprint (X-Client-Cert-Fingerprint) ──
    //
    // Replaces the previous 64-bit XOR-fold of the leaf DER, which was
    // emitted as `X-Client-Cert-DN` and falsely implied a Distinguished
    // Name. SHA-256 is collision-resistant and matches the convention
    // used by openssl/nginx ($ssl_client_fingerprint).

    /// The function both listeners (TCP and QUIC) attest with, so the tests pin the wire
    /// format (`sha256:HEX`) of what upstreams receive.
    fn fingerprint(der: &[u8]) -> String {
        crate::security::client_cert_fingerprint(der)
    }

    #[test]
    fn fingerprint_format_is_sha256_prefix_plus_64_hex() {
        let der = b"abc";
        let fp = fingerprint(der);
        assert!(fp.starts_with("sha256:"));
        assert_eq!(fp.len(), 7 + 64);
        assert!(fp[7..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn fingerprint_matches_known_sha256_vector() {
        // Standard NIST vector: SHA-256("abc") =
        //   ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        // Pinning a known vector ensures we are calling SHA-256 (not some
        // other digest) and that the hex encoding matches openssl/nginx.
        let fp = fingerprint(b"abc");
        assert_eq!(
            fp,
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn fingerprint_is_deterministic_for_same_input() {
        let der = vec![0xABu8; 1024];
        assert_eq!(fingerprint(&der), fingerprint(&der));
    }

    #[test]
    fn fingerprint_diffuses_single_bit_flips() {
        // The replaced XOR-fold collided trivially: e.g., 64 bytes of 0xAB
        // mapped to all-zero output, and any cert with a uniform first 64
        // bytes was indistinguishable from another. SHA-256 must produce
        // entirely different output for a single-bit difference.
        let mut a = vec![0xABu8; 1024];
        let mut b = a.clone();
        b[512] ^= 0x01; // single bit flip deep inside the cert
        let fa = fingerprint(&a);
        let fb = fingerprint(&b);
        assert_ne!(fa, fb);

        // And the all-0xAB collision class that broke the XOR-fold is gone:
        // two different lengths of 0xAB produce different fingerprints.
        a.truncate(512);
        let fa_short = fingerprint(&a);
        assert_ne!(fa, fa_short);
    }
}
