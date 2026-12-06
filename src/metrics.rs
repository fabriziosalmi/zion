// SPDX-License-Identifier: Apache-2.0
//! Zion metrics — lock-free atomic counters + latency histograms, Prometheus text format.
//! Zero-dependency, zero-alloc on the hot path (only atomic increments).

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

// ═══════════════════════════════════════════════════════════════════
// LATENCY HISTOGRAM (lock-free, power-of-2 buckets)
// ═══════════════════════════════════════════════════════════════════

/// HDR-lite histogram with 16 power-of-2 buckets covering 1ms → 32s.
/// Each bucket is an atomic counter. Thread-safe, lock-free, zero-alloc.
///
/// Bucket boundaries (ms): 1, 2, 4, 8, 16, 32, 64, 128, 256, 512,
///                         1024, 2048, 4096, 8192, 16384, 32768, +Inf
///
/// **Exemplars (OpenMetrics).** Each bucket optionally carries the *latest*
/// observation seen as an OpenMetrics exemplar — the trace ID, the observed
/// value, and the wall-clock timestamp. Stored as a `[AtomicU64; 4]` per
/// bucket: `[trace_id_hi, trace_id_lo, value_us, ts_ms]`. A zero trace_id
/// means "no exemplar" and the renderer omits the line.
///
/// We update *unconditionally* on each observe, not at a sample rate — the
/// cost is 4 relaxed stores (already cache-warm from the bucket increment),
/// and overwriting always-keeps-latest is exactly the OpenMetrics
/// recommended behaviour for "the most recent slow request" use case.
pub struct LatencyHistogram {
    /// 16 non-cumulative (differential) buckets + overflow.
    /// Each bucket stores only the count for that exact range.
    /// Cumulative sums are computed in render() (1x/sec, not 200K/sec).
    /// This reduces observe() from 17 atomics to 3.
    buckets: [AtomicU64; 17],
    /// Per-bucket latest exemplar.
    ///   [trace_id_hi, trace_id_lo, value_us, ts_ms]
    /// trace_id_hi == 0 && trace_id_lo == 0  ⇒  no exemplar.
    exemplars: [[AtomicU64; 4]; 17],
    /// Running sum in microseconds (for computing mean)
    sum_us: AtomicU64,
    /// Total observation count
    count: AtomicU64,
}

/// Upper bounds in microseconds for each bucket (1ms, 2ms, 4ms ... 32s)
const BUCKET_BOUNDS_US: [u64; 16] = [
    1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 512_000, 1_024_000,
    2_048_000, 4_096_000, 8_192_000, 16_384_000, 32_768_000,
];

/// Upper bounds as seconds for Prometheus le= labels
const BUCKET_BOUNDS_SEC: [f64; 16] = [
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384, 32.768,
];

impl LatencyHistogram {
    pub const fn new() -> Self {
        // Both arrays are length 17. Rust does not yet const-init [T; N] from
        // a closure, but `[const { ... }; 17]` works for AtomicU64.
        Self {
            buckets: [const { AtomicU64::new(0) }; 17],
            exemplars: [const {
                [
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                    AtomicU64::new(0),
                ]
            }; 17],
            sum_us: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Approximate quantile in microseconds. Uses the non-cumulative power-of-2
    /// buckets — resolution is 2x per step (1, 2, 4, 8, … 32 768 ms), so the
    /// returned value is the upper bound of the bucket containing the q-th
    /// observation. Good enough for live TUI display; not for SLO math.
    /// Returns 0 when no observations have been recorded.
    ///
    /// Accumulates bucket counts on the fly since buckets are stored
    /// differentially (each only counts its own range). This runs at
    /// TUI/scrape cadence (~1/sec), never on the hot path.
    pub fn quantile_us(&self, q: f64) -> u64 {
        let count = self.count.load(Relaxed);
        if count == 0 {
            return 0;
        }
        let q = q.clamp(0.0, 1.0);
        let target = ((count as f64) * q).ceil().max(1.0) as u64;
        let mut cumulative = 0u64;
        for (i, b) in self.buckets.iter().take(16).enumerate() {
            cumulative += b.load(Relaxed);
            if cumulative >= target {
                return BUCKET_BOUNDS_US[i];
            }
        }
        // All target observations are in the +Inf bucket — return double the
        // last finite bound so the TUI can show ">32s" without lying.
        BUCKET_BOUNDS_US[15] * 2
    }

    /// Record a duration observation. O(1), lock-free, zero-alloc.
    /// Only 3 atomic ops per observation (was 17 with cumulative buckets).
    #[inline]
    pub fn observe(&self, duration: Duration) {
        self.observe_inner(duration, None);
    }

    /// Record an observation and bind it to an OpenMetrics exemplar (the
    /// 16-byte trace ID of the request that produced it). The bucket the
    /// observation falls into stores the trace ID + value + wall-clock
    /// timestamp, atomically overwriting whatever was there before. Exposed
    /// at scrape time as `# {trace_id="..."} value timestamp`.
    ///
    /// Always-write (vs sampled) is intentional: the marginal cost is 4
    /// relaxed stores already on a cache line we just touched, and
    /// "latest slow request per bucket" is the workflow this is built for.
    #[inline]
    pub fn observe_with_trace(&self, duration: Duration, trace_id: [u8; 16]) {
        // Treat all-zero trace ID as "no exemplar available" so we don't
        // emit garbage when the trace context is invalid/missing.
        let opt = if trace_id.iter().all(|&b| b == 0) {
            None
        } else {
            Some(trace_id)
        };
        self.observe_inner(duration, opt);
    }

    #[inline]
    fn observe_inner(&self, duration: Duration, trace_id: Option<[u8; 16]>) {
        let us = duration.as_micros() as u64;
        self.sum_us.fetch_add(us, Relaxed);
        self.count.fetch_add(1, Relaxed);

        // Find the first bucket whose upper bound >= observed value
        let idx = BUCKET_BOUNDS_US
            .iter()
            .position(|&bound| us <= bound)
            .unwrap_or(16); // +Inf bucket

        // Non-cumulative: increment only the target bucket.
        // Cumulative sums computed in render() (once per scrape, not per request).
        self.buckets[idx].fetch_add(1, Relaxed);

        if let Some(tid) = trace_id {
            // Pack the 16-byte trace ID into two u64s (big-endian — matches
            // the on-the-wire hex serialization order).
            let hi = u64::from_be_bytes([
                tid[0], tid[1], tid[2], tid[3], tid[4], tid[5], tid[6], tid[7],
            ]);
            let lo = u64::from_be_bytes([
                tid[8], tid[9], tid[10], tid[11], tid[12], tid[13], tid[14], tid[15],
            ]);
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            // Order matters for readers: write trace_id atoms first, value
            // and ts last. A scraper racing with a writer can at worst
            // observe a stale (trace, value, ts) triple, never a torn ID.
            // We accept the unlikely race — exemplars are observability,
            // not invariants.
            let slot = &self.exemplars[idx];
            slot[0].store(hi, Relaxed);
            slot[1].store(lo, Relaxed);
            slot[2].store(us, Relaxed);
            slot[3].store(ts_ms, Relaxed);
        }
    }

    /// Render Prometheus histogram lines. Zero-alloc using BytesMut/itoa/ryu.
    pub fn render(&self, name: &str, help: &str, out: &mut bytes::BytesMut, openmetrics: bool) {
        out.extend_from_slice(b"# HELP ");
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b" ");
        out.extend_from_slice(help.as_bytes());
        out.extend_from_slice(b"\n# TYPE ");
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b" histogram\n");

        let mut itoa_buf = itoa::Buffer::new();
        let mut ryu_buf = ryu::Buffer::new();

        // Load non-cumulative bucket counts and compute cumulative sums
        // for Prometheus output. This runs once per scrape (~1/15s), not per request.
        let mut cumulative = 0u64;
        for (i, &bound) in BUCKET_BOUNDS_SEC.iter().enumerate() {
            cumulative += self.buckets[i].load(Relaxed);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b"_bucket{le=\"");
            out.extend_from_slice(ryu_buf.format(bound).as_bytes());
            out.extend_from_slice(b"\"} ");
            out.extend_from_slice(itoa_buf.format(cumulative).as_bytes());
            // OpenMetrics exemplar: only under the OpenMetrics variant, and
            // only when the slot is populated. A classic 0.0.4 parser rejects
            // the trailing `# {...}`, so it must never appear there.
            if openmetrics {
                self.render_exemplar(i, &mut itoa_buf, &mut ryu_buf, out);
            }
            out.extend_from_slice(b"\n");
        }

        cumulative += self.buckets[16].load(Relaxed);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"_bucket{le=\"+Inf\"} ");
        out.extend_from_slice(itoa_buf.format(cumulative).as_bytes());
        if openmetrics {
            self.render_exemplar(16, &mut itoa_buf, &mut ryu_buf, out);
        }
        out.extend_from_slice(b"\n");

        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"_sum ");
        out.extend_from_slice(
            ryu_buf
                .format(self.sum_us.load(Relaxed) as f64 / 1_000_000.0)
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"_count ");
        out.extend_from_slice(itoa_buf.format(self.count.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");
    }

    /// Append the OpenMetrics exemplar suffix for `bucket_idx`, or nothing
    /// if the slot is empty. Format (without leading space):
    ///   `# {trace_id="<hex>"} <value_seconds> <unix_seconds_with_ms>`
    /// per OpenMetrics §3.3 "Exemplars".
    fn render_exemplar(
        &self,
        bucket_idx: usize,
        itoa_buf: &mut itoa::Buffer,
        ryu_buf: &mut ryu::Buffer,
        out: &mut bytes::BytesMut,
    ) {
        let slot = &self.exemplars[bucket_idx];
        let hi = slot[0].load(Relaxed);
        let lo = slot[1].load(Relaxed);
        if hi == 0 && lo == 0 {
            return; // no exemplar recorded
        }
        let value_us = slot[2].load(Relaxed);
        let ts_ms = slot[3].load(Relaxed);

        // Render trace_id as 32 lowercase hex digits.
        out.extend_from_slice(b" # {trace_id=\"");
        let mut hex = [0u8; 32];
        write_hex_u64_be(hi, &mut hex[0..16]);
        write_hex_u64_be(lo, &mut hex[16..32]);
        out.extend_from_slice(&hex);
        out.extend_from_slice(b"\"} ");
        // Value in seconds (ryu always emits a finite f64).
        out.extend_from_slice(ryu_buf.format(value_us as f64 / 1_000_000.0).as_bytes());
        out.extend_from_slice(b" ");
        // Unix timestamp in seconds with millisecond precision.
        // OpenMetrics expects a single decimal number — render as integer.fractional.
        let secs = ts_ms / 1_000;
        let ms = ts_ms % 1_000;
        out.extend_from_slice(itoa_buf.format(secs).as_bytes());
        out.extend_from_slice(b".");
        // Pad to 3 digits.
        if ms < 10 {
            out.extend_from_slice(b"00");
        } else if ms < 100 {
            out.extend_from_slice(b"0");
        }
        out.extend_from_slice(itoa_buf.format(ms).as_bytes());
    }
}

/// Render a `u64` as 16 lowercase hex chars (big-endian). Caller-owned
/// buffer; `dst.len() == 16` is the invariant.
#[inline]
fn write_hex_u64_be(v: u64, dst: &mut [u8]) {
    debug_assert_eq!(dst.len(), 16);
    const LUT: &[u8; 16] = b"0123456789abcdef";
    for i in 0..8 {
        let b = (v >> (56 - i * 8)) as u8;
        dst[i * 2] = LUT[(b >> 4) as usize];
        dst[i * 2 + 1] = LUT[(b & 0x0F) as usize];
    }
}

// ═══════════════════════════════════════════════════════════════════
// SHARDED COUNTER (reduces cache-line bouncing on high-core systems)
// ═══════════════════════════════════════════════════════════════════

#[repr(align(64))]
struct CounterShard {
    val: AtomicU64,
}

/// A 16-way sharded lock-free counter to prevent false sharing and
/// atomic contention on the hottest paths (e.g., requests_total, cache_hits).
pub struct ShardedCounter {
    shards: [CounterShard; 16],
}

impl ShardedCounter {
    pub const fn new() -> Self {
        Self {
            shards: [
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
                CounterShard {
                    val: AtomicU64::new(0),
                },
            ],
        }
    }

    #[inline]
    pub fn fetch_add(&self, n: u64, order: std::sync::atomic::Ordering) {
        // Fast thread-local hash for shard assignment
        thread_local! {
            static SHARD_IDX: usize = {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                std::hash::Hash::hash(&std::thread::current().id(), &mut hasher);
                (std::hash::Hasher::finish(&hasher) % 16) as usize
            };
        }
        let idx = SHARD_IDX.with(|&i| i);
        self.shards[idx].val.fetch_add(n, order);
    }

    pub fn load(&self, order: std::sync::atomic::Ordering) -> u64 {
        let mut sum = 0;
        for shard in &self.shards {
            sum += shard.val.load(order);
        }
        sum
    }
}

// ═══════════════════════════════════════════════════════════════════
// GLOBAL METRICS
// ═══════════════════════════════════════════════════════════════════

/// Global metrics — all atomic, all lock-free.
pub struct Metrics {
    // Sharded Counters (Hot path)
    pub requests_total: ShardedCounter,
    pub requests_2xx: ShardedCounter,
    pub requests_4xx: ShardedCounter,
    pub requests_5xx: ShardedCounter,
    pub waf_denied: ShardedCounter,
    /// WAF "would block" simulations: route was in `waf_shadow=true` mode,
    /// the WAF matched a pattern, but we let the request through anyway.
    /// Lets operators measure migration-from-nginx false-positive rate
    /// without blocking real traffic. Increments alongside a `logging::warn`.
    pub waf_shadow_would_block: ShardedCounter,
    pub rate_limited: ShardedCounter,
    /// Requests refused with 508 because their `Via` already named this process.
    pub loops_detected: ShardedCounter,
    pub cache_hits: ShardedCounter,
    pub cache_misses: ShardedCounter,
    /// Stale entries revalidated to a 304 (RFC 9111 §4.3) — served from cache
    /// without re-downloading the body. A subset of "would-have-been misses".
    pub cache_revalidations: ShardedCounter,
    /// Stale entries answered immediately under `stale-while-revalidate`.
    pub cache_swr_served: ShardedCounter,
    /// Stale entries served because the origin failed while revalidating (stale-if-error).
    pub cache_stale_if_error: ShardedCounter,
    /// Responses not stored because they exceeded the profile's `max_object_mb`
    /// (declared up front, or discovered while streaming), or carried more origin headers
    /// than an entry keeps (`cache::MAX_STORED_HEADER_BYTES`).
    pub cache_too_large: ShardedCounter,
    /// Cache fills given up because the upstream sent no body for `request_timeout_ms`: the
    /// response was not stored and the requests waiting on the fill fetched for themselves.
    pub cache_fill_stalled: ShardedCounter,
    /// Cache entries dropped because an unsafe request (POST/PUT/PATCH/DELETE)
    /// succeeded on their URI (RFC 9111 §4.4).
    pub cache_invalidations: ShardedCounter,
    /// Background refreshes that completed and updated the entry.
    pub cache_swr_refreshes: ShardedCounter,
    /// Background refreshes that ended without updating the entry (origin error,
    /// timeout, non-cacheable or non-200 answer).
    pub cache_swr_refresh_failures: ShardedCounter,
    /// Stale entries served without starting a refresh because the global cap on
    /// concurrent background refreshes was reached.
    pub cache_swr_refresh_skipped: ShardedCounter,
    /// Responses that were storable but refused because of their `Vary` (too many
    /// variants for the key, the rule index full, or an overlong varied value).
    pub cache_vary_uncached: ShardedCounter,
    pub cache_tag_uncached: ShardedCounter,

    // Global Counters (Cold Path or connection-level)
    pub websocket_upgrades: AtomicU64,
    pub connections_total: AtomicU64,
    pub tls_handshake_errors: AtomicU64,
    /// JA4 client fingerprints observed (#27, in `shadow` or `allowlist` mode):
    /// matched an allowlist entry (`known`) vs not (`unknown`). In `allowlist`
    /// mode an unknown may then be rejected — see `tls_fp_rejected`.
    pub tls_fp_known: AtomicU64,
    pub tls_fp_unknown: AtomicU64,
    /// Connections closed before the TLS handshake by the JA4 allowlist gate
    /// (#27): an unknown fingerprint under `on_unknown = drop`, or an
    /// unfingerprintable ClientHello under `on_unfingerprintable = drop`.
    pub tls_fp_rejected: AtomicU64,
    /// Rejections served by the ban fast path (#27 commit 4): the fingerprint
    /// was already on the ban set, so the connection was dropped with a single
    /// map lookup and a debug-level log. Also counted in `tls_fp_rejected`.
    pub tls_fp_banned_hits: AtomicU64,
    /// Connections over an allowlist entry's `rate_limit_cps` (#27 commit 4).
    /// Dropped pre-handshake in `allowlist` mode (also counted in
    /// `tls_fp_rejected`); in `shadow` mode counted here but never blocked.
    pub tls_fp_rate_limited: AtomicU64,
    /// Requests outside an allowlisted fingerprint's `allowed_routes` (#27
    /// follow-up): 403 in `allowlist` mode, counted-only in `shadow`.
    pub tls_fp_route_denied: AtomicU64,
    /// Requests whose `User-Agent` claims a browser and that carried a JA4, so the
    /// JA4 / User-Agent check (#720) could compare them.
    pub tls_fp_ua_checked: AtomicU64,
    /// Of those, the ones whose JA4 is a fingerprint named as a non-browser tool:
    /// 403 in `enforce`, counted only in `shadow`.
    pub tls_fp_ua_mismatch: AtomicU64,
    /// Requests claiming a browser that carried no JA4 (HTTP/3, an unfingerprintable
    /// hello): never a mismatch, counted so the blind spot is visible.
    pub tls_fp_ua_no_ja4: AtomicU64,
    /// Connections closed at accept because the source IP was already at
    /// its `max_connections_per_ip` concurrent cap (anti-DDoS lever).
    pub connections_rejected_per_ip: AtomicU64,
    /// Connections closed at accept because the source IP exceeded its new-handshake
    /// rate limit (`max_handshakes_per_ip_per_sec`, #718), before the TLS handshake.
    pub connections_rejected_handshake_rate: AtomicU64,
    /// Connections shed at accept because the GLOBAL connection semaphore
    /// (the per-node ceiling, see `compute_conn_limit`) was exhausted. Lets an
    /// operator alert on node-saturation shedding directly instead of inferring
    /// it from `active_connections` approaching the limit.
    pub connections_rejected_global: AtomicU64,
    /// Requests that failed against one upstream and were retried on another
    /// (the eager HA failover in `proxy::proxy_pass`). Rate > 0 with no upstream
    /// marked down means members are flapping.
    pub upstream_failovers_total: AtomicU64,
    /// TCP connections established to upstreams (all of them; see `proxy::CountingConnector`).
    pub upstream_connections_opened: AtomicU64,
    /// Upstream responses cut off after their headers: the upstream closed its TLS session
    /// without a `close_notify` (`tls_truncated`), or the body failed some other way (`other`).
    pub upstream_body_errors_tls_truncated: AtomicU64,
    pub upstream_body_errors_other: AtomicU64,
    /// Requests denied (403) by tag-driven enforcement because the origin
    /// class is on the `[sovereign.enforce] deny` list (#150).
    pub enforcement_denied_class: AtomicU64,
    /// Requests denied (403) by tag-driven enforcement because the AIMP
    /// mesh reputation score exceeded `mesh_score_deny_above` (#150).
    pub enforcement_denied_mesh_score: AtomicU64,
    /// L7 tarpit (#151), `[sovereign.enforce.tarpit]`. Connections currently
    /// held before their enforcement `403` (gauge).
    pub tarpit_active: AtomicU64,
    /// Total requests ever held by the tarpit (counter).
    pub tarpit_total: AtomicU64,
    /// Flagged requests shed straight to a `403` because the tarpit was at
    /// its `max_concurrent` ceiling (counter).
    pub tarpit_shed_total: AtomicU64,
    /// Cumulative wall-clock the tarpit held connections, milliseconds
    /// (counter). With `tarpit_total` it gives the mean hold.
    pub tarpit_held_ms_total: AtomicU64,

    // ── Mesh observability (issue #69) ──────────────────────────────
    // Always-on counters (zero on builds without `--features
    // sovereign-aimp`, so operators can grep for the same metric name
    // regardless of which build their distro produced).
    /// Successful local emits — bumped in `aimp_cp::publish_block`.
    pub mesh_claims_emitted: AtomicU64,
    /// LOCAL blocks that could NOT be gossiped because the publish queue was
    /// full or the control plane was not bootstrapped (back-pressure drop).
    /// Send-side counterpart to the receive-side `mesh_claims_dropped_*`; the
    /// local block still took effect, only its fleet-wide propagation was lost.
    pub mesh_claims_dropped_publish: AtomicU64,
    /// Inbound envelopes that *passed* the merge policy gates.
    pub mesh_claims_received: AtomicU64,
    /// Inbound envelopes rejected on signature verification.
    pub mesh_claims_dropped_signature: AtomicU64,
    /// Inbound envelopes rejected as duplicates (seen-sig replay filter).
    pub mesh_claims_dropped_replay: AtomicU64,
    /// Inbound envelopes rejected for other reasons (ts skew,
    /// malformed, revocation by non-original source). Generic bucket
    /// — `cargo run --release -- doctor` exposes a finer split.
    pub mesh_claims_dropped_other: AtomicU64,
    /// Inbound envelopes dropped by the per-source rate-cap (#71). A
    /// flooding source trips this before signature verification.
    pub mesh_claims_dropped_rate: AtomicU64,
    /// Dispatcher hits that found a mesh score for the client IP.
    pub mesh_score_lookups: AtomicU64,
    /// Tokens accepted although they expire more than 24 h from now: the profile sets
    /// `max_token_lifetime_secs` to `0` or to a cap above 24 h (#553).
    pub auth_long_lived_tokens: AtomicU64,
    /// HTTP/2 connections closed for sending more control frames in a second than
    /// `h2_control_frames_per_sec` allows (#475)...
    pub h2_flood_closed_control: AtomicU64,
    /// ... and for more `WINDOW_UPDATE`s than the response bytes they were sent account for.
    pub h2_flood_closed_window_update: AtomicU64,
    /// The most control frames any one HTTP/2 connection sent in one second since start:
    /// what to look at before choosing `h2_control_frames_per_sec`.
    pub h2_control_frames_peak: AtomicU64,
    /// HTTP/2 and HTTP/3 streams reset, and HTTP/1.1 connections closed, because their response
    /// waited `send_stall_secs` for a client that took nothing of it.
    pub streams_stalled: AtomicU64,
    /// Static `GET`s that found their client address's share of the static-response budget,
    /// or the budget, spent, and waited for it (`static_budget`).
    pub static_budget_waited: AtomicU64,
    /// ... of which were answered `503` because none came free within the wait.
    pub static_budget_refused: AtomicU64,
    /// Total bytes received on the gossip socket (decoded or not).
    pub mesh_gossip_bytes_in: AtomicU64,
    /// Errors reading the gossip socket (the receiver backs off between them).
    pub mesh_recv_errors: AtomicU64,
    /// Total bytes sent on the gossip socket.
    pub mesh_gossip_bytes_out: AtomicU64,

    // ACME (issue #59) — certificate lifecycle observability.
    /// Certificates successfully issued or renewed via the ACME flow.
    pub acme_renewals_total: AtomicU64,
    /// ACME renewal attempts that failed (any stage: account, order,
    /// challenge, finalize, write).
    pub acme_renewal_failures_total: AtomicU64,
    /// Total iterations of the ACME renewal background loop (monotonic
    /// counter). Advances on every 12h wake-up, *including* the common
    /// no-op case where the cert is still fresh — unlike the renewal
    /// counters, which only move on an actual attempt. `rate() == 0`
    /// over more than one interval means the loop is dead.
    pub acme_loop_checks_total: AtomicU64,
    /// Unix timestamp (seconds) of the last ACME loop wake-up (gauge, a
    /// liveness heartbeat). A stopped loop leaves this frozen, so
    /// `time() - zion_acme_loop_last_check_timestamp_seconds` exceeding
    /// the ~12h check interval distinguishes a dead loop from the normal
    /// months-long idle steady state (the cert-silently-expires gap). 0
    /// until the first wake-up.
    pub acme_loop_last_check_timestamp_seconds: AtomicU64,
    /// Rounds of the active health checker (monotonic counter; at least one per second
    /// while it runs). `rate() == 0` means it is dead, and then nothing marks a failed
    /// upstream down or a recovered one up again.
    pub health_probe_rounds_total: AtomicU64,
    /// Unix time of the health checker's last round (gauge, a liveness heartbeat; 0 until
    /// the first). Alert when `time() - this` exceeds a few seconds.
    pub health_probe_last_round_timestamp_seconds: AtomicU64,

    // Gauges
    pub active_connections: AtomicI64,
    /// Entries in the shared response cache, sampled when `/metrics` is rendered. Compare it
    /// with the profiles' `max_entries`: it is what showed (too late) that the cap was not
    /// holding under concurrent inserts (#481).
    /// Cache hits answered from the shared store, a worker's own L1 copy being absent or
    /// no longer valid. `cache_hits` minus this is what the L1 tier served.
    pub cache_shared_hits: AtomicU64,
    pub cache_entries: AtomicU64,
    /// What the response cache holds, in bytes (keys, bodies and a fixed cost per entry).
    pub cache_bytes: AtomicU64,
    /// Responses not stored because no room could be made for them within
    /// `cache_max_memory_mb` (or they are larger than it).
    pub cache_budget_skipped: AtomicU64,

    // ── Runtime resource gauges (process self-introspection) ─────────
    // Sampled from `/proc/self` once per `/metrics` scrape (and per JSON
    // snapshot) — never on the hot connection path. Linux-only; both
    // stay 0 on other platforms. The point is leak detection *without a
    // restart*: a steadily climbing RSS or fd count under flat traffic
    // is exactly the "silent 1 MB / 1000-connection leak" signal an
    // operator needs to see live on a dashboard.
    /// Resident set size of this process, in bytes (`/proc/self/status`
    /// `VmRSS`). 0 on non-Linux platforms.
    pub process_resident_memory_bytes: AtomicU64,
    /// Open file descriptors held by this process (`/proc/self/fd`
    /// entry count). 0 on non-Linux platforms.
    pub process_open_fds: AtomicU64,

    // Histograms
    pub request_duration: LatencyHistogram,
    pub upstream_duration: LatencyHistogram,
    pub tls_handshake_duration: LatencyHistogram,

    // Caching for Prometheus Output — single ArcSwap for atomicity.
    // Stores (timestamp_secs, rendered_bytes) as one atomic unit to prevent
    // readers seeing a fresh timestamp with a stale buffer.
    /// Cached exposition: (wall-clock second, classic 0.0.4, OpenMetrics).
    pub cached_render: arc_swap::ArcSwap<(u64, bytes::Bytes, bytes::Bytes)>,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            requests_total: ShardedCounter::new(),
            requests_2xx: ShardedCounter::new(),
            requests_4xx: ShardedCounter::new(),
            requests_5xx: ShardedCounter::new(),
            waf_denied: ShardedCounter::new(),
            waf_shadow_would_block: ShardedCounter::new(),
            rate_limited: ShardedCounter::new(),
            loops_detected: ShardedCounter::new(),
            cache_hits: ShardedCounter::new(),
            cache_misses: ShardedCounter::new(),
            cache_revalidations: ShardedCounter::new(),
            cache_swr_served: ShardedCounter::new(),
            cache_stale_if_error: ShardedCounter::new(),
            cache_too_large: ShardedCounter::new(),
            cache_fill_stalled: ShardedCounter::new(),
            cache_invalidations: ShardedCounter::new(),
            cache_swr_refreshes: ShardedCounter::new(),
            cache_swr_refresh_failures: ShardedCounter::new(),
            cache_swr_refresh_skipped: ShardedCounter::new(),
            cache_vary_uncached: ShardedCounter::new(),
            cache_tag_uncached: ShardedCounter::new(),
            websocket_upgrades: AtomicU64::new(0),
            connections_total: AtomicU64::new(0),
            tls_handshake_errors: AtomicU64::new(0),
            tls_fp_known: AtomicU64::new(0),
            tls_fp_unknown: AtomicU64::new(0),
            tls_fp_rejected: AtomicU64::new(0),
            tls_fp_banned_hits: AtomicU64::new(0),
            tls_fp_rate_limited: AtomicU64::new(0),
            tls_fp_route_denied: AtomicU64::new(0),
            tls_fp_ua_checked: AtomicU64::new(0),
            tls_fp_ua_mismatch: AtomicU64::new(0),
            tls_fp_ua_no_ja4: AtomicU64::new(0),
            connections_rejected_per_ip: AtomicU64::new(0),
            connections_rejected_handshake_rate: AtomicU64::new(0),
            connections_rejected_global: AtomicU64::new(0),
            upstream_failovers_total: AtomicU64::new(0),
            upstream_connections_opened: AtomicU64::new(0),
            upstream_body_errors_tls_truncated: AtomicU64::new(0),
            upstream_body_errors_other: AtomicU64::new(0),
            enforcement_denied_class: AtomicU64::new(0),
            enforcement_denied_mesh_score: AtomicU64::new(0),
            tarpit_active: AtomicU64::new(0),
            tarpit_total: AtomicU64::new(0),
            tarpit_shed_total: AtomicU64::new(0),
            tarpit_held_ms_total: AtomicU64::new(0),
            mesh_claims_emitted: AtomicU64::new(0),
            mesh_claims_received: AtomicU64::new(0),
            mesh_claims_dropped_publish: AtomicU64::new(0),
            mesh_claims_dropped_signature: AtomicU64::new(0),
            mesh_claims_dropped_replay: AtomicU64::new(0),
            mesh_claims_dropped_other: AtomicU64::new(0),
            mesh_claims_dropped_rate: AtomicU64::new(0),
            mesh_score_lookups: AtomicU64::new(0),
            auth_long_lived_tokens: AtomicU64::new(0),
            h2_flood_closed_control: AtomicU64::new(0),
            h2_flood_closed_window_update: AtomicU64::new(0),
            h2_control_frames_peak: AtomicU64::new(0),
            streams_stalled: AtomicU64::new(0),
            static_budget_waited: AtomicU64::new(0),
            static_budget_refused: AtomicU64::new(0),
            mesh_gossip_bytes_in: AtomicU64::new(0),
            mesh_recv_errors: AtomicU64::new(0),
            mesh_gossip_bytes_out: AtomicU64::new(0),
            acme_renewals_total: AtomicU64::new(0),
            acme_renewal_failures_total: AtomicU64::new(0),
            acme_loop_checks_total: AtomicU64::new(0),
            acme_loop_last_check_timestamp_seconds: AtomicU64::new(0),
            health_probe_rounds_total: AtomicU64::new(0),
            health_probe_last_round_timestamp_seconds: AtomicU64::new(0),
            active_connections: AtomicI64::new(0),
            cache_shared_hits: AtomicU64::new(0),
            cache_entries: AtomicU64::new(0),
            cache_bytes: AtomicU64::new(0),
            cache_budget_skipped: AtomicU64::new(0),
            process_resident_memory_bytes: AtomicU64::new(0),
            process_open_fds: AtomicU64::new(0),
            request_duration: LatencyHistogram::new(),
            upstream_duration: LatencyHistogram::new(),
            tls_handshake_duration: LatencyHistogram::new(),
            cached_render: arc_swap::ArcSwap::from_pointee((
                0u64,
                bytes::Bytes::new(),
                bytes::Bytes::new(),
            )),
        }
    }

    /// Record a completed request by status code class.
    #[inline]
    pub fn record_status(&self, status: u16) {
        self.requests_total.fetch_add(1, Relaxed);
        match status {
            200..=299 => {
                self.requests_2xx.fetch_add(1, Relaxed);
            }
            400..=499 => {
                self.requests_4xx.fetch_add(1, Relaxed);
            }
            500..=599 => {
                self.requests_5xx.fetch_add(1, Relaxed);
            }
            _ => {}
        }
    }

    /// Refresh the process-level resource gauges from `/proc/self`.
    ///
    /// Cheap and lock-free: one `read_to_string` of the small
    /// `/proc/self/status` file plus a `read_dir` count of
    /// `/proc/self/fd`. Called once per `/metrics` scrape and per JSON
    /// snapshot — never on the hot connection path, so the two reads add
    /// no per-request cost. No-op (gauges stay 0) on non-Linux platforms,
    /// where `/proc` does not exist.
    #[cfg(target_os = "linux")]
    pub fn sample_resource_gauges(&self) {
        // `/proc/self/status` exposes `VmRSS:\t<N> kB` — the resident set
        // size directly in kibibytes.
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            if let Some(kib) = status
                .lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|n| n.parse::<u64>().ok())
            {
                self.process_resident_memory_bytes
                    .store(kib.saturating_mul(1024), Relaxed);
            }
        }
        // `/proc/self/fd` has one entry per open descriptor. `read_dir`
        // itself opens one transient fd that is counted here and released
        // when the iterator drops, so the value carries a constant +1 —
        // harmless for the leak-slope signal we care about.
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            self.process_open_fds.store(entries.count() as u64, Relaxed);
        }
    }

    /// Non-Linux fallback: `/proc` is Linux-specific, so the gauges stay
    /// at 0. Kept as a method (rather than `cfg`-erasing the call sites)
    /// so the render and snapshot paths compile unchanged everywhere.
    #[cfg(not(target_os = "linux"))]
    pub fn sample_resource_gauges(&self) {}

    /// Render Prometheus text exposition format. Lock-free cached.
    /// Render the metrics exposition. `openmetrics` selects the OpenMetrics
    /// variant (histogram exemplars + a `# EOF` terminator) for scrapers that
    /// sent `Accept: application/openmetrics-text`; otherwise the classic
    /// Prometheus 0.0.4 variant — no exemplars, since they are an
    /// OpenMetrics-only construct and a classic parser rejects the trailing
    /// `# {...}` (which made /metrics unscrapeable by a standard Prometheus).
    /// Both variants are cached per wall-clock second.
    pub fn render(&self, openmetrics: bool) -> bytes::Bytes {
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Lock-free cache check: one atomic load of (ts, classic, openmetrics).
        let cached = self.cached_render.load_full();
        if cached.0 == now_sec {
            return if openmetrics {
                cached.2.clone()
            } else {
                cached.1.clone()
            };
        }

        // Cache miss (at most once per wall-clock second): refresh the
        // process-resource gauges once, then render both variants. The
        // 1-second cache is what throttles the two `/proc/self` reads.
        self.sample_resource_gauges();
        let classic = self.render_body(false);
        let openmetrics_body = self.render_body(true);
        self.cached_render.store(std::sync::Arc::new((
            now_sec,
            classic.clone(),
            openmetrics_body.clone(),
        )));
        if openmetrics {
            openmetrics_body
        } else {
            classic
        }
    }

    /// `render` plus one `zion_upstream_up{upstream="..."}` series per configured
    /// upstream, read live from the health map (never cached: a flip must show on
    /// the next scrape, and the series count is bounded by the config). For
    /// OpenMetrics the `# EOF` terminator has to stay last, so it is re-attached
    /// after the extra series.
    pub fn render_with_upstreams(
        &self,
        openmetrics: bool,
        health: &crate::health::HealthMap,
    ) -> bytes::Bytes {
        let base = self.render(openmetrics);
        if health.is_empty() {
            return base;
        }
        let mut rows: Vec<(&String, bool)> = health
            .iter()
            .map(|(url, h)| (url, h.healthy.load(Relaxed)))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(b.0));

        let mut extra = String::with_capacity(96 + rows.len() * 64);
        extra.push_str(
            "# HELP zion_upstream_up 1 if the active health probe considers the upstream up, 0 if it is marked down (503 until it recovers). Passive ejection of a pool member is zion_upstream_ejected.\n# TYPE zion_upstream_up gauge\n",
        );
        for (url, up) in rows {
            extra.push_str("zion_upstream_up{upstream=\"");
            extra.push_str(&escape_label(&redact_userinfo(url)));
            extra.push_str("\"} ");
            extra.push(if up { '1' } else { '0' });
            extra.push('\n');
        }

        // Circuit breaker state, for the upstreams that have one.
        let mut breakers: Vec<(&String, &crate::breaker::Breaker)> = health
            .iter()
            .filter(|(_, h)| h.breaker.is_configured())
            .map(|(u, h)| (u, &h.breaker))
            .collect();
        breakers.sort_by(|a, b| a.0.cmp(b.0));
        if !breakers.is_empty() {
            type Read = fn(&crate::breaker::Breaker) -> u64;
            let series: [(&str, &str, &str, Read); 3] = [
                (
                    "zion_upstream_circuit_open",
                    "1 while the upstream's circuit breaker is open or half-open (requests are rejected with 503).",
                    "gauge",
                    |b| u64::from(b.is_open()),
                ),
                (
                    "zion_upstream_circuit_trips_total",
                    "Times the upstream's circuit breaker opened.",
                    "counter",
                    crate::breaker::Breaker::trips,
                ),
                (
                    "zion_upstream_circuit_rejected_total",
                    "Requests rejected because the upstream's circuit was open.",
                    "counter",
                    crate::breaker::Breaker::rejected,
                ),
            ];
            for (name, help, kind, read) in series {
                extra.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
                for (url, b) in &breakers {
                    extra.push_str(&format!(
                        "{name}{{upstream=\"{}\"}} {}\n",
                        escape_label(&redact_userinfo(url)),
                        read(b)
                    ));
                }
            }
        }

        // Pool members: live load, measured latency, passive ejection.
        let mut members: Vec<(&String, &crate::pool::MemberStats)> = health
            .iter()
            .filter(|(_, h)| h.pool.is_pool_member())
            .map(|(u, h)| (u, &h.pool))
            .collect();
        members.sort_by(|a, b| a.0.cmp(b.0));
        if !members.is_empty() {
            let now = crate::breaker::now_ms();
            type Read = Box<dyn Fn(&crate::pool::MemberStats) -> String>;
            let series: [(&str, &str, &str, Read); 4] = [
                (
                    "zion_upstream_inflight",
                    "Requests currently waiting for a response from this pool member.",
                    "gauge",
                    Box::new(|s| s.inflight().to_string()),
                ),
                (
                    "zion_upstream_peak_ewma_seconds",
                    "Peak-EWMA of this pool member's time to response headers, measured on real requests, faded by the time since its last sample (0 = no current estimate: never sampled, faded away, or reset by an ejection).",
                    "gauge",
                    Box::new(|s| format!("{:.6}", s.ewma_us(crate::breaker::now_ms()) as f64 / 1_000_000.0)),
                ),
                (
                    "zion_upstream_ejected",
                    "1 while this pool member is ejected by outlier detection.",
                    "gauge",
                    Box::new(move |s| u64::from(s.is_ejected(now)).to_string()),
                ),
                (
                    "zion_upstream_ejections_total",
                    "Times this pool member was ejected by outlier detection.",
                    "counter",
                    Box::new(|s| s.ejections().to_string()),
                ),
            ];
            for (name, help, kind, read) in series {
                extra.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {kind}\n"));
                for (url, s) in &members {
                    extra.push_str(&format!(
                        "{name}{{upstream=\"{}\"}} {}\n",
                        escape_label(&redact_userinfo(url)),
                        read(s)
                    ));
                }
            }
        }

        let text: &[u8] = base.as_ref();
        let (head, tail): (&[u8], &[u8]) = match text.strip_suffix(b"# EOF\n") {
            Some(h) if openmetrics => (h, b"# EOF\n"),
            _ => (text, b""),
        };
        let mut out = bytes::BytesMut::with_capacity(head.len() + extra.len() + tail.len());
        out.extend_from_slice(head);
        out.extend_from_slice(extra.as_bytes());
        out.extend_from_slice(tail);
        out.freeze()
    }

    /// Build one exposition variant into a fresh buffer. See [`Metrics::render`].
    fn render_body(&self, openmetrics: bool) -> bytes::Bytes {
        // Preallocate estimated capacity to avoid reallocations
        let mut out = bytes::BytesMut::with_capacity(4096);
        let mut itoa_buf = itoa::Buffer::new();

        // Build-info gauge (constant 1) carrying the version as a label — the
        // standard Prometheus `*_build_info` convention. Lets a scraper join
        // any zion series to its version and alert on version skew; the crate's
        // own e2e harness queries this series. `CARGO_PKG_VERSION` is a
        // compile-time literal with no label-unsafe characters.
        out.extend_from_slice(
            b"# HELP zion_build_info Build metadata (constant 1; see the labels).\n\
                                # TYPE zion_build_info gauge\n\
                                zion_build_info{version=\"",
        );
        out.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
        // git sha + commit date stamped by build.rs; label values are safe
        // (hex sha / ISO date / the literal "unknown"). `option_env!` (not
        // `env!`) so the binary compiles even when build.rs did not run (e.g. a
        // Docker context without build.rs) — it degrades to "unknown".
        out.extend_from_slice(b"\",commit=\"");
        out.extend_from_slice(option_env!("ZION_GIT_SHA").unwrap_or("unknown").as_bytes());
        out.extend_from_slice(b"\",commit_date=\"");
        out.extend_from_slice(
            option_env!("ZION_COMMIT_DATE")
                .unwrap_or("unknown")
                .as_bytes(),
        );
        out.extend_from_slice(b"\"} 1\n");

        out.extend_from_slice(
            b"# HELP zion_requests_total Total HTTP requests processed.\n\
                                # TYPE zion_requests_total counter\n\
                                zion_requests_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.requests_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        // Hot-reload generation. Bumped on every successful zion.toml
        // reload; lets dashboards alert on "no recent reload" or detect
        // unexpected reload storms.
        out.extend_from_slice(
            b"# HELP zion_config_generation Successful zion.toml hot-reloads since process start.\n\
                                # TYPE zion_config_generation counter\n\
                                zion_config_generation ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(crate::reload::current_generation())
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");
        // A rejected or panicked reload leaves the old snapshot serving and never
        // moves the generation above; count them so a bad zion.toml is visible.
        out.extend_from_slice(
            b"# HELP zion_config_reload_failures_total Config reloads rejected (parse/validation/rebuild error, TLS path change) or that panicked; the previous config keeps serving.\n\
                                # TYPE zion_config_reload_failures_total counter\n\
                                zion_config_reload_failures_total ",
        );
        out.extend_from_slice(itoa_buf.format(crate::reload::reload_failures()).as_bytes());
        out.extend_from_slice(
            b"\n# HELP zion_config_last_reload_success_timestamp_seconds Unix time of the last successful config reload (0 until the first).\n\
                                # TYPE zion_config_last_reload_success_timestamp_seconds gauge\n\
                                zion_config_last_reload_success_timestamp_seconds ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(crate::reload::last_reload_success_timestamp())
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_requests_by_status Requests by status class.\n\
                                # TYPE zion_requests_by_status counter\n\
                                zion_requests_by_status{class=\"2xx\"} ",
        );
        out.extend_from_slice(itoa_buf.format(self.requests_2xx.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\nzion_requests_by_status{class=\"4xx\"} ");
        out.extend_from_slice(itoa_buf.format(self.requests_4xx.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\nzion_requests_by_status{class=\"5xx\"} ");
        out.extend_from_slice(itoa_buf.format(self.requests_5xx.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_waf_denied Requests denied by WAF.\n\
                                # TYPE zion_waf_denied counter\n\
                                zion_waf_denied ",
        );
        out.extend_from_slice(itoa_buf.format(self.waf_denied.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_waf_shadow_would_block Requests the WAF would have denied if shadow mode were off.\n\
                                # TYPE zion_waf_shadow_would_block counter\n\
                                zion_waf_shadow_would_block ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.waf_shadow_would_block.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            format!(
                "# HELP zion_loops_detected Requests refused with 508 because their Via already named this process.\n# TYPE zion_loops_detected counter\nzion_loops_detected {}\n",
                self.loops_detected.load(Relaxed)
            )
            .as_bytes(),
        );
        out.extend_from_slice(
            b"# HELP zion_rate_limited Requests denied by rate limiter.\n\
                                # TYPE zion_rate_limited counter\n\
                                zion_rate_limited ",
        );
        out.extend_from_slice(itoa_buf.format(self.rate_limited.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_cache_hits Cache hits (served from RAM).\n\
                                # TYPE zion_cache_hits counter\n\
                                zion_cache_hits ",
        );
        out.extend_from_slice(itoa_buf.format(self.cache_hits.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_cache_misses Cache misses (fetched from upstream).\n\
                                # TYPE zion_cache_misses counter\n\
                                zion_cache_misses ",
        );
        out.extend_from_slice(itoa_buf.format(self.cache_misses.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        for (name, help, ctr) in [
            (
                "zion_cache_invalidations",
                "Cache entries dropped because a successful unsafe request (POST/PUT/PATCH/DELETE) changed their URI (RFC 9111 section 4.4).",
                &self.cache_invalidations,
            ),
            (
                "zion_cache_too_large",
                "Responses not stored because they exceeded the cache profile's max_object_mb, or carried more origin headers than a cache entry keeps (32 KiB); 304 updates over that bound count too.",
                &self.cache_too_large,
            ),
            (
                "zion_cache_fill_stalled",
                "Cache fills given up because the upstream sent no body for request_timeout_ms; the waiting requests fetched for themselves.",
                &self.cache_fill_stalled,
            ),
            (
                "zion_cache_stale_if_error",
                "Stale entries served because the origin failed while revalidating (stale-if-error).",
                &self.cache_stale_if_error,
            ),
            (
                "zion_cache_swr_served",
                "Stale entries answered immediately under stale-while-revalidate.",
                &self.cache_swr_served,
            ),
            (
                "zion_cache_swr_refreshes",
                "Background stale-while-revalidate refreshes that updated the entry.",
                &self.cache_swr_refreshes,
            ),
            (
                "zion_cache_swr_refresh_failures",
                "Background refreshes that ended without updating the entry (origin error, timeout, non-cacheable or non-200).",
                &self.cache_swr_refresh_failures,
            ),
            (
                "zion_cache_swr_refresh_skipped",
                "Stale entries served without a refresh because the concurrent-refresh cap was reached.",
                &self.cache_swr_refresh_skipped,
            ),
            (
                "zion_cache_vary_uncached",
                "Storable responses not stored because of their Vary (variant cap, rule index full, overlong varied value).",
                &self.cache_vary_uncached,
            ),
            (
                "zion_cache_tag_uncached",
                "Responses not stored because their Surrogate-Key tags could not be tracked (too many, too long, invalid, or the tag index is full).",
                &self.cache_tag_uncached,
            ),
        ] {
            out.extend_from_slice(format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} ").as_bytes());
            out.extend_from_slice(itoa_buf.format(ctr.load(Relaxed)).as_bytes());
            out.extend_from_slice(b"\n");
        }

        out.extend_from_slice(
            b"# HELP zion_cache_revalidations Stale entries revalidated to a 304 (served from cache, body not re-downloaded).\n\
                                # TYPE zion_cache_revalidations counter\n\
                                zion_cache_revalidations ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.cache_revalidations.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_cache_entries Responses held in the shared response cache (all profiles; each is capped by its max_entries).\n\
                                # TYPE zion_cache_entries gauge\n\
                                zion_cache_entries ",
        );
        out.extend_from_slice(itoa_buf.format(self.cache_entries.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_cache_shared_hits_total Cache hits answered from the shared store; zion_cache_hits minus this were answered from a worker thread's own copy.\n\
                                # TYPE zion_cache_shared_hits_total counter\n\
                                zion_cache_shared_hits_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.cache_shared_hits.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_cache_bytes Memory held by the shared response cache: keys, bodies and a fixed cost per entry (bounded by cache_max_memory_mb).\n\
                                # TYPE zion_cache_bytes gauge\n\
                                zion_cache_bytes ",
        );
        out.extend_from_slice(itoa_buf.format(self.cache_bytes.load(Relaxed)).as_bytes());
        out.extend_from_slice(
            b"\n# HELP zion_cache_budget_skipped_total Responses not stored because no room could be made within cache_max_memory_mb.\n\
                                # TYPE zion_cache_budget_skipped_total counter\n\
                                zion_cache_budget_skipped_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.cache_budget_skipped.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_websocket_upgrades WebSocket upgrades completed.\n\
                                # TYPE zion_websocket_upgrades counter\n\
                                zion_websocket_upgrades ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.websocket_upgrades.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_connections_total Total TLS connections accepted.\n\
                                # TYPE zion_connections_total counter\n\
                                zion_connections_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.connections_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_known JA4 fingerprints matching an allowlist entry (shadow or allowlist mode).\n\
                                # TYPE zion_tls_fp_known counter\n\
                                zion_tls_fp_known ",
        );
        out.extend_from_slice(itoa_buf.format(self.tls_fp_known.load(Relaxed)).as_bytes());
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_unknown JA4 fingerprints not on the allowlist (shadow or allowlist mode).\n\
                                # TYPE zion_tls_fp_unknown counter\n\
                                zion_tls_fp_unknown ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_unknown.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_rejected Connections closed before the handshake by the JA4 allowlist gate.\n\
                                # TYPE zion_tls_fp_rejected counter\n\
                                zion_tls_fp_rejected ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_rejected.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_banned_hits Rejections served by the JA4 ban fast path (already-banned fingerprint).\n\
                                # TYPE zion_tls_fp_banned_hits counter\n\
                                zion_tls_fp_banned_hits ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_banned_hits.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_rate_limited Connections over a per-fingerprint rate_limit_cps (dropped in allowlist mode, observed in shadow).\n\
                                # TYPE zion_tls_fp_rate_limited counter\n\
                                zion_tls_fp_rate_limited ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_rate_limited.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_route_denied Requests outside an allowlisted fingerprint's allowed_routes (403 in allowlist mode, observed in shadow).\n\
                                # TYPE zion_tls_fp_route_denied counter\n\
                                zion_tls_fp_route_denied ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_route_denied.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_ua_checked Requests claiming a browser User-Agent that carried a JA4, compared by the JA4 and User-Agent check.\n\
                                # TYPE zion_tls_fp_ua_checked counter\n\
                                zion_tls_fp_ua_checked ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_ua_checked.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_ua_mismatch Requests claiming a browser whose JA4 is a named non-browser tool (403 in enforce, observed in shadow).\n\
                                # TYPE zion_tls_fp_ua_mismatch counter\n\
                                zion_tls_fp_ua_mismatch ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_ua_mismatch.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_fp_ua_no_ja4 Requests claiming a browser that carried no JA4 (HTTP/3, unfingerprintable hello); never a mismatch.\n\
                                # TYPE zion_tls_fp_ua_no_ja4 counter\n\
                                zion_tls_fp_ua_no_ja4 ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_fp_ua_no_ja4.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_handshake_errors Failed TLS handshakes.\n\
                                # TYPE zion_tls_handshake_errors counter\n\
                                zion_tls_handshake_errors ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tls_handshake_errors.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_tls_reload_failures Certificate reloads that failed (file watcher, pre-warm, ACME renewal); the previous certificate kept serving.\n\
                                # TYPE zion_tls_reload_failures counter\n\
                                zion_tls_reload_failures ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(crate::tls::RELOAD_FAILURES.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_tls_cert_expiry_timestamp_seconds Unix time the served default certificate expires (notAfter); 0 until known. Alert on this minus time().\n\
                                # TYPE zion_tls_cert_expiry_timestamp_seconds gauge\n\
                                zion_tls_cert_expiry_timestamp_seconds ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(crate::tls::CERT_NOT_AFTER.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_connections_rejected_per_ip Connections closed at accept for exceeding max_connections_per_ip.\n\
                                # TYPE zion_connections_rejected_per_ip counter\n\
                                zion_connections_rejected_per_ip ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.connections_rejected_per_ip.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_connections_rejected_handshake_rate Connections closed at accept for exceeding max_handshakes_per_ip_per_sec.\n\
                                # TYPE zion_connections_rejected_handshake_rate counter\n\
                                zion_connections_rejected_handshake_rate ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.connections_rejected_handshake_rate.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_connections_rejected_global Connections shed at accept because the global connection ceiling was exhausted.\n\
                                # TYPE zion_connections_rejected_global counter\n\
                                zion_connections_rejected_global ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.connections_rejected_global.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_enforcement_denied_total Requests denied (403) by tag-driven enforcement.\n\
                                # TYPE zion_enforcement_denied_total counter\n\
                                zion_enforcement_denied_total{reason=\"class\"} ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.enforcement_denied_class.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\nzion_enforcement_denied_total{reason=\"mesh_score\"} ");
        out.extend_from_slice(
            itoa_buf
                .format(self.enforcement_denied_mesh_score.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        // L7 tarpit (#151).
        out.extend_from_slice(
            b"# HELP zion_tarpit_active Connections currently held by the L7 tarpit before their 403.\n\
                                # TYPE zion_tarpit_active gauge\n\
                                zion_tarpit_active ",
        );
        out.extend_from_slice(itoa_buf.format(self.tarpit_active.load(Relaxed)).as_bytes());
        out.extend_from_slice(
            b"\n# HELP zion_tarpit_total Total requests held by the L7 tarpit before rejection.\n\
                                # TYPE zion_tarpit_total counter\n\
                                zion_tarpit_total ",
        );
        out.extend_from_slice(itoa_buf.format(self.tarpit_total.load(Relaxed)).as_bytes());
        out.extend_from_slice(
            b"\n# HELP zion_tarpit_shed_total Flagged requests shed to an immediate 403 at the tarpit ceiling.\n\
                                # TYPE zion_tarpit_shed_total counter\n\
                                zion_tarpit_shed_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tarpit_shed_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_tarpit_held_ms_total Cumulative milliseconds connections were held by the tarpit.\n\
                                # TYPE zion_tarpit_held_ms_total counter\n\
                                zion_tarpit_held_ms_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.tarpit_held_ms_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_active_connections Currently active TLS connections.\n\
                                # TYPE zion_active_connections gauge\n\
                                zion_active_connections ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.active_connections.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        // ── Runtime resource gauges (process self-introspection) ──
        // Linux-only; render as 0 elsewhere so dashboards can `grep` the
        // same metric names regardless of the host the build runs on.
        out.extend_from_slice(
            b"# HELP zion_process_resident_memory_bytes Resident set size of the Zion process in bytes (Linux /proc/self/status VmRSS; 0 elsewhere).\n\
                                # TYPE zion_process_resident_memory_bytes gauge\n\
                                zion_process_resident_memory_bytes ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.process_resident_memory_bytes.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_process_open_fds Open file descriptors held by the Zion process (Linux /proc/self/fd; 0 elsewhere).\n\
                                # TYPE zion_process_open_fds gauge\n\
                                zion_process_open_fds ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.process_open_fds.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        // ── Mesh observability (issue #69) ──
        // Always rendered so operators can `grep zion_mesh_` regardless
        // of build features. Counters are zero on builds without
        // `--features sovereign-aimp` — same posture as the WAF
        // counters on routes that don't have a WAF profile.
        out.extend_from_slice(
            b"# HELP zion_mesh_claims_emitted_total Mesh claims published from this node.\n\
                                # TYPE zion_mesh_claims_emitted_total counter\n\
                                zion_mesh_claims_emitted_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_emitted.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_mesh_claims_dropped_publish_total Local blocks not gossiped (publish queue full / control plane down).\n\
                                # TYPE zion_mesh_claims_dropped_publish_total counter\n\
                                zion_mesh_claims_dropped_publish_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_dropped_publish.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_mesh_claims_received_total Mesh claims received and merged into local state.\n\
                                # TYPE zion_mesh_claims_received_total counter\n\
                                zion_mesh_claims_received_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_received.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_mesh_claims_dropped_total Inbound mesh envelopes rejected, by reason.\n\
                                # TYPE zion_mesh_claims_dropped_total counter\nzion_mesh_claims_dropped_total{reason=\"signature\"} ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_dropped_signature.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\nzion_mesh_claims_dropped_total{reason=\"replay\"} ");
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_dropped_replay.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\nzion_mesh_claims_dropped_total{reason=\"other\"} ");
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_dropped_other.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\nzion_mesh_claims_dropped_total{reason=\"rate\"} ");
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_claims_dropped_rate.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_auth_long_lived_tokens_total Tokens accepted with more than 24 h left: the auth profile sets max_token_lifetime_secs to 0 or to a cap above 24 h. Without the setting the default cap refuses them.\n\
                                # TYPE zion_auth_long_lived_tokens_total counter\n\
                                zion_auth_long_lived_tokens_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.auth_long_lived_tokens.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_h2_control_flood_closed_total HTTP/2 connections closed for a control-frame flood (h2_control_frames_per_sec), by what flooded.\n\
                                # TYPE zion_h2_control_flood_closed_total counter\n\
                                zion_h2_control_flood_closed_total{reason=\"control_frames\"} ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.h2_flood_closed_control.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\nzion_h2_control_flood_closed_total{reason=\"window_update\"} ");
        out.extend_from_slice(
            itoa_buf
                .format(self.h2_flood_closed_window_update.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_h2_control_frames_peak Most control frames one HTTP/2 connection sent in one second since start.\n\
                                # TYPE zion_h2_control_frames_peak gauge\n\
                                zion_h2_control_frames_peak ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.h2_control_frames_peak.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_streams_stalled_total HTTP/2 and HTTP/3 streams reset, and HTTP/1.1 connections closed, because their response waited send_stall_secs for a client that took nothing of it.\n\
                                # TYPE zion_streams_stalled_total counter\n\
                                zion_streams_stalled_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.streams_stalled.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_static_budget_waited_total Static GETs that waited for their client address's share of the static-response budget, or for the budget.\n\
                                # TYPE zion_static_budget_waited_total counter\n\
                                zion_static_budget_waited_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.static_budget_waited.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_static_budget_refused_total Static GETs answered 503 because their share of the static-response budget did not come free in time.\n\
                                # TYPE zion_static_budget_refused_total counter\n\
                                zion_static_budget_refused_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.static_budget_refused.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_mesh_score_lookups_total Dispatcher hits that found a mesh score for the client IP.\n\
                                # TYPE zion_mesh_score_lookups_total counter\n\
                                zion_mesh_score_lookups_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_score_lookups.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_mesh_recv_errors_total Errors reading the mesh gossip socket; the receiver backs off up to one second between attempts.\n\
                                # TYPE zion_mesh_recv_errors_total counter\n\
                                zion_mesh_recv_errors_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_recv_errors.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_mesh_gossip_bytes_in_total Total bytes received on the gossip socket.\n\
                                # TYPE zion_mesh_gossip_bytes_in_total counter\n\
                                zion_mesh_gossip_bytes_in_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_gossip_bytes_in.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_mesh_gossip_bytes_out_total Total bytes sent on the gossip socket.\n\
                                # TYPE zion_mesh_gossip_bytes_out_total counter\n\
                                zion_mesh_gossip_bytes_out_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.mesh_gossip_bytes_out.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_acme_renewals_total Certificates successfully issued or renewed via ACME.\n\
                                # TYPE zion_acme_renewals_total counter\n\
                                zion_acme_renewals_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.acme_renewals_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_acme_renewal_failures_total ACME renewal attempts that failed.\n\
                                # TYPE zion_acme_renewal_failures_total counter\n\
                                zion_acme_renewal_failures_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.acme_renewal_failures_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_acme_loop_checks_total ACME renewal loop iterations (advances every ~12h wake-up, including no-op checks; rate()==0 means the loop is dead).\n\
                                # TYPE zion_acme_loop_checks_total counter\n\
                                zion_acme_loop_checks_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.acme_loop_checks_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_acme_loop_last_check_timestamp_seconds Unix time of the last ACME loop wake-up (liveness heartbeat; 0 until first check). Alert when time()-this exceeds the check interval.\n\
                                # TYPE zion_acme_loop_last_check_timestamp_seconds gauge\n\
                                zion_acme_loop_last_check_timestamp_seconds ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.acme_loop_last_check_timestamp_seconds.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_health_probe_rounds_total Rounds of the active upstream health checker (at least one per second while it runs; rate()==0 means it is dead).\n\
                                # TYPE zion_health_probe_rounds_total counter\n\
                                zion_health_probe_rounds_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.health_probe_rounds_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(
            b"\n# HELP zion_health_probe_last_round_timestamp_seconds Unix time of the health checker's last round (liveness heartbeat; 0 until the first). Alert when time()-this exceeds a few seconds.\n\
                                # TYPE zion_health_probe_last_round_timestamp_seconds gauge\n\
                                zion_health_probe_last_round_timestamp_seconds ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.health_probe_last_round_timestamp_seconds.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");
        out.extend_from_slice(
            b"# HELP zion_upstream_connections_opened_total TCP connections established to upstreams (the pool, health probes and cache fetches). A rate far above the request rate to the same upstreams means connections are not being reused: each one closed leaves a local port in TIME_WAIT.\n\
                                # TYPE zion_upstream_connections_opened_total counter\n\
                                zion_upstream_connections_opened_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.upstream_connections_opened.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");
        out.extend_from_slice(
            b"# HELP zion_upstream_failovers_total Requests retried on another upstream after a transport failure (eager HA failover).\n\
                                # TYPE zion_upstream_failovers_total counter\n\
                                zion_upstream_failovers_total ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.upstream_failovers_total.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        out.extend_from_slice(
            b"# HELP zion_upstream_body_errors_total Upstream responses cut off after their headers were sent on: kind=\"tls_truncated\" is an upstream that closed its TLS session without close_notify, kind=\"other\" any other failure reading the body.\n\
                                # TYPE zion_upstream_body_errors_total counter\n\
                                zion_upstream_body_errors_total{kind=\"tls_truncated\"} ",
        );
        out.extend_from_slice(
            itoa_buf
                .format(self.upstream_body_errors_tls_truncated.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\nzion_upstream_body_errors_total{kind=\"other\"} ");
        out.extend_from_slice(
            itoa_buf
                .format(self.upstream_body_errors_other.load(Relaxed))
                .as_bytes(),
        );
        out.extend_from_slice(b"\n");

        self.request_duration.render(
            "zion_request_duration_seconds",
            "Total request duration (client -> response sent).",
            &mut out,
            openmetrics,
        );
        self.upstream_duration.render(
            "zion_upstream_duration_seconds",
            "Time spent waiting for upstream response.",
            &mut out,
            openmetrics,
        );
        self.tls_handshake_duration.render(
            "zion_tls_handshake_duration_seconds",
            "TLS handshake duration.",
            &mut out,
            openmetrics,
        );

        // Observability counters (panics, audit events, trace stats) live
        // in their own module to avoid coupling the metrics renderer to
        // tracing internals.
        crate::observability::render_counters(&mut out);
        crate::crl::render(&mut out);
        crate::tls::render_kx_groups(&mut out);
        {
            let mut chains = String::new();
            crate::tls_p256::render(&mut chains, &escape_label);
            out.extend_from_slice(chains.as_bytes());
        }
        {
            let mut bulkheads = String::new();
            crate::bulkhead::render(&mut bulkheads, &escape_label);
            out.extend_from_slice(bulkheads.as_bytes());
        }
        #[cfg(feature = "compress")]
        {
            let b = crate::compress::budget::global();
            out.extend_from_slice(
                format!(
                    "# HELP zion_compress_in_flight Responses being compressed right now (ADR-0025).\n\
                     # TYPE zion_compress_in_flight gauge\n\
                     zion_compress_in_flight {}\n\
                     # HELP zion_compress_shed_total Responses served as identity because the compression budget was full.\n\
                     # TYPE zion_compress_shed_total counter\n\
                     zion_compress_shed_total {}\n",
                    b.in_flight(),
                    b.shed()
                )
                .as_bytes(),
            );
        }
        for (name, help, val) in [
            (
                "zion_dns_lookup_failures_total",
                "Upstream DNS lookups that failed, timed out or returned no address.",
                crate::dns::LOOKUP_FAILURES.load(Relaxed),
            ),
            (
                "zion_dns_stale_served_total",
                "Upstream connections that used the last good DNS answer because the fresh lookup failed.",
                crate::dns::STALE_SERVED.load(Relaxed),
            ),
        ] {
            out.extend_from_slice(
                format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {val}\n").as_bytes(),
            );
        }

        // Sovereign per-class classification counters (Track D — replaces
        // the previous per-request `format!` call site in dispatch.rs).
        // Only rendered when the feature is compiled in.
        #[cfg(any(feature = "geo-ita", feature = "geo-eu"))]
        {
            out.extend_from_slice(
                b"# HELP zion_sovereign_classifications_total Per-class IP \
classifications since process start.\n# TYPE zion_sovereign_classifications_total counter\n",
            );
            for (label, count) in crate::sovereign::classification_counts() {
                out.extend_from_slice(b"zion_sovereign_classifications_total{class=\"");
                out.extend_from_slice(label.as_bytes());
                out.extend_from_slice(b"\"} ");
                out.extend_from_slice(itoa_buf.format(count).as_bytes());
                out.extend_from_slice(b"\n");
            }
            // The age of the compiled-in tables, as the day of their last
            // snapshot: `time() - this` is how stale the classification is.
            out.extend_from_slice(
                b"# HELP zion_sovereign_data_snapshot_timestamp_seconds Day of the last \
snapshot in each compiled-in address table, in seconds since the epoch.\n\
# TYPE zion_sovereign_data_snapshot_timestamp_seconds gauge\n",
            );
            for &(region, date) in crate::sovereign::snapshots() {
                if let Some(secs) = crate::sovereign::snapshot_epoch_secs(date) {
                    out.extend_from_slice(
                        b"zion_sovereign_data_snapshot_timestamp_seconds{region=\"",
                    );
                    out.extend_from_slice(region.as_bytes());
                    out.extend_from_slice(b"\"} ");
                    out.extend_from_slice(itoa_buf.format(secs).as_bytes());
                    out.extend_from_slice(b"\n");
                }
            }
        }

        if openmetrics {
            // OpenMetrics documents MUST end with this terminator.
            out.extend_from_slice(b"# EOF\n");
        }
        out.into()
    }
}

/// Global static metrics instance.
pub static METRICS: std::sync::LazyLock<Metrics> = std::sync::LazyLock::new(Metrics::new);

/// Process start time, captured by main() before the runtime starts.
/// Used by the JSON snapshot endpoint to expose uptime.
pub static START_INSTANT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

#[inline]
pub fn record_start() {
    let _ = START_INSTANT.get_or_init(std::time::Instant::now);
}

#[inline]
pub fn uptime_secs() -> u64 {
    START_INSTANT
        .get()
        .map(|i| i.elapsed().as_secs())
        .unwrap_or(0)
}

// ═══════════════════════════════════════════════════════════════════
// JSON SNAPSHOT (consumed by `zion top` and external tools)
// ═══════════════════════════════════════════════════════════════════

/// One row in the upstream health table — what the TUI shows per upstream.
#[derive(serde::Serialize)]
pub struct UpstreamRow<'a> {
    /// Serialized without its `user:pass@`: the snapshot is read by anything that passes
    /// the internal-network gate, and by `GET /admin/config`.
    #[serde(serialize_with = "serialize_url_without_credentials")]
    pub url: &'a str,
    pub healthy: bool,
    pub latency_us: u64,
}

fn serialize_url_without_credentials<S: serde::Serializer>(
    url: &&str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&redact_userinfo(url))
}

/// Build a JSON snapshot of the live state of Zion. Consumed by `zion top`,
/// dashboards, and any external observability tool that wants something
/// richer than the Prometheus text format.
///
/// Cost: one allocation for the output `Bytes`. Snapshot is built fresh on
/// every call (no caching) since the TUI polls at sub-second cadence and we
/// want to surface the live counter values, not a 1-second-old cached blob.
pub fn snapshot_json(
    platform: &crate::bootstrap::Platform,
    upstreams: &[UpstreamRow<'_>],
) -> bytes::Bytes {
    use serde_json::json;

    let m = &METRICS;
    // Refresh the process-resource gauges so `zion top` shows live RSS and
    // fd counts. The snapshot is already built fresh on every poll (no
    // caching), so sampling here keeps the JSON consistent with that intent.
    m.sample_resource_gauges();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let payload = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "timestamp_ms": now_ms,
        "uptime_secs": uptime_secs(),
        // Monotonic counter bumped once per successful zion.toml
        // hot-reload. Lets the operator confirm a reload landed and
        // see *which* snapshot a given request would currently use.
        "config_generation": crate::reload::current_generation(),
        "platform": {
            "os": platform.os,
            "arch": platform.arch,
            "cores": platform.cpu_cores,
            "ram_mb": platform.ram_mb,
            "tier": platform.tier().label(),
            "tier_score": platform.tier_score(),
            "projected_kreqs_cached": platform.projected_kreqs_cached(),
            "projected_kreqs_dynamic": platform.projected_kreqs_dynamic(),
            // Live calibration: raw AES-128-GCM seal ops/sec/core, in K.
            // None when ZION_BOOT_FAST=1 was set or aws-lc-rs failed.
            "aes_kops_per_core": platform.aes_kops_per_core,
            "aes_kops_total": platform.aes_kops_total(),
            "calibration_us": platform.calibration_us,
            "has_aes_ni": platform.has_aes_ni,
            "has_sha256": platform.has_sha256,
            "has_avx2": platform.has_avx2,
            "has_neon": platform.has_neon,
            "has_so_reuseport": platform.has_so_reuseport,
            "has_tcp_fastopen": platform.has_tcp_fastopen,
            "has_tcp_quickack": platform.has_tcp_quickack,
            "worker_threads": platform.worker_threads,
            "conn_limit": crate::bootstrap::conn_ceiling(),
            // NUMA topology — 1 unless built with `--features numa-aware`
            // on a multi-socket Linux box (issue #50).
            "numa_nodes": platform.numa_nodes,
        },
        "metrics": {
            "requests_total": m.requests_total.load(Relaxed),
            "requests_2xx": m.requests_2xx.load(Relaxed),
            "requests_4xx": m.requests_4xx.load(Relaxed),
            "requests_5xx": m.requests_5xx.load(Relaxed),
            "waf_denied": m.waf_denied.load(Relaxed),
            "waf_shadow_would_block": m.waf_shadow_would_block.load(Relaxed),
            "rate_limited": m.rate_limited.load(Relaxed),
            "cache_hits": m.cache_hits.load(Relaxed),
            "cache_misses": m.cache_misses.load(Relaxed),
            "websocket_upgrades": m.websocket_upgrades.load(Relaxed),
            "active_connections": m.active_connections.load(Relaxed),
            // Process self-introspection (Linux /proc/self; 0 elsewhere).
            // RSS in bytes alongside the box total at platform.ram_mb, so
            // `zion top` can show "of N MB total, the daemon holds X".
            "process_resident_memory_bytes": m.process_resident_memory_bytes.load(Relaxed),
            "process_open_fds": m.process_open_fds.load(Relaxed),
            "connections_total": m.connections_total.load(Relaxed),
            "tls_handshake_errors": m.tls_handshake_errors.load(Relaxed),
            "request_p50_us": m.request_duration.quantile_us(0.50),
            "request_p95_us": m.request_duration.quantile_us(0.95),
            "request_p99_us": m.request_duration.quantile_us(0.99),
            "upstream_p50_us": m.upstream_duration.quantile_us(0.50),
            "upstream_p95_us": m.upstream_duration.quantile_us(0.95),
            "upstream_p99_us": m.upstream_duration.quantile_us(0.99),
            "tls_p50_us": m.tls_handshake_duration.quantile_us(0.50),
            "tls_p95_us": m.tls_handshake_duration.quantile_us(0.95),
        },
        "upstreams": upstreams,
    });

    let out = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    bytes::Bytes::from(out)
}

/// RAII guard for tracking active connections.
/// Increments on creation, decrements on drop.
pub struct ConnectionGuard;

impl ConnectionGuard {
    #[inline]
    pub fn new() -> Self {
        METRICS.active_connections.fetch_add(1, Relaxed);
        Self
    }
}

impl Drop for ConnectionGuard {
    #[inline]
    fn drop(&mut self) {
        METRICS.active_connections.fetch_sub(1, Relaxed);
    }
}

// ═══════════════════════════════════════════════════════════════════
// TESTS
// ═══════════════════════════════════════════════════════════════════

/// Prometheus label-value escaping: backslash, double quote and newline.
fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

use crate::http_util::redact_userinfo;

#[cfg(test)]
mod tests {
    #[test]
    fn pool_member_series_appear_only_for_pool_members() {
        let member = std::sync::Arc::new(crate::health::UpstreamHealth::new_healthy());
        member.pool.set_pool_member(true);
        member
            .pool
            .observe_latency(25_000, crate::breaker::now_ms());
        let _in_flight = member.pool.begin();
        let single = std::sync::Arc::new(crate::health::UpstreamHealth::new_healthy());
        let mut map = fnv::FnvHashMap::default();
        map.insert("http://pooled:1".to_string(), member.clone());
        map.insert("http://single:2".to_string(), single);
        let health: crate::health::HealthMap = std::sync::Arc::new(map);
        let out = String::from_utf8(
            Metrics::new()
                .render_with_upstreams(false, &health)
                .to_vec(),
        )
        .unwrap();
        assert!(
            out.contains("zion_upstream_inflight{upstream=\"http://pooled:1\"} 1"),
            "{out}"
        );
        // The estimate fades with wall-clock time (and Miri runs far slower than real time), so
        // assert the series and a plausible value rather than an exact one.
        let ewma: f64 = out
            .lines()
            .find_map(|l| {
                l.strip_prefix("zion_upstream_peak_ewma_seconds{upstream=\"http://pooled:1\"} ")
            })
            .unwrap_or_else(|| panic!("no peak_ewma series: {out}"))
            .parse()
            .unwrap();
        assert!(
            ewma > 0.0 && ewma <= 0.025,
            "25 ms sample, faded by the time the test took: {ewma}"
        );
        assert!(out.contains("zion_upstream_ejected{upstream=\"http://pooled:1\"} 0"));
        assert!(out.contains("zion_upstream_ejections_total{upstream=\"http://pooled:1\"} 0"));
        assert!(
            !out.contains("inflight{upstream=\"http://single:2\"}"),
            "a single endpoint is not a pool member"
        );
    }

    #[test]
    fn circuit_breaker_series_appear_only_for_upstreams_that_have_one() {
        use crate::breaker::BreakerCfg;
        let with = std::sync::Arc::new(crate::health::UpstreamHealth::new_healthy());
        with.breaker.configure(Some(BreakerCfg {
            error_rate_pct: 50,
            min_requests: 2,
            window_secs: 10,
            open_secs: 30,
        }));
        let without = std::sync::Arc::new(crate::health::UpstreamHealth::new_healthy());
        let mut map = fnv::FnvHashMap::default();
        map.insert("http://guarded:1".to_string(), with.clone());
        map.insert("http://plain:2".to_string(), without);
        let health: crate::health::HealthMap = std::sync::Arc::new(map);
        let m = Metrics::new();
        let text = |b: bytes::Bytes| String::from_utf8(b.to_vec()).unwrap();
        let out = text(m.render_with_upstreams(false, &health));
        assert!(
            out.contains("zion_upstream_circuit_open{upstream=\"http://guarded:1\"} 0"),
            "{out}"
        );
        assert!(
            !out.contains("circuit_open{upstream=\"http://plain:2\"}"),
            "no series without a breaker"
        );
        // open it and the gauge and counters move
        with.breaker.record(false, 1_000, None);
        with.breaker.record(false, 1_000, None);
        let _ = with.breaker.check(2_000);
        let out = text(m.render_with_upstreams(false, &health));
        assert!(
            out.contains("zion_upstream_circuit_open{upstream=\"http://guarded:1\"} 1"),
            "{out}"
        );
        assert!(out.contains("zion_upstream_circuit_trips_total{upstream=\"http://guarded:1\"} 1"));
        assert!(
            out.contains("zion_upstream_circuit_rejected_total{upstream=\"http://guarded:1\"} 1")
        );
        // every sample line is well formed (name{labels} value)
        for l in out
            .lines()
            .filter(|l| l.starts_with("zion_upstream_circuit"))
        {
            assert!(
                l.rsplit_once(' ')
                    .is_some_and(|(_, v)| v.parse::<u64>().is_ok()),
                "{l}"
            );
        }
    }

    use super::*;

    #[test]
    fn histogram_observe_1ms() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_millis(1));
        assert_eq!(h.count.load(Relaxed), 1);
        assert_eq!(h.sum_us.load(Relaxed), 1000);
        // 1ms falls in bucket[0] (le=0.001) — non-cumulative, only bucket[0] incremented
        assert_eq!(h.buckets[0].load(Relaxed), 1);
        assert_eq!(h.buckets[1].load(Relaxed), 0); // not cumulative
        assert_eq!(h.buckets[16].load(Relaxed), 0); // +Inf only if > 32s
    }

    #[test]
    fn histogram_observe_500ms() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_millis(500));
        assert_eq!(h.count.load(Relaxed), 1);
        // 500ms = 500_000us → bucket bound 512_000us (index 9) — non-cumulative
        assert_eq!(h.buckets[8].load(Relaxed), 0); // le=0.256 → no
        assert_eq!(h.buckets[9].load(Relaxed), 1); // le=0.512 → yes
        assert_eq!(h.buckets[10].load(Relaxed), 0); // not cumulative
    }

    #[test]
    fn histogram_observe_overflow() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_secs(60)); // 60s > 32.768s
                                            // Should only be in +Inf bucket
        for i in 0..16 {
            assert_eq!(h.buckets[i].load(Relaxed), 0, "bucket {i} should be 0");
        }
        assert_eq!(h.buckets[16].load(Relaxed), 1);
    }

    #[test]
    fn histogram_differential_multiple() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_millis(1)); // 1000us <= 1000us → bucket 0
        h.observe(Duration::from_millis(10)); // 10000us: 8000 < 10000 <= 16000 → bucket 4
        h.observe(Duration::from_millis(100)); // 100000us: 64000 < 100000 <= 128000 → bucket 7
        assert_eq!(h.count.load(Relaxed), 3);
        // Non-cumulative: each bucket only counts its own range
        assert_eq!(h.buckets[0].load(Relaxed), 1); // 1ms only
        assert_eq!(h.buckets[4].load(Relaxed), 1); // 10ms only
        assert_eq!(h.buckets[7].load(Relaxed), 1); // 100ms only
        assert_eq!(h.buckets[16].load(Relaxed), 0); // no overflow
                                                    // Verify render() produces correct cumulative output
        let mut buf = bytes::BytesMut::new();
        h.render("test", "test", &mut buf, false);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        // le=0.001 should be 1 (just 1ms)
        assert!(out.contains("test_bucket{le=\"0.001\"} 1"));
        // le=0.016 should be 2 (1ms + 10ms)
        assert!(out.contains("test_bucket{le=\"0.016\"} 2"));
        // le=+Inf should be 3 (all)
        assert!(out.contains("test_bucket{le=\"+Inf\"} 3"));
    }

    #[test]
    fn histogram_render_contains_buckets() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_millis(5));
        let mut buf = bytes::BytesMut::new();
        h.render("test_metric", "A test metric.", &mut buf, false);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        assert!(out.contains("# TYPE test_metric histogram"));
        assert!(out.contains("test_metric_bucket{le=\"+Inf\"} 1"));
        assert!(out.contains("test_metric_count 1"));
        assert!(out.contains("test_metric_sum"));
    }

    #[test]
    fn histogram_sum_accuracy() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_micros(1500)); // 1.5ms
        h.observe(Duration::from_micros(2500)); // 2.5ms
        assert_eq!(h.sum_us.load(Relaxed), 4000); // 4ms total
    }

    #[test]
    fn exemplar_emitted_when_observed_with_trace() {
        let h = LatencyHistogram::new();
        let trace_id = [
            0x0a, 0xf7, 0x65, 0x19, 0x16, 0xcd, 0x43, 0xdd, 0x84, 0x48, 0xeb, 0x21, 0x1c, 0x80,
            0x31, 0x9c,
        ];
        h.observe_with_trace(Duration::from_micros(1500), trace_id);
        let mut buf = bytes::BytesMut::new();
        h.render("xm", "exemplar test", &mut buf, true);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        // The 1.5ms observation lands in the le="0.002" bucket.
        // OpenMetrics format: bucket value + " # {trace_id=\"…\"} <s> <ts>".
        assert!(
            out.contains(r#"# {trace_id="0af7651916cd43dd8448eb211c80319c"}"#),
            "expected exemplar with hex-encoded trace ID, got:\n{out}"
        );
    }

    #[test]
    fn exemplar_omitted_when_no_trace_provided() {
        let h = LatencyHistogram::new();
        h.observe(Duration::from_millis(5));
        let mut buf = bytes::BytesMut::new();
        h.render("xm", "no exemplar test", &mut buf, true);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        assert!(
            !out.contains("trace_id="),
            "rendered no-exemplar bucket should not contain trace_id, got:\n{out}"
        );
    }

    #[test]
    fn exemplar_zero_trace_id_treated_as_none() {
        let h = LatencyHistogram::new();
        h.observe_with_trace(Duration::from_millis(5), [0u8; 16]);
        let mut buf = bytes::BytesMut::new();
        h.render("xm", "zero trace test", &mut buf, true);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        assert!(
            !out.contains("trace_id="),
            "all-zero trace ID is invalid per W3C; must not be emitted as exemplar"
        );
    }

    #[test]
    fn exemplar_overwrites_with_latest() {
        let h = LatencyHistogram::new();
        let mut tid_a = [0u8; 16];
        tid_a[0] = 0xaa;
        let mut tid_b = [0u8; 16];
        tid_b[0] = 0xbb;
        h.observe_with_trace(Duration::from_micros(1500), tid_a);
        h.observe_with_trace(Duration::from_micros(1500), tid_b); // same bucket
        let mut buf = bytes::BytesMut::new();
        h.render("xm", "overwrite test", &mut buf, true);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        assert!(
            out.contains("trace_id=\"bb"),
            "newer exemplar must overwrite older one in the same bucket, got:\n{out}"
        );
        assert!(!out.contains("trace_id=\"aa"));
    }

    #[test]
    fn exemplar_hex_lowercase_only() {
        let h = LatencyHistogram::new();
        let trace_id = [
            0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
            0x11, 0x00,
        ];
        h.observe_with_trace(Duration::from_micros(1500), trace_id);
        let mut buf = bytes::BytesMut::new();
        h.render("xm", "lowercase test", &mut buf, true);
        let out = String::from_utf8(buf.to_vec()).unwrap();
        assert!(out.contains(r#"trace_id="ffeeddccbbaa99887766554433221100""#));
        // Sanity: no uppercase hex letters anywhere in the trace_id label.
        let trace_section = &out[out.find("trace_id=\"").unwrap()..];
        let end = trace_section.find('"').unwrap()
            + 1
            + trace_section[trace_section.find('"').unwrap() + 1..]
                .find('"')
                .unwrap();
        let label = &trace_section[..=end];
        for c in "ABCDEF".chars() {
            assert!(!label.contains(c), "uppercase hex in {label}");
        }
    }

    #[test]
    fn connection_guard_increments_and_decrements() {
        let before = METRICS.active_connections.load(Relaxed);
        {
            let _g = ConnectionGuard::new();
            assert_eq!(METRICS.active_connections.load(Relaxed), before + 1);
        }
        assert_eq!(METRICS.active_connections.load(Relaxed), before);
    }

    #[test]
    fn record_status_classes() {
        let m = Metrics::new();
        m.record_status(200);
        m.record_status(201);
        m.record_status(404);
        m.record_status(500);
        assert_eq!(m.requests_total.load(Relaxed), 4);
        assert_eq!(m.requests_2xx.load(Relaxed), 2);
        assert_eq!(m.requests_4xx.load(Relaxed), 1);
        assert_eq!(m.requests_5xx.load(Relaxed), 1);
    }

    #[test]
    fn full_render_contains_all_sections() {
        let m = Metrics::new();
        m.record_status(200);
        m.request_duration.observe(Duration::from_millis(10));
        let out_bytes = m.render(false);
        let out = String::from_utf8(out_bytes.to_vec()).unwrap();
        assert!(out.contains("zion_requests_total 1"));
        assert!(out.contains("zion_active_connections 0"));
        assert!(out.contains("zion_request_duration_seconds_bucket"));
        assert!(out.contains("zion_upstream_duration_seconds_bucket"));
        assert!(out.contains("zion_tls_handshake_duration_seconds_bucket"));
        // build-info gauge with the compiled version label.
        assert!(out.contains(&format!(
            "zion_build_info{{version=\"{}\",commit=\"{}\",commit_date=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION"),
            option_env!("ZION_GIT_SHA").unwrap_or("unknown"),
            option_env!("ZION_COMMIT_DATE").unwrap_or("unknown"),
        )));
        assert!(out.contains("zion_connections_rejected_global 0"));
    }

    /// The day of each compiled-in address table is on `/metrics`, in both
    /// exposition formats.
    #[cfg(any(feature = "geo-ita", feature = "geo-eu"))]
    #[test]
    fn render_carries_the_snapshot_day_of_each_address_table() {
        let m = Metrics::new();
        for openmetrics in [false, true] {
            let out = String::from_utf8(m.render(openmetrics).to_vec()).unwrap();
            let lines: Vec<&str> = out
                .lines()
                .filter(|l| l.starts_with("zion_sovereign_data_snapshot_timestamp_seconds{"))
                .collect();
            let want: Vec<String> = crate::sovereign::snapshots()
                .iter()
                .map(|&(region, date)| {
                    format!(
                        "zion_sovereign_data_snapshot_timestamp_seconds{{region=\"{region}\"}} {}",
                        crate::sovereign::snapshot_epoch_secs(date).unwrap()
                    )
                })
                .collect();
            assert!(!want.is_empty());
            assert_eq!(lines, want);
            assert!(out.contains("# TYPE zion_sovereign_data_snapshot_timestamp_seconds gauge"));
            // Midnight UTC of a day: a multiple of 86,400.
            for l in &lines {
                let secs: i64 = l.rsplit(' ').next().unwrap().parse().unwrap();
                assert!(secs > 1_700_000_000 && secs % 86_400 == 0, "{l}");
            }
        }
    }

    /// A build with no address table has no such family at all.
    #[cfg(not(any(feature = "geo-ita", feature = "geo-eu")))]
    #[test]
    fn render_has_no_snapshot_day_without_address_tables() {
        let out = String::from_utf8(Metrics::new().render(false).to_vec()).unwrap();
        assert!(!out.contains("zion_sovereign_data_snapshot_timestamp_seconds"));
    }

    #[test]
    fn render_always_emits_resource_gauges() {
        // The gauge lines must be present on every platform (value 0 off
        // Linux) so dashboards can scrape the same names everywhere.
        let m = Metrics::new();
        let out = String::from_utf8(m.render(false).to_vec()).unwrap();
        assert!(out.contains("# TYPE zion_process_resident_memory_bytes gauge"));
        assert!(out.contains("zion_process_resident_memory_bytes "));
        assert!(out.contains("# TYPE zion_process_open_fds gauge"));
        assert!(out.contains("zion_process_open_fds "));
    }

    #[test]
    fn render_reports_mesh_receive_errors() {
        let m = Metrics::new();
        m.mesh_recv_errors.fetch_add(3, Relaxed);
        let out = String::from_utf8(m.render(false).to_vec()).unwrap();
        assert!(out.contains("# TYPE zion_mesh_recv_errors_total counter"));
        assert!(out.contains("\nzion_mesh_recv_errors_total 3\n"));
    }

    fn health_of(pairs: &[(&str, bool)]) -> crate::health::HealthMap {
        let mut m = fnv::FnvHashMap::default();
        for (url, up) in pairs {
            let h = crate::health::UpstreamHealth::new_healthy();
            h.healthy.store(*up, Relaxed);
            m.insert(url.to_string(), std::sync::Arc::new(h));
        }
        std::sync::Arc::new(m)
    }

    #[test]
    fn upstream_up_gauge_reports_every_configured_upstream() {
        // ZION-OBS-03: an ejected backend must be visible to Prometheus, not only
        // in the JSON snapshot / TUI.
        let m = Metrics::new();
        let health = health_of(&[("http://b:9000", false), ("http://a:8000", true)]);
        let out = String::from_utf8(m.render_with_upstreams(false, &health).to_vec()).unwrap();
        assert!(out.contains("# TYPE zion_upstream_up gauge"));
        assert!(out.contains("zion_upstream_up{upstream=\"http://a:8000\"} 1\n"));
        assert!(out.contains("zion_upstream_up{upstream=\"http://b:9000\"} 0\n"));
        // deterministic order (sorted by URL), so scrapes diff cleanly
        assert!(out.find("http://a:8000").unwrap() < out.find("http://b:9000").unwrap());
        // the failover counter is part of the base render
        assert!(out.contains("# TYPE zion_upstream_failovers_total counter"));
        assert!(out.contains("\nzion_upstream_failovers_total 0\n"));
    }

    #[test]
    fn upstream_series_keep_the_openmetrics_eof_last() {
        let m = Metrics::new();
        let health = health_of(&[("http://a:8000", true)]);
        let om = String::from_utf8(m.render_with_upstreams(true, &health).to_vec()).unwrap();
        assert!(om.ends_with("# EOF\n"), "OpenMetrics must end with # EOF");
        assert_eq!(om.matches("# EOF").count(), 1);
        assert!(om.find("zion_upstream_up{").unwrap() < om.rfind("# EOF").unwrap());
        // classic output never carries an EOF
        let classic = String::from_utf8(m.render_with_upstreams(false, &health).to_vec()).unwrap();
        assert!(!classic.contains("# EOF"));
    }

    #[test]
    fn upstream_label_never_leaks_credentials_or_breaks_out() {
        assert_eq!(
            redact_userinfo("http://user:pw@host:80/p@th"),
            "http://host:80/p@th"
        );
        assert_eq!(redact_userinfo("http://host:80"), "http://host:80");
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let m = Metrics::new();
        let health = health_of(&[("http://u:secret@h:1", true)]);
        let out = String::from_utf8(m.render_with_upstreams(false, &health).to_vec()).unwrap();
        assert!(!out.contains("secret"), "credentials leaked into a label");
        assert!(out.contains("upstream=\"http://h:1\""));
    }

    /// The JSON snapshot (also what `GET /admin/config` returns) is read by anything that
    /// passes the internal-network gate: no upstream credentials in it either (ZION-SEC-04).
    #[test]
    #[cfg_attr(miri, ignore)] // the snapshot samples process and TLS state through aws-lc (FFI)
    fn the_snapshot_never_shows_upstream_credentials() {
        let rows = [
            UpstreamRow {
                url: "http://deploy:s3cr3t-pass@backend.internal:8080", // l0git: ignore creds_in_url reason: fixture for the test that the snapshot never shows upstream credentials
                healthy: true,
                latency_us: 120,
            },
            UpstreamRow {
                url: "https://plain.internal:8443",
                healthy: false,
                latency_us: 0,
            },
        ];
        let platform = crate::bootstrap::detect();
        let json = String::from_utf8(snapshot_json(&platform, &rows).to_vec()).unwrap();
        assert!(
            !json.contains("s3cr3t-pass") && !json.contains("deploy:"),
            "{json}"
        );
        assert!(
            json.contains("\"http://backend.internal:8080\""),
            "the upstream is still named"
        );
        assert!(json.contains("\"https://plain.internal:8443\""));
    }

    #[test]
    fn no_upstream_series_when_there_are_no_upstreams() {
        let m = Metrics::new();
        let empty = health_of(&[]);
        let out = String::from_utf8(m.render_with_upstreams(false, &empty).to_vec()).unwrap();
        assert!(!out.contains("zion_upstream_up"));
    }

    #[test]
    fn exposition_lines_are_well_formed() {
        // Every sample sits on its own line: a `# HELP`/`# TYPE` glued onto the end
        // of a previous value (a lost newline between two hand-built blocks) makes
        // the whole scrape unparseable.
        let m = Metrics::new();
        let health = health_of(&[("http://a:8000", true)]);
        for om in [false, true] {
            let out = String::from_utf8(m.render_with_upstreams(om, &health).to_vec()).unwrap();
            for line in out.lines() {
                if line.contains("# HELP") || line.contains("# TYPE") || line.contains("# EOF") {
                    assert!(line.starts_with('#'), "comment glued to a sample: {line:?}");
                } else if !line.is_empty() {
                    let (name, value) = line.rsplit_once(' ').expect("sample is `name value`");
                    assert!(
                        !name.is_empty() && value.parse::<f64>().is_ok(),
                        "bad sample line: {line:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn config_reload_series_are_exposed() {
        let m = Metrics::new();
        let out = String::from_utf8(m.render(false).to_vec()).unwrap();
        // ZION-OBS-02: a rejected reload must be visible on /metrics.
        assert!(out.contains("# TYPE zion_config_reload_failures_total counter"));
        assert!(out.contains("# TYPE zion_config_last_reload_success_timestamp_seconds gauge"));
    }

    #[test]
    fn acme_loop_liveness_heartbeat_rendered() {
        // The heartbeat that distinguishes a dead ACME renewal loop from the
        // normal months-long idle steady state: a monotonic iteration counter
        // and a last-check timestamp gauge, both always emitted so a dashboard
        // can alert on staleness. (`render` caches per wall-clock second, so a
        // fresh Metrics is used for each assertion to force a cache-miss.)
        let fresh = Metrics::new();
        let out0 = String::from_utf8(fresh.render(false).to_vec()).unwrap();
        assert!(out0.contains("# TYPE zion_acme_loop_checks_total counter"));
        assert!(out0.contains("\nzion_acme_loop_checks_total 0\n"));
        assert!(out0.contains("# TYPE zion_acme_loop_last_check_timestamp_seconds gauge"));
        assert!(out0.contains("\nzion_acme_loop_last_check_timestamp_seconds 0\n"));

        // A wake-up advances both signals; a frozen loop leaves them put.
        let bumped = Metrics::new();
        bumped.acme_loop_checks_total.fetch_add(1, Relaxed);
        bumped
            .acme_loop_last_check_timestamp_seconds
            .store(1_700_000_000, Relaxed);
        let out1 = String::from_utf8(bumped.render(false).to_vec()).unwrap();
        assert!(out1.contains("\nzion_acme_loop_checks_total 1\n"));
        assert!(out1.contains("\nzion_acme_loop_last_check_timestamp_seconds 1700000000\n"));
    }

    #[test]
    fn classic_omits_exemplars_openmetrics_adds_eof() {
        // Bug #24: emitting OpenMetrics exemplars under the classic 0.0.4
        // content-type made /metrics unparseable by a standard Prometheus.
        let m = Metrics::new();
        m.request_duration.observe(Duration::from_millis(3));
        let classic = String::from_utf8(m.render(false).to_vec()).unwrap();
        let om = String::from_utf8(m.render(true).to_vec()).unwrap();
        // Classic must be plain 0.0.4: no exemplar suffix, no EOF terminator.
        assert!(
            !classic.contains("# {trace_id="),
            "classic 0.0.4 must not carry OpenMetrics exemplars"
        );
        assert!(
            !classic.contains("# EOF"),
            "classic 0.0.4 must not be EOF-terminated"
        );
        // OpenMetrics must end with the required terminator.
        assert!(
            om.ends_with("# EOF\n"),
            "openmetrics output must end with '# EOF'"
        );
        // Same metric families in both.
        assert!(classic.contains("zion_request_duration_seconds_bucket"));
        assert!(om.contains("zion_request_duration_seconds_bucket"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resource_sampler_populates_on_linux() {
        let m = Metrics::new();
        assert_eq!(m.process_resident_memory_bytes.load(Relaxed), 0);
        assert_eq!(m.process_open_fds.load(Relaxed), 0);
        m.sample_resource_gauges();
        // The test process has resident memory and at least the stdio fds.
        assert!(
            m.process_resident_memory_bytes.load(Relaxed) > 0,
            "VmRSS should be readable from /proc/self/status on Linux"
        );
        assert!(
            m.process_open_fds.load(Relaxed) > 0,
            "open-fd count should be at least the stdio descriptors"
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn resource_sampler_is_noop_off_linux() {
        // /proc does not exist; the fallback leaves both gauges at 0.
        let m = Metrics::new();
        m.sample_resource_gauges();
        assert_eq!(m.process_resident_memory_bytes.load(Relaxed), 0);
        assert_eq!(m.process_open_fds.load(Relaxed), 0);
    }
}
