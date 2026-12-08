//! Helpers shared by the integration tests that boot the real binary.

use std::net::TcpListener;
use std::ops::Range;
use std::sync::{Mutex, OnceLock};

/// Where the ports come from: from 10240 up to where the kernel's range for outgoing connections
/// and `bind(:0)` starts, so neither can take one, and never past 32768 (where that range starts
/// on Linux by default; 49152 on macOS and Windows).
fn ports() -> Range<u16> {
    static PORTS: OnceLock<Range<u16>> = OnceLock::new();
    PORTS
        .get_or_init(|| {
            let end = ephemeral_start().map_or(32_768, |start| start.min(32_768));
            assert!(
                end >= 10_240 + 4 * BLOCK,
                "the kernel's range for outgoing ports starts at {end}: too low to leave test \
                 ports below it from 10240"
            );
            10_240..end
        })
        .clone()
}

/// Where the kernel's range for outgoing ports starts, where it can be read.
fn ephemeral_start() -> Option<u16> {
    let text = if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?
    } else if cfg!(target_os = "macos") {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "net.inet.ip.portrange.first"])
            .output()
            .ok()?;
        String::from_utf8(out.stdout).ok()?
    } else {
        return None;
    };
    text.split_whitespace().next()?.parse().ok()
}

/// A block of [`ports`] is this many: the guard's, and the ports handed out.
const BLOCK: u16 = 64;

/// A block of ports that belongs to this process for as long as it lives: it listens on the first
/// one, and no other process can. The kernel drops the claim with the process, however it ends.
struct Block {
    _guard: TcpListener,
    left: Range<u16>,
}

static BLOCKS: Mutex<Vec<Block>> = Mutex::new(Vec::new());

/// A port no other caller of this function is given, in this process or in another one running at
/// the same time, and on which nothing listens.
///
/// It is not bound to find that out. A socket that was can live on in a child spawned by another
/// thread at that moment (on macOS for as long as the child does), and the daemon the port is for
/// then finds it in use.
pub fn free_port() -> u16 {
    // a test that panics while it holds the lock leaves the blocks as they were
    let mut blocks = BLOCKS.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        match blocks.last_mut().and_then(|b| b.left.next()) {
            Some(port) if nothing_listens(port) => return port,
            Some(_) => {}
            None => blocks.push(claim_block()),
        }
    }
}

fn claim_block() -> Block {
    let ports = ports();
    let count = (ports.end - ports.start) / BLOCK;
    // Two test binaries run one after the other start apart: what the first left behind (a child
    // still dying, a connection in TIME_WAIT) is not where the second looks first.
    let first = (std::process::id().wrapping_mul(37) % u32::from(count)) as u16;
    (0..count)
        .map(|i| ports.start + (first + i) % count * BLOCK)
        .find_map(|start| {
            let guard = TcpListener::bind(("127.0.0.1", start)).ok()?;
            Some(Block {
                _guard: guard,
                left: start + 1..start + BLOCK,
            })
        })
        .unwrap_or_else(|| panic!("every block of ports in {ports:?} is taken"))
}

/// Only a refused connection says so: one that times out is a listener whose queue is full.
#[cfg(unix)]
fn nothing_listens(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    matches!(
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1)),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused
    )
}

/// Windows retries a refused connection for seconds, and there a child does not inherit sockets.
#[cfg(not(unix))]
fn nothing_listens(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// The daemon's log once it holds `needle`, or panics with the log after `within`.
///
/// Log lines reach the file through an asynchronous queue (`src/logq.rs`): a line logged before
/// a port opens can still be on its way when the port answers, so a test that reads the log once
/// at that moment fails now and then. Lines printed with `eprintln!` (the boot banner) skip the
/// queue, which is why the file can already hold later-looking lines.
#[allow(dead_code)] // not every test binary reads a running daemon's log
pub fn wait_for_log(path: &std::path::Path, needle: &str, within: std::time::Duration) -> String {
    let deadline = std::time::Instant::now() + within;
    loop {
        let log = std::fs::read_to_string(path).unwrap_or_default();
        if log.contains(needle) {
            return log;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no {needle:?} in {} after {within:?}:\n{log}",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The memory a process holds, in MiB, counting what the system has compressed or swapped
/// out. The resident size alone will not do: macOS compresses memory that sits idle within
/// a second, and 3.2 GiB held for a client that does not read showed as 26 MiB resident.
#[allow(dead_code)] // not every test binary measures memory
pub fn process_memory_mib(pid: u32) -> u64 {
    use std::process::Command;
    let pid = pid.to_string();
    if cfg!(target_os = "linux") {
        // VmRSS + VmSwap, both "<n> kB".
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
        let kib = |field: &str| -> u64 {
            status
                .lines()
                .find_map(|l| l.strip_prefix(field))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        return (kib("VmRSS:") + kib("VmSwap:")) / 1024;
    }
    if cfg!(target_os = "macos") {
        // The "physical footprint", as `top` prints it: "3224M", "105M+", "980K".
        let out = Command::new("top")
            .args(["-l", "1", "-pid", &pid, "-stats", "mem"])
            .output()
            .expect("top");
        let text = String::from_utf8_lossy(&out.stdout);
        let last = text.lines().last().unwrap_or_default().trim();
        let value = last.trim_end_matches(['+', '-']);
        let (digits, unit) = value.split_at(value.len().saturating_sub(1));
        let n: u64 = digits
            .parse()
            .unwrap_or_else(|_| panic!("top printed {last:?}"));
        return match unit {
            "K" => n / 1024,
            "M" => n,
            "G" => n * 1024,
            _ => panic!("top printed {last:?}"),
        };
    }
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .expect("ps");
    let kib: u64 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("ps prints the resident size in KiB");
    kib / 1024
}

/// Report that this test cannot run here (a tool it needs is missing) before returning from it.
/// With `ZION_TEST_STRICT=1`, as CI sets, it panics instead: there a test that did not run must
/// not pass green (the request-smuggling corpus once could, on a runner where openssl failed).
/// Platform skips that are not about a missing tool (a kernel feature, running as root) stay
/// plain `eprintln!`s.
#[allow(dead_code)] // not every test binary can be skipped
pub fn skip(reason: &str) {
    if std::env::var_os("ZION_TEST_STRICT").is_some_and(|v| v == "1") {
        panic!("this test did not run and ZION_TEST_STRICT=1 forbids a skip: {reason}");
    }
    eprintln!("SKIP: {reason}");
}
