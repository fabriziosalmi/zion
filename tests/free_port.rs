// SPDX-License-Identifier: Apache-2.0
//! `common::free_port` hands out ports a daemon can bind, and that nobody else is handed.
//!
//! The tests configure a daemon with a port some time before the daemon binds it. Three things
//! used to take the port in between: a copy of the probing socket inherited by a child spawned at
//! that moment (macOS), an outgoing connection given the port as its local one, and another test
//! process given the same port. A daemon that lost its port exits, or on Linux, where zion sets
//! `SO_REUSEPORT`, shares it with the other one without an error, and its test talks to either.
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

mod common;
use common::free_port;

/// Set in the process the test of the listeners runs in.
const CHILD_ALONE: &str = "ZION_TEST_PORTS_ALONE";

/// Set in the process the test of the full listener runs in.
const CHILD_FULL: &str = "ZION_TEST_PORTS_FULL";

/// Set in the child processes of the test across processes: how many ports to print.
const CHILD_PORTS: &str = "ZION_TEST_PRINT_PORTS";

#[test]
fn a_free_port_can_be_bound_while_other_threads_spawn_processes() {
    const PORTS: usize = 1500;
    let stop = Arc::new(AtomicBool::new(false));
    let spawners: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut alive: Vec<Child> = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    if alive.len() == 12 {
                        let mut oldest = alive.remove(0);
                        let _ = oldest.kill();
                        let _ = oldest.wait();
                    }
                    alive.push(Command::new("sleep").arg("60").spawn().expect("sleep"));
                }
                for mut c in alive {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            })
        })
        .collect();
    let taken: Vec<u16> = (0..PORTS)
        .map(|_| free_port())
        .filter(|&port| TcpListener::bind(("127.0.0.1", port)).is_err())
        .collect();
    stop.store(true, Ordering::Relaxed);
    for s in spawners {
        s.join().unwrap();
    }
    assert!(
        taken.is_empty(),
        "{} of {PORTS} ports could not be bound: {taken:?}",
        taken.len()
    );
}

/// The kernel picks the local port of an outgoing connection, and the port of `bind(:0)`, in this
/// range.
fn ephemeral_start() -> u16 {
    let text = if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").expect("the port range")
    } else {
        let out = Command::new("sysctl")
            .args(["-n", "net.inet.ip.portrange.first"])
            .output()
            .expect("sysctl");
        String::from_utf8(out.stdout).expect("sysctl prints a number")
    };
    text.split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no port range in {text:?}"))
}

#[test]
fn a_free_port_is_never_one_the_kernel_gives_to_an_outgoing_connection() {
    let start = ephemeral_start();
    let inside: Vec<u16> = (0..200)
        .map(|_| free_port())
        .filter(|&port| port >= start)
        .collect();
    assert!(
        inside.is_empty(),
        "{} of 200 ports are in the kernel's range, which starts at {start}",
        inside.len()
    );
}

#[test]
fn a_free_port_is_never_one_on_which_something_listens() {
    // In a process of its own: it listens on ports it was not handed, and between its `bind` and
    // its `listen` another test of this process would be handed one.
    if std::env::var_os(CHILD_ALONE).is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_free_port_is_never_one_on_which_something_listens",
            ])
            .env(CHILD_ALONE, "1")
            .output()
            .expect("run this test binary again");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    // the next ports handed out are the ones after this one, to the end of the block
    let port = free_port();
    let listening: Vec<(u16, TcpListener)> = (port + 1..port + 21)
        .filter_map(|p| Some((p, TcpListener::bind(("127.0.0.1", p)).ok()?)))
        .collect();
    assert!(!listening.is_empty(), "nothing to skip after port {port}");
    let next: Vec<u16> = (0..100).map(|_| free_port()).collect();
    let handed: Vec<u16> = listening
        .iter()
        .map(|&(p, _)| p)
        .filter(|p| next.contains(p))
        .collect();
    assert!(
        handed.is_empty(),
        "handed out while listened on: {handed:?}"
    );
}

#[test]
fn a_free_port_is_never_one_whose_listener_has_a_full_queue() {
    // In a process of its own, for the same reason as the test above.
    if std::env::var_os(CHILD_FULL).is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "a_free_port_is_never_one_whose_listener_has_a_full_queue",
            ])
            .env(CHILD_FULL, "1")
            .output()
            .expect("run this test binary again");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    // The next ports handed out are the ones after this one, to the end of the block. One of them
    // can be taken (a connection of an earlier test in TIME_WAIT on macOS, without
    // `SO_REUSEADDR`), so the listener takes the first that binds, as `TcpListener::bind` would.
    let port = free_port();
    let (full, socket) = (port + 1..port + 21)
        .find_map(|p| {
            let addr = SocketAddr::from(([127, 0, 0, 1], p));
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).ok()?;
            socket.set_reuse_address(true).ok()?;
            socket.bind(&addr.into()).ok()?;
            Some((addr, socket))
        })
        .unwrap_or_else(|| panic!("no port after {port} could be bound"));
    socket.listen(0).unwrap();
    // Connections nobody accepts, until one is not answered: the kernel then drops a new
    // connection's SYN instead of refusing it (measured on Linux and macOS).
    let mut held = Vec::new();
    let timed_out =
        (0..1000).any(
            |_| match TcpStream::connect_timeout(&full, Duration::from_millis(300)) {
                Ok(stream) => {
                    held.push(stream);
                    false
                }
                Err(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{e}");
                    true
                }
            },
        );
    assert!(
        timed_out,
        "the queue of {full} never filled: {} connections",
        held.len()
    );
    let next: Vec<u16> = (0..100).map(|_| free_port()).collect();
    assert!(
        !next.contains(&full.port()),
        "{full} handed out while a listener with a full queue holds it"
    );
}

/// Not a test of its own: run by the one below in processes of their own.
#[test]
fn child_prints_ports() {
    let Some(n) = std::env::var(CHILD_PORTS)
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
    else {
        return;
    };
    let ports: Vec<String> = (0..n).map(|_| free_port().to_string()).collect();
    println!("\nPORTS {}", ports.join(" "));
    std::io::stdout().flush().unwrap();
    // alive, and so still the owner of its ports, until the parent closes the pipe
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
}

#[test]
fn processes_running_at_once_are_never_given_the_same_port() {
    const PROCESSES: usize = 8;
    const EACH: usize = 300;
    let me = std::env::current_exe().unwrap();
    let mut children: Vec<Child> = (0..PROCESSES)
        .map(|_| {
            Command::new(&me)
                .args(["--exact", "child_prints_ports", "--nocapture"])
                .env(CHILD_PORTS, EACH.to_string())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("run this test binary again")
        })
        .collect();
    let mut owners: HashMap<u16, Vec<usize>> = HashMap::new();
    // kept open: a child whose output nobody reads any more fails while it prints its result
    let mut outputs = Vec::new();
    for (i, c) in children.iter_mut().enumerate() {
        let mut output = BufReader::new(c.stdout.take().unwrap());
        let ports = output
            .by_ref()
            .lines()
            .map_while(Result::ok)
            .find_map(|l| l.strip_prefix("PORTS ").map(str::to_string))
            .unwrap_or_else(|| panic!("process {i} printed no ports"));
        for p in ports.split(' ') {
            owners.entry(p.parse().unwrap()).or_default().push(i);
        }
        outputs.push(output);
    }
    for c in &mut children {
        drop(c.stdin.take());
        assert!(c.wait().unwrap().success());
    }
    let handed: usize = owners.values().map(Vec::len).sum();
    assert_eq!(handed, PROCESSES * EACH, "every process printed its ports");
    let twice = owners.values().filter(|o| o.len() > 1).count();
    assert_eq!(twice, 0, "ports handed out more than once, of {handed}");
}
