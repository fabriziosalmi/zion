// SPDX-License-Identifier: Apache-2.0
//! Microbench: what running a connection under the send deadline costs per poll.
//!
//! Every HTTP/1.1 connection and every HTTP/2 stream runs inside
//! `send_deadline::unless_stalled`, which polls it with a waker of its own and keeps a timer
//! while a piece waits for the client. Three shapes, each a future woken `WAKES` times before
//! it ends, with a piece waiting the whole time (so the timer exists):
//!
//!   * `self_wake`: the future wakes itself and returns `Pending` (a busy connection);
//!   * `channel`: the future waits on a channel that another task fills, so every wake-up
//!     goes through a waker the channel stored (a body fed by an upstream);
//!   * `direct/*`: the same futures awaited with no deadline around them, the floor.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use tokio::time::Instant;

#[allow(dead_code)]
#[path = "../src/send_deadline.rs"]
mod send_deadline;

use send_deadline::unless_stalled;

/// Wake-ups per future.
const WAKES: u64 = 1000;

/// Wakes itself `left` more times, then ends.
struct SelfWake {
    left: u64,
}

impl Future for SelfWake {
    type Output = u64;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        if self.left == 0 {
            return Poll::Ready(WAKES);
        }
        self.left -= 1;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// Receives `WAKES` messages that a spawned task sends one at a time.
async fn channel() -> u64 {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<u64>(1);
    tokio::spawn(async move {
        for i in 0..WAKES {
            if tx.send(i).await.is_err() {
                return;
            }
        }
    });
    let mut sum = 0;
    while let Some(i) = rx.recv().await {
        sum += i;
    }
    sum
}

/// Run `fut` as a task of its own, as the server runs a connection, and wait for its end.
fn run<F>(rt: &tokio::runtime::Runtime, fut: F) -> Option<u64>
where
    F: Future<Output = Option<u64>> + Send + 'static,
{
    rt.block_on(rt.spawn(fut)).expect("the task ended")
}

/// `fut` under the deadline, a piece waiting the whole time with its deadline an hour ahead:
/// the timer is set and never fires.
async fn under_deadline<F: Future<Output = u64>>(fut: F) -> Option<u64> {
    let deadline = Instant::now() + Duration::from_secs(3600);
    unless_stalled(fut, move || Some(deadline)).await
}

fn bench(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let mut g = c.benchmark_group("send_deadline");
    g.throughput(Throughput::Elements(WAKES));
    g.bench_function("self_wake", |b| {
        b.iter(|| black_box(run(&rt, under_deadline(SelfWake { left: WAKES }))))
    });
    g.bench_function("direct/self_wake", |b| {
        b.iter(|| black_box(run(&rt, async { Some(SelfWake { left: WAKES }.await) })))
    });
    g.bench_function("channel", |b| {
        b.iter(|| black_box(run(&rt, under_deadline(channel()))))
    });
    g.bench_function("direct/channel", |b| {
        b.iter(|| black_box(run(&rt, async { Some(channel().await) })))
    });
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
