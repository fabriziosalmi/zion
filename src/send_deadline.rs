// SPDX-License-Identifier: Apache-2.0
//! Running an HTTP/1.1 connection or an HTTP/2 stream under the send deadline
//! (`[server] send_stall_secs`), polling it only when it asked to be polled.
//!
//! The deadline needs a timer, and the timer wakes the task that runs the connection. A timer
//! set for a piece the client has since taken fires while a later piece is still within its
//! time: the timer is then moved to the later piece's deadline. If that wake-up also polled the
//! connection, which nothing had woken, an HTTP/1.1 connection could find room in its socket
//! buffer that the kernel made without waking it, ask the body for one more piece, and so start
//! the wait again with no byte taken by the client: the close landed up to twice the deadline
//! after the last byte the client took (measured on Linux for a proxied HTTP/1.1 response).
//! The connection is now polled with a waker of its own, which notes that it was called; a
//! wake-up that only the timer caused moves the timer and leaves the connection alone.
//!
//! Kept free of the rest of the crate so that `benches/send_deadline.rs` measures this code.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use tokio::time::{Instant, Sleep};

/// The waker the connection is polled with: it notes that the connection asked to be polled,
/// then wakes the task. The note is set before the task is woken, and taken before the
/// connection is polled, so a wake-up that arrives during a poll is seen by the next one.
struct Woken {
    woken: AtomicBool,
    task: Waker,
}

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, SeqCst);
        self.task.wake_by_ref();
    }
}

/// Drive `fut` to its end: its output, or `None` (and `fut` dropped) when `deadline` names an
/// instant that has passed. `deadline` is when the piece now waiting for the client has waited
/// too long (`None` when no piece waits or there is no deadline), and is read after each poll of
/// `fut`, which is where the pieces are handed over.
///
/// The timer exists only while a piece waits, and is moved only when it fires: a response that
/// keeps moving costs one wake-up per deadline, not one timer per piece.
pub(crate) async fn unless_stalled<F: Future>(
    fut: F,
    deadline: impl Fn() -> Option<Instant>,
) -> Option<F::Output> {
    tokio::pin!(fut);
    let mut timer: Option<Pin<Box<Sleep>>> = None;
    // The waker `fut` is polled with, made again when the task's own waker changes.
    let mut own: Option<(Arc<Woken>, Waker)> = None;
    std::future::poll_fn(|cx| {
        // A deadline that has passed with nothing taken ends it before `fut` is polled again,
        // even when `fut` was woken too: polled, an HTTP/1.1 connection can find room the kernel
        // made in its socket buffer (macOS grows the buffer of a connection whose peer reads
        // nothing), hand over one more piece, and so push the deadline back with no byte taken.
        if let (Some(t), Some(deadline)) = (timer.as_mut(), deadline()) {
            if t.deadline() >= deadline && t.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
        }
        if own
            .as_ref()
            .is_some_and(|(w, _)| !w.task.will_wake(cx.waker()))
        {
            own = None; // a new waker for the task: `fut` is polled with one that wakes it
        }
        let (woken, waker) = own.get_or_insert_with(|| {
            // Set: the first poll, and the first with a new waker, always poll `fut`.
            let w = Arc::new(Woken {
                woken: AtomicBool::new(true),
                task: cx.waker().clone(),
            });
            (w.clone(), Waker::from(w))
        });
        // Only when `fut` asked: a wake-up of the timer alone must not poll it (see above).
        if woken.woken.swap(false, SeqCst) {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut Context::from_waker(waker)) {
                return Poll::Ready(Some(out));
            }
        }
        let Some(deadline) = deadline() else {
            return Poll::Pending;
        };
        let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        loop {
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            if timer.deadline() >= deadline {
                return Poll::Ready(None); // the piece now waiting is the one it was set for
            }
            // It fired for an earlier piece, which the client took: wait for this one.
            timer.as_mut().reset(deadline);
        }
    })
    .await
}
