//! Panic containment at the runtime and FFI boundaries (docs/TRANSPORT.md phase 4, robustness).
//!
//! A transport task that fails must surface as an `Err` and a status line, never take the app
//! with it. [`guarded`] wraps a future and [`guard_sync`] a closure; a panic inside becomes
//! [`Error::Internal`], and [`spawn_guarded`] reports it to a callback instead of losing it.
//!
//! Honest limit: `catch_unwind` does nothing when the build uses `panic = "abort"` (the release
//! profile of the desktop shell and of this crate's own `[profile.release]`): the process ends at
//! the panic site. There the protection is that this crate's non-test code has no `unwrap`,
//! `expect` or `panic!` (denied by lint in `lib.rs`) and turns every failure into an `Error`.
//! These guards are the second line, effective in unwinding builds (tests, debug, a host that
//! builds with `panic = "unwind"`).

use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::error::{Error, Result};

/// What a caught panic is reported as. Only a `&'static str` payload (a literal in the source) is
/// quoted: a formatted message could contain data, so it is left out.
fn describe(payload: &(dyn std::any::Any + Send)) -> String {
    match payload.downcast_ref::<&'static str>() {
        Some(s) => format!("panic: {}", s.chars().take(120).collect::<String>()),
        None => "panic".to_string(),
    }
}

/// A future whose panics become `Err(Error::Internal)`.
pub struct Guarded<F: Future> {
    inner: Pin<Box<F>>,
    done: bool,
}

impl<F: Future> Future for Guarded<F> {
    type Output = Result<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(Err(Error::Internal("polled after a panic".into())));
        }
        match catch_unwind(AssertUnwindSafe(|| this.inner.as_mut().poll(cx))) {
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(p) => {
                this.done = true;
                Poll::Ready(Err(Error::Internal(describe(&*p))))
            }
        }
    }
}

/// Wrap `fut` so that a panic in it is an error value.
pub fn guarded<F: Future>(fut: F) -> Guarded<F> {
    Guarded {
        inner: Box::pin(fut),
        done: false,
    }
}

/// Run `f`, turning a panic into an error value.
pub fn guard_sync<T>(f: impl FnOnce() -> T) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|p| Error::Internal(describe(&*p)))
}

/// Spawn `fut` on the current runtime; if it panics, `on_fail` gets the reason (the task ends,
/// the rest of the transport carries on).
pub fn spawn_guarded<F>(
    on_fail: impl FnOnce(String) + Send + 'static,
    fut: F,
) -> tokio::task::JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(e) = guarded(fut).await {
            on_fail(e.to_string());
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_in_a_future_is_an_error_not_an_abort() {
        let r = guarded(async {
            if std::hint::black_box(true) {
                panic!("boom");
            }
            1
        })
        .await;
        assert!(matches!(r, Err(Error::Internal(_))));
        assert_eq!(guarded(async { 7 }).await.unwrap(), 7);
    }

    #[test]
    fn a_panic_in_a_closure_is_an_error() {
        let r: Result<u8> = guard_sync(|| {
            if std::hint::black_box(true) {
                panic!("literal");
            }
            1
        });
        match r {
            Err(Error::Internal(m)) => assert!(m.contains("literal")),
            other => panic!("unexpected {other:?}"),
        }
        let r: Result<u8> = guard_sync(|| {
            if std::hint::black_box(true) {
                panic!("secret {}", std::hint::black_box(42));
            }
            1
        });
        match r {
            Err(Error::Internal(m)) => assert!(!m.contains("42"), "formatted text is not quoted"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn spawn_guarded_reports_and_the_runtime_survives() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        spawn_guarded(
            move |why| {
                let _ = tx.send(why);
            },
            async {
                if std::hint::black_box(true) {
                    panic!("task failed");
                }
            },
        );
        let why = rx.await.unwrap();
        assert!(why.contains("task failed"));
        // The runtime is still usable.
        assert_eq!(tokio::spawn(async { 3 }).await.unwrap(), 3);
    }
}
