//! Ctrl+C handling: what a press means while a statement runs or between items.

use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;

/// A script stopped by Ctrl+C, or a second Ctrl+C while a statement ran (128 + SIGINT).
pub(crate) const EXIT_INTERRUPTED: i32 = 130;

/// What a Ctrl+C means at the moment it arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InterruptKind {
    /// No input item is running; scripts stop before their next item.
    Idle,
    /// The running item is asked to stop.
    First,
    /// A second Ctrl+C while the same item runs: the shell exits.
    Repeated,
}

/// Ctrl+C state shared between the signal listener and the shell. The interactive prompt
/// handles Ctrl+C itself (the terminal is in raw mode there); this covers everything else.
/// A running SELECT stops after the row it is on and closes its cursor; a running
/// INSERT/UPDATE/DELETE is canceled with the out-of-band interrupt (`execute_stmt_cancelable`,
/// libsqli's `sqli_execute_cancelable`); other statements cannot be canceled and finish.
#[derive(Clone)]
pub(crate) struct Interrupts {
    /// Ctrl+C presses since the running item began (or since the last reset).
    count: Arc<watch::Sender<u32>>,
    /// An input item (SQL statement or dot command) is running.
    running: Arc<AtomicBool>,
}

impl Default for Interrupts {
    fn default() -> Self {
        Self {
            count: Arc::new(watch::Sender::new(0)),
            running: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Interrupts {
    /// Replaces the default Ctrl+C action (terminating the process) with [`Self::signal`].
    pub(crate) fn listen(&self) {
        let this = self.clone();
        tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                match this.signal() {
                    InterruptKind::Idle => {}
                    InterruptKind::First => {
                        eprintln!(
                            "\ninterrupt: stopping the statement (press Ctrl+C again to exit)"
                        );
                    }
                    InterruptKind::Repeated => {
                        eprintln!("\ninterrupted again, exiting");
                        process::exit(EXIT_INTERRUPTED);
                    }
                }
            }
        });
    }

    /// Records one Ctrl+C.
    fn signal(&self) -> InterruptKind {
        let mut count = 0;
        self.count.send_modify(|c| {
            *c = c.saturating_add(1);
            count = *c;
        });
        match (self.running.load(Ordering::SeqCst), count) {
            (false, _) => InterruptKind::Idle,
            (true, 1) => InterruptKind::First,
            (true, _) => InterruptKind::Repeated,
        }
    }

    /// Whether Ctrl+C was pressed since the last [`Self::begin`].
    pub(crate) fn pending(&self) -> bool {
        *self.count.borrow() > 0
    }

    /// Marks an input item as running and forgets earlier presses.
    pub(crate) fn begin(&self) {
        self.count.send_replace(0);
        self.running.store(true, Ordering::SeqCst);
    }

    /// Marks the running item as finished; a press is still [`Self::pending`] afterwards.
    pub(crate) fn end(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Resolves at the next Ctrl+C (at once if one is pending).
    pub(crate) async fn wait(&self) {
        let mut rx = self.count.subscribe();
        // The sender lives in `self`, so the channel cannot close while this waits.
        let _ = rx.wait_for(|c| *c > 0).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn interrupts_track_presses_per_item() {
        let interrupts = Interrupts::default();
        assert!(!interrupts.pending());
        // Between items a press is only remembered (scripts check it before the next item).
        assert_eq!(interrupts.signal(), InterruptKind::Idle);
        assert!(interrupts.pending());
        // Starting an item forgets it; then the first press stops it, the second exits.
        interrupts.begin();
        assert!(!interrupts.pending());
        assert_eq!(interrupts.signal(), InterruptKind::First);
        assert_eq!(interrupts.signal(), InterruptKind::Repeated);
        interrupts.end();
        assert!(
            interrupts.pending(),
            "the item's outcome still sees the press"
        );
        assert_eq!(interrupts.signal(), InterruptKind::Idle);
    }


    #[tokio::test]
    async fn interrupt_wait_resolves_on_a_pending_press() {
        let interrupts = Interrupts::default();
        interrupts.begin();
        let waiter = tokio::spawn({
            let interrupts = interrupts.clone();
            async move { interrupts.wait().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        interrupts.signal();
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("wait() must resolve after a press")
            .unwrap();
        // Already pending: resolves at once.
        interrupts.wait().await;
    }
}
