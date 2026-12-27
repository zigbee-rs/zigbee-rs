//! Awaiting changes to a cluster server's state.
//!
//! A server that implements [`Observable`] notifies whenever its state
//! changes, over the air or through its local setters. Any number of tasks
//! can [`subscribe`](Observable::subscribe) and await the next change instead
//! of polling the server.

use zigbee_types::sync::Notify;

/// A cluster server whose state tasks can await.
pub trait Observable {
    /// What a subscriber receives: the server's current state.
    type State;

    /// The server's current state.
    fn state(&self) -> Self::State;

    /// The notifier the server fires on every change.
    fn changes(&self) -> &Notify;

    /// Await this server's changes from now on.
    fn subscribe(&self) -> Subscriber<'_, Self> {
        Subscriber {
            server: self,
            seen: self.changes().generation(),
        }
    }
}

/// One task's view of an [`Observable`] server's changes.
///
/// Changes that happen while the task is busy are not lost: the next
/// [`changed`](Self::changed) resolves at once. Several changes arrive as one,
/// carrying the latest state.
#[derive(Debug)]
pub struct Subscriber<'a, S: ?Sized> {
    server: &'a S,
    seen: u32,
}

impl<S: Observable + ?Sized> Subscriber<'_, S> {
    /// Resolves after the next change with the server's state at that time.
    pub async fn changed(&mut self) -> S::State {
        self.seen = self.server.changes().wait_after(self.seen).await;
        self.server.state()
    }

    /// Resolves with the server's state once `condition` holds for it; at
    /// once if it already does.
    pub async fn until(&mut self, condition: impl Fn(&S::State) -> bool) -> S::State {
        loop {
            self.seen = self.server.changes().generation();
            let state = self.server.state();
            if condition(&state) {
                return state;
            }
            self.changed().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::Context;
    use core::task::Poll;
    use core::task::Waker;

    use super::*;
    use crate::clusters::general::on_off::OnOffServer;

    #[test]
    fn subscriber_sees_the_latest_state_of_coalesced_changes() {
        let server = OnOffServer::new();
        let mut subscriber = server.subscribe();
        let mut cx = Context::from_waker(Waker::noop());

        let mut changed = pin!(subscriber.changed());
        assert!(changed.as_mut().poll(&mut cx).is_pending());

        server.set_on_off(true);
        server.toggle();
        server.toggle();
        assert_eq!(changed.as_mut().poll(&mut cx), Poll::Ready(true));
    }

    #[test]
    fn until_waits_for_the_condition() {
        let server = OnOffServer::new();
        let mut subscriber = server.subscribe();
        let mut cx = Context::from_waker(Waker::noop());

        let mut on = pin!(subscriber.until(|on| *on));
        assert!(on.as_mut().poll(&mut cx).is_pending());

        server.set_on_off(true);
        assert_eq!(on.as_mut().poll(&mut cx), Poll::Ready(true));
    }
}
