//! An async mutex that hands the lock to waiters in FIFO order.
//!
//! The usual async mutex wakes whichever waiter it likes, which can starve a
//! low-frequency waiter indefinitely under contention from a much more
//! frequent one — confirmed on real hardware with the MAC's shared radio
//! mutex, where the receive loop locked out every transmit.
//!
//! It is built on `critical-section` and nothing else, so the MAC imposes no
//! executor, timer or sync framework on the application: every embedded
//! framework provides a `critical-section` implementation, and a host test
//! binary gets one from that crate's `std` feature.

use core::cell::RefCell;
use core::cell::UnsafeCell;
use core::future::Future;
use core::ops::Deref;
use core::ops::DerefMut;
use core::pin::Pin;
use core::task::Context;
use core::task::Poll;
use core::task::Waker;

use critical_section::Mutex;
use heapless::Vec;

/// How many tasks may queue for one lock. The MAC needs three — a receive
/// loop, a transmit path and a poll — so the fourth is slack.
const MAX_WAITERS: usize = 4;

/// More than [`MAX_WAITERS`] tasks contended for the lock, so this one never
/// joined the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct WaitQueueFull;

struct Waiter {
    id: u32,
    /// Taken when woken; the task re-registers on its next poll.
    waker: Option<Waker>,
}

struct Queue {
    locked: bool,
    waiters: Vec<Waiter, MAX_WAITERS>,
    next_id: u32,
}

impl Queue {
    const fn new() -> Self {
        Self {
            locked: false,
            waiters: Vec::new(),
            next_id: 0,
        }
    }

    /// Wake whoever is next in line, if the lock is free for them to take.
    fn wake_front(&mut self) {
        if self.locked {
            // the holder's guard wakes the front when it releases
            return;
        }
        if let Some(waiter) = self.waiters.first_mut()
            && let Some(waker) = waiter.waker.take()
        {
            waker.wake();
        }
    }
}

pub struct FairMutex<T> {
    queue: Mutex<RefCell<Queue>>,
    value: UnsafeCell<T>,
}

// Safety: `T` is only reachable through a `FairMutexGuard`, and the queue
// hands out one of those at a time.
unsafe impl<T: Send> Send for FairMutex<T> {}
unsafe impl<T: Send> Sync for FairMutex<T> {}

impl<T> FairMutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            queue: Mutex::new(RefCell::new(Queue::new())),
            value: UnsafeCell::new(value),
        }
    }

    /// Cancel-safe: dropping the returned future removes this task from the
    /// queue. Errors with [`WaitQueueFull`] past [`MAX_WAITERS`] queued.
    pub fn lock(&self) -> Lock<'_, T> {
        Lock {
            mutex: self,
            id: None,
            acquired: false,
        }
    }
}

/// The future [`FairMutex::lock`] returns.
#[must_use = "a lock is only taken once the future is awaited"]
pub struct Lock<'a, T> {
    mutex: &'a FairMutex<T>,
    /// Our place in the queue, once we have one.
    id: Option<u32>,
    acquired: bool,
}

impl<'a, T> Future for Lock<'a, T> {
    type Output = Result<FairMutexGuard<'a, T>, WaitQueueFull>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        critical_section::with(|cs| {
            let mut queue = this.mutex.queue.borrow_ref_mut(cs);

            let Some(id) = this.id else {
                // first poll: take the lock only if nobody is ahead of us,
                // because barging past the queue is what fairness forbids
                if !queue.locked && queue.waiters.is_empty() {
                    queue.locked = true;
                    this.acquired = true;
                    return Poll::Ready(Ok(FairMutexGuard { mutex: this.mutex }));
                }

                let id = queue.next_id;
                queue.next_id = queue.next_id.wrapping_add(1);
                let waiter = Waiter {
                    id,
                    waker: Some(cx.waker().clone()),
                };
                if queue.waiters.push(waiter).is_err() {
                    return Poll::Ready(Err(WaitQueueFull));
                }
                this.id = Some(id);
                return Poll::Pending;
            };

            if !queue.locked && queue.waiters.first().is_some_and(|w| w.id == id) {
                queue.waiters.remove(0);
                queue.locked = true;
                this.id = None;
                this.acquired = true;
                return Poll::Ready(Ok(FairMutexGuard { mutex: this.mutex }));
            }

            if let Some(waiter) = queue.waiters.iter_mut().find(|w| w.id == id) {
                waiter.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
    }
}

impl<T> Drop for Lock<'_, T> {
    fn drop(&mut self) {
        if self.acquired {
            // the guard owns the lock now and releases it itself
            return;
        }
        let Some(id) = self.id else {
            return;
        };
        critical_section::with(|cs| {
            let mut queue = self.mutex.queue.borrow_ref_mut(cs);
            if let Some(index) = queue.waiters.iter().position(|w| w.id == id) {
                queue.waiters.remove(index);
                if index == 0 {
                    // we were next in line, so nobody else has been told to run
                    queue.wake_front();
                }
            }
        });
    }
}

#[must_use = "if unused the FairMutex will immediately unlock"]
pub struct FairMutexGuard<'a, T> {
    mutex: &'a FairMutex<T>,
}

impl<T> Drop for FairMutexGuard<'_, T> {
    fn drop(&mut self) {
        critical_section::with(|cs| {
            let mut queue = self.mutex.queue.borrow_ref_mut(cs);
            queue.locked = false;
            queue.wake_front();
        });
    }
}

impl<T> Deref for FairMutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // Safety: the guard holds the mutex's only permit.
        unsafe { &*self.mutex.value.get() }
    }
}

impl<T> DerefMut for FairMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // Safety: see `Deref`.
        unsafe { &mut *self.mutex.value.get() }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::pin::pin;
    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;

    /// Polls a pinned future once, without running it to completion, so a test
    /// can interleave contending waiters deterministically.
    macro_rules! poll {
        ($future:expr) => {
            $future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
        };
    }

    /// Takes the lock of an uncontended mutex, or panics.
    macro_rules! hold {
        ($mutex:expr) => {
            match poll!(pin!($mutex.lock())) {
                Poll::Ready(Ok(guard)) => guard,
                _ => panic!("an uncontended lock should be free"),
            }
        };
    }

    #[test]
    fn the_lock_goes_to_waiters_in_arrival_order() {
        // the whole reason this type exists: a frequent waiter must not be
        // able to take the lock ahead of one that queued before it
        let mutex: FairMutex<u8> = FairMutex::new(0);
        let held = hold!(mutex);

        let mut second = pin!(mutex.lock());
        let mut third = pin!(mutex.lock());
        assert!(poll!(second).is_pending(), "the lock is held");
        assert!(poll!(third).is_pending(), "the lock is held");

        drop(held);
        // the third waiter polls first, and must still not get in front
        assert!(poll!(third).is_pending(), "third queued behind second");
        let Poll::Ready(Ok(guard)) = poll!(second) else {
            panic!("second queued first, so it is served first")
        };

        drop(guard);
        assert!(matches!(poll!(third), Poll::Ready(Ok(_))));
    }

    #[test]
    fn a_newcomer_does_not_barge_past_the_queue() {
        let mutex = FairMutex::new(0u8);
        let held = hold!(mutex);

        let mut queued = pin!(mutex.lock());
        assert!(poll!(queued).is_pending());
        drop(held);

        // a task arriving now sees a free lock, but someone is already waiting
        let mut newcomer = pin!(mutex.lock());
        assert!(
            poll!(newcomer).is_pending(),
            "an arriving task must queue behind an existing waiter"
        );
        assert!(matches!(poll!(queued), Poll::Ready(Ok(_))));
    }

    #[test]
    fn a_cancelled_waiter_leaves_the_queue_without_blocking_it() {
        // a timed-out `lock()` drops its future mid-queue; if that left the
        // entry behind, the lock would never be handed on again
        let mutex = FairMutex::new(0u8);
        let held = hold!(mutex);

        let mut behind = pin!(mutex.lock());
        {
            let mut cancelled = pin!(mutex.lock());
            assert!(poll!(cancelled).is_pending());
            assert!(poll!(behind).is_pending());
        }

        drop(held);
        assert!(
            matches!(poll!(behind), Poll::Ready(Ok(_))),
            "the cancelled waiter should not hold the front of the queue"
        );
    }

    #[test]
    fn the_queue_reports_when_it_is_full() {
        let mutex = FairMutex::new(0u8);
        let _held = hold!(mutex);

        let mut waiters: Vec<_> = (0..MAX_WAITERS).map(|_| Box::pin(mutex.lock())).collect();
        for waiter in &mut waiters {
            assert!(poll!(waiter).is_pending());
        }

        let mut overflow = pin!(mutex.lock());
        assert!(
            matches!(poll!(overflow), Poll::Ready(Err(WaitQueueFull))),
            "a fifth waiter should be told the queue is full, not queued"
        );
    }
}
