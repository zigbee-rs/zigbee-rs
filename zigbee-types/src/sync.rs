//! Async signaling primitives.
//!
//! Runtime-agnostic: built on plain wakers, usable from any executor.

use core::cell::RefCell;
use core::cell::UnsafeCell;
use core::fmt;
use core::future::Future;
use core::future::poll_fn;
use core::marker::PhantomPinned;
use core::mem;
use core::pin::Pin;
use core::ptr::NonNull;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::AtomicU16;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use core::task::Context;
use core::task::Poll;
use core::task::Waker;

use atomic_waker::AtomicWaker;
use critical_section::Mutex as CriticalSectionMutex;
use spin::Mutex;

/// Run `fut` until it completes or `timeout` elapses first.
///
/// Returns `None` when `timeout` won the race.
pub async fn with_timeout<F: Future>(
    fut: F,
    timeout: impl Future<Output = ()>,
) -> Option<F::Output> {
    crate::select! {
        value = fut => Some(value),
        () = timeout => None,
    }
}

/// Waits on several futures at once and evaluates the branch of the first
/// one to complete, dropping the others.
///
/// Branches are polled in order, so an earlier branch wins when several are
/// ready at the same wake. Branch bodies run after the wait, so they may
/// `.await`, `return`, `break` or `continue`. Patterns must be irrefutable;
/// up to eight branches.
///
/// ```
/// # use core::future::Future;
/// async fn first(a: impl Future<Output = u8>, b: impl Future<Output = ()>) -> Option<u8> {
///     zigbee_types::select! {
///         value = a => Some(value),
///         () = b => None,
///     }
/// }
/// ```
#[macro_export]
macro_rules! select {
    ($($pat:pat = $fut:expr => $body:expr),+ $(,)?) => {
        $crate::select!(
            @branches []
            [$($pat = $fut => $body,)+]
            [__select_0 __select_1 __select_2 __select_3 __select_4 __select_5 __select_6 __select_7]
        )
    };
    (@branches [$($done:tt)*] [$pat:pat = $fut:expr => $body:expr, $($rest:tt)*] [$slot:ident $($slots:ident)*]) => {
        $crate::select!(@branches [$($done)* {$slot, $pat, $fut, $body}] [$($rest)*] [$($slots)*])
    };
    (@branches [$($done:tt)*] [$($rest:tt)+] []) => {
        ::core::compile_error!("select! supports at most eight branches")
    };
    (@branches [$({$slot:ident, $pat:pat, $fut:expr, $body:expr})+] [] [$($unused:ident)*]) => {{
        // the futures drop with this block, so branch bodies may reuse their borrows
        let ($($slot,)+) = {
            // each slot pairs a pinned future with the output it completed with
            $(let mut $slot = (::core::pin::pin!($fut), ::core::option::Option::None);)+
            ::core::future::poll_fn(|cx| {
                $(
                    if let ::core::task::Poll::Ready(output) =
                        ::core::future::Future::poll($slot.0.as_mut(), cx)
                    {
                        $slot.1 = ::core::option::Option::Some(output);
                        return ::core::task::Poll::Ready(());
                    }
                )+
                ::core::task::Poll::Pending
            })
            .await;
            ($($slot.1,)+)
        };
        $(
            if let ::core::option::Option::Some(output) = $slot {
                let $pat = output;
                $body
            } else
        )+ {
            ::core::unreachable!()
        }
    }};
}

/// Hand control back to the executor once, so another task can make progress.
///
/// Used by yielding `try_lock` loops: a waiter releases the CPU instead of
/// spinning while the holder finishes.
pub async fn yield_now() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// One-shot signal carrying a value to a single waiter.
///
/// The value is produced by the receive path and consumed by the procedure
/// waiting for it; it stays available until taken, so a signal that arrives
/// before anyone waits is not lost.
pub struct Signal<T> {
    value: Mutex<Option<T>>,
    waker: AtomicWaker,
}

impl<T> Default for Signal<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Signal<T> {
    /// Creates a signal holding no value.
    pub const fn new() -> Self {
        Self {
            value: Mutex::new(None),
            waker: AtomicWaker::new(),
        }
    }

    /// Store the value and wake the waiter, replacing an unconsumed one.
    pub fn signal(&self, value: T) {
        *self.value.lock() = Some(value);
        self.waker.wake();
    }

    /// Discard a pending, unconsumed value.
    pub fn reset(&self) {
        *self.value.lock() = None;
    }

    /// Take the value without waiting, if one is pending.
    pub fn try_take(&self) -> Option<T> {
        self.value.lock().take()
    }

    /// Whether a value is pending.
    pub fn is_signaled(&self) -> bool {
        self.value.lock().is_some()
    }

    /// Wait until signaled, consuming the value.
    pub async fn wait(&self) -> T {
        poll_fn(|cx| {
            if let Some(value) = self.try_take() {
                return Poll::Ready(value);
            }
            self.waker.register(cx.waker());
            // re-check to close the race with a signal between check and
            // register
            match self.try_take() {
                Some(value) => Poll::Ready(value),
                None => Poll::Pending,
            }
        })
        .await
    }
}

/// Broadcasts that something changed to any number of waiting tasks.
///
/// Every change bumps a generation count; a waiter remembers the generation
/// it last saw and resolves once it moves on, so it never misses a change.
/// Several changes before a waiter runs arrive as one wakeup. Each waiter
/// keeps its own slot inside its future, so there is no limit on how many
/// wait at once.
pub struct Notify {
    generation: AtomicU32,
    waiters: CriticalSectionMutex<RefCell<WaitList>>,
}

impl Default for Notify {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Notify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notify")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl Notify {
    /// Creates a notifier nobody waits on yet.
    pub const fn new() -> Self {
        Self {
            generation: AtomicU32::new(0),
            waiters: CriticalSectionMutex::new(RefCell::new(WaitList { head: None })),
        }
    }

    /// Record a change and wake every waiter.
    ///
    /// Safe to call from an interrupt.
    pub fn notify(&self) {
        // bumped before the critical section: a waiter that checks inside one
        // either sees the new generation or is in the list to be woken
        self.generation.fetch_add(1, Ordering::Release);
        critical_section::with(|cs| {
            let mut cursor = self.waiters.borrow_ref(cs).head;
            while let Some(waiter) = cursor {
                // SAFETY: a linked waiter is pinned and alive, and the critical
                // section keeps others off the list
                let waiter = unsafe { &mut *waiter.as_ptr() };
                if let Some(waker) = waiter.waker.take() {
                    waker.wake();
                }
                cursor = waiter.next;
            }
        });
    }

    /// Number of changes so far; hand it to [`Self::wait_after`] to wait for
    /// the next one.
    pub fn generation(&self) -> u32 {
        self.generation.load(Ordering::Acquire)
    }

    /// Resolves with the current generation once it differs from `seen`.
    pub fn wait_after(&self, seen: u32) -> WaitAfter<'_> {
        WaitAfter {
            notify: self,
            seen,
            waiter: UnsafeCell::new(Waiter {
                waker: None,
                prev: None,
                next: None,
                linked: false,
            }),
            _pinned: PhantomPinned,
        }
    }
}

// intrusive list of the waiting futures' slots, only touched inside a
// critical section
struct WaitList {
    head: Option<NonNull<Waiter>>,
}

// SAFETY: the pointers are only followed inside a critical section, which
// serializes every access to the linked slots
unsafe impl Send for WaitList {}

impl WaitList {
    // SAFETY: in the critical section and `waiter` belongs to a pinned, live future
    unsafe fn link(&mut self, waiter: NonNull<Waiter>) {
        let slot = unsafe { &mut *waiter.as_ptr() };
        if slot.linked {
            return;
        }
        slot.prev = None;
        slot.next = self.head;
        if let Some(head) = self.head {
            unsafe { (*head.as_ptr()).prev = Some(waiter) };
        }
        self.head = Some(waiter);
        slot.linked = true;
    }

    // SAFETY: in the critical section and `waiter` belongs to a pinned, live future
    unsafe fn unlink(&mut self, waiter: NonNull<Waiter>) {
        let slot = unsafe { &mut *waiter.as_ptr() };
        if !slot.linked {
            return;
        }
        match slot.prev {
            Some(prev) => unsafe { (*prev.as_ptr()).next = slot.next },
            None => self.head = slot.next,
        }
        if let Some(next) = slot.next {
            unsafe { (*next.as_ptr()).prev = slot.prev };
        }
        slot.prev = None;
        slot.next = None;
        slot.waker = None;
        slot.linked = false;
    }
}

struct Waiter {
    waker: Option<Waker>,
    prev: Option<NonNull<Waiter>>,
    next: Option<NonNull<Waiter>>,
    linked: bool,
}

/// Future of [`Notify::wait_after`].
///
/// Links itself into the notifier's list while pending and unlinks when it
/// resolves or is dropped.
pub struct WaitAfter<'a> {
    notify: &'a Notify,
    seen: u32,
    waiter: UnsafeCell<Waiter>,
    // the list points into `waiter`, so the future must not move once polled
    _pinned: PhantomPinned,
}

// SAFETY: the slot is only touched inside a critical section
unsafe impl Send for WaitAfter<'_> {}

impl WaitAfter<'_> {
    fn slot(&self) -> NonNull<Waiter> {
        // SAFETY: `UnsafeCell::get` never returns null
        unsafe { NonNull::new_unchecked(self.waiter.get()) }
    }
}

impl Future for WaitAfter<'_> {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
        let this = self.into_ref().get_ref();
        let slot = this.slot();
        critical_section::with(|cs| {
            let mut list = this.notify.waiters.borrow_ref_mut(cs);
            let generation = this.notify.generation();
            if generation != this.seen {
                // SAFETY: in the critical section; `this` is pinned and alive
                unsafe { list.unlink(slot) };
                return Poll::Ready(generation);
            }
            // SAFETY: in the critical section; `this` is pinned, so the slot
            // stays put until `drop` unlinks it
            unsafe {
                let waiter = &mut *slot.as_ptr();
                if !waiter
                    .waker
                    .as_ref()
                    .is_some_and(|waker| waker.will_wake(cx.waker()))
                {
                    waiter.waker = Some(cx.waker().clone());
                }
                list.link(slot);
            }
            Poll::Pending
        })
    }
}

impl Drop for WaitAfter<'_> {
    fn drop(&mut self) {
        let slot = self.slot();
        critical_section::with(|cs| {
            // SAFETY: in the critical section; a linked slot was pinned, so it
            // is still here
            unsafe { self.notify.waiters.borrow_ref_mut(cs).unlink(slot) };
        });
    }
}

// flag plus the tasks waiting for it to be set; a waiter beyond `N` wakes
// the tracked ones so they re-register, so none is left without a wakeup
struct Flag<const N: usize> {
    set: AtomicBool,
    wakers: Mutex<[Option<Waker>; N]>,
}

impl<const N: usize> Default for Flag<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Flag<N> {
    const fn new() -> Self {
        Self {
            set: AtomicBool::new(false),
            wakers: Mutex::new([const { None }; N]),
        }
    }

    fn signal(&self) {
        self.set.store(true, Ordering::Release);
        let wakers = mem::replace(&mut *self.wakers.lock(), [const { None }; N]);
        wakers.into_iter().flatten().for_each(Waker::wake);
    }

    fn reset(&self) {
        self.set.store(false, Ordering::Release);
    }

    fn is_set(&self) -> bool {
        self.set.load(Ordering::Acquire)
    }

    async fn wait(&self, consume: bool) {
        let take = || match consume {
            true => self.set.swap(false, Ordering::AcqRel),
            false => self.is_set(),
        };
        poll_fn(|cx| {
            if take() {
                return Poll::Ready(());
            }
            self.register(cx.waker());
            // re-check to close the race with a signal between check and
            // register
            if take() {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
    }

    fn register(&self, waker: &Waker) {
        let mut wakers = self.wakers.lock();
        if let Some(slot) = wakers.iter_mut().find(|slot| match slot {
            Some(registered) => registered.will_wake(waker),
            None => true,
        }) {
            *slot = Some(waker.clone());
            return;
        }
        let evicted = mem::replace(&mut *wakers, [const { None }; N]);
        wakers[0] = Some(waker.clone());
        drop(wakers);
        evicted.into_iter().flatten().for_each(Waker::wake);
    }
}

/// Event flag consumed by a single waiter.
///
/// A signal that arrives before anyone waits is kept until taken. Only one
/// task may wait at a time; use [`MultiWaiterEvent`] for several.
#[derive(Default)]
pub struct SingleWaiterEvent(Flag<1>);

impl SingleWaiterEvent {
    /// Creates an unset event.
    pub const fn new() -> Self {
        Self(Flag::new())
    }

    /// Set the flag and wake the waiter.
    pub fn signal(&self) {
        self.0.signal();
    }

    /// Clear a pending, unconsumed signal.
    pub fn reset(&self) {
        self.0.reset();
    }

    /// Whether the flag is currently set.
    pub fn is_set(&self) -> bool {
        self.0.is_set()
    }

    /// Wait until signaled, consuming the flag.
    pub async fn wait(&self) {
        self.0.wait(true).await;
    }
}

/// Event flag any number of tasks can wait on.
///
/// Stays set until reset, releasing every waiter in the meantime. Up to `N`
/// waiters are tracked at once; more still work, at the cost of spurious
/// wakeups.
#[derive(Default)]
pub struct MultiWaiterEvent<const N: usize>(Flag<N>);

impl<const N: usize> MultiWaiterEvent<N> {
    /// Creates an unset event.
    pub const fn new() -> Self {
        Self(Flag::new())
    }

    /// Set the flag and wake every waiter.
    pub fn signal(&self) {
        self.0.signal();
    }

    /// Clear the flag; waiters arriving from now on wait for the next signal.
    pub fn reset(&self) {
        self.0.reset();
    }

    /// Whether the flag is currently set.
    pub fn is_set(&self) -> bool {
        self.0.is_set()
    }

    /// Wait until signaled, leaving the flag set.
    pub async fn wait(&self) {
        self.0.wait(false).await;
    }
}

/// Lock-free set of up to 64 bits, e.g. the modified fields of an
/// information base.
///
/// Split into two 32-bit halves because riscv32 targets (ESP32-C6/H2) have
/// no 64-bit atomics.
pub struct BitSet64 {
    lo: AtomicU32,
    hi: AtomicU32,
}

impl BitSet64 {
    /// Creates an empty set.
    pub const fn new() -> Self {
        Self {
            lo: AtomicU32::new(0),
            hi: AtomicU32::new(0),
        }
    }

    /// Adds a bit; `index` must be below 64.
    pub fn set(&self, index: u8) {
        debug_assert!(index < 64, "bit index out of range");
        let (half, bit) = if index < 32 {
            (&self.lo, index)
        } else {
            (&self.hi, index - 32)
        };
        half.fetch_or(1 << bit, Ordering::Release);
    }

    /// Removes a bit; `index` must be below 64.
    pub fn clear(&self, index: u8) {
        debug_assert!(index < 64, "bit index out of range");
        let (half, bit) = if index < 32 {
            (&self.lo, index)
        } else {
            (&self.hi, index - 32)
        };
        half.fetch_and(!(1 << bit), Ordering::Release);
    }

    /// Returns all bits and empties the set.
    ///
    /// Bits added between the two half-swaps stay set and are returned by the
    /// next call.
    pub fn take(&self) -> u64 {
        let lo = self.lo.swap(0, Ordering::AcqRel);
        let hi = self.hi.swap(0, Ordering::AcqRel);
        u64::from(lo) | (u64::from(hi) << 32)
    }
}

impl Default for BitSet64 {
    fn default() -> Self {
        Self::new()
    }
}

/// Interior-mutable storage of a single information-base field.
///
/// Implemented by `spin::RwLock` for compound fields and by the plain
/// atomics for primitives, so an information base reads and writes every
/// field the same way regardless of how it is stored.
pub trait IbCell<T> {
    /// What a read hands back: a guard for locked fields, a copy for atomics.
    type Ref<'a>
    where
        Self: 'a;

    fn new(value: T) -> Self;

    fn get(&self) -> Self::Ref<'_>;

    fn set(&self, value: T);

    /// Applies `f` to the stored value.
    ///
    /// Atomic fields load, apply and store rather than doing a real
    /// read-modify-write. That is sound only because the stack is
    /// cooperatively scheduled and `f` cannot await: a concurrent writer
    /// would lose an update, and this path carries the outgoing frame counter,
    /// where a lost increment means a reused CCM* nonce. Never call it from
    /// an interrupt.
    fn update(&self, f: impl FnOnce(&mut T));

    /// Returns an owned copy of the stored value.
    fn get_owned(&self) -> T
    where
        T: Clone;
}

impl<T> IbCell<T> for spin::RwLock<T> {
    type Ref<'a>
        = spin::RwLockReadGuard<'a, T>
    where
        T: 'a;

    fn new(value: T) -> Self {
        spin::RwLock::new(value)
    }

    fn get(&self) -> Self::Ref<'_> {
        self.read()
    }

    fn set(&self, value: T) {
        *self.write() = value;
    }

    fn update(&self, f: impl FnOnce(&mut T)) {
        f(&mut *self.write());
    }

    fn get_owned(&self) -> T
    where
        T: Clone,
    {
        T::clone(&*self.read())
    }
}

/// A primitive that an information base can keep in a plain atomic instead
/// of behind a lock.
pub trait AtomicCell: Copy {
    /// The atomic holding it.
    type Cell: IbCell<Self>;
}

macro_rules! atomic_cell {
    ($($ty:ty => $cell:ty,)+) => {
        $(
            impl AtomicCell for $ty {
                type Cell = $cell;
            }

            impl IbCell<$ty> for $cell {
                type Ref<'a> = $ty;

                fn new(value: $ty) -> Self {
                    <$cell>::new(value)
                }

                fn get(&self) -> $ty {
                    self.load(Ordering::Acquire)
                }

                fn set(&self, value: $ty) {
                    self.store(value, Ordering::Release);
                }

                fn update(&self, f: impl FnOnce(&mut $ty)) {
                    let mut value = self.load(Ordering::Acquire);
                    f(&mut value);
                    self.store(value, Ordering::Release);
                }

                fn get_owned(&self) -> $ty {
                    self.load(Ordering::Acquire)
                }
            }
        )+
    };
}

atomic_cell! {
    bool => AtomicBool,
    u8 => AtomicU8,
    u16 => AtomicU16,
    u32 => AtomicU32,
}

/// A collection an information base stores entry by entry.
///
/// Lets [`TableMut`] drive any table without naming its capacity, so the
/// generated information bases stay free of const generics.
pub trait Table {
    /// What one row holds.
    type Entry;

    /// Rows the table can ever hold.
    const CAPACITY: usize;

    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Rows the table can ever hold.
    fn capacity(&self) -> usize;

    fn get(&self, index: usize) -> Option<&Self::Entry>;

    fn get_mut(&mut self, index: usize) -> Option<&mut Self::Entry>;

    /// Appends `entry`, returning it back when the table is full.
    fn push(&mut self, entry: Self::Entry) -> Result<(), Self::Entry>;

    fn remove(&mut self, index: usize);

    fn clear(&mut self);
}

impl<T, const N: usize> Table for crate::StorageVec<T, N> {
    type Entry = T;

    const CAPACITY: usize = N;

    fn len(&self) -> usize {
        self.0.len()
    }

    fn capacity(&self) -> usize {
        N
    }

    fn get(&self, index: usize) -> Option<&T> {
        self.0.get(index)
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.0.get_mut(index)
    }

    fn push(&mut self, entry: T) -> Result<(), T> {
        self.0.push(entry)
    }

    fn remove(&mut self, index: usize) {
        if index < self.0.len() {
            self.0.remove(index);
        }
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

/// Cell holding an information-base table together with the set of entries
/// changed since the last flush.
pub struct TableCell<V> {
    entries: spin::RwLock<V>,
    dirty: BitSet64,
    // the length record only needs rewriting when rows are added or removed,
    // not when one is updated in place
    len_dirty: AtomicBool,
}

impl<V: Table> TableCell<V> {
    /// Borrows the table for entry-level mutation, recording exactly which
    /// rows change.
    pub fn table_mut<'a>(&'a self, signal: &'a SingleWaiterEvent) -> TableMut<'a, V> {
        TableMut::new(self.entries.write(), &self.dirty, &self.len_dirty, signal)
    }

    /// Returns and clears the set of entries changed since the last call.
    pub fn take_dirty_entries(&self) -> u64 {
        self.dirty.take()
    }

    /// Returns and clears whether the number of entries changed since the
    /// last call.
    pub fn take_len_dirty(&self) -> bool {
        self.len_dirty.swap(false, Ordering::Acquire)
    }
}

impl<V: Table> IbCell<V> for TableCell<V> {
    type Ref<'a>
        = spin::RwLockReadGuard<'a, V>
    where
        V: 'a;

    fn new(value: V) -> Self {
        Self {
            entries: spin::RwLock::new(value),
            dirty: BitSet64::new(),
            len_dirty: AtomicBool::new(false),
        }
    }

    fn get(&self) -> Self::Ref<'_> {
        self.entries.read()
    }

    // replaces the whole table: the row count can move, but the rows
    // themselves are not marked, since restore and reset use this
    fn set(&self, value: V) {
        *self.entries.write() = value;
        self.len_dirty.store(true, Ordering::Release);
    }

    fn update(&self, f: impl FnOnce(&mut V)) {
        let mut entries = self.entries.write();
        let previous_len = entries.len();
        f(&mut entries);
        // the closure has the whole table, so any row it held or now holds may
        // have moved; rows past both lengths were empty before and still are
        let touched = previous_len.max(entries.len()).min(TRACKED_ENTRIES);
        for index in 0..touched {
            self.dirty.set(index as u8);
        }
        if entries.len() != previous_len {
            self.len_dirty.store(true, Ordering::Release);
        }
    }

    fn get_owned(&self) -> V
    where
        V: Clone,
    {
        V::clone(&*self.entries.read())
    }
}

/// Entries a table tracks individually; the dirty set is one `BitSet64`.
///
/// A table may not hold more rows than this; the information bases assert it
/// at compile time.
pub const TRACKED_ENTRIES: usize = 64;

/// Write handle to an information-base table that records exactly which
/// entries changed.
///
/// Every mutation goes through a method that marks the affected rows, so the
/// storage layer can persist just those rows instead of the whole table.
/// Entries beyond the 64th are not tracked individually and always count as
/// changed.
pub struct TableMut<'a, V: Table> {
    entries: spin::RwLockWriteGuard<'a, V>,
    dirty: &'a BitSet64,
    len_dirty: &'a AtomicBool,
    signal: &'a SingleWaiterEvent,
}

impl<'a, V: Table> TableMut<'a, V> {
    #[doc(hidden)]
    pub fn new(
        entries: spin::RwLockWriteGuard<'a, V>,
        dirty: &'a BitSet64,
        len_dirty: &'a AtomicBool,
        signal: &'a SingleWaiterEvent,
    ) -> Self {
        Self {
            entries,
            dirty,
            len_dirty,
            signal,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, index: usize) -> Option<&V::Entry> {
        self.entries.get(index)
    }

    /// Index of the first entry matching `f`.
    pub fn position(&self, f: impl Fn(&V::Entry) -> bool) -> Option<usize> {
        (0..self.len()).find(|index| self.entries.get(*index).is_some_and(&f))
    }

    /// Applies `f` to one entry and marks it for persistence.
    ///
    /// Does nothing when `index` is out of bounds.
    pub fn update(&mut self, index: usize, f: impl FnOnce(&mut V::Entry)) {
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        f(entry);
        self.mark(index);
    }

    /// Applies `f` to one entry without marking it for persistence.
    ///
    /// For changes the stored image does not reflect, such as a frame counter
    /// moving inside the window its stored value is rounded to. The caller is
    /// responsible for using [`Self::update`] once the stored image would
    /// actually change.
    pub fn update_quiet(&mut self, index: usize, f: impl FnOnce(&mut V::Entry)) {
        if let Some(entry) = self.entries.get_mut(index) {
            f(entry);
        }
    }

    /// Appends `entry`, returning its index.
    pub fn push(&mut self, entry: V::Entry) -> Result<usize, V::Entry> {
        let index = self.entries.len();
        self.entries.push(entry)?;
        self.mark_len();
        self.mark(index);
        Ok(index)
    }

    /// Removes one entry; the rows after it shift down and are marked too.
    pub fn remove(&mut self, index: usize) {
        let previous_len = self.entries.len();
        self.entries.remove(index);
        self.mark_len();
        self.mark_range(index, previous_len);
    }

    pub fn clear(&mut self) {
        let previous_len = self.entries.len();
        self.entries.clear();
        self.mark_len();
        self.mark_range(0, previous_len);
    }

    /// Marks every row it holds, so the next flush rewrites the whole table.
    ///
    /// For persisting values the quiet updates left behind, such as frame
    /// counters before a planned reset.
    pub fn mark_all(&self) {
        self.mark_range(0, self.entries.len());
    }

    fn mark_len(&self) {
        self.len_dirty.store(true, Ordering::Release);
    }

    fn mark(&self, index: usize) {
        // entries past the tracked range cannot be addressed individually, so
        // treat any change to them as a change to the whole table
        if index < TRACKED_ENTRIES {
            self.dirty.set(index as u8);
        } else {
            self.mark_range(0, TRACKED_ENTRIES);
        }
        self.signal.signal();
    }

    fn mark_range(&self, from: usize, to: usize) {
        for index in from..to.min(TRACKED_ENTRIES) {
            self.dirty.set(index as u8);
        }
        self.signal.signal();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::pin::pin;
    use std::boxed::Box;
    use std::sync::Arc;
    use std::task::Wake;

    use super::*;

    fn poll_once<T>(future: impl Future<Output = T>) -> Poll<T> {
        pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn select_prefers_the_earlier_branch_when_both_are_ready() {
        let selected = poll_once(async {
            crate::select! {
                () = core::future::ready(()) => 0,
                () = core::future::ready(()) => 1,
            }
        });
        assert_eq!(selected, Poll::Ready(0));
    }

    #[test]
    fn select_takes_the_first_branch_to_complete() {
        let selected = poll_once(async {
            crate::select! {
                () = core::future::pending() => None,
                value = core::future::ready(0x42) => Some(value),
            }
        });
        assert_eq!(selected, Poll::Ready(Some(0x42)));
    }

    #[test]
    fn select_drops_the_futures_before_the_branch_runs() {
        let mut count = 0;
        let selected = poll_once(async {
            crate::select! {
                () = async { count += 1 } => count,
            }
        });
        assert_eq!(selected, Poll::Ready(1));
    }

    #[test]
    fn select_waits_while_no_branch_is_ready() {
        let selected = poll_once(async {
            crate::select! {
                () = core::future::pending() => 0,
                () = core::future::pending() => 1,
            }
        });
        assert_eq!(selected, Poll::Pending);
    }

    #[test]
    fn wait_consumes_signal() {
        let event = SingleWaiterEvent::new();
        let mut cx = Context::from_waker(Waker::noop());

        let mut wait = pin!(event.wait());
        assert!(wait.as_mut().poll(&mut cx).is_pending());

        event.signal();
        assert!(wait.as_mut().poll(&mut cx).is_ready());

        // flag consumed: next wait is pending again
        let mut wait = pin!(event.wait());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
    }

    #[test]
    fn signal_delivers_value_once() {
        let signal = Signal::<u8>::new();
        let mut cx = Context::from_waker(Waker::noop());

        let mut wait = pin!(signal.wait());
        assert!(wait.as_mut().poll(&mut cx).is_pending());

        signal.signal(0x42);
        assert_eq!(wait.as_mut().poll(&mut cx), Poll::Ready(0x42));

        // value consumed: next wait is pending again
        assert!(!signal.is_signaled());
        assert!(pin!(signal.wait()).poll(&mut cx).is_pending());
    }

    struct CountingWaker(AtomicU32);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counting_waker() -> (Arc<CountingWaker>, Waker) {
        let counter = Arc::new(CountingWaker(AtomicU32::new(0)));
        (counter.clone(), Waker::from(counter))
    }

    fn wakes(counter: &CountingWaker) -> u32 {
        counter.0.load(Ordering::Relaxed)
    }

    #[test]
    fn multi_waiter_event_wakes_every_waiter() {
        let event = MultiWaiterEvent::<2>::new();
        let (first, first_waker) = counting_waker();
        let (second, second_waker) = counting_waker();
        let mut first_wait = pin!(event.wait());
        let mut second_wait = pin!(event.wait());

        assert!(
            first_wait
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
        assert!(
            second_wait
                .as_mut()
                .poll(&mut Context::from_waker(&second_waker))
                .is_pending()
        );

        event.signal();
        assert_eq!((wakes(&first), wakes(&second)), (1, 1));
        assert!(
            first_wait
                .poll(&mut Context::from_waker(&first_waker))
                .is_ready()
        );
        // level semantics: still open
        assert!(
            second_wait
                .poll(&mut Context::from_waker(&second_waker))
                .is_ready()
        );
    }

    #[test]
    fn multi_waiter_event_overflow_wakes_evicted_waiters() {
        let event = MultiWaiterEvent::<1>::new();
        let (first, first_waker) = counting_waker();
        let (_, second_waker) = counting_waker();

        assert!(
            pin!(event.wait())
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );
        assert!(
            pin!(event.wait())
                .poll(&mut Context::from_waker(&second_waker))
                .is_pending()
        );
        assert_eq!(wakes(&first), 1);
    }

    fn poll_with<F: Future>(future: Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(waker))
    }

    #[test]
    fn notify_wakes_every_waiter_once_per_change() {
        let notify = Notify::new();
        let (first, first_waker) = counting_waker();
        let (second, second_waker) = counting_waker();
        let mut first_wait = pin!(notify.wait_after(notify.generation()));
        let mut second_wait = pin!(notify.wait_after(notify.generation()));

        assert!(poll_with(first_wait.as_mut(), &first_waker).is_pending());
        assert!(poll_with(second_wait.as_mut(), &second_waker).is_pending());

        notify.notify();
        notify.notify();
        assert_eq!((wakes(&first), wakes(&second)), (1, 1));
        assert_eq!(poll_with(first_wait, &first_waker), Poll::Ready(2));
        assert_eq!(poll_with(second_wait, &second_waker), Poll::Ready(2));
    }

    #[test]
    fn notify_before_the_first_poll_is_not_missed() {
        let notify = Notify::new();
        let wait = pin!(notify.wait_after(notify.generation()));
        notify.notify();
        assert_eq!(poll_with(wait, Waker::noop()), Poll::Ready(1));
    }

    #[test]
    fn notify_wakes_the_latest_waker_only() {
        let notify = Notify::new();
        let (stale, stale_waker) = counting_waker();
        let (current, current_waker) = counting_waker();
        let mut wait = pin!(notify.wait_after(0));

        assert!(poll_with(wait.as_mut(), &stale_waker).is_pending());
        assert!(poll_with(wait.as_mut(), &current_waker).is_pending());

        notify.notify();
        assert_eq!((wakes(&stale), wakes(&current)), (0, 1));
    }

    #[test]
    fn dropped_waiters_leave_the_list_intact() {
        let notify = Notify::new();
        let (first, first_waker) = counting_waker();
        let (last, last_waker) = counting_waker();
        let mut first_wait = Box::pin(notify.wait_after(0));
        let mut middle_wait = Box::pin(notify.wait_after(0));
        let mut last_wait = Box::pin(notify.wait_after(0));

        assert!(poll_with(first_wait.as_mut(), &first_waker).is_pending());
        assert!(poll_with(middle_wait.as_mut(), Waker::noop()).is_pending());
        assert!(poll_with(last_wait.as_mut(), &last_waker).is_pending());
        drop(middle_wait);

        notify.notify();
        assert_eq!((wakes(&first), wakes(&last)), (1, 1));

        // the head and the tail unlink too, leaving an empty list behind
        drop(last_wait);
        drop(first_wait);
        assert!(critical_section::with(|cs| notify
            .waiters
            .borrow_ref(cs)
            .head
            .is_none()));
    }

    #[test]
    fn resolved_waiter_unlinks_itself() {
        let notify = Notify::new();
        let mut wait = pin!(notify.wait_after(0));
        assert!(poll_with(wait.as_mut(), Waker::noop()).is_pending());

        notify.notify();
        assert_eq!(poll_with(wait.as_mut(), Waker::noop()), Poll::Ready(1));
        assert!(critical_section::with(|cs| notify
            .waiters
            .borrow_ref(cs)
            .head
            .is_none()));
    }

    #[test]
    fn reset_multi_waiter_event_parks_new_waiters() {
        let event = MultiWaiterEvent::<1>::new();
        let mut cx = Context::from_waker(Waker::noop());

        event.signal();
        event.reset();
        assert!(pin!(event.wait()).poll(&mut cx).is_pending());
    }
}
