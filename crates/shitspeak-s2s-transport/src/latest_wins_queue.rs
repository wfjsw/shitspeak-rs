//! Single-receiver queue used for real-time best-effort lanes.
//!
//! Two flavors share one implementation:
//!
//! - **Bounded** (`latest_wins_queue`): sending never waits for capacity; a new
//!   item evicts as many of the oldest queued items as necessary to fit, and
//!   items larger than the whole queue are rejected. This is the fallback for
//!   lanes that must not grow past a byte budget.
//! - **Unbounded** (`latest_wins_queue_unbounded`): sending never evicts and
//!   never rejects. Stale frames are shed by their own deadline at dequeue
//!   time, so the lane's footprint stays bounded by offered rate × deadline
//!   rather than an arbitrary byte ceiling. Because the lane is never full, it
//!   reports a "no ceiling" capacity.
//!
//! Both flavors measure the lane's standing queue delay the way CoDel does:
//! the minimum time any item waited during the last [`SOJOURN_INTERVAL`]. A
//! transient burst leaves the minimum near zero; a queue that never drains —
//! the drain side (socket or QUIC congestion window) cannot keep up — raises
//! it. That is a congestion signal that needs no loss and no byte ceiling.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::Notify;

/// Supplies the number of bytes an item consumes in this queue.
pub(crate) trait LatestWinsQueueItem {
    fn estimated_queue_bytes(&self) -> usize;

    /// Whether the item's own deadline has passed. Deadline-bounded lanes purge
    /// expired head items at enqueue; other lanes never consult this.
    fn is_expired_at(&self, _now: Instant) -> bool {
        false
    }
}

/// Window over which the minimum item wait is taken as the standing delay.
pub(crate) const SOJOURN_INTERVAL: Duration = Duration::from_millis(100);

struct Entry<T> {
    item: T,
    bytes: usize,
    enqueued_at: Instant,
}

struct State<T> {
    items: VecDeque<Entry<T>>,
    depth_bytes: usize,
    closed: bool,
    cancelled: bool,
    sojourn: SojournTracker,
}

/// Minimum-wait tracker over consecutive [`SOJOURN_INTERVAL`]s.
pub(crate) struct SojournTracker {
    interval_start: Instant,
    interval_min: Option<Duration>,
    /// The queue drained empty at some point this interval: no standing queue.
    drained: bool,
    /// Minimum wait over the last completed interval.
    standing: Duration,
}

impl Default for SojournTracker {
    fn default() -> Self {
        Self::new(Instant::now())
    }
}

impl SojournTracker {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            interval_start: now,
            interval_min: None,
            drained: false,
            standing: Duration::ZERO,
        }
    }

    fn roll(&mut self, now: Instant) {
        if now.saturating_duration_since(self.interval_start) < SOJOURN_INTERVAL {
            return;
        }
        self.standing = match (self.drained, self.interval_min) {
            (false, Some(min)) => min,
            _ => Duration::ZERO,
        };
        self.interval_start = now;
        self.interval_min = None;
        self.drained = false;
    }

    pub(crate) fn observe(&mut self, waited: Duration, drained: bool, now: Instant) {
        self.roll(now);
        self.interval_min = Some(self.interval_min.map_or(waited, |min| min.min(waited)));
        self.drained |= drained;
    }

    /// Records that the queue is empty: no standing queue this interval.
    pub(crate) fn mark_drained(&mut self, now: Instant) {
        self.roll(now);
        self.drained = true;
    }

    /// The last interval's minimum wait, or `head_age` once the head item has
    /// waited a whole interval (a stalled drain produces no wait samples).
    pub(crate) fn standing_with_head_age(&mut self, now: Instant, head_age: Duration) -> Duration {
        self.roll(now);
        if head_age >= SOJOURN_INTERVAL {
            self.standing.max(head_age)
        } else {
            self.standing
        }
    }
}

impl<T> State<T> {
    fn new(now: Instant) -> Self {
        Self {
            items: VecDeque::new(),
            depth_bytes: 0,
            closed: false,
            cancelled: false,
            sojourn: SojournTracker::new(now),
        }
    }

    fn pop(&mut self, now: Instant) -> Option<T> {
        let entry = self.items.pop_front()?;
        self.depth_bytes = self.depth_bytes.saturating_sub(entry.bytes);
        let drained = self.items.is_empty();
        self.sojourn.observe(
            now.saturating_duration_since(entry.enqueued_at),
            drained,
            now,
        );
        Some(entry.item)
    }

    /// The standing queue delay: the last interval's minimum wait, or the
    /// head item's age once it has waited a whole interval (a stalled drain
    /// dequeues nothing, so it produces no wait samples at all).
    fn standing_delay(&mut self, now: Instant) -> Duration {
        let head_age = self
            .items
            .front()
            .map(|entry| now.saturating_duration_since(entry.enqueued_at))
            .unwrap_or_default();
        self.sojourn.standing_with_head_age(now, head_age)
    }
}

struct Inner<T> {
    state: Mutex<State<T>>,
    /// Byte budget for the bounded mode. `None` marks an unbounded lane that
    /// never evicts or rejects; stale frames are shed by their own deadline at
    /// dequeue time, so the footprint stays bounded by offered rate × deadline.
    capacity_bytes: Option<usize>,
    /// Unbounded lane that purges expired head items at enqueue (see
    /// [`latest_wins_queue_deadline_bounded`]).
    deadline_bounded: bool,
    /// Byte ceiling of a deadline-bounded lane; 0 disables the ceiling.
    safety_cap_bytes: usize,
    sender_count: AtomicUsize,
    receiver_alive: AtomicUsize,
    notify: Notify,
}

/// Sending half of a latest-wins queue.
pub(crate) struct LatestWinsSender<T> {
    inner: Arc<Inner<T>>,
}

/// Receiving half of a latest-wins queue.
///
/// The queue has a single receiver so that dequeue order is unambiguous.
pub(crate) struct LatestWinsReceiver<T> {
    inner: Arc<Inner<T>>,
}

/// Result of successfully adding an item to the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LatestWinsSendResult {
    evicted_items: usize,
    evicted_bytes: usize,
    depth_items: usize,
    depth_bytes: usize,
}

impl LatestWinsSendResult {
    pub(crate) fn evicted_items(self) -> usize {
        self.evicted_items
    }

    pub(crate) fn evicted_bytes(self) -> usize {
        self.evicted_bytes
    }

    pub(crate) fn depth_items(self) -> usize {
        self.depth_items
    }

    pub(crate) fn depth_bytes(self) -> usize {
        self.depth_bytes
    }
}

/// Error returned when a newest item cannot be queued.
#[derive(Debug)]
pub(crate) enum LatestWinsSendError<T> {
    Closed(T),
    TooLarge {
        item: T,
        item_bytes: usize,
        capacity_bytes: usize,
    },
}

/// Error returned by [`LatestWinsReceiver::try_recv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TryRecvLatestWinsError {
    Empty,
    Closed,
}

impl<T> LatestWinsSendError<T> {
    pub(crate) fn into_item(self) -> T {
        match self {
            Self::Closed(item) | Self::TooLarge { item, .. } => item,
        }
    }
}

/// Result of cancelling a queue and discarding its buffered items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LatestWinsCancelResult {
    discarded_items: usize,
    discarded_bytes: usize,
}

impl LatestWinsCancelResult {
    pub(crate) fn discarded_items(self) -> usize {
        self.discarded_items
    }

    pub(crate) fn discarded_bytes(self) -> usize {
        self.discarded_bytes
    }
}

/// Creates a byte-bounded, single-receiver latest-wins queue.
pub(crate) fn latest_wins_queue<T>(
    capacity_bytes: usize,
) -> (LatestWinsSender<T>, LatestWinsReceiver<T>) {
    let inner = Arc::new(Inner {
        state: Mutex::new(State::new(Instant::now())),
        // A zero-byte queue cannot make progress. Keeping the normalization
        // here also makes zero-size item accounting deterministic.
        capacity_bytes: Some(capacity_bytes.max(1)),
        deadline_bounded: false,
        safety_cap_bytes: 0,
        sender_count: AtomicUsize::new(1),
        receiver_alive: AtomicUsize::new(1),
        notify: Notify::new(),
    });
    (
        LatestWinsSender {
            inner: Arc::clone(&inner),
        },
        LatestWinsReceiver { inner },
    )
}

/// Creates an unbounded, single-receiver latest-wins queue.
///
/// There is no byte budget: sending never evicts and never rejects on size.
/// Real-time freshness is shed by the item deadline at dequeue time (callers
/// check [`LatestWinsQueueItem`]-carried expiry before sending), so the lane
/// cannot grow without bound — queued frames expire and are dropped. Because
/// the lane is never full, `capacity_bytes()` reports a sentinel that every
/// consumer treats as "no ceiling" (queue-fill penalties return 0 and the QUIC
/// datagram size is bounded by the transport, not the lane).
pub(crate) fn latest_wins_queue_unbounded<T>() -> (LatestWinsSender<T>, LatestWinsReceiver<T>) {
    let inner = Arc::new(Inner {
        state: Mutex::new(State::new(Instant::now())),
        capacity_bytes: None,
        deadline_bounded: false,
        safety_cap_bytes: 0,
        sender_count: AtomicUsize::new(1),
        receiver_alive: AtomicUsize::new(1),
        notify: Notify::new(),
    });
    (
        LatestWinsSender {
            inner: Arc::clone(&inner),
        },
        LatestWinsReceiver { inner },
    )
}

/// Creates an unbounded-capacity, single-receiver latest-wins queue whose
/// footprint stays bounded even while the drain side is stalled.
///
/// Like [`latest_wins_queue_unbounded`] it never rejects and reports a "no
/// ceiling" `capacity_bytes()`, but every send first purges the expired items
/// at the head of the queue (items carry one TTL policy per lane, so expiry is
/// front-only), then evicts the oldest items while the queue would exceed
/// `safety_cap_bytes` (0 disables the ceiling, never the expiry purge). The
/// evictions are reported in the send result.
pub(crate) fn latest_wins_queue_deadline_bounded<T>(
    safety_cap_bytes: usize,
) -> (LatestWinsSender<T>, LatestWinsReceiver<T>) {
    let inner = Arc::new(Inner {
        state: Mutex::new(State::new(Instant::now())),
        capacity_bytes: None,
        deadline_bounded: true,
        safety_cap_bytes,
        sender_count: AtomicUsize::new(1),
        receiver_alive: AtomicUsize::new(1),
        notify: Notify::new(),
    });
    (
        LatestWinsSender {
            inner: Arc::clone(&inner),
        },
        LatestWinsReceiver { inner },
    )
}

impl<T> Clone for LatestWinsSender<T> {
    fn clone(&self) -> Self {
        self.inner.sender_count.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> LatestWinsSender<T>
where
    T: LatestWinsQueueItem,
{
    /// Adds an item, evicting the oldest buffered items when necessary.
    ///
    /// An unbounded lane accepts every item without eviction; stale frames are
    /// dropped later at dequeue by their own deadline.
    pub(crate) fn try_send(&self, item: T) -> Result<LatestWinsSendResult, LatestWinsSendError<T>> {
        let item_bytes = item.estimated_queue_bytes().max(1);
        let Some(capacity_bytes) = self.inner.capacity_bytes else {
            let result = {
                let mut state = self.inner.state.lock();
                if state.closed
                    || state.cancelled
                    || self.inner.receiver_alive.load(Ordering::Acquire) == 0
                {
                    return Err(LatestWinsSendError::Closed(item));
                }
                let mut evicted_items = 0usize;
                let mut evicted_bytes = 0usize;
                if self.inner.deadline_bounded {
                    let now = Instant::now();
                    while state
                        .items
                        .front()
                        .is_some_and(|entry| entry.item.is_expired_at(now))
                    {
                        let entry = state.items.pop_front().expect("front checked");
                        state.depth_bytes = state.depth_bytes.saturating_sub(entry.bytes);
                        evicted_items += 1;
                        evicted_bytes = evicted_bytes.saturating_add(entry.bytes);
                    }
                    let cap = self.inner.safety_cap_bytes;
                    while cap > 0
                        && !state.items.is_empty()
                        && state.depth_bytes.saturating_add(item_bytes) > cap
                    {
                        let entry = state.items.pop_front().expect("non-empty checked");
                        state.depth_bytes = state.depth_bytes.saturating_sub(entry.bytes);
                        evicted_items += 1;
                        evicted_bytes = evicted_bytes.saturating_add(entry.bytes);
                    }
                }
                state.depth_bytes = state.depth_bytes.saturating_add(item_bytes);
                state.items.push_back(Entry {
                    item,
                    bytes: item_bytes,
                    enqueued_at: Instant::now(),
                });
                LatestWinsSendResult {
                    evicted_items,
                    evicted_bytes,
                    depth_items: state.items.len(),
                    depth_bytes: state.depth_bytes,
                }
            };
            self.inner.notify.notify_one();
            return Ok(result);
        };
        if item_bytes > capacity_bytes {
            return Err(LatestWinsSendError::TooLarge {
                item,
                item_bytes,
                capacity_bytes,
            });
        }

        let result = {
            let mut state = self.inner.state.lock();
            if state.closed
                || state.cancelled
                || self.inner.receiver_alive.load(Ordering::Acquire) == 0
            {
                return Err(LatestWinsSendError::Closed(item));
            }

            let mut evicted_items = 0usize;
            let mut evicted_bytes = 0usize;
            while state.depth_bytes.saturating_add(item_bytes) > capacity_bytes {
                let Some(evicted) = state.items.pop_front() else {
                    break;
                };
                state.depth_bytes = state.depth_bytes.saturating_sub(evicted.bytes);
                evicted_items = evicted_items.saturating_add(1);
                evicted_bytes = evicted_bytes.saturating_add(evicted.bytes);
            }

            state.depth_bytes = state.depth_bytes.saturating_add(item_bytes);
            state.items.push_back(Entry {
                item,
                bytes: item_bytes,
                enqueued_at: Instant::now(),
            });
            LatestWinsSendResult {
                evicted_items,
                evicted_bytes,
                depth_items: state.items.len(),
                depth_bytes: state.depth_bytes,
            }
        };
        self.inner.notify.notify_one();
        Ok(result)
    }

    /// Prevents further sends while allowing the receiver to drain the queue.
    pub(crate) fn close(&self) {
        close_inner(&self.inner);
    }

    /// Prevents further sends and immediately discards buffered items.
    pub(crate) fn cancel(&self) -> LatestWinsCancelResult {
        cancel_inner(&self.inner)
    }

    pub(crate) fn is_closed(&self) -> bool {
        let state = self.inner.state.lock();
        state.closed || state.cancelled
    }

    /// Byte budget of the lane, or a "no ceiling" sentinel for unbounded lanes.
    ///
    /// Consumers use this to derive fill pressure and to cap the QUIC datagram
    /// size. An unbounded lane reports `usize::MAX` so queue-fill penalties are
    /// zero (the lane is never full) and the datagram size is bounded by the
    /// transport, not the lane.
    pub(crate) fn capacity_bytes(&self) -> usize {
        self.inner.capacity_bytes.unwrap_or(usize::MAX)
    }

    pub(crate) fn depth_bytes(&self) -> usize {
        self.inner.state.lock().depth_bytes
    }

    /// The lane's standing queue delay (see the module docs).
    pub(crate) fn standing_delay(&self) -> Duration {
        self.inner.state.lock().standing_delay(Instant::now())
    }
}

impl<T> Drop for LatestWinsSender<T> {
    fn drop(&mut self) {
        if self.inner.sender_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            close_inner(&self.inner);
        }
    }
}

impl<T> LatestWinsReceiver<T> {
    /// Receives the next buffered item, or `None` once closed and drained.
    pub(crate) async fn recv(&mut self) -> Option<T> {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let mut state = self.inner.state.lock();
                if state.cancelled {
                    return None;
                }
                if let Some(item) = state.pop(Instant::now()) {
                    return Some(item);
                }
                if state.closed {
                    return None;
                }
            }

            notified.await;
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        let state = self.inner.state.lock();
        state.closed || state.cancelled
    }

    pub(crate) fn depth_bytes(&self) -> usize {
        self.inner.state.lock().depth_bytes
    }

    /// Non-blocking receive of the next buffered item, if one is ready.
    pub(crate) fn try_recv(&mut self) -> Result<T, TryRecvLatestWinsError> {
        let mut state = self.inner.state.lock();
        if state.cancelled {
            return Err(TryRecvLatestWinsError::Closed);
        }
        if let Some(item) = state.pop(Instant::now()) {
            return Ok(item);
        }
        if state.closed {
            Err(TryRecvLatestWinsError::Closed)
        } else {
            Err(TryRecvLatestWinsError::Empty)
        }
    }
}

impl<T> Drop for LatestWinsReceiver<T> {
    fn drop(&mut self) {
        self.inner.receiver_alive.store(0, Ordering::Release);
        cancel_inner(&self.inner);
    }
}

fn close_inner<T>(inner: &Inner<T>) {
    let should_notify = {
        let mut state = inner.state.lock();
        let was_open = !state.closed && !state.cancelled;
        state.closed = true;
        was_open
    };
    if should_notify {
        inner.notify.notify_waiters();
    }
}

fn cancel_inner<T>(inner: &Inner<T>) -> LatestWinsCancelResult {
    let result = {
        let mut state = inner.state.lock();
        let result = LatestWinsCancelResult {
            discarded_items: state.items.len(),
            discarded_bytes: state.depth_bytes,
        };
        state.items.clear();
        state.depth_bytes = 0;
        state.closed = true;
        state.cancelled = true;
        result
    };
    inner.notify.notify_waiters();
    result
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    struct Item {
        id: u8,
        bytes: usize,
    }

    impl Item {
        fn new(id: u8, bytes: usize) -> Self {
            Self { id, bytes }
        }
    }

    impl LatestWinsQueueItem for Item {
        fn estimated_queue_bytes(&self) -> usize {
            self.bytes
        }
    }

    fn enqueue_at(state: &mut State<Item>, id: u8, at: Instant) {
        state.items.push_back(Entry {
            item: Item::new(id, 1),
            bytes: 1,
            enqueued_at: at,
        });
        state.depth_bytes += 1;
    }

    #[test]
    fn standing_delay_is_the_minimum_wait_of_the_last_interval() {
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut state = State::new(t0);

        // A transient burst that drains empty leaves no standing queue.
        enqueue_at(&mut state, 1, ms(0));
        enqueue_at(&mut state, 2, ms(0));
        state.pop(ms(40));
        state.pop(ms(50));
        assert_eq!(state.standing_delay(ms(100)), Duration::ZERO);

        // A queue that never empties: every item waits at least 35 ms.
        enqueue_at(&mut state, 3, ms(95));
        enqueue_at(&mut state, 4, ms(110));
        state.pop(ms(130));
        enqueue_at(&mut state, 5, ms(140));
        state.pop(ms(150));
        enqueue_at(&mut state, 6, ms(185));
        state.pop(ms(190));
        assert_eq!(state.standing_delay(ms(200)), Duration::from_millis(35));
    }

    #[test]
    fn a_stalled_drain_reports_the_head_items_age() {
        let t0 = Instant::now();
        let mut state = State::new(t0);
        enqueue_at(&mut state, 1, t0);
        assert_eq!(
            state.standing_delay(t0 + Duration::from_millis(50)),
            Duration::ZERO
        );
        assert_eq!(
            state.standing_delay(t0 + Duration::from_millis(250)),
            Duration::from_millis(250)
        );
    }

    #[tokio::test]
    async fn newest_item_evicts_oldest_until_it_fits() {
        let (tx, mut rx) = latest_wins_queue(10);
        tx.try_send(Item::new(1, 4)).expect("first item");
        tx.try_send(Item::new(2, 4)).expect("second item");

        let result = tx.try_send(Item::new(3, 5)).expect("newest item");
        assert_eq!(result.evicted_items(), 1);
        assert_eq!(result.evicted_bytes(), 4);
        assert_eq!(result.depth_items(), 2);
        assert_eq!(result.depth_bytes(), 9);
        assert_eq!(rx.recv().await, Some(Item::new(2, 4)));
        assert_eq!(rx.recv().await, Some(Item::new(3, 5)));
    }

    #[tokio::test]
    async fn oversized_item_is_rejected_without_evicting_existing_items() {
        let (tx, mut rx) = latest_wins_queue(10);
        tx.try_send(Item::new(1, 4)).expect("existing item");

        match tx.try_send(Item::new(2, 11)) {
            Err(LatestWinsSendError::TooLarge {
                item,
                item_bytes,
                capacity_bytes,
            }) => {
                assert_eq!(item, Item::new(2, 11));
                assert_eq!(item_bytes, 11);
                assert_eq!(capacity_bytes, 10);
            }
            other => panic!("unexpected send result: {other:?}"),
        }
        assert_eq!(tx.depth_bytes(), 4);
        assert_eq!(rx.recv().await, Some(Item::new(1, 4)));
    }

    #[tokio::test]
    async fn graceful_close_rejects_sends_and_drains_buffered_items() {
        let (tx, mut rx) = latest_wins_queue(10);
        tx.try_send(Item::new(1, 4)).expect("existing item");
        tx.close();

        assert!(tx.is_closed());
        assert!(rx.is_closed());
        assert!(matches!(
            tx.try_send(Item::new(2, 1)),
            Err(LatestWinsSendError::Closed(Item { id: 2, .. }))
        ));
        assert_eq!(rx.recv().await, Some(Item::new(1, 4)));
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn cancel_discards_items_and_wakes_a_blocked_receiver() {
        let (tx, mut rx) = latest_wins_queue::<Item>(10);
        tx.try_send(Item::new(1, 4)).expect("first item");
        let result = tx.cancel();
        assert_eq!(result.discarded_items(), 1);
        assert_eq!(result.discarded_bytes(), 4);
        assert_eq!(rx.depth_bytes(), 0);
        assert_eq!(rx.recv().await, None);

        let (tx, mut rx) = latest_wins_queue::<Item>(10);
        let waiter = tokio::spawn(async move { rx.recv().await });
        tokio::task::yield_now().await;
        tx.cancel();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("cancel should wake receiver")
                .expect("receiver task"),
            None
        );
    }

    #[tokio::test]
    async fn dropping_last_sender_closes_after_drain() {
        let (tx, mut rx) = latest_wins_queue(10);
        let tx_clone = tx.clone();
        tx.try_send(Item::new(1, 4)).expect("existing item");
        drop(tx);
        assert!(!rx.is_closed());
        drop(tx_clone);

        assert_eq!(rx.recv().await, Some(Item::new(1, 4)));
        assert_eq!(rx.recv().await, None);
    }

    #[test]
    fn dropping_receiver_closes_sender_and_returns_item() {
        let (tx, rx) = latest_wins_queue(10);
        drop(rx);

        let err = tx.try_send(Item::new(1, 4)).expect_err("receiver is gone");
        assert_eq!(err.into_item(), Item::new(1, 4));
    }

    #[test]
    fn try_recv_returns_items_without_blocking() {
        let (tx, mut rx) = latest_wins_queue::<Item>(10);
        assert_eq!(rx.try_recv(), Err(TryRecvLatestWinsError::Empty));
        tx.try_send(Item::new(1, 4)).expect("first item");
        assert_eq!(rx.try_recv(), Ok(Item::new(1, 4)));
        assert_eq!(rx.try_recv(), Err(TryRecvLatestWinsError::Empty));

        tx.close();
        assert_eq!(rx.try_recv(), Err(TryRecvLatestWinsError::Closed));
    }

    #[tokio::test]
    async fn zero_sized_items_still_consume_capacity() {
        let (tx, mut rx) = latest_wins_queue(1);
        tx.try_send(Item::new(1, 0)).expect("first item");
        let result = tx.try_send(Item::new(2, 0)).expect("second item");
        assert_eq!(result.evicted_items(), 1);
        assert_eq!(result.evicted_bytes(), 1);
        assert_eq!(rx.recv().await, Some(Item::new(2, 0)));
    }

    #[tokio::test]
    async fn unbounded_queue_never_evicts_or_rejects() {
        let (tx, mut rx) = latest_wins_queue_unbounded::<Item>();
        assert_eq!(tx.capacity_bytes(), usize::MAX);
        for id in 1..=100 {
            let result = tx
                .try_send(Item::new(id, 4))
                .unwrap_or_else(|_| panic!("unbounded lane must never reject item {id}"));
            assert_eq!(result.evicted_items(), 0, "item {id} must not evict");
            assert_eq!(result.evicted_bytes(), 0, "item {id} must not evict bytes");
        }
        assert_eq!(tx.depth_bytes(), 400);
        for id in 1..=100 {
            assert_eq!(
                rx.recv().await,
                Some(Item::new(id, 4)),
                "FIFO order for {id}"
            );
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ExpiringItem {
        id: u8,
        bytes: usize,
        deadline: Option<Instant>,
    }

    impl ExpiringItem {
        fn new(id: u8, bytes: usize, deadline: Option<Instant>) -> Self {
            Self {
                id,
                bytes,
                deadline,
            }
        }
    }

    impl LatestWinsQueueItem for ExpiringItem {
        fn estimated_queue_bytes(&self) -> usize {
            self.bytes
        }

        fn is_expired_at(&self, now: Instant) -> bool {
            self.deadline.is_some_and(|deadline| deadline <= now)
        }
    }

    #[test]
    fn sojourn_tracker_reports_head_age_and_mark_drained_clears_standing() {
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut tracker = SojournTracker::new(t0);

        // A queue that never empties: every item waited at least 35 ms.
        tracker.observe(Duration::from_millis(40), false, ms(10));
        tracker.observe(Duration::from_millis(35), false, ms(60));
        assert_eq!(
            tracker.standing_with_head_age(ms(100), Duration::ZERO),
            Duration::from_millis(35)
        );

        // A head item that has waited a whole interval dominates the minimum.
        assert_eq!(
            tracker.standing_with_head_age(ms(150), Duration::from_millis(250)),
            Duration::from_millis(250)
        );
        // A short head age does not.
        assert_eq!(
            tracker.standing_with_head_age(ms(150), Duration::from_millis(50)),
            Duration::from_millis(35)
        );

        // The queue drained empty: the next completed interval has no standing delay.
        tracker.mark_drained(ms(160));
        assert_eq!(
            tracker.standing_with_head_age(ms(210), Duration::ZERO),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn deadline_bounded_queue_purges_expired_head_on_send() {
        let (tx, mut rx) = latest_wins_queue_deadline_bounded::<ExpiringItem>(0);
        assert_eq!(tx.capacity_bytes(), usize::MAX);
        let soon = Instant::now() + Duration::from_millis(5);
        for id in 1..=3 {
            let result = tx
                .try_send(ExpiringItem::new(id, 4, Some(soon)))
                .expect("enqueue expiring item");
            assert_eq!(result.evicted_items(), 0, "nothing expired yet at {id}");
        }
        std::thread::sleep(Duration::from_millis(20));

        let result = tx
            .try_send(ExpiringItem::new(4, 4, None))
            .expect("enqueue live item");
        assert_eq!(result.evicted_items(), 3);
        assert_eq!(result.evicted_bytes(), 12);
        assert_eq!(result.depth_items(), 1);
        assert_eq!(tx.depth_bytes(), 4);
        assert_eq!(rx.recv().await, Some(ExpiringItem::new(4, 4, None)));
    }

    #[tokio::test]
    async fn deadline_bounded_queue_evicts_oldest_beyond_safety_cap() {
        let (tx, mut rx) = latest_wins_queue_deadline_bounded::<ExpiringItem>(10);
        tx.try_send(ExpiringItem::new(1, 4, None)).expect("first");
        tx.try_send(ExpiringItem::new(2, 4, None)).expect("second");
        let result = tx.try_send(ExpiringItem::new(3, 4, None)).expect("third");
        assert_eq!(result.evicted_items(), 1);
        assert_eq!(result.evicted_bytes(), 4);
        for id in 4..=20 {
            tx.try_send(ExpiringItem::new(id, 4, None))
                .expect("enqueue");
            assert!(tx.depth_bytes() <= 10, "depth must stay under the cap");
        }
        assert_eq!(rx.recv().await, Some(ExpiringItem::new(19, 4, None)));
        assert_eq!(rx.recv().await, Some(ExpiringItem::new(20, 4, None)));
    }

    #[tokio::test]
    async fn deadline_bounded_zero_cap_never_evicts_live_items() {
        let (tx, _rx) = latest_wins_queue_deadline_bounded::<ExpiringItem>(0);
        let far = Instant::now() + Duration::from_secs(60);
        for id in 0..100u8 {
            let result = tx
                .try_send(ExpiringItem::new(id, 4, Some(far)))
                .expect("zero cap never rejects");
            assert_eq!(result.evicted_items(), 0, "item {id} must not evict");
        }
        assert_eq!(tx.depth_bytes(), 400);
    }

    #[test]
    fn deadline_bounded_queue_still_reports_head_age_when_stalled() {
        let (tx, _rx) = latest_wins_queue_deadline_bounded::<ExpiringItem>(1 << 20);
        tx.try_send(ExpiringItem::new(1, 4, None)).expect("enqueue");
        assert_eq!(tx.standing_delay(), Duration::ZERO);
        std::thread::sleep(SOJOURN_INTERVAL + Duration::from_millis(60));
        assert!(
            tx.standing_delay() >= SOJOURN_INTERVAL,
            "a stalled drain must report the head item's age"
        );
    }

    #[tokio::test]
    async fn unbounded_queue_accepts_oversized_items() {
        let (tx, mut rx) = latest_wins_queue_unbounded::<Item>();
        tx.try_send(Item::new(1, usize::MAX))
            .expect("oversized item accepted");
        assert_eq!(tx.depth_bytes(), usize::MAX);
        assert_eq!(rx.recv().await, Some(Item::new(1, usize::MAX)));
        assert_eq!(tx.depth_bytes(), 0);
    }
}
