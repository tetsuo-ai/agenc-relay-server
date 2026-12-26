//! Token buckets: how often somebody may do something.
//!
//! There is a bucket for each rate and each one whom it counts for, for example for the messages of
//! an account. Every message takes a token out of it, and the tokens come back with time. Whoever
//! has none left is refused.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hash};
use std::mem::{replace, size_of};

use agenc_relay_config::{RateKey, RateSpec, RateTable};
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_domain::RateBucket;
use agenc_relay_types::{AccountId, ChannelInstanceId, InviteId, MonotonicTick, UserId};

use crate::RuntimeError;
use crate::budget::{MemoryBudget, MemoryPermit, allocation_charge};
use crate::connection::sink::ConnectionGeneration;
use crate::state_core::inbox::SourceAddressKey;
use crate::sync::Arc;

/// The most buckets that are in use at the same time: four for each of the 250,000 clients that a
/// relay can have.
const MAX_BUCKETS: usize = 1_000_000;

/// The size of a table that gets its first row.
const FIRST_SLOTS: usize = 8;

/// A hash table that takes its memory from the budget before it grows.
///
/// The search for a key begins at the slot of its hash and ends at the first
/// empty slot. At least half of the slots are empty. A removal closes the gap
/// that it leaves, so searches stay short however many rows have come and gone.
/// The hash is different in every relay, so nobody can choose keys that make
/// them long.
pub(super) struct AccountedHashTable<K, V> {
    slots: Box<[Option<(K, V)>]>,
    len: usize,
    ceiling: usize,
    hash_builder: RandomState,
    budget: Arc<MemoryBudget>,
    /// The permit for the memory of the slots.
    backing: Option<MemoryPermit>,
}

impl<K, V> AccountedHashTable<K, V>
where
    K: Copy + Eq + Hash,
    V: Copy,
{
    /// A table for at most `ceiling` rows. It takes no memory before it gets one.
    pub(super) fn new(ceiling: usize, budget: Arc<MemoryBudget>) -> Self {
        Self {
            slots: Box::default(),
            len: 0,
            ceiling,
            hash_builder: RandomState::new(),
            budget,
            backing: None,
        }
    }

    #[cfg(test)]
    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        let slot = self.slots.get(self.slot_for(key)?)?;
        slot.as_ref().map(|(_, value)| value)
    }

    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let index = self.slot_for(key)?;
        let slot = self.slots.get_mut(index)?;
        slot.as_mut().map(|(_, value)| value)
    }

    /// Adds a row, or replaces the one with this key.
    pub(super) fn insert(&mut self, key: K, value: V) -> Result<(), RuntimeError> {
        if self.get(&key).is_none() {
            self.reserve(1)?;
        }
        self.put(key, value)
    }

    /// Makes room for so many more rows.
    pub(super) fn reserve(&mut self, rows: usize) -> Result<(), RuntimeError> {
        let rows = self.len.saturating_add(rows);
        if rows > self.ceiling {
            return Err(RuntimeError::LimitExceeded);
        }
        let slots = rows
            .checked_mul(2)
            .and_then(usize::checked_next_power_of_two);
        let slots = slots.ok_or(RuntimeError::Overflow)?.max(FIRST_SLOTS);
        if slots > self.slots.len() {
            self.resize(slots)?;
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        self.empty_slot(self.slot_for(key)?)
    }

    /// Removes all rows but those that `is_kept` accepts. It may be asked twice about a row that
    /// has moved. If most of the table is empty then, it becomes half as large.
    pub(super) fn retain(&mut self, mut is_kept: impl FnMut(&K, &mut V) -> bool) {
        for index in 0..self.slots.len() {
            // The next row may move into the slot that has become empty.
            while let Some(Some((key, value))) = self.slots.get_mut(index) {
                if is_kept(key, value) {
                    break;
                }
                self.empty_slot(index);
            }
        }
        let half = self.slots.len() / 2;
        if half >= FIRST_SLOTS && 2 * self.len <= half {
            // Without memory for both it stays large until the next time.
            let _moved = self.resize(half);
        }
    }

    /// Moves all rows into another table. Until then there is memory for both.
    fn resize(&mut self, slot_count: usize) -> Result<(), RuntimeError> {
        let bytes = slot_count.saturating_mul(size_of::<Option<(K, V)>>());
        let backing = self.budget.try_acquire(allocation_charge(bytes))?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(slot_count)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        slots.resize(slot_count, None);
        let old_slots = replace(&mut self.slots, slots.into_boxed_slice());
        let _until_all_rows_have_moved = self.backing.replace(backing);
        self.len = 0;
        for (key, value) in old_slots.into_iter().flatten() {
            self.put(key, value)?;
        }
        Ok(())
    }

    /// Puts a row where it belongs. There has to be room for it.
    fn put(&mut self, key: K, value: V) -> Result<(), RuntimeError> {
        let slot = self
            .slot_for(&key)
            .and_then(|index| self.slots.get_mut(index))
            .ok_or(RuntimeError::InvalidValue)?;
        if slot.replace((key, value)).is_none() {
            self.len += 1;
        }
        Ok(())
    }

    /// The slot that holds `key`, or else the empty one where it belongs.
    fn slot_for(&self, key: &K) -> Option<usize> {
        let home = self.home(key)?;
        let ends_search = |slot: &Option<(K, V)>| slot.is_none_or(|(live, _)| live == *key);
        (home..self.slots.len())
            .chain(0..home)
            .find(|index| self.slots.get(*index).is_some_and(ends_search))
    }

    /// The slot where the search for `key` begins.
    fn home(&self, key: &K) -> Option<usize> {
        let hash = self.hash_builder.hash_one(key) as usize;
        hash.checked_rem(self.slots.len())
    }

    /// Empties one slot and closes the gap. An empty slot always follows, because half of them are
    /// empty.
    fn empty_slot(&mut self, index: usize) -> Option<V> {
        let (_, value) = self.slots.get_mut(index)?.take()?;
        self.len = self.len.saturating_sub(1);
        let slots = self.slots.len();
        let distance = |from: usize, to: usize| (to + slots - from) % slots;
        let mut gap = index;
        let mut next = (index + 1) % slots;
        while let Some(Some((key, _))) = self.slots.get(next) {
            let home = self.home(key)?;
            // A search for this row would end at the gap, so the row moves there.
            if distance(home, next) >= distance(gap, next) {
                self.slots.swap(gap, next);
                gap = next;
            }
            next = (next + 1) % slots;
        }
        Some(value)
    }
}

/// A login name as the buckets know it: a hash with a secret key.
///
/// The type has no `Debug`, so that it cannot get into the log.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct LoginHashKey([u8; 32]);

impl LoginHashKey {
    /// Takes the hash of a login name.
    #[must_use]
    pub const fn from_digest_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Whom a bucket counts for.
///
/// The type has no `Debug`, so that no network and no login name can get into the log.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum BucketKey {
    /// A network: an IPv4 /24 or an IPv6 /56.
    Prefix(SourceAddressKey),
    /// All that come through Tor.
    OnionListener,
    /// A connection.
    Connection(ConnectionGeneration),
    /// A session.
    Session(UserId),
    /// An account.
    Account(AccountId),
    /// A channel.
    Channel(ChannelInstanceId),
    /// An encrypted conversation.
    Conversation(ConversationId),
    /// A login name that somebody tries.
    LoginHash(LoginHashKey),
    /// An invitation to make an account.
    Invite(InviteId),
}

/// The tokens that are left, and the time up to which they have come back.
#[derive(Clone, Copy)]
struct TokenBucket {
    tokens: u64,
    last_refill: MonotonicTick,
}

impl TokenBucket {
    const fn full(rate: RateSpec, now: MonotonicTick) -> Self {
        Self {
            tokens: rate.burst,
            last_refill: now,
        }
    }

    /// Adds the tokens for the time since the last refill, up to the burst. They come back one by
    /// one, evenly spread over the period. A clock that moved backwards adds nothing.
    fn refill(&mut self, rate: RateSpec, now: MonotonicTick) {
        let Some(elapsed) = now.get().checked_sub(self.last_refill.get()) else {
            return;
        };
        let period = rate.refill_seconds * 1_000;
        let added = elapsed.saturating_mul(rate.refill_tokens) / period;
        let tokens = self.tokens.saturating_add(added);
        if tokens >= rate.burst {
            *self = Self::full(rate, now);
            return;
        }
        self.tokens = tokens;
        self.last_refill = self.when(added, rate);
    }

    /// The time at which so many tokens have come back since the last refill. It is rounded up, so
    /// that there are never more than the rate says.
    const fn when(&self, tokens: u64, rate: RateSpec) -> MonotonicTick {
        let period = rate.refill_seconds * 1_000;
        let millis = tokens.saturating_mul(period).div_ceil(rate.refill_tokens);
        MonotonicTick::from_ticks(self.last_refill.get().saturating_add(millis))
    }

    /// The tokens that are there now.
    fn available(&mut self, rate: RateSpec, now: MonotonicTick) -> u64 {
        self.refill(rate, now);
        self.tokens
    }

    /// Milliseconds until a token is there.
    fn wait(&mut self, rate: RateSpec, now: MonotonicTick) -> u64 {
        if self.available(rate, now) > 0 {
            return 0;
        }
        self.when(1, rate).get().saturating_sub(now.get())
    }
}

/// Tokens that somebody needs from one bucket.
#[derive(Clone, Copy)]
pub struct BucketDemand {
    kind: RateKey,
    key: BucketKey,
    tokens: u64,
}

impl BucketDemand {
    /// So many tokens of this rate for this key.
    #[must_use]
    pub const fn new(kind: RateKey, key: BucketKey, tokens: u64) -> Self {
        Self { kind, key, tokens }
    }
}

/// Why nothing was taken from the buckets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionRefused {
    /// One of them has too few tokens.
    Insufficient,
    /// There is no memory for another bucket.
    TableFull,
}

/// All buckets. One that is not there is full.
pub struct BucketTable {
    rates: RateTable,
    buckets: AccountedHashTable<(RateKey, BucketKey), TokenBucket>,
}

impl BucketTable {
    /// A table without buckets.
    #[must_use]
    pub fn new(rates: RateTable, budget: Arc<MemoryBudget>) -> Self {
        Self {
            rates,
            buckets: AccountedHashTable::new(MAX_BUCKETS, budget),
        }
    }

    /// The rates that are in effect.
    #[must_use]
    pub const fn rates(&self) -> RateTable {
        self.rates
    }

    /// Takes all that is demanded, or nothing.
    pub fn charge_all_or_nothing(
        &mut self,
        now: MonotonicTick,
        demands: &[BucketDemand],
    ) -> Result<(), AdmissionRefused> {
        let demands = one_for_each_bucket(demands);
        for demand in &demands {
            if self.available(now, demand.kind, demand.key) < demand.tokens {
                return Err(AdmissionRefused::Insufficient);
            }
        }
        self.make_room(now, &demands)
            .map_err(|_| AdmissionRefused::TableFull)?;
        for demand in demands {
            self.take(now, demand)
                .map_err(|_| AdmissionRefused::TableFull)?;
        }
        Ok(())
    }

    /// The tokens that are in a bucket now.
    pub fn available(&mut self, now: MonotonicTick, kind: RateKey, key: BucketKey) -> u64 {
        let rate = self.rates.get(kind);
        match self.buckets.get_mut(&(kind, key)) {
            Some(bucket) => bucket.available(rate, now),
            None => rate.burst,
        }
    }

    /// Milliseconds until a token is there.
    pub(crate) fn wait(&mut self, now: MonotonicTick, kind: RateKey, key: BucketKey) -> u64 {
        let rate = self.rates.get(kind);
        let bucket = self.buckets.get_mut(&(kind, key));
        bucket.map_or(0, |bucket| bucket.wait(rate, now))
    }

    /// Forgets the buckets that are full again, and with them whom they count for.
    pub fn forget_full(&mut self, now: MonotonicTick) {
        let rates = self.rates;
        self.buckets.retain(|(kind, _), bucket| {
            let rate = rates.get(*kind);
            bucket.available(rate, now) < rate.burst
        });
    }

    #[cfg(test)]
    pub(crate) const fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Changes the rates. A bucket keeps its tokens, except those that are more than the new burst.
    pub const fn reload(&mut self, rates: RateTable) {
        self.rates = rates;
    }

    /// Makes room for those buckets that are not there.
    fn make_room(
        &mut self,
        now: MonotonicTick,
        demands: &[BucketDemand],
    ) -> Result<(), RuntimeError> {
        let missing = |table: &Self| {
            let rows = demands.iter().map(|demand| (demand.kind, demand.key));
            rows.filter(|row| table.buckets.get(row).is_none()).count()
        };
        if self.buckets.reserve(missing(self)).is_ok() {
            return Ok(());
        }
        self.forget_full(now);
        self.buckets.reserve(missing(self))
    }

    fn take(&mut self, now: MonotonicTick, demand: BucketDemand) -> Result<(), RuntimeError> {
        let row = (demand.kind, demand.key);
        let rate = self.rates.get(demand.kind);
        let bucket = self.buckets.get(&row).copied();
        let mut bucket = bucket.unwrap_or(TokenBucket::full(rate, now));
        bucket.tokens = bucket.tokens.saturating_sub(demand.tokens);
        self.buckets.insert(row, bucket)
    }
}

/// Adds up what is demanded from the same bucket.
fn one_for_each_bucket(demands: &[BucketDemand]) -> Vec<BucketDemand> {
    let mut sums: Vec<BucketDemand> = Vec::with_capacity(demands.len());
    for demand in demands {
        let mut others = sums.iter_mut();
        match others.find(|sum| sum.kind == demand.kind && sum.key == demand.key) {
            Some(sum) => sum.tokens = sum.tokens.saturating_add(demand.tokens),
            None => sums.push(*demand),
        }
    }
    sums
}

/// The bucket for a rate that the domain names.
#[must_use]
pub fn domain_bucket(bucket: RateBucket) -> (RateKey, BucketKey) {
    match bucket {
        RateBucket::RegisteredCommand(user) => {
            (RateKey::RegisteredCommand, BucketKey::Session(user))
        }
        RateBucket::GuestMessage(user) => (RateKey::GuestMessage, BucketKey::Session(user)),
        RateBucket::AccountMessage(account) => {
            (RateKey::AccountMessage, BucketKey::Account(account))
        }
        RateBucket::ChannelMessage(channel) => {
            (RateKey::ChannelMessage, BucketKey::Channel(channel))
        }
        RateBucket::ExpensiveQuery(user) => (RateKey::ExpensiveQuery, BucketKey::Session(user)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use agenc_relay_types::AccountRandomId;

    use super::*;

    const TEST_BUDGET_BYTES: u64 = 1_048_576;

    fn budget() -> Arc<MemoryBudget> {
        Arc::new(MemoryBudget::new(TEST_BUDGET_BYTES))
    }

    fn tick(millis: u64) -> MonotonicTick {
        MonotonicTick::from_ticks(millis)
    }

    fn user(byte: u8) -> UserId {
        UserId::from_bytes([byte; 16])
    }

    fn connection(value: u64) -> BucketKey {
        BucketKey::Connection(ConnectionGeneration::new(value))
    }

    /// A client that knows the rate can send each line as soon as it may.
    #[test]
    fn tokens_come_back_evenly() {
        for (tokens, seconds, burst) in [(4, 1, 20), (3, 1, 5), (7, 2, 1), (1_000, 1, 10)] {
            let rate = RateSpec::new(tokens, seconds, burst);
            let mut bucket = TokenBucket::full(rate, tick(0));
            bucket.tokens = 0;
            let mut now = 0;
            for number in 1..=10 * tokens {
                let wait = bucket.wait(rate, tick(now));
                assert!(wait == 0 || bucket.available(rate, tick(now + wait - 1)) == 0);
                now += wait;
                assert_eq!(bucket.available(rate, tick(now)), 1);
                assert_eq!(bucket.wait(rate, tick(now)), 0);
                bucket.tokens = 0;
                // Never faster than the rate, and later than it by less than a millisecond each.
                let exact = number * seconds * 1_000;
                assert!(now * tokens >= exact && (now - number) * tokens < exact);
            }
        }
    }

    #[test]
    fn a_bucket_holds_the_burst_and_no_more_and_a_clock_that_goes_back_adds_nothing() {
        let rate = RateTable::defaults().get(RateKey::GuestMessage);
        let mut bucket = TokenBucket::full(rate, tick(0));
        assert_eq!(bucket.available(rate, tick(0)), 4);
        bucket.tokens = 0;
        for (millis, tokens) in [
            (1_999, 0),
            (2_000, 1),
            (3_999, 1),
            (4_000, 2),
            (1_000, 2),
            (100_000, 4),
        ] {
            assert_eq!(bucket.available(rate, tick(millis)), tokens, "{millis}");
        }
        // It is like a new one then: the next token takes two seconds from now on.
        assert_eq!(bucket.available(rate, tick(101_999)), 4);
        bucket.tokens = 0;
        assert_eq!(bucket.available(rate, tick(103_998)), 0);
        assert_eq!(bucket.available(rate, tick(103_999)), 1);
        assert_eq!(bucket.available(rate, tick(u64::MAX)), 4);
    }

    #[test]
    fn a_command_pays_from_all_its_buckets_or_from_none() {
        let mut table = BucketTable::new(RateTable::defaults(), budget());
        let now = tick(0);
        let session = BucketKey::Session(user(1));
        let command = BucketDemand::new(RateKey::RegisteredCommand, session, 1);
        let query = BucketDemand::new(RateKey::ExpensiveQuery, session, 1);
        let left = |table: &mut BucketTable| {
            [command.kind, query.kind].map(|kind| table.available(now, kind, session))
        };
        assert_eq!(table.charge_all_or_nothing(now, &[command, query]), Ok(()));
        assert_eq!(left(&mut table), [19, 1]);
        // What a command needs twice from a bucket has to be there twice.
        assert_eq!(
            table.charge_all_or_nothing(now, &[command, query, query]),
            Err(AdmissionRefused::Insufficient)
        );
        assert_eq!(left(&mut table), [19, 1]);
        assert_eq!(table.charge_all_or_nothing(now, &[command; 2]), Ok(()));
        assert_eq!(left(&mut table), [17, 1]);
        let too_much = BucketDemand::new(command.kind, session, u64::MAX);
        assert_eq!(
            table.charge_all_or_nothing(now, &[too_much, command]),
            Err(AdmissionRefused::Insufficient)
        );
        assert_eq!(left(&mut table), [17, 1]);
    }

    /// Whoever tries many login names makes many buckets.
    #[test]
    fn full_buckets_make_room_when_there_is_no_memory_for_more() {
        // This is enough for four buckets.
        let budget = Arc::new(MemoryBudget::new(4_096));
        let mut table = BucketTable::new(RateTable::defaults(), budget);
        let login = |number| {
            let login = BucketKey::LoginHash(LoginHashKey::from_digest_bytes([number; 32]));
            BucketDemand::new(RateKey::OpaqueAttempt, login, 1)
        };
        for number in 1..=3 {
            assert_eq!(
                table.charge_all_or_nothing(tick(0), &[login(number)]),
                Ok(())
            );
        }
        let two = [login(4), login(5)];
        assert_eq!(
            table.charge_all_or_nothing(tick(9_999), &two),
            Err(AdmissionRefused::TableFull)
        );
        assert_eq!(table.len(), 3);
        // Those that are there can still be used.
        let known = [login(1), login(2), login(3)];
        assert_eq!(table.charge_all_or_nothing(tick(9_999), &known), Ok(()));

        assert_eq!(table.charge_all_or_nothing(tick(20_000), &two), Ok(()));
        assert_eq!(table.len(), 2);
        for demand in two {
            assert_eq!(table.available(tick(20_000), demand.kind, demand.key), 9);
        }
    }

    #[test]
    fn a_bucket_is_forgotten_when_it_is_full_again() {
        let mut table = BucketTable::new(RateTable::defaults(), budget());
        let demands = [(1, 2), (2, 1)].map(|(number, tokens)| {
            BucketDemand::new(RateKey::PreauthCommand, connection(number), tokens)
        });
        assert_eq!(table.charge_all_or_nothing(tick(0), &demands), Ok(()));
        for (millis, buckets) in [(999, 2), (1_000, 1), (1_999, 1), (2_000, 0)] {
            table.forget_full(tick(millis));
            assert_eq!(table.len(), buckets, "{millis}");
        }
    }

    #[test]
    fn a_lower_burst_takes_tokens_and_a_higher_one_gives_none() {
        let mut table = BucketTable::new(RateTable::defaults(), budget());
        let (now, kind, session) = (
            tick(0),
            RateKey::RegisteredCommand,
            BucketKey::Session(user(2)),
        );
        let demand = BucketDemand::new(kind, session, 5);
        assert_eq!(table.charge_all_or_nothing(now, &[demand]), Ok(()));
        for (burst, left) in [(20, 15), (10, 10), (200, 10)] {
            table.reload(RateTable::defaults().with(kind, RateSpec::new(4, 1, burst)));
            assert_eq!(table.available(now, kind, session), left, "{burst}");
        }
    }

    #[test]
    fn every_rate_of_the_domain_has_its_bucket() {
        let account = AccountId::from_random(AccountRandomId::from_bytes([3; 16]));
        let channel = ChannelInstanceId::from_bytes([4; 16]);
        let session = BucketKey::Session(user(2));
        for (bucket, kind, key) in [
            (
                RateBucket::RegisteredCommand(user(2)),
                RateKey::RegisteredCommand,
                session,
            ),
            (
                RateBucket::GuestMessage(user(2)),
                RateKey::GuestMessage,
                session,
            ),
            (
                RateBucket::AccountMessage(account),
                RateKey::AccountMessage,
                BucketKey::Account(account),
            ),
            (
                RateBucket::ChannelMessage(channel),
                RateKey::ChannelMessage,
                BucketKey::Channel(channel),
            ),
            (
                RateBucket::ExpensiveQuery(user(2)),
                RateKey::ExpensiveQuery,
                session,
            ),
        ] {
            assert!(domain_bucket(bucket) == (kind, key), "{kind:?}");
        }
    }

    /// Rows come and go in no order, as clients do.
    #[test]
    fn a_table_finds_every_row_whatever_has_come_and_gone() -> Result<(), RuntimeError> {
        let mut table = AccountedHashTable::<u64, u64>::new(32, budget());
        let mut expected = HashMap::new();
        let mut state = 1_u64;
        let mut random = |choices: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % choices
        };
        for step in 0..20_000 {
            let key = random(64);
            match random(10) {
                0..5 if expected.contains_key(&key) || expected.len() < 32 => {
                    table.insert(key, step)?;
                    expected.insert(key, step);
                }
                5..9 => assert_eq!(table.remove(&key), expected.remove(&key)),
                9 if random(20) == 0 => {
                    table.retain(|key, _| key % 3 != 0);
                    expected.retain(|key, _| key % 3 != 0);
                }
                _ => {}
            }
            assert_eq!(table.len(), expected.len());
            for key in 0..64 {
                assert_eq!(table.get(&key), expected.get(&key), "step {step}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_table_takes_no_row_above_its_ceiling() -> Result<(), RuntimeError> {
        let mut table = AccountedHashTable::<u64, u64>::new(5, budget());
        for row in 0..5 {
            table.insert(row, 0)?;
        }
        assert_eq!(table.insert(5, 0), Err(RuntimeError::LimitExceeded));
        table.insert(4, 1)?;
        table.remove(&0);
        table.insert(5, 0)?;
        Ok(())
    }

    /// Otherwise a flood of networks would cost the relay memory until it is started again.
    #[test]
    fn a_table_that_was_large_gives_its_memory_back() -> Result<(), RuntimeError> {
        let budget = budget();
        let mut table = AccountedHashTable::<u64, u64>::new(1_000, Arc::clone(&budget));
        for row in 0..1_000 {
            table.insert(row, row)?;
        }
        let large = budget.charged();
        table.retain(|row, _| *row < 4);
        assert!(budget.charged() < large);
        for _ in 0..10 {
            table.retain(|_, _| true);
        }
        assert_eq!(budget.charged(), 4_096);
        for row in 0..1_000 {
            assert_eq!(table.get(&row).is_some(), row < 4);
        }
        Ok(())
    }

    /// Both the old rows and the new ones need memory while a table grows.
    #[test]
    fn a_table_that_cannot_grow_keeps_its_rows() -> Result<(), RuntimeError> {
        let budget = Arc::new(MemoryBudget::new(4_096));
        let mut table = AccountedHashTable::<u64, u64>::new(64, Arc::clone(&budget));
        assert_eq!(budget.charged(), 0);
        for row in 0..4 {
            table.insert(row, row)?;
        }
        assert_eq!(budget.charged(), 4_096);
        assert_eq!(table.insert(4, 4), Err(RuntimeError::MemoryExhausted));
        for row in 0..4 {
            assert_eq!(table.get(&row), Some(&row));
        }
        assert_eq!(table.get(&4), None);
        drop(table);
        assert_eq!(budget.charged(), 0);
        Ok(())
    }
}
