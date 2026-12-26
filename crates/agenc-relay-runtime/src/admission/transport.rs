//! Which clients may connect: not too many at once from one address, not too many in a short time
//! from one network or through Tor, and none while the memory is short.

use agenc_relay_config::{RateKey, RateTable};
use agenc_relay_types::MonotonicClock;

use super::buckets::AccountedHashTable;
use super::{BucketDemand, BucketKey, BucketTable, OverloadClass};
use crate::budget::MemoryBudget;
use crate::listener::{AcceptAdmission, AdmissionVerdict, MAX_CLIENT_CONNECTIONS};
use crate::observe::adapter::RuntimeObserver;
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::SourceAddressKey;
use crate::sync::{Arc, Mutex, lock};

/// The limits for the addresses that clients come from. All listeners share them.
pub struct TransportAdmission {
    state: Mutex<TransportAdmissionState>,
    budget: Arc<MemoryBudget>,
    observer: Option<Arc<RuntimeObserver>>,
}

struct TransportAdmissionState {
    clock: Box<dyn MonotonicClock + Send>,
    buckets: BucketTable,
    /// How many connections every address has.
    direct_hosts: AccountedHashTable<SourceAddressKey, u64>,
    direct_per_address: u64,
}

impl TransportAdmission {
    /// Nobody is connected yet.
    #[must_use]
    pub fn new(
        rates: RateTable,
        direct_per_address: u64,
        budget: Arc<MemoryBudget>,
        clock: Box<dyn MonotonicClock + Send>,
    ) -> Self {
        Self {
            state: Mutex::new(TransportAdmissionState {
                clock,
                buckets: BucketTable::new(rates, Arc::clone(&budget)),
                direct_hosts: AccountedHashTable::new(MAX_CLIENT_CONNECTIONS, Arc::clone(&budget)),
                direct_per_address,
            }),
            budget,
            observer: None,
        }
    }

    /// Tells this observer when the memory becomes short and when it is enough again.
    pub(crate) fn with_observer(mut self, observer: Arc<RuntimeObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Forgets the networks from which clients can connect as often as from any other.
    pub(crate) fn forget_networks(&self) {
        let state = &mut *lock(&self.state);
        state.buckets.forget_full(state.clock.now());
    }

    #[cfg(test)]
    pub(crate) fn networks(&self) -> usize {
        lock(&self.state).buckets.len()
    }

    /// Changes the rates, and how many connections an address may have. Those that are open stay.
    pub(crate) fn reload(&self, rates: RateTable, direct_per_address: u64) {
        let mut state = lock(&self.state);
        state.buckets.reload(rates);
        state.direct_per_address = direct_per_address;
    }
}

impl AcceptAdmission for TransportAdmission {
    fn admit(&self, purpose: ListenerPurpose, source: SourceAddressKey) -> AdmissionVerdict {
        let overload = self.budget.overload(|class| {
            if let Some(observer) = &self.observer {
                observer.overload_transition(class);
            }
        });
        if overload >= OverloadClass::NoNewConnections {
            return AdmissionVerdict::Refuse;
        }
        let mut state = lock(&self.state);
        let admitted = if purpose == ListenerPurpose::ClientOnion {
            state.takes(RateKey::NewOnion, BucketKey::OnionListener)
        } else {
            state.admit_direct(source)
        };
        if admitted {
            AdmissionVerdict::Admit
        } else {
            AdmissionVerdict::Refuse
        }
    }

    fn released(&self, source: SourceAddressKey) {
        lock(&self.state).release_direct(source);
    }
}

impl TransportAdmissionState {
    fn admit_direct(&mut self, source: SourceAddressKey) -> bool {
        let connections = self.direct_hosts.get(&source).copied().unwrap_or(0);
        if connections >= self.direct_per_address
            || self.direct_hosts.insert(source, connections + 1).is_err()
        {
            return false;
        }
        let network = BucketKey::Prefix(source.prefix_key());
        let admitted = self.takes(RateKey::NewDirect, network);
        if !admitted {
            self.release_direct(source);
        }
        admitted
    }

    /// Whether the rate allows another connection now.
    fn takes(&mut self, kind: RateKey, key: BucketKey) -> bool {
        let demand = BucketDemand::new(kind, key, 1);
        let now = self.clock.now();
        self.buckets.charge_all_or_nothing(now, &[demand]).is_ok()
    }

    fn release_direct(&mut self, source: SourceAddressKey) {
        let Some(connections) = self.direct_hosts.get_mut(&source) else {
            return;
        };
        *connections = connections.saturating_sub(1);
        if *connections == 0 {
            self.direct_hosts.remove(&source);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use agenc_relay_config::RateSpec;
    use agenc_relay_types::MonotonicTick;

    use crate::RuntimeError;

    use super::*;

    const TOR: SourceAddressKey = SourceAddressKey::onion_listener();

    #[derive(Clone, Default)]
    struct TestClock(Arc<AtomicU64>);

    impl TestClock {
        fn advance(&self, seconds: u64) {
            self.0.fetch_add(seconds * 1_000, Ordering::Relaxed);
        }
    }

    impl MonotonicClock for TestClock {
        fn now(&self) -> MonotonicTick {
            MonotonicTick::from_ticks(self.0.load(Ordering::Relaxed))
        }
    }

    fn admission(rates: RateTable, direct_per_address: u64) -> (TransportAdmission, TestClock) {
        let clock = TestClock::default();
        let budget = Arc::new(MemoryBudget::new(1_048_576));
        let admission =
            TransportAdmission::new(rates, direct_per_address, budget, Box::new(clock.clone()));
        (admission, clock)
    }

    fn admits(admission: &TransportAdmission, source: SourceAddressKey) -> bool {
        let purpose = if source == TOR {
            ListenerPurpose::ClientOnion
        } else {
            ListenerPurpose::ClientTls
        };
        admission.admit(purpose, source) == AdmissionVerdict::Admit
    }

    #[test]
    fn an_address_has_only_so_many_connections_at_the_same_time() {
        let (admission, _) = admission(RateTable::defaults(), 2);
        let source = SourceAddressKey::ipv4([192, 0, 2, 7]);
        let neighbour = SourceAddressKey::ipv4([192, 0, 2, 8]);
        assert!(admits(&admission, source));
        assert!(admits(&admission, source));
        assert!(!admits(&admission, source));
        assert!(admits(&admission, neighbour));
        admission.released(source);
        assert!(admits(&admission, source));
        assert!(!admits(&admission, source));
    }

    /// Otherwise the table would be full one day, and nobody could connect any more.
    #[test]
    fn an_address_is_forgotten_with_its_last_connection() {
        let (admission, _) = admission(RateTable::defaults(), 2);
        let addresses = || lock(&admission.state).direct_hosts.len();
        let source = SourceAddressKey::ipv4([192, 0, 2, 7]);
        assert!(admits(&admission, source));
        assert!(admits(&admission, source));
        admission.released(source);
        assert_eq!(addresses(), 1);
        admission.released(source);
        assert_eq!(addresses(), 0);
    }

    #[test]
    fn a_new_limit_for_addresses_counts_the_connections_that_are_open() {
        let (admission, _) = admission(RateTable::defaults(), 3);
        let source = SourceAddressKey::ipv4([192, 0, 2, 8]);
        assert!(admits(&admission, source));
        assert!(admits(&admission, source));
        admission.reload(RateTable::defaults(), 1);
        assert!(!admits(&admission, source));
        admission.released(source);
        assert!(!admits(&admission, source), "one is still open");
        admission.reload(RateTable::defaults(), 2);
        assert!(admits(&admission, source));
        assert!(!admits(&admission, source));
    }

    #[test]
    fn a_new_rate_counts_for_the_next_connection() {
        let (admission, _) = admission(RateTable::defaults(), 16);
        let source = SourceAddressKey::ipv4([192, 0, 2, 8]);
        assert!(admits(&admission, source));
        let rates = RateTable::defaults().with(RateKey::NewDirect, RateSpec::new(1, 1, 1));
        admission.reload(rates, 16);
        assert!(admits(&admission, source));
        assert!(!admits(&admission, source));
    }

    #[test]
    fn all_addresses_of_a_network_share_one_rate() {
        let (admission, clock) = admission(RateTable::defaults(), 16);
        let network = |host| SourceAddressKey::ipv4([198, 51, 100, host]);
        for host in 1..=8 {
            assert!(admits(&admission, network(host)));
            admission.released(network(host));
        }
        assert!(!admits(&admission, network(9)));
        assert!(admits(
            &admission,
            SourceAddressKey::ipv4([198, 51, 101, 9])
        ));
        clock.advance(1);
        assert!(admits(&admission, network(9)));
        assert!(!admits(&admission, network(10)));
    }

    #[test]
    fn all_clients_from_tor_share_one_rate_and_no_other_limit() {
        let (admission, _) = admission(RateTable::defaults(), 1);
        for _ in 0..32 {
            assert!(admits(&admission, TOR));
        }
        assert!(!admits(&admission, TOR));
    }

    /// Otherwise an address that is too fast could never come back.
    #[test]
    fn a_connection_above_the_rate_does_not_count_for_its_address() {
        let rates = RateTable::defaults().with(RateKey::NewDirect, RateSpec::new(1, 1, 1));
        let (admission, clock) = admission(rates, 2);
        let source = SourceAddressKey::ipv4([192, 0, 2, 1]);
        assert!(admits(&admission, source));
        for _ in 0..10 {
            assert!(!admits(&admission, source));
        }
        clock.advance(1);
        assert!(admits(&admission, source));
    }

    #[test]
    fn a_network_is_forgotten_when_its_rate_is_full_again() {
        let (admission, clock) = admission(RateTable::defaults(), 16);
        let source = SourceAddressKey::ipv4([203, 0, 113, 1]);
        for _ in 0..8 {
            assert!(admits(&admission, source));
            admission.released(source);
        }
        clock.advance(7);
        admission.forget_networks();
        assert_ne!(admission.networks(), 0);
        clock.advance(1);
        admission.forget_networks();
        assert_eq!(admission.networks(), 0);
        assert!(admits(&admission, source));
    }

    #[test]
    fn no_client_may_connect_while_the_memory_is_nearly_full() -> Result<(), RuntimeError> {
        let (admission, _) = admission(RateTable::defaults(), 16);
        let nearly_full = (admission.budget.capacity() * 9).div_ceil(10);
        let permit = admission.budget.try_acquire(nearly_full)?;
        let source = SourceAddressKey::ipv4([192, 0, 2, 1]);
        assert!(!admits(&admission, source));
        assert!(!admits(&admission, TOR));
        drop(permit);
        assert!(admits(&admission, source));
        assert!(admits(&admission, TOR));
        Ok(())
    }
}
